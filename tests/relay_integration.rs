use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use prost::Message as _;
use sshcast_proto::bundle::{encode_user_cert_token, EnrollmentBundle};
use sshcast_proto::crypto::{
    derive_user_id, sign_node_grant, sign_sign_response, sign_user_cert, verify_node_auth,
    verify_sign_request_e2ee, IdentitySigningKey, DEFAULT_MAX_CLOCK_SKEW_MS,
};
use sshcast_proto::e2ee::{
    derive_key_routing_tag, derive_user_e2ee_keys, identities_aad, seal_hybrid_envelope,
    seal_symmetric_envelope, sign_request_aad, sign_response_aad, UserE2eeKeys,
};
use sshcast_proto::v1::sshcast_service_server::{SshcastService, SshcastServiceServer};
use sshcast_proto::v1::{
    ClientStreamMessage, GetIdentitiesRequest, GetIdentitiesResponse, NodeAuth, NodeGrant,
    NodeRole, ProcessContext, PublicKey, PublicKeyListPayload, RelayStreamMessage,
    ServerStreamMessage, ServerToRelayMessage, SignRequest, SignRequestPayload, SignResponse,
    SignResponsePayload, UserCert, WorkstationEncryptedKeys,
};
use sshcast_relay::agent::{
    read_agent_frame, write_agent_frame, SSH2_AGENTC_ADD_IDENTITY, SSH2_AGENTC_REMOVE_ALL_IDENTITIES,
    SSH2_AGENTC_REQUEST_IDENTITIES, SSH2_AGENTC_SIGN_REQUEST, SSH2_AGENT_IDENTITIES_ANSWER,
    SSH2_AGENT_SIGN_RESPONSE, SSH_AGENTC_LOCK, SSH_AGENT_FAILURE,
};
use sshcast_relay::client::{load_disk_pubkey_cache, save_disk_pubkey_cache, CoordinatorClient};
use sshcast_relay::config::{default_stun_servers, RelayConfig, RelayConfigFile};
use sshcast_relay::init::{
    prompt_overwrite_confirmation_io, render_systemd_zellij_web_service_unit_with_bin,
    resolve_executable_in_path, run_init, run_init_with_confirm, ExistingConfigInfo, InitOptions,
    ServiceAction,
};
use sshcast_relay::listener::{bind_standalone_socket, serve_with_listener};
use sshcast_relay::proc_inspector::{
    format_cmdline, inspect_process_context_in_proc, inspect_process_context_in_proc_with_options,
    parse_proc_stat, ProcessInspectOptions,
};
use sshcast_relay::renew::cert_needs_renewal;
use sshcast_relay::zellij::{
    ensure_zellij_web_sharing_in_file, inject_set_cookie_into_http_response,
    parse_zellij_create_token_output, parse_zellij_list_sessions_output,
    rewrite_http_request_for_zellij_web, rewrite_websocket_normal_close_to_4001,
    try_build_sshcast_asset_http_response,
};
use std::os::unix::fs::PermissionsExt;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tonic::{Request, Response, Status, Streaming};

fn write_ssh_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

fn make_e2ee_bundle(
    servers: Vec<String>,
    relay_sk: IdentitySigningKey,
    grant: NodeGrant,
    user_e2ee: &UserE2eeKeys,
) -> EnrollmentBundle {
    EnrollmentBundle::new_with_e2ee(
        servers,
        relay_sk,
        grant,
        Some(URL_SAFE_NO_PAD.encode(&*user_e2ee.identities_key)),
        None,
    )
}

fn make_client_grant(
    user_sk: &IdentitySigningKey,
    user_e2ee: &UserE2eeKeys,
    client_sk: &IdentitySigningKey,
    node_id: &str,
    now_sec: u64,
) -> NodeGrant {
    let mut g = NodeGrant {
        user_id: String::new(),
        user_pubkey: Vec::new(),
        node_id: node_id.to_string(),
        role: NodeRole::Client as i32,
        node_pubkey: client_sk.public_key_bytes(),
        issued_at_unix_sec: now_sec.saturating_sub(60),
        expires_at_unix_sec: 0,
        user_signature: Vec::new(),
        user_cert: None,
        user_enc_pubkey: user_e2ee.user_enc_keypair.public_key_bytes(),
    };
    sign_node_grant(&mut g, user_sk);
    g
}

fn encrypt_key_set(
    user_e2ee: &UserE2eeKeys,
    user_pubkey: &[u8],
    workstation_node_id: &str,
    keys: &[PublicKey],
) -> WorkstationEncryptedKeys {
    let payload = PublicKeyListPayload {
        keys: keys.to_vec(),
    };
    let mut payload_bytes = Vec::new();
    payload.encode(&mut payload_bytes).unwrap();
    let aad = identities_aad(user_pubkey, workstation_node_id);
    let env = seal_symmetric_envelope(&user_e2ee.identities_key, &aad, &payload_bytes);
    let key_tags = keys
        .iter()
        .map(|k| derive_key_routing_tag(&user_e2ee.identities_key, &k.key_blob).to_vec())
        .collect();
    WorkstationEncryptedKeys {
        node_id: workstation_node_id.to_string(),
        encrypted_keys: Some(env),
        key_tags,
        updated_at_unix_ms: 1_750_000_000_000,
    }
}

fn decrypt_and_build_signed_response(
    req: &SignRequest,
    user_e2ee: &UserE2eeKeys,
    client_sk: &IdentitySigningKey,
    client_grant: &NodeGrant,
    approved: bool,
    sig_blob: &[u8],
    error_message: &str,
) -> (SignRequestPayload, SignResponse) {
    let relay_grant = req.relay_grant.as_ref().unwrap();
    let req_aad = sign_request_aad(
        &req.request_id,
        req.timestamp_unix_ms,
        &relay_grant.node_id,
        &relay_grant.user_pubkey,
        &req.key_tag,
    );
    let pt = user_e2ee
        .user_enc_keypair
        .open_hybrid_envelope(req.encrypted_payload.as_ref().unwrap(), &req_aad)
        .unwrap();
    let payload = SignRequestPayload::decode(pt.as_slice()).unwrap();

    let resp_payload = SignResponsePayload {
        approved,
        signature_blob: sig_blob.to_vec(),
        error_message: error_message.to_string(),
        handled_by_node_id: client_grant.node_id.clone(),
    };
    let mut resp_bytes = Vec::new();
    resp_payload.encode(&mut resp_bytes).unwrap();
    let resp_aad = sign_response_aad(
        &req.request_id,
        &relay_grant.node_id,
        &client_grant.node_id,
        &relay_grant.user_pubkey,
    );
    let resp_env =
        seal_hybrid_envelope(&payload.relay_reply_kem_pubkey, &resp_aad, &resp_bytes).unwrap();
    let mut resp = SignResponse {
        request_id: req.request_id.clone(),
        approved: false,
        signature_blob: Vec::new(),
        error_message: String::new(),
        handled_by_node_id: String::new(),
        encrypted_payload: Some(resp_env),
        client_grant: Some(client_grant.clone()),
        client_signature: Vec::new(),
    };
    sign_sign_response(&mut resp, client_sk).unwrap();
    (payload, resp)
}

#[test]
fn test_proc_inspector_6_level_ancestry_and_stat_parsing() {
    // 1. Verify stat parsing with spaces and parentheses inside comm
    let (comm, ppid) = parse_proc_stat("4210 (zellij (server)) S 1099 4210 4210 0 -1").unwrap();
    assert_eq!(comm, "zellij (server)");
    assert_eq!(ppid, 1099);

    // 2. Verify cmdline NUL-byte formatting
    assert_eq!(
        format_cmdline(b"scp\0pkg.rpm\0server-y:/tmp\0\0"),
        "scp pkg.rpm server-y:/tmp"
    );

    // 3. Create a synthetic /proc hierarchy with 7 parent levels to verify 6-level cap
    let tmp = TempDir::new().unwrap();
    let proc_root = tmp.path();

    // Chain: 5000 (ssh) -> 4000 (scp) -> 3000 (bash) -> 2500 (zsh) -> 2000 (zellij-server) -> 1500 (systemd) -> 1200 (extra-root) -> 1100 (ignored-7th) -> 1 (init)
    let chain = [
        (5000u32, 4000u32, "ssh", "ssh\0server-y\0scp\0-t\0/tmp\0"),
        (4000, 3000, "scp", "scp\0pkg.rpm\0server-y:/tmp\0"),
        (3000, 2500, "bash", "bash\0./deploy.sh\0"),
        (2500, 2000, "zsh", "-zsh\0"),
        (2000, 1500, "zellij-server", "zellij\0--server\0"),
        (1500, 1200, "systemd", "/usr/lib/systemd/systemd\0--user\0"),
        (1200, 1100, "extra-root", "extra-root-daemon\0"),
        (1100, 1, "ignored-7th", "ignored-7th\0"),
    ];

    for (pid, ppid, comm, cmdline) in chain {
        let dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("stat"),
            format!("{pid} ({comm}) S {ppid} {pid} {pid} 0 -1\n"),
        )
        .unwrap();
        std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
        std::fs::write(dir.join("cmdline"), cmdline.as_bytes()).unwrap();
    }

    let workdir = tmp.path().join("rpmbuild");
    std::fs::create_dir_all(&workdir).unwrap();
    std::os::unix::fs::symlink(&workdir, proc_root.join("5000").join("cwd")).unwrap();

    let ctx = inspect_process_context_in_proc(proc_root, "server-x.infra.local", 1000, 5000);
    assert_eq!(ctx.hostname, "server-x.infra.local");
    assert_eq!(ctx.uid, 1000);
    assert_eq!(ctx.pid, 5000);
    assert_eq!(ctx.comm, "ssh");
    assert_eq!(ctx.cmdline, "ssh server-y scp -t /tmp");
    assert_eq!(ctx.cwd, workdir.to_string_lossy());

    // Must cap at exactly 6 ancestors (4000, 3000, 2500, 2000, 1500, 1200) and exclude 1100
    assert_eq!(ctx.ancestors.len(), 6);
    assert_eq!(ctx.ancestors[0].pid, 4000);
    assert_eq!(ctx.ancestors[0].comm, "scp");
    assert_eq!(ctx.ancestors[0].cmdline, "scp pkg.rpm server-y:/tmp");
    assert_eq!(ctx.ancestors[3].comm, "zellij-server");
    assert_eq!(ctx.ancestors[4].comm, "systemd");
    assert_eq!(ctx.ancestors[5].pid, 1200);
    assert_eq!(ctx.ancestors[5].comm, "extra-root");
}

#[test]
fn test_init_bundle_writes_config_and_conditional_systemd_units() {
    let tmp = TempDir::new().unwrap();
    let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x11; 48]);
    let user_e2ee = derive_user_e2ee_keys(&*user_sk.seed_bytes());
    let relay_sk = IdentitySigningKey::from_v2_master_seed(&[0x22; 48]);

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut grant = NodeGrant {
        user_id: String::new(),
        user_pubkey: Vec::new(),
        node_id: "server-x.infra.local".to_string(),
        role: NodeRole::Relay as i32,
        node_pubkey: relay_sk.public_key_bytes(),
        issued_at_unix_sec: now_sec - 60,
        expires_at_unix_sec: 0,
        user_signature: Vec::new(),
        user_cert: None,
        user_enc_pubkey: user_e2ee.user_enc_keypair.public_key_bytes(),
    };
    sign_node_grant(&mut grant, &user_sk);

    let bundle = make_e2ee_bundle(
        vec!["https://coord1.example.com".to_string()],
        relay_sk.clone(),
        grant.clone(),
        &user_e2ee,
    );
    let token = bundle.encode().unwrap();

    // Case 1: Global RPM units do NOT exist -> installs ~/.config/systemd/user units
    let cfg_path_1 = tmp.path().join("cfg1").join("relay.toml");
    let user_systemd_1 = tmp.path().join("systemd-user-1");
    let fake_global_empty = tmp.path().join("global-empty");

    let out1 = run_init(&InitOptions {
        bundle_token: token.clone(),
        config_path: Some(cfg_path_1.clone()),
        systemd_user_dir: Some(user_systemd_1.clone()),
        global_systemd_user_dirs: vec![fake_global_empty.clone()],
        skip_systemctl: true,
        enable_zellij: false,
        ..Default::default()
    })
    .unwrap();

    assert!(out1.installed_local_units);
    assert_eq!(out1.global_systemd_user_dir, None);
    assert!(user_systemd_1.join("sshcast-relay.socket").exists());
    assert!(user_systemd_1.join("sshcast-relay.service").exists());
    assert!(user_systemd_1.join("sshcast-zellij-web.service").exists());

    let relay_svc_unit =
        std::fs::read_to_string(user_systemd_1.join("sshcast-relay.service")).unwrap();
    assert!(!relay_svc_unit.contains("PrivateTmp=yes"));
    assert!(relay_svc_unit.contains("KillMode=process"));

    let zellij_svc_unit =
        std::fs::read_to_string(user_systemd_1.join("sshcast-zellij-web.service")).unwrap();
    assert!(zellij_svc_unit.contains("KillMode=process"));

    let mode = std::fs::metadata(&cfg_path_1).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let loaded_cfg = RelayConfig::load(Some(&cfg_path_1)).unwrap();
    assert_eq!(loaded_cfg.grant.node_id, "server-x.infra.local");
    assert_eq!(&*loaded_cfg.node_signing_key.seed_bytes(), &*relay_sk.seed_bytes());
    assert!(!loaded_cfg.zellij_enabled);

    RelayConfig::set_zellij_config(Some(&cfg_path_1), true, Some(18082)).unwrap();
    let updated_cfg = RelayConfig::load(Some(&cfg_path_1)).unwrap();
    assert!(updated_cfg.zellij_enabled);
    assert_eq!(updated_cfg.zellij_web_port, 18082);

    // Case 2: Global RPM units DO exist in /usr/lib/systemd/user -> does NOT write ~/.config/systemd/user units
    let fake_global_rpm = tmp.path().join("global-rpm");
    std::fs::create_dir_all(&fake_global_rpm).unwrap();
    std::fs::write(fake_global_rpm.join("sshcast-relay.socket"), "[Socket]\n").unwrap();
    std::fs::write(fake_global_rpm.join("sshcast-relay.service"), "[Service]\n").unwrap();

    let cfg_path_2 = tmp.path().join("cfg2").join("relay.toml");
    let user_systemd_2 = tmp.path().join("systemd-user-2");

    let out2 = run_init(&InitOptions {
        bundle_token: token.clone(),
        config_path: Some(cfg_path_2),
        systemd_user_dir: Some(user_systemd_2.clone()),
        global_systemd_user_dirs: vec![fake_global_rpm.clone()],
        skip_systemctl: true,
        enable_zellij: true,
        ..Default::default()
    })
    .unwrap();

    assert!(!out2.installed_local_units);
    assert_eq!(out2.global_systemd_user_dir, Some(fake_global_rpm));
    assert!(!user_systemd_2.exists());

    // Case 3: Units exist in a later global dir (e.g. NixOS /etc/systemd/user) -> does NOT write local units
    let fake_etc_systemd_user = tmp.path().join("etc-systemd-user");
    std::fs::create_dir_all(&fake_etc_systemd_user).unwrap();
    std::fs::write(fake_etc_systemd_user.join("sshcast-relay.socket"), "[Socket]\n").unwrap();
    std::fs::write(fake_etc_systemd_user.join("sshcast-relay.service"), "[Service]\n").unwrap();

    let cfg_path_3 = tmp.path().join("cfg3").join("relay.toml");
    let user_systemd_3 = tmp.path().join("systemd-user-3");

    let out3 = run_init(&InitOptions {
        bundle_token: token,
        config_path: Some(cfg_path_3),
        systemd_user_dir: Some(user_systemd_3.clone()),
        global_systemd_user_dirs: vec![fake_global_empty, fake_etc_systemd_user.clone()],
        skip_systemctl: true,
        enable_zellij: false,
        ..Default::default()
    })
    .unwrap();

    assert!(!out3.installed_local_units);
    assert_eq!(out3.global_systemd_user_dir, Some(fake_etc_systemd_user));
    assert!(!user_systemd_3.exists());

    let custom_zellij_unit =
        render_systemd_zellij_web_service_unit_with_bin("/run/current-system/sw/bin/zellij", 8082);
    assert!(custom_zellij_unit
        .contains("ExecStart=/run/current-system/sw/bin/zellij web --ip 127.0.0.1 --port 8082"));

    let path_non_exec = tmp.path().join("path-non-exec");
    let path_exec = tmp.path().join("path-exec");
    std::fs::create_dir_all(&path_non_exec).unwrap();
    std::fs::create_dir_all(&path_exec).unwrap();
    let non_exec_bin = path_non_exec.join("zellij");
    let exec_bin = path_exec.join("zellij");
    std::fs::write(&non_exec_bin, b"not executable").unwrap();
    std::fs::set_permissions(&non_exec_bin, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&exec_bin, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&exec_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let joined_path = std::env::join_paths([&path_non_exec, &path_exec]).unwrap();
    assert_eq!(
        resolve_executable_in_path("zellij", Some(joined_path.as_os_str())),
        Some(exec_bin.to_string_lossy().into_owned())
    );
}

struct MockCoordinator {
    keys: Vec<PublicKey>,
    user_e2ee: UserE2eeKeys,
    client_sk: IdentitySigningKey,
    client_grant: NodeGrant,
    sig_blob: Vec<u8>,
    captured_sign_requests: Arc<Mutex<Vec<(SignRequest, SignRequestPayload)>>>,
}

#[tonic::async_trait]
impl SshcastService for MockCoordinator {
    async fn get_identities(
        &self,
        request: Request<GetIdentitiesRequest>,
    ) -> Result<Response<GetIdentitiesResponse>, Status> {
        let auth = request
            .into_inner()
            .auth
            .ok_or_else(|| Status::unauthenticated("missing auth"))?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        verify_node_auth(&auth, Some(NodeRole::Relay), now_ms, DEFAULT_MAX_CLOCK_SKEW_MS)
            .map_err(|e| Status::unauthenticated(e.to_string()))?;

        let user_pk = &auth.grant.as_ref().unwrap().user_pubkey;
        // Include a decoy plaintext key (must be ignored!) and a duplicate key across two workstations.
        let decoy_key = PublicKey {
            key_blob: b"decoy-plaintext-key-must-be-ignored".to_vec(),
            comment: "evil@coordinator".to_string(),
            fingerprint_sha256: "SHA256:decoy".to_string(),
            key_type: "ssh-ed25519".to_string(),
        };
        let ws1 = encrypt_key_set(&self.user_e2ee, user_pk, "ws-1", &self.keys);
        let ws2 = encrypt_key_set(&self.user_e2ee, user_pk, "ws-2", &self.keys);

        Ok(Response::new(GetIdentitiesResponse {
            keys: vec![decoy_key],
            encrypted_key_sets: vec![ws1, ws2],
        }))
    }

    async fn sign(&self, request: Request<SignRequest>) -> Result<Response<SignResponse>, Status> {
        let req = request.into_inner();
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        verify_sign_request_e2ee(&req, now_sec)
            .map_err(|e| Status::permission_denied(format!("verify_sign_request_e2ee failed: {e}")))?;
        assert!(req.key_blob.is_empty());
        assert!(req.data.is_empty());
        assert_eq!(req.flags, 0);
        assert!(req.process_context.is_none());
        assert!(req.ssh_auth_context.is_none());

        let (payload, resp) = decrypt_and_build_signed_response(
            &req,
            &self.user_e2ee,
            &self.client_sk,
            &self.client_grant,
            true,
            &self.sig_blob,
            "",
        );
        self.captured_sign_requests
            .lock()
            .unwrap()
            .push((req, payload));

        Ok(Response::new(resp))
    }

    type ConnectWorkstationStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<ServerStreamMessage, Status>> + Send>>;

    async fn connect_workstation(
        &self,
        _request: Request<Streaming<ClientStreamMessage>>,
    ) -> Result<Response<Self::ConnectWorkstationStream>, Status> {
        Err(Status::unimplemented("not used in relay test"))
    }

    type ConnectRelayStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<ServerToRelayMessage, Status>> + Send>>;

    async fn connect_relay(
        &self,
        _request: Request<Streaming<RelayStreamMessage>>,
    ) -> Result<Response<Self::ConnectRelayStream>, Status> {
        Err(Status::unimplemented("not used in agent test"))
    }
}

#[tokio::test]
async fn test_end_to_end_agent_session_failover_and_idle_timeout() {
    let tmp = TempDir::new().unwrap();
    let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x44; 48]);
    let user_e2ee = derive_user_e2ee_keys(&*user_sk.seed_bytes());
    let relay_sk = IdentitySigningKey::from_v2_master_seed(&[0x55; 48]);
    let client_sk = IdentitySigningKey::from_v2_master_seed(&[0x56; 48]);

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut grant = NodeGrant {
        user_id: String::new(),
        user_pubkey: Vec::new(),
        node_id: "server-x.infra.local".to_string(),
        role: NodeRole::Relay as i32,
        node_pubkey: relay_sk.public_key_bytes(),
        issued_at_unix_sec: now_sec - 60,
        expires_at_unix_sec: 0,
        user_signature: Vec::new(),
        user_cert: None,
        user_enc_pubkey: user_e2ee.user_enc_keypair.public_key_bytes(),
    };
    sign_node_grant(&mut grant, &user_sk);
    let client_grant = make_client_grant(&user_sk, &user_e2ee, &client_sk, "test-workstation", now_sec);

    let captured = Arc::new(Mutex::new(Vec::new()));
    let mock_svc = MockCoordinator {
        keys: vec![PublicKey {
            key_blob: b"ssh-ed25519-test-blob".to_vec(),
            comment: "pavel@workstation".to_string(),
            fingerprint_sha256: "SHA256:testfp".to_string(),
            key_type: "ssh-ed25519".to_string(),
        }],
        user_e2ee: user_e2ee.clone(),
        client_sk,
        client_grant,
        sig_blob: b"mock-ssh-ed25519-sig-blob".to_vec(),
        captured_sign_requests: Arc::clone(&captured),
    };

    // Start mock gRPC coordinator server on an ephemeral port
    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = tcp_listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(tcp_listener);
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(SshcastServiceServer::new(mock_svc))
            .serve_with_incoming(incoming)
            .await;
    });

    let sock_path = tmp.path().join("sshcast.sock");
    let pubkey_cache_path = tmp.path().join("pubkeys.json");

    // Configure relay with a dead first coordinator URL (to verify automatic failover to server 2)
    let cfg = RelayConfig {
        servers: vec![
            "http://127.0.0.1:1".to_string(), // Closed port -> triggers failover
            format!("http://{}", server_addr),
        ],
        node_signing_key: relay_sk,
        grant,
        identities_key: *user_e2ee.identities_key,
        socket_path: sock_path.clone(),
        idle_timeout_secs: 1,
        key_cache_ttl_secs: 60,
        pubkey_cache_path: pubkey_cache_path.clone(),
        connect_timeout_ms: 250,
        sign_timeout_secs: 5,
        include_cmdline: true,
        include_cwd: true,
        include_ancestors: true,
        dns_servers: Vec::new(),
        zellij_enabled: false,
        zellij_web_port: 8082,
        stun_servers: Vec::new(),
        operator_url: None,
        config_path: None,
    };

    let unix_listener: UnixListener = bind_standalone_socket(&sock_path).unwrap();
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);

    let daemon_handle = tokio::spawn(async move {
        serve_with_listener(
            unix_listener,
            cfg,
            Duration::from_millis(180),
            shutdown_rx,
        )
        .await
    });

    // Connect as an SSH client to the Unix socket
    let mut client_stream = UnixStream::connect(&sock_path).await.unwrap();

    // 1. Request identities (SSH2_AGENTC_REQUEST_IDENTITIES = 11)
    write_agent_frame(&mut client_stream, &[SSH2_AGENTC_REQUEST_IDENTITIES])
        .await
        .unwrap();
    let id_reply = read_agent_frame(&mut client_stream).await.unwrap().unwrap();
    assert_eq!(id_reply[0], SSH2_AGENT_IDENTITIES_ANSWER);
    let num_keys = u32::from_be_bytes([id_reply[1], id_reply[2], id_reply[3], id_reply[4]]);
    // Decoy plaintext key was ignored and duplicate key across ws-1/ws-2 was deduplicated!
    assert_eq!(num_keys, 1);

    // Verify disk cache was written atomically with 0600 permissions
    assert!(pubkey_cache_path.exists());
    let cache_mode = std::fs::metadata(&pubkey_cache_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(cache_mode, 0o600);

    // 2. Verify mutating agent operations are rejected with SSH_AGENT_FAILURE (5)
    for forbidden_op in [
        SSH2_AGENTC_ADD_IDENTITY,
        SSH2_AGENTC_REMOVE_ALL_IDENTITIES,
        SSH_AGENTC_LOCK,
    ] {
        write_agent_frame(&mut client_stream, &[forbidden_op])
            .await
            .unwrap();
        let resp = read_agent_frame(&mut client_stream).await.unwrap().unwrap();
        assert_eq!(resp, vec![SSH_AGENT_FAILURE]);
    }

    // 3. Send a SignRequest containing an RFC 4252 SSH_MSG_USERAUTH_REQUEST payload
    let mut rfc4252_data = Vec::new();
    write_ssh_bytes(&mut rfc4252_data, &[0xaa, 0xbb, 0xcc, 0xdd]); // session_id
    rfc4252_data.push(50); // SSH_MSG_USERAUTH_REQUEST
    write_ssh_bytes(&mut rfc4252_data, b"pavel");
    write_ssh_bytes(&mut rfc4252_data, b"ssh-connection");
    write_ssh_bytes(&mut rfc4252_data, b"publickey");
    rfc4252_data.push(1);
    write_ssh_bytes(&mut rfc4252_data, b"ssh-ed25519");
    write_ssh_bytes(&mut rfc4252_data, b"ssh-ed25519-test-blob");

    let mut sign_frame = vec![SSH2_AGENTC_SIGN_REQUEST];
    write_ssh_bytes(&mut sign_frame, b"ssh-ed25519-test-blob");
    write_ssh_bytes(&mut sign_frame, &rfc4252_data);
    sign_frame.extend_from_slice(&0u32.to_be_bytes()); // flags = 0

    write_agent_frame(&mut client_stream, &sign_frame)
        .await
        .unwrap();
    let sign_reply = read_agent_frame(&mut client_stream).await.unwrap().unwrap();
    assert_eq!(sign_reply[0], SSH2_AGENT_SIGN_RESPONSE);

    let mut expected_sig_reply = vec![SSH2_AGENT_SIGN_RESPONSE];
    write_ssh_bytes(&mut expected_sig_reply, b"mock-ssh-ed25519-sig-blob");
    assert_eq!(sign_reply, expected_sig_reply);

    // Inspect captured encrypted SignRequest + decrypted payload on the coordinator
    {
        let reqs = captured.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        let (sr, payload) = &reqs[0];
        assert!(sr.process_context.is_none());
        assert!(sr.ssh_auth_context.is_none());
        assert_eq!(
            sr.key_tag,
            derive_key_routing_tag(&user_e2ee.identities_key, b"ssh-ed25519-test-blob").to_vec()
        );
        let pc = payload.process_context.as_ref().unwrap();
        assert_eq!(pc.hostname, "server-x.infra.local");
        assert_eq!(pc.pid, std::process::id());
        let sc = payload.ssh_auth_context.as_ref().unwrap();
        assert!(sc.is_userauth_request);
        assert_eq!(sc.target_username, "pavel");
        assert_eq!(sc.pubkey_algorithm, "ssh-ed25519");
    }

    // Close client connection and verify daemon automatically exits after the 180ms idle timeout
    drop(client_stream);
    let daemon_res = tokio::time::timeout(Duration::from_secs(2), daemon_handle)
        .await
        .expect("daemon should auto-exit on idle timeout")
        .unwrap();
    assert!(daemon_res.is_ok());
}

#[test]
fn test_zellij_session_parsing_token_and_header_rewriter() {
    let raw_sessions = "\
work-main [Created 2h 15m ago]
build-rpm [Created 1d ago] (EXITED - attach to resurrect)
";
    let sessions = parse_zellij_list_sessions_output(raw_sessions);
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions[0].name, "work-main");
    assert!(!sessions[0].exited);
    assert_eq!(sessions[1].name, "build-rpm");
    assert!(sessions[1].exited);

    let token_out = "Created token successfully\n\ntoken_1: 18fcbf46-3526-4d04-8364-e015403284eb\n";
    assert_eq!(
        parse_zellij_create_token_output(token_out).as_deref(),
        Some("18fcbf46-3526-4d04-8364-e015403284eb")
    );

    let req = b"GET /ws/terminal/work-main HTTP/1.1\r\nHost: sunduk.localhost:18080\r\nOrigin: http://sunduk.localhost:18080\r\nUpgrade: websocket\r\n\r\npayload";
    let rewritten = rewrite_http_request_for_zellij_web(req, 8082, Some("session_token=abc123"));
    let rewritten_str = String::from_utf8(rewritten).unwrap();
    assert!(rewritten_str.contains("Host: 127.0.0.1:8082\r\n"));
    assert!(rewritten_str.contains("Origin: http://127.0.0.1:8082\r\n"));
    assert!(rewritten_str.contains("Cookie: session_token=abc123\r\n"));
    assert!(rewritten_str.ends_with("\r\n\r\npayload"));

    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html></html>";
    let resp_injected = inject_set_cookie_into_http_response(resp, Some("session_token=abc123"));
    let resp_str = String::from_utf8(resp_injected).unwrap();
    assert!(resp_str.contains("Set-Cookie: session_token=abc123; Path=/; SameSite=Lax\r\n"));
    assert!(resp_str.ends_with("\r\n\r\n<html></html>"));

    let index_resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 88\r\n\r\n<html><body><script type=\"module\" src=\"assets/app.js\"></script></body></html>";
    let index_injected = inject_set_cookie_into_http_response(index_resp, None);
    let index_str = String::from_utf8(index_injected).unwrap();
    assert!(index_str.contains("/__sshcast/sshcast-fonts.css"));
    assert!(index_str.contains("/__sshcast/sshcast-zellij.js"));

    let css_req = b"GET /__sshcast/sshcast-fonts.css HTTP/1.1\r\nHost: 127.0.0.1:8082\r\n\r\n";
    let css_resp = String::from_utf8(try_build_sshcast_asset_http_response(css_req).unwrap()).unwrap();
    assert!(css_resp.starts_with("HTTP/1.1 200 OK\r\nContent-Type: text/css"));
    assert!(css_resp.contains("Symbols Nerd Font Mono"));
    assert!(css_resp.contains("Iosevka Term"));

    let js_req = b"GET /__sshcast/sshcast-zellij.js HTTP/1.1\r\nHost: 127.0.0.1:8082\r\n\r\n";
    let js_resp = String::from_utf8(try_build_sshcast_asset_http_response(js_req).unwrap()).unwrap();
    assert!(js_resp.starts_with("HTTP/1.1 200 OK\r\nContent-Type: application/javascript"));
    assert!(js_resp.contains("withSshcastNerdFonts"));

    let font_gz_req = b"GET /__sshcast/SymbolsNerdFontMono-Regular.ttf HTTP/1.1\r\nHost: 127.0.0.1:8082\r\nAccept-Encoding: gzip, deflate\r\n\r\n";
    let font_gz_resp = try_build_sshcast_asset_http_response(font_gz_req).unwrap();
    let gz_hdr_end = font_gz_resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let gz_hdr_str = std::str::from_utf8(&font_gz_resp[..gz_hdr_end]).unwrap();
    assert!(gz_hdr_str.contains("Content-Type: font/ttf\r\n"));
    assert!(gz_hdr_str.contains("Content-Encoding: gzip\r\n"));
    assert_eq!(&font_gz_resp[gz_hdr_end + 4..gz_hdr_end + 6], &[0x1f, 0x8b]);

    let font_raw_req = b"GET /__sshcast/IosevkaTerm-Regular.ttf HTTP/1.1\r\nHost: 127.0.0.1:8082\r\n\r\n";
    let font_raw_resp = try_build_sshcast_asset_http_response(font_raw_req).unwrap();
    let raw_hdr_end = font_raw_resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let raw_hdr_str = std::str::from_utf8(&font_raw_resp[..raw_hdr_end]).unwrap();
    assert!(raw_hdr_str.contains("Content-Type: font/ttf\r\n"));
    assert!(!raw_hdr_str.contains("Content-Encoding: gzip"));
    // TrueType sfnt version 0x00010000
    assert_eq!(&font_raw_resp[raw_hdr_end + 4..raw_hdr_end + 8], &[0x00, 0x01, 0x00, 0x00]);

    let mut ws_close = b"\x88\x13\x03\xe8Connection closed".to_vec();
    rewrite_websocket_normal_close_to_4001(&mut ws_close);
    assert_eq!(&ws_close, b"\x88\x13\x0f\xa1Connection closed");

    let tmp = TempDir::new().unwrap();
    let kdl_path = tmp.path().join("zellij").join("config.kdl");
    assert!(ensure_zellij_web_sharing_in_file(&kdl_path).unwrap());
    assert_eq!(
        std::fs::read_to_string(&kdl_path).unwrap(),
        "web_sharing \"on\"\n"
    );
    assert!(!ensure_zellij_web_sharing_in_file(&kdl_path).unwrap());

    std::fs::write(&kdl_path, "theme \"dracula\"\nweb_sharing \"off\"\n").unwrap();
    assert!(ensure_zellij_web_sharing_in_file(&kdl_path).unwrap());
    assert_eq!(
        std::fs::read_to_string(&kdl_path).unwrap(),
        "theme \"dracula\"\nweb_sharing \"on\"\n"
    );
}

#[tokio::test]
async fn test_bind_standalone_socket_protects_active_and_non_socket_files() {
    let tmp = TempDir::new().unwrap();

    // 1. Active Unix socket must NOT be unlinked or replaced
    let active_sock = tmp.path().join("sshcast.sock");
    let original_listener = UnixListener::bind(&active_sock).unwrap();

    let err = bind_standalone_socket(&active_sock).unwrap_err();
    assert!(
        err.to_string().contains("already active"),
        "unexpected error for active socket: {err:#}"
    );
    assert!(active_sock.exists());
    assert!(UnixStream::connect(&active_sock).await.is_ok());
    drop(original_listener);

    // 2. Stale Unix socket (no listener) should be cleaned up and rebound.
    // A concurrent test calling Command::new() can briefly inherit _stale's FD
    // between fork() and execve() before SOCK_CLOEXEC closes it, so wait until
    // the kernel actually reports ConnectionRefused on connect().
    let stale_sock = tmp.path().join("stale.sock");
    {
        let _stale = std::os::unix::net::UnixListener::bind(&stale_sock).unwrap();
    }
    assert!(stale_sock.exists());
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(2);
    loop {
        match std::os::unix::net::UnixStream::connect(&stale_sock) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => break,
            Ok(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(tokio::time::Duration::from_millis(5)).await;
            }
            Ok(_) => panic!("stale socket remained connectable beyond deadline"),
            Err(e) => panic!("unexpected connect error while probing stale socket: {e:#}"),
        }
    }
    let rebound = bind_standalone_socket(&stale_sock).expect("stale socket should be rebound");
    assert!(UnixStream::connect(&stale_sock).await.is_ok());
    drop(rebound);

    // 3. Regular file must NOT be unlinked
    let reg_file = tmp.path().join("not_a_socket");
    std::fs::write(&reg_file, b"keep-me").unwrap();
    let reg_err = bind_standalone_socket(&reg_file).unwrap_err();
    assert!(
        reg_err.to_string().contains("non-socket"),
        "unexpected error for regular file: {reg_err:#}"
    );
    assert_eq!(std::fs::read(&reg_file).unwrap(), b"keep-me");
}

#[test]
fn test_cli_requires_subcommand_and_preserves_existing_socket() {
    let tmp = TempDir::new().unwrap();
    let sock_path = tmp.path().join("sshcast.sock");
    let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sshcast-relay"))
        .env("XDG_RUNTIME_DIR", tmp.path())
        .env("XDG_CONFIG_HOME", tmp.path().join("config"))
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "bare sshcast-relay should exit non-zero without a subcommand"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Usage:"),
        "expected usage text in stderr, got: {stderr}"
    );
    assert!(
        stderr.contains("run"),
        "expected 'run' subcommand in stderr, got: {stderr}"
    );
    assert!(sock_path.exists());
    assert!(std::os::unix::net::UnixStream::connect(&sock_path).is_ok());
    drop(listener);
}

#[derive(serde::Deserialize)]
struct MockRenewReq {
    node_auth_proto_b64: String,
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading HTTP request headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let header_str = std::str::from_utf8(&buf[..header_end]).unwrap().to_string();
    let content_len = header_str
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading HTTP request body");
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[body_start..body_start + content_len].to_vec();
    (header_str, body)
}

async fn spawn_mock_renew_server(
    op_sk: IdentitySigningKey,
    user_pk: Vec<u8>,
    expected_relay_pk: Vec<u8>,
    call_count: Arc<AtomicUsize>,
    issued_certs: Arc<Mutex<Vec<UserCert>>>,
) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let op_sk = op_sk.clone();
            let user_pk = user_pk.clone();
            let expected_relay_pk = expected_relay_pk.clone();
            let call_count = Arc::clone(&call_count);
            let issued_certs = Arc::clone(&issued_certs);
            tokio::spawn(async move {
                let (headers, body) = read_http_request(&mut stream).await;
                let first_line = headers.lines().next().unwrap_or("");
                assert!(
                    first_line.starts_with("POST /api/v1/renew "),
                    "unexpected HTTP request line: {first_line}"
                );

                let req: MockRenewReq = serde_json::from_slice(&body).unwrap();
                let raw_auth = URL_SAFE_NO_PAD
                    .decode(req.node_auth_proto_b64.trim())
                    .or_else(|_| STANDARD.decode(req.node_auth_proto_b64.trim()))
                    .unwrap();
                let auth = NodeAuth::decode(raw_auth.as_slice()).unwrap();
                let grant = auth.grant.as_ref().expect("NodeAuth must include grant");

                // Critical invariant: dormant relay must strip expired UserCert before signing NodeAuth
                assert!(
                    grant.user_cert.is_none(),
                    "incoming NodeAuth grant.user_cert MUST be None on /api/v1/renew"
                );
                assert_eq!(grant.node_pubkey, expected_relay_pk);

                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis() as u64;
                verify_node_auth(&auth, Some(NodeRole::Relay), now_ms, DEFAULT_MAX_CLOCK_SKEW_MS)
                    .expect("NodeAuth from relay must pass verify_node_auth");

                let seq = call_count.fetch_add(1, Ordering::SeqCst) as u64 + 1;
                let now_sec = now_ms / 1000;
                let mut new_cert = UserCert {
                    user_id: derive_user_id(&user_pk),
                    user_pubkey: user_pk,
                    operator_pubkey: Vec::new(),
                    issued_at_unix_sec: now_sec.saturating_sub(5),
                    expires_at_unix_sec: now_sec + 7 * 86400 + seq,
                    operator_signature: Vec::new(),
                };
                sign_user_cert(&mut new_cert, &op_sk);
                issued_certs.lock().unwrap().push(new_cert.clone());

                let token = encode_user_cert_token(&new_cert);
                let resp_json = serde_json::json!({
                    "ok": true,
                    "cert_token": token,
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_json.len(),
                    resp_json
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

#[test]
fn test_cert_needs_renewal_matrix() {
    let now = 1_750_000_000u64;
    assert!(!cert_needs_renewal(None, now));

    let make = |issued: u64, expires: u64| UserCert {
        user_id: "sc_u_test".to_string(),
        user_pubkey: vec![0x11; 32],
        operator_pubkey: vec![0x22; 32],
        issued_at_unix_sec: issued,
        expires_at_unix_sec: expires,
        operator_signature: vec![0x33; 64],
    };

    assert!(!cert_needs_renewal(Some(&make(now - 500, 0)), now));
    assert!(!cert_needs_renewal(
        Some(&make(now - 100, now - 100 + 7 * 86400)),
        now
    ));
    assert!(cert_needs_renewal(
        Some(&make(now - (7 * 86400) / 2, now + (7 * 86400) / 2)),
        now
    ));
    assert!(!cert_needs_renewal(Some(&make(now - 10, now + 50)), now));
    assert!(cert_needs_renewal(Some(&make(now - 35, now + 25)), now));
    assert!(cert_needs_renewal(Some(&make(now - 100, now - 1)), now));
}

#[test]
fn test_import_user_cert_persists_atomically_and_validates_pubkey() {
    let tmp = TempDir::new().unwrap();
    let op_sk = IdentitySigningKey::from_v2_master_seed(&[0x91; 48]);
    let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x11; 48]);
    let user_e2ee = derive_user_e2ee_keys(&*user_sk.seed_bytes());
    let other_user_sk = IdentitySigningKey::from_v2_master_seed(&[0x12; 48]);
    let relay_sk = IdentitySigningKey::from_v2_master_seed(&[0x22; 48]);
    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut grant = NodeGrant {
        user_id: String::new(),
        user_pubkey: Vec::new(),
        node_id: "relay-atomic".to_string(),
        role: NodeRole::Relay as i32,
        node_pubkey: relay_sk.public_key_bytes(),
        issued_at_unix_sec: now_sec - 60,
        expires_at_unix_sec: 0,
        user_signature: Vec::new(),
        user_cert: None,
        user_enc_pubkey: user_e2ee.user_enc_keypair.public_key_bytes(),
    };
    sign_node_grant(&mut grant, &user_sk);

    let bundle = make_e2ee_bundle(
        vec!["https://coord.example.com".to_string()],
        relay_sk,
        grant.clone(),
        &user_e2ee,
    );
    let cfg_path = tmp.path().join("relay.toml");
    let file = RelayConfigFile::from_bundle(&bundle).unwrap();
    std::fs::write(&cfg_path, toml::to_string_pretty(&file).unwrap()).unwrap();

    // Valid UserCert matching grant.user_pubkey
    let mut cert = UserCert {
        user_id: derive_user_id(&grant.user_pubkey),
        user_pubkey: grant.user_pubkey.clone(),
        operator_pubkey: Vec::new(),
        issued_at_unix_sec: now_sec - 10,
        expires_at_unix_sec: now_sec + 86400,
        operator_signature: Vec::new(),
    };
    sign_user_cert(&mut cert, &op_sk);
    let cert_token = encode_user_cert_token(&cert);

    let (saved_path, saved_cert) =
        RelayConfig::import_user_cert(Some(&cfg_path), &cert_token).unwrap();
    assert_eq!(saved_path, cfg_path);
    assert_eq!(saved_cert, cert);

    let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let reloaded = RelayConfig::load(Some(&cfg_path)).unwrap();
    assert_eq!(reloaded.grant.user_cert, Some(cert));

    // Mismatched UserCert user_pubkey must fail without modifying relay.toml
    let wrong_pk = other_user_sk.public_key_bytes();
    let mut wrong_cert = UserCert {
        user_id: derive_user_id(&wrong_pk),
        user_pubkey: wrong_pk,
        operator_pubkey: Vec::new(),
        issued_at_unix_sec: now_sec - 10,
        expires_at_unix_sec: now_sec + 86400,
        operator_signature: Vec::new(),
    };
    sign_user_cert(&mut wrong_cert, &op_sk);
    let wrong_token = encode_user_cert_token(&wrong_cert);
    assert!(RelayConfig::import_user_cert(Some(&cfg_path), &wrong_token).is_err());
}

#[tokio::test]
async fn test_proactive_user_cert_renewal_and_atomic_persistence() {
    let tmp = TempDir::new().unwrap();
    let op_sk = IdentitySigningKey::from_v2_master_seed(&[0x71; 48]);
    let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x72; 48]);
    let user_e2ee = derive_user_e2ee_keys(&*user_sk.seed_bytes());
    let relay_sk = IdentitySigningKey::from_v2_master_seed(&[0x73; 48]);
    let client_sk = IdentitySigningKey::from_v2_master_seed(&[0x74; 48]);
    let user_pk = user_sk.public_key_bytes();
    let relay_pk = relay_sk.public_key_bytes();

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Start with an EXPIRED UserCert embedded in relay.toml
    let mut expired_cert = UserCert {
        user_id: derive_user_id(&user_pk),
        user_pubkey: user_pk.clone(),
        operator_pubkey: Vec::new(),
        issued_at_unix_sec: now_sec - 1000,
        expires_at_unix_sec: now_sec - 60,
        operator_signature: Vec::new(),
    };
    sign_user_cert(&mut expired_cert, &op_sk);

    let mut grant = NodeGrant {
        user_id: String::new(),
        user_pubkey: Vec::new(),
        node_id: "relay-dormant.local".to_string(),
        role: NodeRole::Relay as i32,
        node_pubkey: relay_pk.clone(),
        issued_at_unix_sec: now_sec - 1000,
        expires_at_unix_sec: 0,
        user_signature: Vec::new(),
        user_cert: Some(expired_cert),
        user_enc_pubkey: user_e2ee.user_enc_keypair.public_key_bytes(),
    };
    sign_node_grant(&mut grant, &user_sk);
    let client_grant = make_client_grant(&user_sk, &user_e2ee, &client_sk, "renew-ws", now_sec);

    // Start mock gRPC coordinator (enforces valid non-expired UserCert in NodeGrant)
    let captured = Arc::new(Mutex::new(Vec::new()));
    let mock_svc = MockCoordinator {
        keys: vec![PublicKey {
            key_blob: b"ssh-ed25519-renew-test".to_vec(),
            comment: "renew@workstation".to_string(),
            fingerprint_sha256: "SHA256:renewfp".to_string(),
            key_type: "ssh-ed25519".to_string(),
        }],
        user_e2ee: user_e2ee.clone(),
        client_sk,
        client_grant,
        sig_blob: b"renew-sig-blob".to_vec(),
        captured_sign_requests: Arc::clone(&captured),
    };
    let grpc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(grpc_listener);
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(SshcastServiceServer::new(mock_svc))
            .serve_with_incoming(incoming)
            .await;
    });

    // Start mock HTTP /api/v1/renew operator server
    let renew_calls = Arc::new(AtomicUsize::new(0));
    let issued_certs = Arc::new(Mutex::new(Vec::new()));
    let op_addr = spawn_mock_renew_server(
        op_sk,
        user_pk,
        relay_pk,
        Arc::clone(&renew_calls),
        Arc::clone(&issued_certs),
    )
    .await;

    // Write relay.toml on disk with operator_url and expired UserCert
    let cfg_path = tmp.path().join("relay.toml");
    let bundle = make_e2ee_bundle(vec![format!("http://{}", grpc_addr)], relay_sk, grant, &user_e2ee);
    let mut cfg_file = RelayConfigFile::from_bundle(&bundle).unwrap();
    cfg_file.operator_url = Some(format!("http://{}", op_addr));
    cfg_file.pubkey_cache_path = Some(tmp.path().join("pubkeys.json").to_string_lossy().to_string());
    std::fs::write(&cfg_path, toml::to_string_pretty(&cfg_file).unwrap()).unwrap();

    let cfg = RelayConfig::load(Some(&cfg_path)).unwrap();
    assert_eq!(cfg.config_path.as_deref(), Some(cfg_path.as_path()));
    assert_eq!(
        cfg.operator_url.as_deref(),
        Some(format!("http://{}", op_addr).as_str())
    );

    let coord = Arc::new(CoordinatorClient::new(cfg));

    // get_identities triggers proactive renewal before RPC, hot-swaps cert, persists to disk, and succeeds
    let keys = coord.get_identities().await;
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].comment, "renew@workstation");
    assert_eq!(renew_calls.load(Ordering::SeqCst), 1);

    let expected_cert = issued_certs.lock().unwrap()[0].clone();
    assert_eq!(coord.current_grant().await.user_cert, Some(expected_cert.clone()));

    // Verify atomic persistence to relay.toml with 0600 perms and no stray temp files
    let reloaded = RelayConfig::load(Some(&cfg_path)).unwrap();
    assert_eq!(reloaded.grant.user_cert, Some(expected_cert.clone()));
    let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let leftover_tmp = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.file_name().to_string_lossy().contains(".tmp."));
    assert!(!leftover_tmp, "no leftover temp files should remain after atomic rename");

    // Subsequent sign_challenge uses fresh in-memory cert without re-renewing
    let sign_resp = coord
        .sign_challenge(
            b"ssh-ed25519-renew-test".to_vec(),
            b"challenge-bytes".to_vec(),
            0,
            ProcessContext {
                hostname: "relay-dormant.local".to_string(),
                uid: 1000,
                pid: 42,
                comm: "ssh".to_string(),
                cmdline: "ssh host".to_string(),
                cwd: "/tmp".to_string(),
                ancestors: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(sign_resp.approved);
    assert_eq!(renew_calls.load(Ordering::SeqCst), 1);
    let captured_reqs = captured.lock().unwrap();
    assert_eq!(captured_reqs.len(), 1);
    assert_eq!(
        captured_reqs[0]
            .0
            .relay_grant
            .as_ref()
            .and_then(|g| g.user_cert.clone()),
        Some(expected_cert)
    );
}

struct RejectStaleCertCoordinator {
    rejected_certs: Arc<Mutex<Vec<UserCert>>>,
    user_e2ee: UserE2eeKeys,
    client_sk: IdentitySigningKey,
    client_grant: NodeGrant,
}

#[tonic::async_trait]
impl SshcastService for RejectStaleCertCoordinator {
    async fn get_identities(
        &self,
        request: Request<GetIdentitiesRequest>,
    ) -> Result<Response<GetIdentitiesResponse>, Status> {
        let auth = request
            .into_inner()
            .auth
            .ok_or_else(|| Status::unauthenticated("missing auth"))?;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        verify_node_auth(&auth, Some(NodeRole::Relay), now_ms, DEFAULT_MAX_CLOCK_SKEW_MS)
            .map_err(|e| Status::unauthenticated(e.to_string()))?;

        let grant = auth.grant.unwrap();
        let cert = grant
            .user_cert
            .ok_or_else(|| Status::unauthenticated("missing user_cert"))?;
        if self.rejected_certs.lock().unwrap().contains(&cert) {
            return Err(Status::unauthenticated("cert revoked by operator"));
        }

        let ws = encrypt_key_set(
            &self.user_e2ee,
            &grant.user_pubkey,
            "test-ws",
            &[PublicKey {
                key_blob: b"ssh-ed25519-reactive".to_vec(),
                comment: "reactive@workstation".to_string(),
                fingerprint_sha256: "SHA256:reactivefp".to_string(),
                key_type: "ssh-ed25519".to_string(),
            }],
        );
        Ok(Response::new(GetIdentitiesResponse {
            keys: Vec::new(),
            encrypted_key_sets: vec![ws],
        }))
    }

    async fn sign(&self, request: Request<SignRequest>) -> Result<Response<SignResponse>, Status> {
        let req = request.into_inner();
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        verify_sign_request_e2ee(&req, now_sec)
            .map_err(|e| Status::permission_denied(format!("verify_sign_request_e2ee failed: {e}")))?;

        let cert = req
            .relay_grant
            .as_ref()
            .and_then(|g| g.user_cert.as_ref())
            .ok_or_else(|| Status::permission_denied("missing user_cert"))?;
        let rejected = self.rejected_certs.lock().unwrap();
        if rejected.contains(cert) {
            return Err(Status::permission_denied("cert must be rotated"));
        }
        drop(rejected);

        let (_payload, resp) = decrypt_and_build_signed_response(
            &req,
            &self.user_e2ee,
            &self.client_sk,
            &self.client_grant,
            true,
            b"reactive-sig-blob",
            "",
        );
        Ok(Response::new(resp))
    }

    type ConnectWorkstationStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<ServerStreamMessage, Status>> + Send>>;

    async fn connect_workstation(
        &self,
        _request: Request<Streaming<ClientStreamMessage>>,
    ) -> Result<Response<Self::ConnectWorkstationStream>, Status> {
        Err(Status::unimplemented("not used"))
    }

    type ConnectRelayStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<ServerToRelayMessage, Status>> + Send>>;

    async fn connect_relay(
        &self,
        _request: Request<Streaming<RelayStreamMessage>>,
    ) -> Result<Response<Self::ConnectRelayStream>, Status> {
        Err(Status::unimplemented("not used"))
    }
}

#[tokio::test]
async fn test_reactive_renewal_on_unauthenticated_and_permission_denied_rpc() {
    let tmp = TempDir::new().unwrap();
    let op_sk = IdentitySigningKey::from_v2_master_seed(&[0x81; 48]);
    let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x82; 48]);
    let user_e2ee = derive_user_e2ee_keys(&*user_sk.seed_bytes());
    let relay_sk = IdentitySigningKey::from_v2_master_seed(&[0x83; 48]);
    let client_sk = IdentitySigningKey::from_v2_master_seed(&[0x84; 48]);
    let user_pk = user_sk.public_key_bytes();
    let relay_pk = relay_sk.public_key_bytes();

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Fresh (non-expired, >50% TTL remaining) cert_v1 so proactive renewal does NOT trigger
    let mut cert_v1 = UserCert {
        user_id: derive_user_id(&user_pk),
        user_pubkey: user_pk.clone(),
        operator_pubkey: Vec::new(),
        issued_at_unix_sec: now_sec - 10,
        expires_at_unix_sec: now_sec + 7 * 86400,
        operator_signature: Vec::new(),
    };
    sign_user_cert(&mut cert_v1, &op_sk);

    let mut grant = NodeGrant {
        user_id: String::new(),
        user_pubkey: Vec::new(),
        node_id: "relay-reactive.local".to_string(),
        role: NodeRole::Relay as i32,
        node_pubkey: relay_pk.clone(),
        issued_at_unix_sec: now_sec - 60,
        expires_at_unix_sec: 0,
        user_signature: Vec::new(),
        user_cert: Some(cert_v1.clone()),
        user_enc_pubkey: user_e2ee.user_enc_keypair.public_key_bytes(),
    };
    sign_node_grant(&mut grant, &user_sk);
    let client_grant = make_client_grant(&user_sk, &user_e2ee, &client_sk, "test-ws", now_sec);

    let rejected_certs = Arc::new(Mutex::new(vec![cert_v1]));
    let mock_svc = RejectStaleCertCoordinator {
        rejected_certs: Arc::clone(&rejected_certs),
        user_e2ee: user_e2ee.clone(),
        client_sk,
        client_grant,
    };
    let grpc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(grpc_listener);
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(SshcastServiceServer::new(mock_svc))
            .serve_with_incoming(incoming)
            .await;
    });

    let renew_calls = Arc::new(AtomicUsize::new(0));
    let issued_certs = Arc::new(Mutex::new(Vec::new()));
    let op_addr = spawn_mock_renew_server(
        op_sk,
        user_pk,
        relay_pk,
        Arc::clone(&renew_calls),
        Arc::clone(&issued_certs),
    )
    .await;

    let cfg_path = tmp.path().join("relay.toml");
    let bundle = make_e2ee_bundle(vec![format!("http://{}", grpc_addr)], relay_sk, grant, &user_e2ee);
    let mut cfg_file = RelayConfigFile::from_bundle(&bundle).unwrap();
    cfg_file.operator_url = Some(format!("http://{}", op_addr));
    cfg_file.pubkey_cache_path = Some(tmp.path().join("pubkeys.json").to_string_lossy().to_string());
    std::fs::write(&cfg_path, toml::to_string_pretty(&cfg_file).unwrap()).unwrap();

    let cfg = RelayConfig::load(Some(&cfg_path)).unwrap();
    let coord = Arc::new(CoordinatorClient::new(cfg));

    // 1. Unauthenticated on GetIdentities triggers force renewal -> cert_v2 -> retry succeeds
    let keys = coord.get_identities().await;
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].comment, "reactive@workstation");
    assert_eq!(renew_calls.load(Ordering::SeqCst), 1);
    let cert_v2 = issued_certs.lock().unwrap()[0].clone();
    assert_eq!(coord.current_grant().await.user_cert, Some(cert_v2.clone()));

    // 2. Mark cert_v2 as rejected -> PermissionDenied on Sign triggers force renewal -> cert_v3 -> retry succeeds
    rejected_certs.lock().unwrap().push(cert_v2);
    let sign_resp = coord
        .sign_challenge(
            b"ssh-ed25519-reactive".to_vec(),
            b"challenge".to_vec(),
            0,
            ProcessContext {
                hostname: "relay-reactive.local".to_string(),
                uid: 1000,
                pid: 99,
                comm: "ssh".to_string(),
                cmdline: "ssh host".to_string(),
                cwd: "/tmp".to_string(),
                ancestors: Vec::new(),
            },
        )
        .await
        .unwrap();
    assert!(sign_resp.approved);
    assert_eq!(sign_resp.signature_blob, b"reactive-sig-blob");
    assert_eq!(renew_calls.load(Ordering::SeqCst), 2);
    let cert_v3 = issued_certs.lock().unwrap()[1].clone();
    assert_eq!(coord.current_grant().await.user_cert, Some(cert_v3.clone()));

    let reloaded = RelayConfig::load(Some(&cfg_path)).unwrap();
    assert_eq!(reloaded.grant.user_cert, Some(cert_v3));

    // 3. Concurrent force renewals share renew_lock and only make 1 HTTP /api/v1/renew request
    let (r1, r2) = tokio::join!(coord.maybe_renew_cert(true), coord.maybe_renew_cert(true));
    assert!(r1 && r2);
    assert_eq!(renew_calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn test_renew_user_cert_http_handles_operator_rejection() {
    let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x61; 48]);
    let relay_sk = IdentitySigningKey::from_v2_master_seed(&[0x62; 48]);
    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut grant = NodeGrant {
        user_id: String::new(),
        user_pubkey: Vec::new(),
        node_id: "relay-reject.local".to_string(),
        role: NodeRole::Relay as i32,
        node_pubkey: relay_sk.public_key_bytes(),
        issued_at_unix_sec: now_sec - 60,
        expires_at_unix_sec: 0,
        user_signature: Vec::new(),
        user_cert: None,
        user_enc_pubkey: Vec::new(),
    };
    sign_node_grant(&mut grant, &user_sk);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = read_http_request(&mut stream).await;
            let body = r#"{"ok":false,"error":"node revoked"}"#;
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });

    let err = sshcast_relay::renew::renew_user_cert_http(
        &format!("http://{}", addr),
        &grant,
        &relay_sk,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("node revoked"),
        "unexpected error message: {err:#}"
    );
}

fn make_test_relay_bundle_token(
    user_seed: u8,
    relay_seed: u8,
    node_id: &str,
    servers: Vec<&str>,
) -> String {
    let user_sk = IdentitySigningKey::from_v2_master_seed(&[user_seed; 48]);
    let user_e2ee = derive_user_e2ee_keys(&*user_sk.seed_bytes());
    let relay_sk = IdentitySigningKey::from_v2_master_seed(&[relay_seed; 48]);
    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut grant = NodeGrant {
        user_id: String::new(),
        user_pubkey: Vec::new(),
        node_id: node_id.to_string(),
        role: NodeRole::Relay as i32,
        node_pubkey: relay_sk.public_key_bytes(),
        issued_at_unix_sec: now_sec - 60,
        expires_at_unix_sec: 0,
        user_signature: Vec::new(),
        user_cert: None,
        user_enc_pubkey: user_e2ee.user_enc_keypair.public_key_bytes(),
    };
    sign_node_grant(&mut grant, &user_sk);
    let bundle = make_e2ee_bundle(
        servers.into_iter().map(str::to_string).collect(),
        relay_sk,
        grant,
        &user_e2ee,
    );
    bundle.encode().unwrap()
}

#[test]
fn test_init_existing_config_confirmation_and_force() {
    let tmp = TempDir::new().unwrap();
    let cfg_dir = tmp.path().join("cfg");
    let cfg_path = cfg_dir.join("relay.toml");
    let systemd_dir = tmp.path().join("systemd-user");
    let fake_global = tmp.path().join("global-empty");

    let token_old = make_test_relay_bundle_token(
        0x11,
        0x22,
        "node-old.local",
        vec!["https://coord-old.example.com"],
    );
    let token_new = make_test_relay_bundle_token(
        0x33,
        0x44,
        "node-new.local",
        vec!["https://coord-new.example.com"],
    );
    let expected_old_uid = derive_user_id(&IdentitySigningKey::from_v2_master_seed(&[0x11; 48]).public_key_bytes());
    let expected_new_uid = derive_user_id(&IdentitySigningKey::from_v2_master_seed(&[0x33; 48]).public_key_bytes());

    // 1. Fresh init succeeds with overwrote_existing=false and ServiceAction::Skipped
    let out1 = run_init(&InitOptions {
        bundle_token: token_old.clone(),
        config_path: Some(cfg_path.clone()),
        systemd_user_dir: Some(systemd_dir.clone()),
        global_systemd_user_dirs: vec![fake_global.clone()],
        skip_systemctl: true,
        enable_zellij: false,
        force: false,
    })
    .unwrap();
    assert!(!out1.overwrote_existing);
    assert_eq!(out1.service_action, ServiceAction::Skipped);
    assert_eq!(
        std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        !std::fs::read_dir(&cfg_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains(".tmp.")),
        "no leftover temp files after init"
    );

    // Enable zellij and configure an explicit disk pubkey cache file in the existing config
    RelayConfig::set_zellij_config(Some(&cfg_path), true, None).unwrap();
    let stale_cache_path = tmp.path().join("custom-pubkeys.json");
    std::fs::write(&stale_cache_path, b"{\"keys\":[]}").unwrap();
    let mut old_raw = std::fs::read_to_string(&cfg_path).unwrap();
    old_raw.push_str(&format!(
        "pubkey_cache_path = \"{}\"\n",
        stale_cache_path.display()
    ));
    std::fs::write(&cfg_path, old_raw).unwrap();

    // 2. Non-interactive run_init refuses to overwrite without force=true
    let err = run_init(&InitOptions {
        bundle_token: token_new.clone(),
        config_path: Some(cfg_path.clone()),
        systemd_user_dir: Some(systemd_dir.clone()),
        global_systemd_user_dirs: vec![fake_global.clone()],
        skip_systemctl: true,
        enable_zellij: false,
        force: false,
    })
    .unwrap_err();
    assert!(
        err.to_string().contains("--force"),
        "expected --force hint in error, got: {err:#}"
    );
    assert_eq!(
        RelayConfig::load(Some(&cfg_path)).unwrap().grant.node_id,
        "node-old.local"
    );
    assert!(stale_cache_path.exists());

    // 3. Invalid bundle fails before invoking confirmation callback
    let mut callback_invoked = false;
    let invalid_err = run_init_with_confirm(
        &InitOptions {
            bundle_token: "sc1_not_valid_base64".to_string(),
            config_path: Some(cfg_path.clone()),
            systemd_user_dir: Some(systemd_dir.clone()),
            global_systemd_user_dirs: vec![fake_global.clone()],
            skip_systemctl: true,
            enable_zellij: false,
            force: false,
        },
        |_| {
            callback_invoked = true;
            Ok(true)
        },
    )
    .unwrap_err();
    assert!(!callback_invoked, "invalid bundle must fail before prompting");
    assert!(invalid_err.to_string().contains("bundle"));

    // 4. Declining confirmation aborts and leaves existing config and cache untouched
    let mut captured_info: Option<ExistingConfigInfo> = None;
    let abort_err = run_init_with_confirm(
        &InitOptions {
            bundle_token: token_new.clone(),
            config_path: Some(cfg_path.clone()),
            systemd_user_dir: Some(systemd_dir.clone()),
            global_systemd_user_dirs: vec![fake_global.clone()],
            skip_systemctl: true,
            enable_zellij: false,
            force: false,
        },
        |info| {
            captured_info = Some(info.clone());
            Ok(false)
        },
    )
    .unwrap_err();
    assert!(
        abort_err.to_string().contains("aborted"),
        "expected aborted error, got: {abort_err:#}"
    );
    let info = captured_info.expect("confirmation callback must receive ExistingConfigInfo");
    assert_eq!(info.config_path, cfg_path);
    assert_eq!(info.current_node_id.as_deref(), Some("node-old.local"));
    assert_eq!(info.current_user_id.as_deref(), Some(expected_old_uid.as_str()));
    assert_eq!(info.current_servers, vec!["https://coord-old.example.com"]);
    assert_eq!(info.current_zellij_enabled, Some(true));
    assert_eq!(info.new_node_id, "node-new.local");
    assert_eq!(info.new_user_id, expected_new_uid);
    assert_eq!(info.new_servers, vec!["https://coord-new.example.com"]);
    assert!(!info.new_enable_zellij);
    assert_eq!(
        RelayConfig::load(Some(&cfg_path)).unwrap().grant.node_id,
        "node-old.local"
    );
    assert!(stale_cache_path.exists());

    // 5. Confirming overwrite updates config atomically and clears old pubkey_cache_path
    let out_confirm = run_init_with_confirm(
        &InitOptions {
            bundle_token: token_new.clone(),
            config_path: Some(cfg_path.clone()),
            systemd_user_dir: Some(systemd_dir.clone()),
            global_systemd_user_dirs: vec![fake_global.clone()],
            skip_systemctl: true,
            enable_zellij: false,
            force: false,
        },
        |_| Ok(true),
    )
    .unwrap();
    assert!(out_confirm.overwrote_existing);
    assert_eq!(
        std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        !std::fs::read_dir(&cfg_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains(".tmp.")),
        "no leftover temp files after overwrite"
    );
    let reloaded = RelayConfig::load(Some(&cfg_path)).unwrap();
    assert_eq!(reloaded.grant.node_id, "node-new.local");
    assert_eq!(
        &*reloaded.node_signing_key.seed_bytes(),
        &*IdentitySigningKey::from_v2_master_seed(&[0x44; 48]).seed_bytes()
    );
    assert!(!reloaded.zellij_enabled);
    assert!(
        !stale_cache_path.exists(),
        "stale disk pubkey cache from old config should be deleted on overwrite"
    );

    // 6. force=true overwrites without prompting
    let out_force = run_init(&InitOptions {
        bundle_token: token_old,
        config_path: Some(cfg_path.clone()),
        systemd_user_dir: Some(systemd_dir.clone()),
        global_systemd_user_dirs: vec![fake_global.clone()],
        skip_systemctl: true,
        enable_zellij: false,
        force: true,
    })
    .unwrap();
    assert!(out_force.overwrote_existing);
    assert_eq!(
        RelayConfig::load(Some(&cfg_path)).unwrap().grant.node_id,
        "node-old.local"
    );

    // 7. Corrupt/unparseable existing config still triggers confirmation and recovers on Ok(true)
    std::fs::write(&cfg_path, b"not valid toml = = =").unwrap();
    let mut corrupt_info: Option<ExistingConfigInfo> = None;
    let corrupt_abort = run_init_with_confirm(
        &InitOptions {
            bundle_token: token_new.clone(),
            config_path: Some(cfg_path.clone()),
            systemd_user_dir: Some(systemd_dir.clone()),
            global_systemd_user_dirs: vec![fake_global.clone()],
            skip_systemctl: true,
            enable_zellij: false,
            force: false,
        },
        |info| {
            corrupt_info = Some(info.clone());
            Ok(false)
        },
    )
    .unwrap_err();
    assert!(corrupt_abort.to_string().contains("aborted"));
    let cinfo = corrupt_info.unwrap();
    assert!(cinfo.current_node_id.is_none());
    assert!(cinfo.current_user_id.is_none());
    assert!(cinfo.current_zellij_enabled.is_none());
    assert_eq!(std::fs::read(&cfg_path).unwrap(), b"not valid toml = = =");

    let out_recover = run_init_with_confirm(
        &InitOptions {
            bundle_token: token_new,
            config_path: Some(cfg_path.clone()),
            systemd_user_dir: Some(systemd_dir),
            global_systemd_user_dirs: vec![fake_global],
            skip_systemctl: true,
            enable_zellij: false,
            force: false,
        },
        |_| Ok(true),
    )
    .unwrap();
    assert!(out_recover.overwrote_existing);
    assert_eq!(
        RelayConfig::load(Some(&cfg_path)).unwrap().grant.node_id,
        "node-new.local"
    );
}

#[test]
fn test_prompt_overwrite_confirmation_io() {
    let info = ExistingConfigInfo {
        config_path: std::path::PathBuf::from("/tmp/relay.toml"),
        current_node_id: Some("old-node".to_string()),
        current_user_id: Some("sc_u_old".to_string()),
        current_servers: vec!["https://c1.example.com".to_string()],
        current_zellij_enabled: Some(true),
        new_node_id: "new-node".to_string(),
        new_user_id: "sc_u_new".to_string(),
        new_servers: vec!["https://c2.example.com".to_string()],
        new_enable_zellij: false,
    };

    // Non-TTY fails fast without reading input
    let mut non_tty_reader = std::io::Cursor::new(b"y\n".as_slice());
    let mut non_tty_out = Vec::new();
    let err = prompt_overwrite_confirmation_io(&info, false, &mut non_tty_reader, &mut non_tty_out)
        .unwrap_err();
    assert!(err.to_string().contains("--force"));
    assert!(non_tty_out.is_empty());

    // TTY with "y" and "YES" returns true and renders summary + Zellij warning
    for yes_input in [b"y\n".as_slice(), b"YES\n".as_slice()] {
        let mut reader = std::io::Cursor::new(yes_input);
        let mut out = Vec::new();
        assert!(prompt_overwrite_confirmation_io(&info, true, &mut reader, &mut out).unwrap());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("old-node"));
        assert!(text.contains("sc_u_old"));
        assert!(text.contains("new-node"));
        assert!(text.contains("sc_u_new"));
        assert!(text.contains("Zellij Web"));
        assert!(text.contains("[y/N]"));
    }

    // TTY defaults to false on empty line, "n", "no", or EOF
    for no_input in [
        b"\n".as_slice(),
        b"n\n".as_slice(),
        b"no\n".as_slice(),
        b"".as_slice(),
    ] {
        let mut reader = std::io::Cursor::new(no_input);
        let mut out = Vec::new();
        assert!(!prompt_overwrite_confirmation_io(&info, true, &mut reader, &mut out).unwrap());
    }

    // Unparseable existing config renders fallback prompt
    let unparseable = ExistingConfigInfo {
        config_path: std::path::PathBuf::from("/tmp/relay.toml"),
        current_node_id: None,
        current_user_id: None,
        current_servers: Vec::new(),
        current_zellij_enabled: None,
        new_node_id: "new-node".to_string(),
        new_user_id: "sc_u_new".to_string(),
        new_servers: vec!["https://c2.example.com".to_string()],
        new_enable_zellij: false,
    };
    let mut reader = std::io::Cursor::new(b"y\n".as_slice());
    let mut out = Vec::new();
    assert!(prompt_overwrite_confirmation_io(&unparseable, true, &mut reader, &mut out).unwrap());
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("could not parse as relay config"));
    assert!(text.contains("[y/N]"));
}

#[test]
fn test_cli_init_restarts_running_service_and_requires_force_non_tty() {
    let tmp = TempDir::new().unwrap();
    let bin_dir = tmp.path().join("bin");
    let home_dir = tmp.path().join("home");
    let xdg_cfg = tmp.path().join("xdg_config");
    let xdg_cache = tmp.path().join("xdg_cache");
    let log_path = tmp.path().join("systemctl.log");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::create_dir_all(&home_dir).unwrap();
    std::fs::create_dir_all(&xdg_cfg).unwrap();
    std::fs::create_dir_all(&xdg_cache).unwrap();

    let fake_systemctl = bin_dir.join("systemctl");
    let script = r#"#!/bin/sh
echo "$*" >> "$FAKE_SYSTEMCTL_LOG"
if [ "$1" = "--user" ] && [ "$2" = "is-active" ]; then
  [ "${FAKE_SERVICE_ACTIVE:-0}" = "1" ] && exit 0 || exit 3
fi
if [ "$1" = "--user" ] && [ "$2" = "try-restart" ]; then
  [ "${FAKE_TRY_RESTART_FAIL:-0}" = "1" ] && exit 1 || exit 0
fi
exit 0
"#;
    std::fs::write(&fake_systemctl, script).unwrap();
    std::fs::set_permissions(&fake_systemctl, std::fs::Permissions::from_mode(0o755)).unwrap();

    let token1 =
        make_test_relay_bundle_token(0x11, 0x22, "node-1.local", vec!["https://c1.example.com"]);
    let token2 =
        make_test_relay_bundle_token(0x33, 0x44, "node-2.local", vec!["https://c2.example.com"]);

    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let run_cli = |args: &[&str], active: &str, try_restart_fail: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_sshcast-relay"))
            .args(args)
            .stdin(std::process::Stdio::null())
            .env("HOME", &home_dir)
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .env("XDG_CACHE_HOME", &xdg_cache)
            .env("PATH", &path_env)
            .env("FAKE_SYSTEMCTL_LOG", &log_path)
            .env("FAKE_SERVICE_ACTIVE", active)
            .env("FAKE_TRY_RESTART_FAIL", try_restart_fail)
            .output()
            .unwrap()
    };

    let cfg_path = xdg_cfg.join("sshcast").join("relay.toml");

    // 1. Fresh init with inactive service: enables socket + calls try-restart (not restart/start)
    let out1 = run_cli(&["init", "--bundle", &token1], "0", "0");
    assert!(
        out1.status.success(),
        "fresh init failed: stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let log1 = std::fs::read_to_string(&log_path).unwrap();
    let lines1: Vec<&str> = log1.lines().collect();
    assert!(lines1.contains(&"--user daemon-reload"));
    assert!(lines1.contains(&"--user enable --now sshcast-relay.socket"));
    assert!(lines1.contains(&"--user is-active --quiet sshcast-relay.service"));
    assert!(lines1.contains(&"--user try-restart sshcast-relay.service"));
    assert!(!lines1.contains(&"--user restart sshcast-relay.service"));
    assert!(!lines1.contains(&"--user start sshcast-relay.service"));
    assert_eq!(
        RelayConfig::load(Some(&cfg_path)).unwrap().grant.node_id,
        "node-1.local"
    );

    // 2. Non-TTY re-init without --force fails before modifying config or calling systemctl
    std::fs::write(&log_path, "").unwrap();
    let out2 = run_cli(&["init", "--bundle", &token2], "1", "0");
    assert!(!out2.status.success(), "non-TTY re-init without --force must fail");
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert!(stderr2.contains("--force"), "expected --force hint: {stderr2}");
    assert!(
        std::fs::read_to_string(&log_path).unwrap().is_empty(),
        "systemctl must not run when overwrite is aborted"
    );
    assert_eq!(
        RelayConfig::load(Some(&cfg_path)).unwrap().grant.node_id,
        "node-1.local"
    );

    // 3. Re-init with --force when service is active: clears stale cache, calls try-restart, prints restarted
    let default_cache = xdg_cache.join("sshcast").join("pubkeys.json");
    std::fs::create_dir_all(default_cache.parent().unwrap()).unwrap();
    std::fs::write(&default_cache, b"stale").unwrap();
    std::fs::write(&log_path, "").unwrap();
    let out3 = run_cli(&["init", "--bundle", &token2, "--force"], "1", "0");
    assert!(
        out3.status.success(),
        "re-init with --force failed: stderr={}",
        String::from_utf8_lossy(&out3.stderr)
    );
    assert_eq!(
        RelayConfig::load(Some(&cfg_path)).unwrap().grant.node_id,
        "node-2.local"
    );
    assert!(
        !default_cache.exists(),
        "stale default pubkeys.json should be removed on re-init"
    );
    let log3 = std::fs::read_to_string(&log_path).unwrap();
    assert!(log3.lines().any(|l| l == "--user try-restart sshcast-relay.service"));
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    assert!(
        stdout3.contains("restarted sshcast-relay.service"),
        "expected restarted message in stdout: {stdout3}"
    );

    // 4. Re-init with --force --enable-zellij when service is active: calls restart (not start)
    std::fs::write(&log_path, "").unwrap();
    let out4 = run_cli(
        &["init", "--bundle", &token1, "--force", "--enable-zellij"],
        "1",
        "0",
    );
    assert!(
        out4.status.success(),
        "re-init with --enable-zellij failed: stderr={}",
        String::from_utf8_lossy(&out4.stderr)
    );
    let log4 = std::fs::read_to_string(&log_path).unwrap();
    let lines4: Vec<&str> = log4.lines().collect();
    assert!(lines4.contains(&"--user enable --now sshcast-zellij-web.service"));
    assert!(lines4.contains(&"--user restart sshcast-relay.service"));
    assert!(!lines4.contains(&"--user start sshcast-relay.service"));
    let stdout4 = String::from_utf8_lossy(&out4.stdout);
    assert!(stdout4.contains("restarted sshcast-relay.service"));
    let zellij_cfg = std::fs::read_to_string(xdg_cfg.join("zellij").join("config.kdl")).unwrap();
    assert!(zellij_cfg.contains("web_sharing \"on\""));

    // 5. Re-init with --force when try-restart fails: succeeds with config write and warns on stderr
    std::fs::write(&log_path, "").unwrap();
    let out5 = run_cli(&["init", "--bundle", &token2, "--force"], "1", "1");
    assert!(
        out5.status.success(),
        "init should still exit 0 when restart fails: stderr={}",
        String::from_utf8_lossy(&out5.stderr)
    );
    assert_eq!(
        RelayConfig::load(Some(&cfg_path)).unwrap().grant.node_id,
        "node-2.local"
    );
    let stderr5 = String::from_utf8_lossy(&out5.stderr);
    assert!(
        stderr5.contains("could not automatically restart sshcast-relay.service"),
        "expected restart warning on stderr: {stderr5}"
    );
}

#[test]
fn test_legacy_v1_bundle_without_e2ee_rejected_with_upgrade_error() {
    let tmp = TempDir::new().unwrap();
    let user_sk = IdentitySigningKey::from_seed_bytes(&[0x21; 32]).unwrap();
    let relay_sk = IdentitySigningKey::from_seed_bytes(&[0x22; 32]).unwrap();
    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut grant = NodeGrant {
        user_id: String::new(),
        user_pubkey: Vec::new(),
        node_id: "legacy-v1-relay.local".to_string(),
        role: NodeRole::Relay as i32,
        node_pubkey: relay_sk.public_key_bytes(),
        issued_at_unix_sec: now_sec - 60,
        expires_at_unix_sec: 0,
        user_signature: Vec::new(),
        user_cert: None,
        user_enc_pubkey: Vec::new(),
    };
    sign_node_grant(&mut grant, &user_sk);

    let bundle = EnrollmentBundle::new(
        vec!["https://coord1.example.com".to_string()],
        relay_sk,
        grant,
    );
    let token = bundle.encode().unwrap();
    assert!(token.starts_with("sc1_"));

    let cfg_path = tmp.path().join("legacy_relay.toml");
    let err = run_init(&InitOptions {
        bundle_token: token,
        config_path: Some(cfg_path.clone()),
        systemd_user_dir: Some(tmp.path().join("systemd-user")),
        global_systemd_user_dirs: vec![tmp.path().join("global-empty")],
        skip_systemctl: true,
        enable_zellij: false,
        ..Default::default()
    })
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("v0.3.0") && msg.contains("identities_key_b64"),
        "expected v0.3.0 upgrade error, got: {msg}"
    );
    assert!(!cfg_path.exists());
}

#[test]
fn test_config_stun_servers_empty_privacy_defaults_and_v3_validation() {
    let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x92; 48]);
    let user_e2ee = derive_user_e2ee_keys(&*user_sk.seed_bytes());
    let relay_sk = IdentitySigningKey::from_v2_master_seed(&[0x93; 48]);
    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut grant = NodeGrant {
        user_id: String::new(),
        user_pubkey: Vec::new(),
        node_id: "cfg-test.local".to_string(),
        role: NodeRole::Relay as i32,
        node_pubkey: relay_sk.public_key_bytes(),
        issued_at_unix_sec: now_sec - 60,
        expires_at_unix_sec: 0,
        user_signature: Vec::new(),
        user_cert: None,
        user_enc_pubkey: user_e2ee.user_enc_keypair.public_key_bytes(),
    };
    sign_node_grant(&mut grant, &user_sk);
    let mut grant_bytes = Vec::new();
    grant.encode(&mut grant_bytes).unwrap();
    let grant_b64 = URL_SAFE_NO_PAD.encode(grant_bytes);
    let seed_b64 = URL_SAFE_NO_PAD.encode(&*relay_sk.seed_bytes());
    let id_key_b64 = URL_SAFE_NO_PAD.encode(&*user_e2ee.identities_key);

    // 1. Omitting stun_servers uses default STUN servers; privacy flags default to true; dns_servers empty.
    let toml_defaults = format!(
        "servers = [\"https://c1.example.com\"]\n\
         node_privkey_seed_b64 = \"{seed_b64}\"\n\
         grant_proto_b64 = \"{grant_b64}\"\n\
         identities_key_b64 = \"{id_key_b64}\"\n"
    );
    let cfg_def = RelayConfig::from_toml_str(&toml_defaults).unwrap();
    assert_eq!(cfg_def.stun_servers, default_stun_servers());
    assert!(cfg_def.include_cmdline);
    assert!(cfg_def.include_cwd);
    assert!(cfg_def.include_ancestors);
    assert!(cfg_def.dns_servers.is_empty());
    assert_eq!(cfg_def.identities_key, *user_e2ee.identities_key);

    // 2. Setting stun_servers = [] explicitly disables STUN (remains empty).
    let toml_disabled = format!(
        "{toml_defaults}\
         stun_servers = []\n\
         include_cmdline = false\n\
         include_cwd = false\n\
         include_ancestors = false\n\
         dns_servers = [\"10.0.0.53\", \"192.0.2.53:5353\"]\n"
    );
    let cfg_dis = RelayConfig::from_toml_str(&toml_disabled).unwrap();
    assert!(cfg_dis.stun_servers.is_empty());
    assert!(!cfg_dis.include_cmdline);
    assert!(!cfg_dis.include_cwd);
    assert!(!cfg_dis.include_ancestors);
    assert_eq!(cfg_dis.dns_servers, vec!["10.0.0.53", "192.0.2.53:5353"]);

    // 3. Missing identities_key_b64 rejected with clear v0.3.0 upgrade error.
    let toml_missing_id = format!(
        "servers = [\"https://c1.example.com\"]\n\
         node_privkey_seed_b64 = \"{seed_b64}\"\n\
         grant_proto_b64 = \"{grant_b64}\"\n"
    );
    let err = RelayConfig::from_toml_str(&toml_missing_id).unwrap_err();
    assert!(err.to_string().contains("v0.3.0"));

    // 4. Missing grant.user_enc_pubkey rejected with clear v0.3.0 upgrade error.
    let mut legacy_grant = grant;
    legacy_grant.user_enc_pubkey.clear();
    sign_node_grant(&mut legacy_grant, &user_sk);
    let mut lg_bytes = Vec::new();
    legacy_grant.encode(&mut lg_bytes).unwrap();
    let bad_bundle = make_e2ee_bundle(
        vec!["https://c1.example.com".to_string()],
        relay_sk,
        legacy_grant,
        &user_e2ee,
    );
    let err_enc = RelayConfigFile::from_bundle(&bad_bundle).unwrap_err();
    assert!(
        err_enc.to_string().contains("v0.3.0") && err_enc.to_string().contains("user_enc_pubkey"),
        "unexpected error: {err_enc:#}"
    );
}

#[test]
fn test_proc_inspector_privacy_opt_outs() {
    let tmp = TempDir::new().unwrap();
    let proc_root = tmp.path();

    let chain = [
        (5000u32, 4000u32, "ssh", "ssh\0secret-host\0"),
        (4000, 1, "bash", "bash\0-c\0secret-token\0"),
    ];
    for (pid, ppid, comm, cmdline) in chain {
        let dir = proc_root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("stat"),
            format!("{pid} ({comm}) S {ppid} {pid} {pid} 0 -1\n"),
        )
        .unwrap();
        std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
        std::fs::write(dir.join("cmdline"), cmdline.as_bytes()).unwrap();
    }
    let workdir = tmp.path().join("private-repo");
    std::fs::create_dir_all(&workdir).unwrap();
    std::os::unix::fs::symlink(&workdir, proc_root.join("5000").join("cwd")).unwrap();

    let no_cmd = inspect_process_context_in_proc_with_options(
        proc_root,
        "relay.local",
        1000,
        5000,
        ProcessInspectOptions {
            include_cmdline: false,
            include_cwd: true,
            include_ancestors: true,
        },
    );
    assert_eq!(no_cmd.comm, "ssh");
    assert_eq!(no_cmd.cmdline, "");
    assert_eq!(no_cmd.cwd, workdir.to_string_lossy());
    assert_eq!(no_cmd.ancestors.len(), 1);
    assert_eq!(no_cmd.ancestors[0].cmdline, "");

    let no_cwd = inspect_process_context_in_proc_with_options(
        proc_root,
        "relay.local",
        1000,
        5000,
        ProcessInspectOptions {
            include_cmdline: true,
            include_cwd: false,
            include_ancestors: true,
        },
    );
    assert_eq!(no_cwd.cmdline, "ssh secret-host");
    assert_eq!(no_cwd.cwd, "");
    assert_eq!(no_cwd.ancestors.len(), 1);

    let no_anc = inspect_process_context_in_proc_with_options(
        proc_root,
        "relay.local",
        1000,
        5000,
        ProcessInspectOptions {
            include_cmdline: true,
            include_cwd: true,
            include_ancestors: false,
        },
    );
    assert_eq!(no_anc.cmdline, "ssh secret-host");
    assert_eq!(no_anc.cwd, workdir.to_string_lossy());
    assert!(no_anc.ancestors.is_empty());
}

#[test]
fn test_pubkey_disk_cache_atomic_0600() {
    let tmp = TempDir::new().unwrap();
    let cache_path = tmp.path().join("cache").join("pubkeys.json");
    let keys = vec![PublicKey {
        key_blob: b"ssh-ed25519-cache-test".to_vec(),
        comment: "cache@local".to_string(),
        fingerprint_sha256: "SHA256:cachefp".to_string(),
        key_type: "ssh-ed25519".to_string(),
    }];
    save_disk_pubkey_cache(&cache_path, &keys).unwrap();
    let mode = std::fs::metadata(&cache_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let leftover = std::fs::read_dir(cache_path.parent().unwrap())
        .unwrap()
        .filter_map(|e| e.ok())
        .any(|e| e.file_name().to_string_lossy().contains(".tmp."));
    assert!(!leftover);
    assert_eq!(load_disk_pubkey_cache(&cache_path).unwrap(), keys);
}

struct PlaintextForgingCoordinator;

#[tonic::async_trait]
impl SshcastService for PlaintextForgingCoordinator {
    async fn get_identities(
        &self,
        _request: Request<GetIdentitiesRequest>,
    ) -> Result<Response<GetIdentitiesResponse>, Status> {
        Ok(Response::new(GetIdentitiesResponse {
            keys: vec![PublicKey {
                key_blob: b"forged-key".to_vec(),
                comment: "forged".to_string(),
                fingerprint_sha256: "SHA256:forged".to_string(),
                key_type: "ssh-ed25519".to_string(),
            }],
            encrypted_key_sets: Vec::new(),
        }))
    }

    async fn sign(&self, request: Request<SignRequest>) -> Result<Response<SignResponse>, Status> {
        let req = request.into_inner();
        Ok(Response::new(SignResponse {
            request_id: req.request_id,
            approved: true,
            signature_blob: b"forged-plaintext-sig".to_vec(),
            error_message: String::new(),
            handled_by_node_id: "evil-coord".to_string(),
            encrypted_payload: None,
            client_grant: None,
            client_signature: Vec::new(),
        }))
    }

    type ConnectWorkstationStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<ServerStreamMessage, Status>> + Send>>;

    async fn connect_workstation(
        &self,
        _request: Request<Streaming<ClientStreamMessage>>,
    ) -> Result<Response<Self::ConnectWorkstationStream>, Status> {
        Err(Status::unimplemented("not used"))
    }

    type ConnectRelayStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<ServerToRelayMessage, Status>> + Send>>;

    async fn connect_relay(
        &self,
        _request: Request<Streaming<RelayStreamMessage>>,
    ) -> Result<Response<Self::ConnectRelayStream>, Status> {
        Err(Status::unimplemented("not used"))
    }
}

#[tokio::test]
async fn test_rejects_plaintext_get_identities_and_sign_response() {
    let tmp = TempDir::new().unwrap();
    let user_sk = IdentitySigningKey::from_v2_master_seed(&[0x95; 48]);
    let user_e2ee = derive_user_e2ee_keys(&*user_sk.seed_bytes());
    let relay_sk = IdentitySigningKey::from_v2_master_seed(&[0x96; 48]);
    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let mut grant = NodeGrant {
        user_id: String::new(),
        user_pubkey: Vec::new(),
        node_id: "relay-strict.local".to_string(),
        role: NodeRole::Relay as i32,
        node_pubkey: relay_sk.public_key_bytes(),
        issued_at_unix_sec: now_sec - 60,
        expires_at_unix_sec: 0,
        user_signature: Vec::new(),
        user_cert: None,
        user_enc_pubkey: user_e2ee.user_enc_keypair.public_key_bytes(),
    };
    sign_node_grant(&mut grant, &user_sk);

    let tcp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp_listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(tcp_listener);
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(SshcastServiceServer::new(PlaintextForgingCoordinator))
            .serve_with_incoming(incoming)
            .await;
    });

    let cfg = RelayConfig {
        servers: vec![format!("http://{addr}")],
        node_signing_key: relay_sk,
        grant,
        identities_key: *user_e2ee.identities_key,
        socket_path: tmp.path().join("unused.sock"),
        idle_timeout_secs: 0,
        key_cache_ttl_secs: 60,
        pubkey_cache_path: tmp.path().join("pubkeys.json"),
        connect_timeout_ms: 500,
        sign_timeout_secs: 5,
        include_cmdline: true,
        include_cwd: true,
        include_ancestors: true,
        dns_servers: Vec::new(),
        zellij_enabled: false,
        zellij_web_port: 8082,
        stun_servers: Vec::new(),
        operator_url: None,
        config_path: None,
    };
    let coord = Arc::new(CoordinatorClient::new(cfg));

    // Plaintext GetIdentities.keys must be completely ignored.
    assert!(coord.get_identities().await.is_empty());

    // Plaintext SignResponse with approved=true must be rejected.
    let err = coord
        .sign_challenge(
            b"ssh-ed25519-blob".to_vec(),
            b"challenge".to_vec(),
            0,
            ProcessContext {
                hostname: "relay-strict.local".to_string(),
                uid: 1000,
                pid: 42,
                comm: "ssh".to_string(),
                cmdline: "ssh host".to_string(),
                cwd: "/tmp".to_string(),
                ancestors: Vec::new(),
            },
        )
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("unencrypted"),
        "expected unencrypted rejection error, got: {err:#}"
    );
}
