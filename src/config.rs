use anyhow::{Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use prost::Message;
use serde::{Deserialize, Serialize};
use sshcast_proto::bundle::EnrollmentBundle;
use sshcast_proto::crypto::{derive_user_id, IdentitySigningKey};
use sshcast_proto::e2ee::validate_hybrid_kem_pubkey;
use sshcast_proto::v1::NodeGrant;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

fn default_true() -> bool {
    true
}

fn default_idle_timeout_secs() -> u64 {
    900 // 15 minutes
}

fn default_key_cache_ttl_secs() -> u64 {
    60 // 60 seconds
}

fn default_connect_timeout_ms() -> u64 {
    3000 // 3 seconds
}

fn default_sign_timeout_secs() -> u64 {
    65 // 65 seconds (slightly above server's 60s SignResponse wait)
}

pub fn default_zellij_web_port() -> u16 {
    8082
}

pub fn default_stun_servers() -> Vec<String> {
    sshcast_proto::p2p::DEFAULT_STUN_SERVERS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayConfigFile {
    /// Coordinator server URLs (e.g. ["https://sshcast.example.com", "http://127.0.0.1:50051"])
    pub servers: Vec<String>,
    /// Base64 URL-safe encoded node private key seed for this relay node (32B v1 Ed25519 or 49B v2 hybrid).
    pub node_privkey_seed_b64: String,
    /// Base64 URL-safe encoded protobuf `NodeGrant` signed by the user's root key.
    pub grant_proto_b64: String,
    /// Base64 URL-safe encoded 32-byte symmetric key for v3 E2EE identity decryption and routing tags.
    #[serde(default)]
    pub identities_key_b64: String,
    /// Optional Unix socket path override (defaults to `/run/user/$UID/sshcast.sock`).
    #[serde(default)]
    pub socket_path: Option<String>,
    /// Idle timeout in seconds before auto-exiting when no connections are active (default: 900s = 15m; 0 = never exit).
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    /// In-memory public key cache TTL in seconds (default: 60s).
    #[serde(default = "default_key_cache_ttl_secs")]
    pub key_cache_ttl_secs: u64,
    /// Optional disk cache path for public keys (defaults to `~/.cache/sshcast/pubkeys.json`).
    #[serde(default)]
    pub pubkey_cache_path: Option<String>,
    /// Per-server gRPC connect timeout in milliseconds (default: 3000ms).
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Overall Sign RPC timeout in seconds (default: 65s).
    #[serde(default = "default_sign_timeout_secs")]
    pub sign_timeout_secs: u64,
    /// Include caller command lines (`/proc/<pid>/cmdline`) in encrypted SignRequests (default: true).
    #[serde(default = "default_true")]
    pub include_cmdline: bool,
    /// Include caller working directories (`/proc/<pid>/cwd`) in encrypted SignRequests (default: true).
    #[serde(default = "default_true")]
    pub include_cwd: bool,
    /// Include parent process ancestry walks in encrypted SignRequests (default: true).
    #[serde(default = "default_true")]
    pub include_ancestors: bool,
    /// Optional custom DNS server IPs/addresses for `_sshcast` TXT discovery (empty = OS DNS only).
    #[serde(default)]
    pub dns_servers: Vec<String>,
    /// Enable persistent Zellij Web session advertisement and tunneling (`zellij web` on 127.0.0.1).
    #[serde(default)]
    pub zellij_enabled: bool,
    /// Local loopback port for `zellij web` (default: 8082).
    #[serde(default = "default_zellij_web_port")]
    pub zellij_web_port: u16,
    /// STUN servers used for direct P2P hole-punching when a workstation connects to Zellij Web.
    /// Omit to use defaults; set to `[]` to disable STUN queries completely.
    #[serde(default)]
    pub stun_servers: Option<Vec<String>>,
    /// Optional operator API base URL for automatic `UserCert` renewal (e.g. `https://op.sshcast.net`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_url: Option<String>,
}

#[derive(Clone)]
pub struct RelayConfig {
    pub servers: Vec<String>,
    pub node_signing_key: IdentitySigningKey,
    pub grant: NodeGrant,
    pub identities_key: [u8; 32],
    pub socket_path: PathBuf,
    pub idle_timeout_secs: u64,
    pub key_cache_ttl_secs: u64,
    pub pubkey_cache_path: PathBuf,
    pub connect_timeout_ms: u64,
    pub sign_timeout_secs: u64,
    pub include_cmdline: bool,
    pub include_cwd: bool,
    pub include_ancestors: bool,
    pub dns_servers: Vec<String>,
    pub zellij_enabled: bool,
    pub zellij_web_port: u16,
    pub stun_servers: Vec<String>,
    pub operator_url: Option<String>,
    pub config_path: Option<PathBuf>,
}

impl std::fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayConfig")
            .field("servers", &self.servers)
            .field("node_signing_key", &self.node_signing_key)
            .field("grant", &self.grant)
            .field("identities_key", &"<redacted>")
            .field("socket_path", &self.socket_path)
            .field("idle_timeout_secs", &self.idle_timeout_secs)
            .field("key_cache_ttl_secs", &self.key_cache_ttl_secs)
            .field("pubkey_cache_path", &self.pubkey_cache_path)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("sign_timeout_secs", &self.sign_timeout_secs)
            .field("include_cmdline", &self.include_cmdline)
            .field("include_cwd", &self.include_cwd)
            .field("include_ancestors", &self.include_ancestors)
            .field("dns_servers", &self.dns_servers)
            .field("zellij_enabled", &self.zellij_enabled)
            .field("zellij_web_port", &self.zellij_web_port)
            .field("stun_servers", &self.stun_servers)
            .field("operator_url", &self.operator_url)
            .field("config_path", &self.config_path)
            .finish()
    }
}

fn decode_identities_key_32(b64: &str) -> Result<[u8; 32]> {
    let trimmed = b64.trim().trim_end_matches('=');
    if trimmed.is_empty() {
        anyhow::bail!(
            "missing v3 E2EE identities_key_b64 (expected 32-byte key); please re-mint the relay enrollment bundle from a v0.3.0+ sshcast-client"
        );
    }
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(trimmed)
            .context("invalid base64 in identities_key_b64; please re-mint the relay enrollment bundle from a v0.3.0+ sshcast-client")?,
    );
    if decoded.len() != 32 {
        anyhow::bail!(
            "invalid identities_key_b64 length {} (expected 32 bytes); please re-mint the relay enrollment bundle from a v0.3.0+ sshcast-client",
            decoded.len()
        );
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&decoded);
    Ok(key)
}

fn validate_grant_user_enc_pubkey(grant: &NodeGrant) -> Result<()> {
    validate_hybrid_kem_pubkey(&grant.user_enc_pubkey).map_err(|_| {
        anyhow::anyhow!(
            "missing or invalid v3 E2EE grant.user_enc_pubkey (got {} bytes, expected 1282-byte Hybrid P-384 + ML-KEM-768 key); please re-mint the relay enrollment bundle from a v0.3.0+ sshcast-client",
            grant.user_enc_pubkey.len()
        )
    })
}

impl RelayConfigFile {
    pub fn from_bundle(bundle: &EnrollmentBundle) -> Result<Self> {
        let raw_id_key = bundle.identities_key_b64.as_deref().ok_or_else(|| {
            anyhow::anyhow!(
                "enrollment bundle is missing v3 E2EE identities_key_b64 (expected 32-byte key); please re-mint the relay enrollment bundle from a v0.3.0+ sshcast-client"
            )
        })?;
        let _ = decode_identities_key_32(raw_id_key)?;
        validate_grant_user_enc_pubkey(&bundle.grant)?;

        let mut grant_bytes = Vec::new();
        bundle
            .grant
            .encode(&mut grant_bytes)
            .expect("prost encode cannot fail on Vec");
        Ok(Self {
            servers: bundle.servers.clone(),
            node_privkey_seed_b64: URL_SAFE_NO_PAD.encode(&*bundle.node_signing_key.seed_bytes()),
            grant_proto_b64: URL_SAFE_NO_PAD.encode(grant_bytes),
            identities_key_b64: raw_id_key.trim().trim_end_matches('=').to_string(),
            socket_path: None,
            idle_timeout_secs: default_idle_timeout_secs(),
            key_cache_ttl_secs: default_key_cache_ttl_secs(),
            pubkey_cache_path: None,
            connect_timeout_ms: default_connect_timeout_ms(),
            sign_timeout_secs: default_sign_timeout_secs(),
            include_cmdline: true,
            include_cwd: true,
            include_ancestors: true,
            dns_servers: Vec::new(),
            zellij_enabled: false,
            zellij_web_port: default_zellij_web_port(),
            stun_servers: Some(default_stun_servers()),
            operator_url: None,
        })
    }
}

impl RelayConfig {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let cfg_path = match path {
            Some(p) => p.to_path_buf(),
            None => default_config_path()?,
        };
        let raw = std::fs::read_to_string(&cfg_path)
            .with_context(|| format!("failed to read relay config {}", cfg_path.display()))?;
        let mut cfg = Self::from_toml_str(&raw)?;
        cfg.config_path = Some(cfg_path);
        Ok(cfg)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self> {
        let file: RelayConfigFile =
            toml::from_str(raw).context("failed to parse relay.toml")?;
        Self::from_config_file(file)
    }

    pub fn from_config_file(file: RelayConfigFile) -> Result<Self> {
        if file.servers.is_empty() {
            anyhow::bail!("relay configuration must specify at least one server URL");
        }

        let seed_vec = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(file.node_privkey_seed_b64.trim())
                .context("invalid base64 in node_privkey_seed_b64")?,
        );
        let node_signing_key = IdentitySigningKey::from_seed_bytes(&seed_vec)
            .context("invalid node_privkey_seed_b64")?;

        let grant_bytes = URL_SAFE_NO_PAD
            .decode(file.grant_proto_b64.trim())
            .context("invalid base64 in grant_proto_b64")?;
        let grant = NodeGrant::decode(grant_bytes.as_slice())
            .context("failed to decode NodeGrant protobuf")?;
        validate_grant_user_enc_pubkey(&grant)?;
        let identities_key = decode_identities_key_32(&file.identities_key_b64)?;

        let socket_path = match file.socket_path {
            Some(s) if !s.trim().is_empty() => PathBuf::from(s),
            _ => default_socket_path(),
        };

        let pubkey_cache_path = match file.pubkey_cache_path {
            Some(s) if !s.trim().is_empty() => PathBuf::from(s),
            _ => default_pubkey_cache_path(),
        };

        let operator_url = file
            .operator_url
            .and_then(|s| sshcast_proto::dns::normalize_coordinator_url(&s));

        let dns_servers = file
            .dns_servers
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let stun_servers = match file.stun_servers {
            None => default_stun_servers(),
            Some(list) => list
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        };

        Ok(Self {
            servers: file.servers,
            node_signing_key,
            grant,
            identities_key,
            socket_path,
            idle_timeout_secs: file.idle_timeout_secs,
            key_cache_ttl_secs: file.key_cache_ttl_secs,
            pubkey_cache_path,
            connect_timeout_ms: file.connect_timeout_ms,
            sign_timeout_secs: file.sign_timeout_secs,
            include_cmdline: file.include_cmdline,
            include_cwd: file.include_cwd,
            include_ancestors: file.include_ancestors,
            dns_servers,
            zellij_enabled: file.zellij_enabled,
            zellij_web_port: if file.zellij_web_port == 0 {
                default_zellij_web_port()
            } else {
                file.zellij_web_port
            },
            stun_servers,
            operator_url,
            config_path: None,
        })
    }

    pub fn set_zellij_config(
        path: Option<&Path>,
        enabled: bool,
        web_port: Option<u16>,
    ) -> Result<PathBuf> {
        let cfg_path = match path {
            Some(p) => p.to_path_buf(),
            None => default_config_path()?,
        };
        let raw = std::fs::read_to_string(&cfg_path)
            .with_context(|| format!("failed to read relay config {}", cfg_path.display()))?;
        let mut file: RelayConfigFile =
            toml::from_str(&raw).context("failed to parse relay.toml")?;
        file.zellij_enabled = enabled;
        if let Some(p) = web_port {
            file.zellij_web_port = p;
        }
        let toml_str =
            toml::to_string_pretty(&file).context("failed to serialize relay.toml")?;
        write_file_atomic_0600(&cfg_path, toml_str.as_bytes())?;
        Ok(cfg_path)
    }

    /// Updates `grant.user_cert` inside `grant_proto_b64` of `cfg_path` and atomically writes
    /// the updated config file with `0600` permissions on Unix.
    pub fn persist_user_cert(
        cfg_path: &Path,
        cert: &sshcast_proto::v1::UserCert,
    ) -> Result<()> {
        let raw = std::fs::read_to_string(cfg_path)
            .with_context(|| format!("failed to read relay config {}", cfg_path.display()))?;
        let mut file: RelayConfigFile =
            toml::from_str(&raw).context("failed to parse relay.toml")?;
        let grant_bytes = URL_SAFE_NO_PAD
            .decode(file.grant_proto_b64.trim())
            .context("invalid base64 in grant_proto_b64")?;
        let mut grant = NodeGrant::decode(grant_bytes.as_slice())
            .context("failed to decode NodeGrant protobuf")?;
        if grant.user_pubkey != cert.user_pubkey {
            anyhow::bail!(
                "UserCert user_id ({}) does not match relay grant user_id ({})",
                derive_user_id(&cert.user_pubkey),
                derive_user_id(&grant.user_pubkey)
            );
        }
        grant.user_cert = Some(cert.clone());
        let mut new_grant_bytes = Vec::new();
        grant.encode(&mut new_grant_bytes)?;
        file.grant_proto_b64 = URL_SAFE_NO_PAD.encode(new_grant_bytes);
        let toml_str =
            toml::to_string_pretty(&file).context("failed to serialize relay.toml")?;
        write_file_atomic_0600(cfg_path, toml_str.as_bytes())
    }

    pub fn import_user_cert(
        path: Option<&Path>,
        cert_token: &str,
    ) -> Result<(PathBuf, sshcast_proto::v1::UserCert)> {
        let cert = sshcast_proto::bundle::decode_user_cert_token(cert_token)?;
        let now_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        sshcast_proto::crypto::verify_user_cert(&cert, &cert.user_pubkey, now_sec)?;

        let cfg_path = match path {
            Some(p) => p.to_path_buf(),
            None => default_config_path()?,
        };
        Self::persist_user_cert(&cfg_path, &cert)?;
        Ok((cfg_path, cert))
    }
}

pub(crate) fn write_file_atomic_0600(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("relay.toml");

    let mut tmp_path = None;
    let mut tmp_file = None;
    for _ in 0..16 {
        let rand_val: u64 = rand::random();
        let candidate = parent.join(format!(
            ".{file_name}.tmp.{}.{rand_val:016x}",
            std::process::id()
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(f) => {
                tmp_path = Some(candidate);
                tmp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed to create temp config file {}", candidate.display())
                });
            }
        }
    }

    let (tmp_path, mut file) = match (tmp_path, tmp_file) {
        (Some(p), Some(f)) => (p, f),
        _ => anyhow::bail!("failed to allocate unique temp file for {}", path.display()),
    };

    let write_res = (|| -> Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e).with_context(|| format!("failed to atomically write {}", path.display()));
    }
    Ok(())
}

pub fn current_euid() -> u32 {
    unsafe { libc::geteuid() }
}

pub fn home_dir() -> Result<PathBuf> {
    if let Some(h) = std::env::var_os("HOME") {
        if !h.is_empty() {
            return Ok(PathBuf::from(h));
        }
    }
    anyhow::bail!("HOME environment variable is not set")
}

pub fn default_config_dir() -> Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("sshcast"));
        }
    }
    Ok(home_dir()?.join(".config").join("sshcast"))
}

pub fn default_config_path() -> Result<PathBuf> {
    Ok(default_config_dir()?.join("relay.toml"))
}

pub fn default_cache_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("sshcast");
        }
    }
    if let Ok(home) = home_dir() {
        return home.join(".cache").join("sshcast");
    }
    PathBuf::from(format!("/tmp/sshcast-cache-{}", current_euid()))
}

pub fn default_pubkey_cache_path() -> PathBuf {
    default_cache_dir().join("pubkeys.json")
}

pub fn default_socket_path() -> PathBuf {
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        if !runtime_dir.is_empty() {
            return PathBuf::from(runtime_dir).join("sshcast.sock");
        }
    }
    PathBuf::from(format!("/run/user/{}/sshcast.sock", current_euid()))
}
