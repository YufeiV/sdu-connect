//! SPA (Single Packet Authorization) configuration, seed management, and UDP
//! transport helpers.
//!
//! The V1/V2 packet encryption was reconstructed from the native
//! `UdpSpaPackageV1/V2::generateSpaData` functions: SM4-CBC + PKCS#7, UUID v4
//! nonce, SM3 MAC, V2 MD5 key derivation, and the type-2 SHA-256 block. The
//! standard builder is [`StandardSpaPacket`]; [`SpaPacketBuilder`] remains
//! pluggable for custom or experimental packets.

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cbc::Encryptor;
use cipher::block_padding::Pkcs7;
use cipher::{BlockEncryptMut, KeyIvInit};
use md5::Md5;
use rand::RngCore;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest as _;
use sm3::Digest as _;
use sm3::Sm3;
use sm4::Sm4;
use tokio::net::UdpSocket;

use crate::client::AtrustClient;
use crate::endpoints;
use crate::error::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SpaSeed {
    #[serde(default, alias = "login_address", alias = "address")]
    pub login_address: String,
    #[serde(default, alias = "spa_secret", alias = "secret", alias = "seed")]
    pub spa_secret: String,
    #[serde(default, alias = "seed_type", alias = "type")]
    pub seed_type: String,
    #[serde(default, alias = "expire_at", alias = "expire")]
    pub expire_at: Option<i64>,
    #[serde(skip)]
    pub raw: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SpaConfig {
    #[serde(default, alias = "enable", alias = "spaEnable")]
    pub enabled: bool,
    #[serde(default)]
    pub seeds: Vec<SpaSeed>,
    #[serde(default, alias = "loginAddressList", alias = "loginAddress")]
    pub login_addresses: Vec<String>,
    #[serde(default, alias = "lastLoginAddress")]
    pub last_login_address: Option<String>,
    #[serde(default, alias = "tpResource")]
    pub tp_resources: Vec<Value>,
    #[serde(skip)]
    pub raw: Value,
}

impl SpaSeed {
    pub fn from_value(value: &Value) -> Option<Self> {
        if let Some(s) = value.as_str() {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return None;
            }
            return Some(Self {
                login_address: String::new(),
                spa_secret: trimmed.to_string(),
                seed_type: String::new(),
                expire_at: None,
                raw: value.clone(),
            });
        }
        let obj = value.as_object()?;
        let get = |keys: &[&str]| {
            keys.iter().find_map(|k| obj.get(*k)).and_then(|v| match v {
                Value::String(s) => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
        };
        let spa_secret = get(&["spaSecret", "spa_secret", "secret", "seed", "seedData"])?;
        if spa_secret.is_empty() {
            return None;
        }
        let login_address =
            get(&["loginAddress", "login_address", "address", "url"]).unwrap_or_default();
        let seed_type = get(&["seedType", "seed_type", "type", "version"]).unwrap_or_default();
        let expire_at = obj
            .get("expire")
            .or_else(|| obj.get("expireAt"))
            .or_else(|| obj.get("expire_at"))
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            });
        Some(Self {
            login_address,
            spa_secret,
            seed_type,
            expire_at,
            raw: value.clone(),
        })
    }

    pub fn is_expired(&self, now_unix: i64) -> bool {
        self.expire_at
            .map(|e| e > 0 && e < now_unix)
            .unwrap_or(false)
    }
}

impl SpaConfig {
    pub fn from_value(value: &Value) -> Self {
        let data = value.get("data").unwrap_or(value);
        let enabled = data
            .get("enable")
            .or_else(|| data.get("enabled"))
            .or_else(|| data.get("spaEnable"))
            .and_then(|v| match v {
                Value::Bool(b) => Some(*b),
                Value::Number(n) => Some(n.as_i64().unwrap_or(0) != 0),
                Value::String(s) => {
                    Some(s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("on"))
                }
                _ => None,
            })
            .unwrap_or(false);
        let mut seeds = Vec::new();
        for key in ["spaSecret", "seeds", "spaSeed", "spaSeeds", "spaData"] {
            if let Some(v) = data.get(key) {
                if let Some(arr) = v.as_array() {
                    for item in arr {
                        if let Some(seed) = SpaSeed::from_value(item) {
                            seeds.push(seed);
                        }
                    }
                } else if let Some(seed) = SpaSeed::from_value(v) {
                    seeds.push(seed);
                }
            }
        }
        let mut login_addresses = Vec::new();
        if let Some(v) = data
            .get("loginAddress")
            .or_else(|| data.get("loginAddressList"))
        {
            if let Some(s) = v.as_str() {
                login_addresses.push(s.to_string());
            } else if let Some(a) = v.as_array() {
                for item in a {
                    if let Some(s) = item.as_str() {
                        login_addresses.push(s.to_string());
                    } else if let Some(s) = item
                        .get("address")
                        .and_then(Value::as_str)
                        .or_else(|| item.get("url").and_then(Value::as_str))
                    {
                        login_addresses.push(s.to_string());
                    }
                }
            }
        }
        let last_login_address = data
            .get("lastLoginAddress")
            .and_then(Value::as_str)
            .map(str::to_string);
        let tp_resources = data
            .get("tpResource")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Self {
            enabled,
            seeds,
            login_addresses,
            last_login_address,
            tp_resources,
            raw: value.clone(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SpaManager {
    seeds: HashMap<String, SpaSeed>,
}

impl SpaManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load_config(&mut self, cfg: &SpaConfig) {
        let default_address = cfg
            .last_login_address
            .clone()
            .or_else(|| cfg.login_addresses.first().cloned())
            .unwrap_or_default();
        for seed in &cfg.seeds {
            let key = if seed.login_address.is_empty() {
                default_address.clone()
            } else {
                seed.login_address.clone()
            };
            self.seeds.insert(key, seed.clone());
        }
        if !default_address.is_empty() && !self.seeds.contains_key(&default_address) {
            if let Some(seed) = cfg.seeds.first() {
                self.seeds.insert(default_address, seed.clone());
            }
        }
    }

    /// Apply the payload accepted by `ATrustService.spaManualConfig` /
    /// `setSpaConfig`: either a JSON object with `loginAddress` + `spaSecret`,
    /// or a JSON string carrying a seed for a login address.
    pub fn set_manual_config(&mut self, value: &Value) -> Result<SpaSeed> {
        let seed = SpaSeed::from_value(value)
            .ok_or_else(|| Error::Config("SPA config requires spaSecret/seed".into()))?;
        if !Self::format_check(&seed.spa_secret) {
            return Err(Error::Config("invalid SPA seed format".into()));
        }
        if seed.login_address.is_empty() {
            return Err(Error::Config("SPA config requires loginAddress".into()));
        }
        self.seeds.insert(seed.login_address.clone(), seed.clone());
        Ok(seed)
    }

    pub fn seed_for(&self, login_address: &str) -> Option<&SpaSeed> {
        self.seeds.get(login_address).or_else(|| {
            if self.seeds.len() == 1 {
                self.seeds.values().next()
            } else {
                None
            }
        })
    }

    pub fn is_seed_exist(&self, login_address: &str) -> bool {
        self.seed_for(login_address).is_some()
    }

    /// Conservative syntax check mirroring the public `spaSeedFormatCheck`
    /// entry: a non-trivial printable seed (hex/base64/structured text).
    pub fn format_check(seed: &str) -> bool {
        let s = seed.trim();
        if s.len() < 16 || s.len() > 64 * 1024 {
            return false;
        }
        s.bytes()
            .all(|b| b.is_ascii_graphic() || b == b' ' || b == b'\n' || b == b'\r' || b == b'\t')
    }

    pub fn seeds(&self) -> Vec<SpaSeed> {
        self.seeds.values().cloned().collect()
    }

    /// Build a reconstructed V1/V2 packet for a stored seed.
    pub fn build_packet_for(
        &self,
        login_address: &str,
        device_id: &str,
        hostname: &str,
    ) -> Result<Vec<u8>> {
        let seed = self
            .seed_for(login_address)
            .ok_or_else(|| Error::Config("no SPA seed for login address".into()))?;
        build_spa_packet(seed, device_id, hostname)
    }
}

pub trait SpaPacketBuilder {
    fn build(&self, seed: &SpaSeed, target: &str) -> Result<Vec<u8>>;
}

/// Sends an already-built SPA payload. Useful with a payload produced by the
/// original Android native library or a verified V1/V2 implementation.
#[derive(Debug, Clone)]
pub struct RawSpaPacket(pub Vec<u8>);

impl SpaPacketBuilder for RawSpaPacket {
    fn build(&self, _seed: &SpaSeed, _target: &str) -> Result<Vec<u8>> {
        if self.0.is_empty() {
            return Err(Error::Config("SPA payload is empty".into()));
        }
        Ok(self.0.clone())
    }
}

#[derive(Debug, Clone)]
pub struct SpaKnocker {
    pub timeout: Duration,
}

impl Default for SpaKnocker {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(2),
        }
    }
}

impl SpaKnocker {
    /// Send a raw UDP payload to a host:port target.
    pub async fn send_payload(&self, target: &str, payload: &[u8]) -> Result<usize> {
        if payload.is_empty() {
            return Err(Error::Config("SPA payload is empty".into()));
        }
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.connect(target).await?;
        let sent = tokio::time::timeout(self.timeout, socket.send(payload))
            .await
            .map_err(|_| Error::Protocol(format!("SPA UDP send to {target} timed out")))??;
        Ok(sent)
    }

    pub async fn knock<B: SpaPacketBuilder>(
        &self,
        seed: &SpaSeed,
        target: &str,
        builder: &B,
    ) -> Result<usize> {
        let payload = builder.build(seed, target)?;
        self.send_payload(target, &payload).await
    }

    /// Knock using the reconstructed standard packet builder.
    pub async fn knock_standard(
        &self,
        seed: &SpaSeed,
        target: &str,
        device_id: &str,
    ) -> Result<usize> {
        let builder = StandardSpaPacket::new(device_id);
        self.knock(seed, target, &builder).await
    }
}

/// Fetch `/controller/v1/user/spaConfig` with the session/device headers.
pub async fn fetch_spa_config(client: &AtrustClient) -> Result<SpaConfig> {
    let value = client
        .request_json(
            Method::GET,
            endpoints::controller::USER_SPA_CONFIG,
            &[],
            None,
        )
        .await?;
    if let Some(code) = value.get("code").and_then(Value::as_i64) {
        if code != 0 {
            return Err(Error::Portal {
                code,
                message: value
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                data: value.get("data").cloned(),
            });
        }
    }
    Ok(SpaConfig::from_value(&value))
}

/// Options for the reconstructed V1/V2 SPA packet builder.
///
/// The native app fills `v1_plaintext` from the static config at +0x18 and
/// `v2_plaintext` from `addExtDataFiled()` entries at +0x30. The manual-seed
/// path leaves `v1_plaintext`/`ext5`/`ext6` empty and builds `v2_plaintext`
/// from the device id (seed type 2 only) and the target host name.
#[derive(Debug, Clone)]
pub struct StandardSpaPacket {
    pub device_id: String,
    pub v1_plaintext: Vec<u8>,
    pub v2_plaintext: Option<Vec<u8>>,
    pub ext5: Vec<u8>,
    pub ext6: Vec<u8>,
    pub timestamp: Option<i64>,
    pub nonce: Option<[u8; 16]>,
}

impl StandardSpaPacket {
    pub fn new(device_id: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
            v1_plaintext: Vec::new(),
            v2_plaintext: None,
            ext5: Vec::new(),
            ext6: Vec::new(),
            timestamp: None,
            nonce: None,
        }
    }
}

impl SpaPacketBuilder for StandardSpaPacket {
    fn build(&self, seed: &SpaSeed, target: &str) -> Result<Vec<u8>> {
        build_spa_packet_with(seed, target, self)
    }
}

fn parse_raw_seed(raw: &str) -> Result<(&str, u8, &str)> {
    let raw = raw.trim();
    let (key, rest) = raw
        .split_once(':')
        .ok_or_else(|| Error::Config("SPA seed must be key:type:suffix".into()))?;
    let (type_text, suffix) = rest
        .split_once(':')
        .ok_or_else(|| Error::Config("SPA seed must contain two ':' separators".into()))?;
    if key.is_empty() {
        return Err(Error::Config("SPA seed key is empty".into()));
    }
    let seed_type: u8 = type_text
        .trim()
        .parse()
        .map_err(|_| Error::Config("SPA seed type must be an integer 0..3".into()))?;
    if seed_type > 3 {
        return Err(Error::Config("SPA seed type must be 0..3".into()));
    }
    Ok((key, seed_type, suffix))
}

fn tlv(tag: u8, data: &[u8]) -> Result<Vec<u8>> {
    if data.len() > u16::MAX as usize {
        return Err(Error::Config("SPA TLV data exceeds 65535 bytes".into()));
    }
    let mut out = Vec::with_capacity(3 + data.len());
    out.push(tag);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

fn uuid_v4() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

fn sm4_cbc_pkcs7(key: &[u8], iv: &[u8; 16], plaintext: &[u8]) -> Result<Vec<u8>> {
    if key.len() != 16 {
        return Err(Error::Config("SM4 key must be 16 bytes".into()));
    }
    let encryptor = Encryptor::<Sm4>::new_from_slices(key, iv)
        .map_err(|_| Error::Config("invalid SM4 key or IV length".into()))?;
    Ok(encryptor.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
}

fn timestamp_10(timestamp: i64) -> [u8; 10] {
    let text = timestamp.to_string();
    let mut out = [0u8; 10];
    let bytes = text.as_bytes();
    let n = bytes.len().min(10);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

fn build_v1_packet(
    key: &[u8],
    seed_type: u8,
    ciphertext: &[u8],
    ext5: &[u8],
    nonce: &[u8; 16],
    timestamp: &[u8; 10],
) -> Result<Vec<u8>> {
    if ciphertext.len() > u16::MAX as usize || ext5.len() > u16::MAX as usize {
        return Err(Error::Config("SPA V1 field exceeds 65535 bytes".into()));
    }
    let mut packet = Vec::with_capacity(512);
    packet.extend_from_slice(&0x0a00_0103u32.to_le_bytes());
    packet.extend_from_slice(timestamp);
    packet.extend_from_slice(&2u16.to_le_bytes());
    packet.push(0x10);
    packet.extend_from_slice(nonce);
    match seed_type {
        2 => {
            packet.push(3);
            packet.extend_from_slice(&[0, 0]);
        }
        0 | 1 => {
            packet.push(7);
            packet.extend_from_slice(&[0, 0]);
        }
        3 => {}
        _ => return Err(Error::Config("invalid SPA seed type".into())),
    }
    packet.extend_from_slice(&tlv(4, ciphertext)?);
    if !ext5.is_empty() {
        packet.extend_from_slice(&tlv(5, ext5)?);
    }
    let base_len = packet.len();
    packet.extend_from_slice(key);
    let digest = Sm3::digest(&packet);
    packet.truncate(base_len);
    packet.extend_from_slice(&digest);
    Ok(packet)
}

#[allow(clippy::too_many_arguments)]
fn build_v2_packet(
    key: &[u8],
    seed_type: u8,
    suffix: &str,
    ciphertext: &[u8],
    sha256_block: Option<&[u8]>,
    ext5: &[u8],
    ext6: &[u8],
    nonce: &[u8; 16],
    timestamp: &[u8; 10],
) -> Result<Vec<u8>> {
    if ciphertext.len() > u16::MAX as usize || ext5.len() > u16::MAX as usize {
        return Err(Error::Config("SPA V2 field exceeds 65535 bytes".into()));
    }
    let mut packet = Vec::with_capacity(512);
    packet.extend_from_slice(&0x0a00_0104u32.to_le_bytes());
    packet.extend_from_slice(timestamp);
    packet.extend_from_slice(&2u16.to_le_bytes());
    packet.push(0x10);
    packet.extend_from_slice(nonce);
    match seed_type {
        2 => {
            packet.extend_from_slice(&3u16.to_le_bytes());
            packet.push(0x20);
            let block = sha256_block
                .ok_or_else(|| Error::Config("V2 seed type 2 needs SHA-256 block".into()))?;
            if block.len() != 32 {
                return Err(Error::Config("V2 SHA-256 block must be 32 bytes".into()));
            }
            packet.extend_from_slice(block);
        }
        0 | 1 => {
            let extra = format!("{suffix}:{seed_type}");
            if extra.len() > u16::MAX as usize {
                return Err(Error::Config("V2 type prefix too long".into()));
            }
            packet.push(7);
            packet.extend_from_slice(&(extra.len() as u16).to_be_bytes());
            packet.extend_from_slice(extra.as_bytes());
        }
        3 => {}
        _ => return Err(Error::Config("invalid SPA seed type".into())),
    }
    packet.extend_from_slice(&tlv(4, ciphertext)?);
    if !ext5.is_empty() {
        packet.extend_from_slice(&tlv(5, ext5)?);
    }
    if !ext6.is_empty() {
        packet.extend_from_slice(&tlv(6, ext6)?);
    }
    let base_len = packet.len();
    packet.extend_from_slice(key);
    let digest = Sm3::digest(&packet);
    packet.truncate(base_len);
    packet.extend_from_slice(&digest);
    Ok(packet)
}

fn build_v2_plaintext(seed_type: u8, device_id: &str, hostname: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if seed_type == 2 {
        out.extend_from_slice(&tlv(0x0d, device_id.as_bytes())?);
    }
    out.extend_from_slice(&tlv(0x0e, hostname.as_bytes())?);
    Ok(out)
}

fn host_from_target(target: &str) -> &str {
    if let Some(rest) = target.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host;
        }
    }
    if let Some((host, port)) = target.rsplit_once(':') {
        if port.parse::<u16>().is_ok() {
            return host;
        }
    }
    target
}

/// Build an SPA packet using the reconstructed native algorithm.
///
/// * seed key length == 16: V1 packet, SM4-CBC key = seed key, plaintext =
///   `options.v1_plaintext` (empty for the manual-seed path), then SM3 over the
///   packet with the seed key appended.
/// * seed key length != 16: V2 packet, SM4-CBC key = MD5(seed key); seed type 2
///   also carries SHA-256(seed key + UUID
///   `bd8e6db1-8a7f-4d0a-877e-ff824030a281`) as a 32-byte field. Type 2's SM4
///   plaintext is the native `addExtDataFiled` TLV list: tag 0x0d device id
///   followed by tag 0x0e hostname. Other types use tag 0x0e hostname only.
pub fn build_spa_packet_with(
    seed: &SpaSeed,
    target: &str,
    options: &StandardSpaPacket,
) -> Result<Vec<u8>> {
    let (key, seed_type, suffix) = parse_raw_seed(&seed.spa_secret)?;
    let key = key.as_bytes();
    let nonce = options.nonce.unwrap_or_else(uuid_v4);
    let timestamp = options.timestamp.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
    let timestamp = timestamp_10(timestamp);
    if key.len() == 16 {
        let ciphertext = sm4_cbc_pkcs7(key, &nonce, &options.v1_plaintext)?;
        build_v1_packet(
            key,
            seed_type,
            &ciphertext,
            &options.ext5,
            &nonce,
            &timestamp,
        )
    } else {
        let sm4_key = Md5::digest(key);
        if sm4_key.len() != 16 {
            return Err(Error::Config("MD5 did not produce a 16-byte key".into()));
        }
        let plaintext = match &options.v2_plaintext {
            Some(v) => v.clone(),
            None => build_v2_plaintext(seed_type, &options.device_id, host_from_target(target))?,
        };
        let ciphertext = sm4_cbc_pkcs7(&sm4_key, &nonce, &plaintext)?;
        let sha_block = if seed_type == 2 {
            let mut input = key.to_vec();
            input.extend_from_slice(b"bd8e6db1-8a7f-4d0a-877e-ff824030a281");
            Some(sha2::Sha256::digest(&input).to_vec())
        } else {
            None
        };
        build_v2_packet(
            key,
            seed_type,
            suffix,
            &ciphertext,
            sha_block.as_deref(),
            &options.ext5,
            &options.ext6,
            &nonce,
            &timestamp,
        )
    }
}

/// Convenience wrapper using the manual-seed defaults and the supplied device
/// id + target hostname.
pub fn build_spa_packet(seed: &SpaSeed, device_id: &str, hostname: &str) -> Result<Vec<u8>> {
    let options = StandardSpaPacket::new(device_id);
    build_spa_packet_with(seed, hostname, &options)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_spa_config_and_manual_seed() {
        let value = json!({
            "code": 0,
            "data": {
                "enable": "1",
                "spaSecret": "0123456789abcdef0123456789abcdef",
                "loginAddress": ["https://portal.example", "https://backup.example"],
                "lastLoginAddress": "https://portal.example",
                "tpResource": [{"name": "app"}]
            }
        });
        let cfg = SpaConfig::from_value(&value);
        assert!(cfg.enabled);
        assert_eq!(cfg.seeds.len(), 1);
        assert_eq!(cfg.seeds[0].spa_secret, "0123456789abcdef0123456789abcdef");
        assert_eq!(cfg.login_addresses.len(), 2);
        let mut manager = SpaManager::new();
        manager.load_config(&cfg);
        assert!(manager.is_seed_exist("https://portal.example"));
        let manual = json!({
            "loginAddress": "https://manual.example",
            "spaSecret": "abcdef0123456789abcdef0123456789"
        });
        let seed = manager.set_manual_config(&manual).unwrap();
        assert_eq!(seed.login_address, "https://manual.example");
        assert!(manager.is_seed_exist("https://manual.example"));
        assert!(!SpaManager::format_check("short"));
    }

    #[tokio::test]
    async fn sends_udp_spa_payload() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let knocker = SpaKnocker::default();
        let payload = b"spa-unit-test-payload".to_vec();
        let send = tokio::spawn({
            let payload = payload.clone();
            async move { knocker.send_payload(&addr.to_string(), &payload).await }
        });
        let mut buf = [0u8; 64];
        let (n, _) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &payload[..]);
        assert_eq!(send.await.unwrap().unwrap(), payload.len());
    }

    #[test]
    fn sm3_and_md5_reference_vectors() {
        use md5::Md5;
        use sha2::Digest as _;
        use sm3::Digest as _;
        use sm3::Sm3;
        assert_eq!(
            hex::encode(Md5::digest(b"Hello World")),
            "b10a8db164e0754105b7a99be72e3fe5"
        );
        assert_eq!(
            hex::encode(Sm3::digest(b"abc")),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
    }

    #[test]
    fn v1_packet_matches_independent_python_reference() {
        let nonce = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let seed = SpaSeed {
            spa_secret: "0123456789abcdef:0:suffix".into(),
            ..Default::default()
        };
        let mut options = StandardSpaPacket::new("device-123");
        options.timestamp = Some(1_700_000_000);
        options.nonce = Some(nonce);
        let packet = build_spa_packet_with(&seed, "portal.example", &options).unwrap();
        assert_eq!(
            hex::encode(packet),
            "0301000a31373030303030303030020010000102030405060708090a0b0c0d0e0f070000040010f31ba54f1bf67a0883eebf49091674a3e9c18a72ba7eb256c502a47095327ce945b637a8dde8d5d6c256a636d6a4d270"
        );
    }

    #[test]
    fn v1_type2_with_plaintext_and_ext5_matches_reference() {
        let nonce = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let seed = SpaSeed {
            spa_secret: "0123456789abcdef:2:suffix".into(),
            ..Default::default()
        };
        let mut options = StandardSpaPacket::new("device-123");
        options.timestamp = Some(1_700_000_000);
        options.nonce = Some(nonce);
        options.v1_plaintext = b"hello".to_vec();
        options.ext5 = vec![0xaa, 0xbb];
        let packet = build_spa_packet_with(&seed, "portal.example", &options).unwrap();
        assert_eq!(
            hex::encode(packet),
            "0301000a31373030303030303030020010000102030405060708090a0b0c0d0e0f0300000400102bb3cec80ca0b9f7ec88fb8935b7192d050002aabb6a8d4779043ef29c8bf1b1efa25f8502007bbe4d5625c0f78d59b4052188149d"
        );
    }

    #[test]
    fn v2_type2_packet_matches_independent_python_reference() {
        let nonce = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        let seed = SpaSeed {
            spa_secret: "0123456789abcdef0123456789abcdef:2:suffix".into(),
            ..Default::default()
        };
        let mut options = StandardSpaPacket::new("device-123");
        options.timestamp = Some(1_700_000_000);
        options.nonce = Some(nonce);
        let packet = build_spa_packet_with(&seed, "portal.example", &options).unwrap();
        assert_eq!(
            hex::encode(packet),
            "0401000a31373030303030303030020010000102030405060708090a0b0c0d0e0f0300203193cb0bb4e0876cff6702338defc51455b5f5c6eb9c5acfa16338aa200c91eb0400209ae3af3bd27513ece808ece2d674d1094c99d2a84d8186e942c0fb0ae0a514db7b6a40a9641c9b374bb2be46760aba335ea457a1559338ee9ee6f2bd63f335d9"
        );
    }

    #[test]
    fn v2_type1_and_type3_packets_match_reference() {
        let nonce = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        for (seed_type, expected) in [
            (
                "1",
                "0401000a31373030303030303030020010000102030405060708090a0b0c0d0e0f0700087375666669783a310400209c97b416fbe2e815807b95a35f31f090a31b89b843afcf511ef1e24ab89165b01fa465c70446c209eacff55fd8fca2ab1fec40d16ccd2b4c56f0d38da34e28fc",
            ),
            (
                "3",
                "0401000a31373030303030303030020010000102030405060708090a0b0c0d0e0f0400209c97b416fbe2e815807b95a35f31f090a31b89b843afcf511ef1e24ab89165b05924c66eb8ede425a1c34b4230f9c7b4953dd5fcfe0cb7f207d3f9d7fffcef9d",
            ),
        ] {
            let seed = SpaSeed {
                spa_secret: format!("0123456789abcdef0123:{seed_type}:suffix"),
                ..Default::default()
            };
            let mut options = StandardSpaPacket::new("device-123");
            options.timestamp = Some(1_700_000_000);
            options.nonce = Some(nonce);
            let packet = build_spa_packet_with(&seed, "portal.example", &options).unwrap();
            assert_eq!(hex::encode(packet), expected);
        }
    }
}
