use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::crypto::{base64_encode, md5_hex_upper, random_hex, random_uuid_v4};

/// Android-side identity inputs that the aTrust client reports to the portal
/// and to the TCP tunnel process verifier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceProfile {
    /// Stable `x-sdp-env.deviceId` and TCP tunnel `deviceId`.
    pub device_id: String,
    /// `Settings.Secure.ANDROID_ID`, cached by the Android SDK.
    pub android_id: String,
    /// `TelephonyManager.getDeviceId()` when READ_PHONE_STATE is granted.
    pub imei: String,
    /// Wi-Fi MAC cached as `global.deviceinfo.wifi_mac`.
    pub wifi_mac: String,
    /// Random UUID cached as `global.deviceinfo.uuid`.
    pub uuid: String,
    pub brand: String,
    pub model: String,
    pub os_version: String,
    pub sdk_int: u32,
    pub app_version: String,
    pub app_version_code: u32,
    pub package_name: String,
    pub locale: String,
    pub client_type: String,
    pub platform: String,
    pub mac_addresses: Vec<String>,
    pub rooted: bool,
    pub emulator: bool,
}

impl DeviceProfile {
    /// A generated Android device profile suitable for a new SDK install.
    ///
    /// The identifiers are random local identities. Callers that already own a
    /// licensed device identity should pass the real values with
    /// [`DeviceProfile::from_seed`] or deserialize their stored profile instead.
    pub fn android_default() -> Self {
        let device_id = random_hex(16);
        let android_id = random_hex(8);
        let imei = random_imei();
        let wifi_mac = random_local_mac();
        Self {
            device_id,
            android_id,
            imei,
            wifi_mac: wifi_mac.clone(),
            uuid: random_uuid_v4(),
            brand: "Xiaomi".into(),
            model: "2211133C".into(),
            os_version: "13".into(),
            sdk_int: 33,
            app_version: "2.710.2".into(),
            app_version_code: 80,
            package_name: "com.sangfor.atrust".into(),
            locale: "zh-CN".into(),
            client_type: "SDPClient".into(),
            platform: "Android".into(),
            mac_addresses: vec![wifi_mac],
            rooted: false,
            emulator: false,
        }
    }

    /// Derive a deterministic profile from caller-supplied seed material.
    pub fn from_seed(seed: &[u8]) -> Self {
        let mut out = Vec::new();
        let mut counter = 0u32;
        while out.len() < 96 {
            let mut h = Sha256::new();
            h.update(b"sdu-connect-device-v1");
            h.update(seed);
            h.update(counter.to_be_bytes());
            out.extend_from_slice(&h.finalize());
            counter += 1;
        }
        let mut p = Self::android_default();
        p.device_id = hex::encode(&out[0..16]);
        p.android_id = hex::encode(&out[16..24]);
        p.imei = imei_from_bytes(&out[24..36]);
        let mac_bytes = &out[36..42];
        let mac = format_mac(mac_bytes);
        p.wifi_mac = mac.clone();
        p.mac_addresses = vec![mac];
        p.uuid = uuid_from_bytes(&out[42..58]);
        p
    }

    /// Reference-compatible `x-sdp-env` header: base64 of
    /// `{"deviceId":"..."}`. This is exactly the shape used by the public
    /// aTrust interop implementations and the smallest schema the portal needs.
    pub fn x_sdp_env(&self) -> String {
        base64_encode(json!({ "deviceId": self.device_id }).to_string().as_bytes())
    }

    /// Extended Android-flavoured `x-sdp-env` value carrying device model,
    /// OS version, app version, and endpoint.* fields. Servers that validate
    /// only `deviceId` accept it; callers can opt in where richer telemetry is
    /// wanted. The default request header keeps the reference shape above.
    pub fn android_x_sdp_env(&self) -> String {
        base64_encode(self.x_sdp_env_json().to_string().as_bytes())
    }

    pub fn x_sdp_env_json(&self) -> Value {
        json!({
            "deviceId": self.device_id,
            "deviceType": self.platform.to_lowercase(),
            "deviceBrand": self.brand,
            "deviceModel": self.model,
            "osVersion": self.os_version,
            "clientVersion": self.app_version,
            "endpoint": {
                "device_id": self.device_id,
                "imei": self.imei,
                "device_brand": self.brand,
                "device_model": self.model,
                "device": { "type": "android" },
                "atrust_client": { "version": self.app_version }
            }
        })
    }

    /// `env` body sent to `/controller/v1/public/reportEnv` after a primary
    /// authentication. The Android SDK uses endpoint.device.* keys and the
    /// client version key; these are preserved alongside the desktop-compatible
    /// `mac_addresses` field.
    pub fn report_env(&self, ticket: &str) -> Value {
        json!({
            "ticket": ticket,
            "deviceId": self.device_id,
            "env": {
                "endpoint": {
                    "device_id": self.device_id,
                    "imei": self.imei,
                    "mac_address": self.wifi_mac,
                    "device_brand": self.brand,
                    "device_model": self.model,
                    "device": { "type": "android" },
                    "device_type": "android",
                    "os_version": self.os_version,
                    "platform_version": self.sdk_int,
                    "client_version": self.app_version,
                    "atrust_client": { "version": self.app_version },
                    "mac_addresses": self.mac_addresses
                },
                "mac_addresses": self.mac_addresses,
                "clientType": self.client_type,
                "clientVersion": self.app_version,
                "mobileBrand": self.brand,
                "deviceModel": self.model,
                "osVersion": self.os_version,
                "platformVersion": self.sdk_int
            }
        })
    }

    pub fn user_agent(&self) -> String {
        format!(
            "Mozilla/5.0 (Linux; Android {}; {} {}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36 aTrustAndroid/{} SPCClientType",
            self.os_version, self.brand, self.model, self.app_version
        )
    }

    /// Build the per-session connection id used by TCP tunnel auth:
    /// uppercase MD5(deviceId) followed by a microsecond timestamp.
    pub fn connection_id(&self) -> String {
        let micros = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros();
        format!("{}-{}", md5_hex_upper(self.device_id.as_bytes()), micros)
    }
}

fn imei_from_bytes(bytes: &[u8]) -> String {
    // 15 decimal digits, with a Luhn check digit in the last position.
    let mut digits: Vec<u8> = bytes.iter().cycle().take(14).map(|b| b % 10).collect();
    let mut sum = 0u32;
    for (i, d) in digits.iter().enumerate() {
        let mut v = *d as u32;
        // For a 14-digit IMEI payload, Luhn doubles positions with an odd
        // zero-based index from the left (every second digit from the right).
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    digits.push(((10 - (sum % 10)) % 10) as u8);
    digits.iter().map(|d| (b'0' + d) as char).collect()
}

fn random_imei() -> String {
    let bytes = crate::crypto::random_bytes(14);
    imei_from_bytes(&bytes)
}

fn format_mac(bytes: &[u8]) -> String {
    let mut b = [0u8; 6];
    b.copy_from_slice(&bytes[..6]);
    b[0] = (b[0] & 0xfe) | 0x02; // locally administered, unicast
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5]
    )
}

fn random_local_mac() -> String {
    format_mac(&crate::crypto::random_bytes(6))
}

fn uuid_from_bytes(bytes: &[u8]) -> String {
    let mut b = [0u8; 16];
    b.copy_from_slice(&bytes[..16]);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&b[0..4]),
        hex::encode(&b[4..6]),
        hex::encode(&b[6..8]),
        hex::encode(&b[8..10]),
        hex::encode(&b[10..16])
    )
}
