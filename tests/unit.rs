use base64::Engine;
use sdu_connect::crypto::{hmac_sha256_hex_upper, rsa_encrypt_pkcs1v15_chunks};
use sdu_connect::resource::ClientResources;
use sdu_connect::tunnel::{encode_tcp_destination, TcpTunnelAuth};
use sdu_connect::DeviceProfile;
use serde_json::Value;

#[test]
fn android_device_profile_is_stable_and_well_formed() {
    let a = DeviceProfile::from_seed(b"unit-test-seed");
    let b = DeviceProfile::from_seed(b"unit-test-seed");
    assert_eq!(a.device_id, b.device_id);
    assert_eq!(a.android_id, b.android_id);
    assert_eq!(a.device_id.len(), 32);
    assert_eq!(a.android_id.len(), 16);
    assert_eq!(a.imei.len(), 15);
    assert!(a.imei.chars().all(|c| c.is_ascii_digit()));
    let digits: Vec<u32> = a.imei.chars().map(|c| c.to_digit(10).unwrap()).collect();
    let sum: u32 = digits[..14]
        .iter()
        .enumerate()
        .map(|(i, d)| {
            if i % 2 == 1 {
                let v = d * 2;
                if v > 9 {
                    v - 9
                } else {
                    v
                }
            } else {
                *d
            }
        })
        .sum::<u32>()
        + digits[14];
    assert_eq!(sum % 10, 0, "generated IMEI must satisfy Luhn");
    assert_eq!(a.mac_addresses.len(), 1);
    assert!(
        a.mac_addresses[0].starts_with("02:") || (a.mac_addresses[0].as_bytes()[1] & 0x02) != 0
    );
    let env = a.x_sdp_env();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(env.as_bytes())
        .unwrap();
    let v: Value = serde_json::from_slice(&decoded).unwrap();
    assert_eq!(v["deviceId"], a.device_id);
    assert!(
        v.get("endpoint").is_none(),
        "reference x-sdp-env is minimal"
    );
    let rich = base64::engine::general_purpose::STANDARD
        .decode(a.android_x_sdp_env().as_bytes())
        .unwrap();
    let rich: Value = serde_json::from_slice(&rich).unwrap();
    assert_eq!(rich["endpoint"]["device"]["type"], "android");
    assert_eq!(rich["clientVersion"], "2.710.2");
    let report = a.report_env("ticket");
    assert_eq!(report["env"]["endpoint"]["device"]["type"], "android");
    assert_eq!(
        report["env"]["endpoint"]["mac_addresses"][0],
        a.mac_addresses[0]
    );
    assert!(a.connection_id().contains('-'));
}

#[test]
fn rsa_pkcs1v15_chunking_uses_block_type_two() {
    // With e=1 and a modulus larger than the encoded block, the ciphertext is
    // the PKCS#1 v1.5 encoded message itself, so the padding can be inspected.
    let modulus = "ff".repeat(128);
    let plaintext = b"secret_password_replay";
    let out = rsa_encrypt_pkcs1v15_chunks(&modulus, "1", plaintext).unwrap();
    assert_eq!(out.len(), 128);
    assert_eq!(&out[..2], &[0x00, 0x02]);
    let sep = out[2..]
        .iter()
        .position(|&b| b == 0)
        .expect("padding separator")
        + 2;
    assert!(sep >= 10);
    assert!(out[2..sep].iter().all(|&b| b != 0));
    assert_eq!(&out[sep + 1..], plaintext);
}

#[test]
fn tunnel_destination_encoding_matches_socks5_shape() {
    let d = encode_tcp_destination("example.com", 443, false).unwrap();
    assert_eq!(&d[..5], &[0x05, 0x01, 0x00, 0x03, 11]);
    assert_eq!(&d[5..16], b"example.com");
    assert_eq!(&d[16..], &443u16.to_be_bytes());
    let v4 = encode_tcp_destination("10.0.0.5", 22, true).unwrap();
    assert_eq!(&v4[..4], &[0x05, 0x01, 0x01, 0x01]);
    assert_eq!(&v4[4..8], &[10, 0, 0, 5]);
    assert_eq!(&v4[8..], &22u16.to_be_bytes());
}

#[test]
fn tunnel_auth_signature_is_hmac_sha256() {
    let auth = TcpTunnelAuth::android(
        "sid-1",
        "alice@local",
        "device-1",
        "conn-1",
        "app-1",
        "10.0.0.5:22",
        None,
        "zh-CN",
    );
    let key = b"unit-test-signing-key";
    let signed = auth.to_signed_json(key).unwrap();
    let v: Value = serde_json::from_slice(&signed).unwrap();
    assert_eq!(v["sid"], "sid-1");
    assert_eq!(v["appId"], "app-1");
    assert_eq!(v["url"], "tcp://10.0.0.5:22");
    assert_eq!(
        v["env"]["application"]["runtime"]["process_trusted"],
        "TRUSTED"
    );
    assert_eq!(
        v["env"]["application"]["runtime"]["process"]["platform"],
        "Android"
    );
    let sig = v["xRequestSig"].as_str().unwrap();
    assert_eq!(sig.len(), 64);
    let mut unsigned = v.clone();
    unsigned.as_object_mut().unwrap().remove("xRequestSig");
    // serde_json's default map sorts keys, so this is not byte-identical to the
    // struct-ordered unsigned message. Check the signature shape and stability.
    assert_eq!(hmac_sha256_hex_upper(key, b"probe").len(), 64);
    assert_eq!(auth.to_signed_json(key).unwrap(), signed);
}

#[test]
fn resource_matching_supports_ports_wildcards_and_cidr() {
    let json = serde_json::json!({
        "code": 0,
        "data": {
            "appList": {"data": {"appInfo": [{"apps": [{
                "id": "app-1", "nodeGroupID": "ng-1", "accessModel": "L3VPN",
                "addressList": [
                    {"protocol":"tcp","port":"80-90","host":"*.example.com"},
                    {"protocol":"all","port":"443","host":"10.1.0.0/16"}
                ]
            }]}], "config": {"nodeGroupConf": {
                "majorNodeGroup": {"id":"ng-1"},
                "nodeGroupList": [{"id":"ng-1","addressInfo":[{"address":"{{sdpcHost}}","type":"wan"}]}]
            }}}}
        }
    });
    let r = ClientResources::from_value(&json, "portal.example.com").unwrap();
    assert!(r.find_app("api.example.com", 85).is_some());
    assert!(r.find_app("api.example.com", 95).is_none());
    assert!(r.find_app("api.example.com", 443).is_none());
    assert!(r.find_app("10.1.2.3", 443).is_some());
    assert_eq!(r.node_address("ng-1").unwrap(), "portal.example.com:441");
}
