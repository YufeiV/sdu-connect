//! Offline demonstration of the Android identity and tunnel signing helpers.
//! Run with: cargo run --example device_profile

use sdu_connect::{DeviceProfile, TcpTunnelAuth};

fn main() {
    let device = DeviceProfile::from_seed(b"replace-with-your-install-seed");
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "deviceId": device.device_id,
            "androidId": device.android_id,
            "imei": device.imei,
            "wifiMac": device.wifi_mac,
            "uuid": device.uuid,
            "brand": device.brand,
            "model": device.model,
            "osVersion": device.os_version,
            "appVersion": device.app_version,
            "packageName": device.package_name,
            "xSdpEnv": device.x_sdp_env(),
            "reportEnv": device.report_env("ticket-from-login")
        }))
        .unwrap()
    );

    let auth = TcpTunnelAuth::android(
        "sid",
        "user@local",
        &device.device_id,
        device.connection_id(),
        "app-id",
        "10.0.0.5:22",
        None,
        "zh-CN",
    );
    let signed = auth.to_signed_json(b"32-byte-random-signing-key").unwrap();
    println!("{}", String::from_utf8_lossy(&signed));
}
