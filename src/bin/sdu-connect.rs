use std::io::{self, IsTerminal, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sdu_connect::{
    AtrustClient, AtrustConfig, AuthChallenge, DeviceProfile, Error, LoginOutcome, SpaKnocker,
    SpaSeed, WebViewSession,
};

fn usage() -> ! {
    eprintln!(
        "sdu-connect 0.1.0 - aTrust Android-compatible SDK CLI\n\n\
         USAGE:\n  sdu-connect --server <https://host[:port]> --username <user> [options]\n\n\
         OPTIONS:\n\
         \x20 --password <pw>        Password (or use ATRUST_PASSWORD / stdin)\n\
         \x20 --domain <domain>      Login domain (default: first auth/psw method)\n\
         \x20 --sms-phone <phone>    Use primary SMS login for this phone number\n\
         \x20 --sms-code-file <path> Wait for the SMS code in this file (for background/WebView runs)\n\
         \x20 --cas-login             Interactive CAS login (open URL, paste callback)\n\
         \x20 --cas-callback <url>    Finish CAS login with the browser callback URL\n\
         \x20 --cas-ticket <ticket>   Finish CAS login with an existing service ticket\n\
         \x20 --cas-webview-session <file>  Finish CAS login from WebView session JSON\n\
         \x20 --lang <lang>          Portal language (default: zh-CN)\n\
         \x20 --socks5 <addr>        Local SOCKS5 bind address (default: 127.0.0.1:1080)\n\
         \x20 --http-proxy <addr>     Optional local HTTP CONNECT proxy bind address\n\
         \x20 --spa-seed <secret>     Raw SPA seed (<key>:<type>:<suffix>)\n\
         \x20 --spa-target <host:port> UDP target for the SPA knock\n\
         \x20 --device-seed <seed>   Deterministic generated Android device identity\n\
         \x20 --device-file <path>   Load a DeviceProfile JSON file\n\
         \x20 --auth-info            Only print offered authentication methods\n\
         \x20 --list-resources       Login, print resources/nodes, and exit\n\
         \x20 --verify-tls           Verify portal TLS certificates (default: insecure)\n\
         \x20 --zero-rtt             Use zero-RTT raw TCP tunnel mode\n\
         \x20 --help                 Show this help"
    );
    std::process::exit(2);
}

fn prompt(label: &str) -> Result<String, Error> {
    print!("{label}: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

async fn wait_for_sms_code(path: &str) -> Result<String, Error> {
    eprintln!("Waiting for SMS code in {path} ...");
    let start = Instant::now();
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            let code = text.trim().to_string();
            if !code.is_empty() {
                let _ = std::fs::remove_file(path);
                return Ok(code);
            }
        }
        if io::stdin().is_terminal() {
            let code = prompt("SMS code")?;
            if !code.is_empty() {
                return Ok(code);
            }
        }
        if start.elapsed() > Duration::from_secs(600) {
            return Err(Error::AuthRequired(
                "timed out waiting for SMS code file".into(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        usage();
    }
    let mut server = String::new();
    let mut username = String::new();
    let mut password: Option<String> = std::env::var("ATRUST_PASSWORD").ok();
    let mut domain: Option<String> = None;
    let mut sms_phone: Option<String> = None;
    let mut sms_code_file: Option<String> = None;
    let mut cas_login = false;
    let mut cas_callback: Option<String> = None;
    let mut cas_ticket: Option<String> = None;
    let mut cas_webview_session: Option<String> = None;
    let mut lang = "zh-CN".to_string();
    let mut socks = "127.0.0.1:1080".to_string();
    let mut http_proxy: Option<String> = None;
    let mut spa_seed: Option<String> = None;
    let mut spa_target: Option<String> = None;
    let mut device_seed: Option<String> = None;
    let mut device_file: Option<String> = None;
    let mut auth_info = false;
    let mut list_resources = false;
    let mut insecure = true;
    let mut zero_rtt = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let mut next = || -> String {
            i += 1;
            args.get(i).cloned().unwrap_or_else(|| usage())
        };
        match arg.as_str() {
            "--server" => server = next(),
            "--username" => username = next(),
            "--password" => password = Some(next()),
            "--domain" => domain = Some(next()),
            "--sms-phone" => sms_phone = Some(next()),
            "--sms-code-file" => sms_code_file = Some(next()),
            "--cas-login" => cas_login = true,
            "--cas-callback" => cas_callback = Some(next()),
            "--cas-ticket" => cas_ticket = Some(next()),
            "--cas-webview-session" => cas_webview_session = Some(next()),
            "--lang" => lang = next(),
            "--socks5" => socks = next(),
            "--http-proxy" => http_proxy = Some(next()),
            "--spa-seed" => spa_seed = Some(next()),
            "--spa-target" => spa_target = Some(next()),
            "--device-seed" => device_seed = Some(next()),
            "--device-file" => device_file = Some(next()),
            "--auth-info" => auth_info = true,
            "--list-resources" => list_resources = true,
            "--verify-tls" => insecure = false,
            "--zero-rtt" => zero_rtt = true,
            other => {
                eprintln!("unknown argument: {other}");
                usage();
            }
        }
        i += 1;
    }
    if server.is_empty() || username.is_empty() {
        usage();
    }
    let webview_session: Option<WebViewSession> = if let Some(path) = &cas_webview_session {
        let text = std::fs::read_to_string(path)?;
        Some(serde_json::from_str(&text)?)
    } else {
        None
    };
    let mut cfg = AtrustConfig::new(&server, &username)
        .lang(lang)
        .insecure_tls(insecure)
        .zero_rtt(zero_rtt)
        .timeout(std::time::Duration::from_secs(60));
    if let Some(user_agent) = webview_session
        .as_ref()
        .and_then(|session| session.user_agent.as_deref())
    {
        cfg = cfg.user_agent(user_agent);
    }
    if let Some(d) = domain {
        cfg = cfg.login_domain(d);
    }
    if let Some(path) = device_file {
        let text = std::fs::read_to_string(&path)?;
        let device: DeviceProfile = serde_json::from_str(&text)?;
        cfg = cfg.device(device);
    } else if let Some(seed) = device_seed {
        cfg = cfg.device(DeviceProfile::from_seed(seed.as_bytes()));
    }
    if let Some(p) = password {
        cfg = cfg.password(p);
    }
    let client = Arc::new(AtrustClient::new(cfg)?);
    if let Some(secret) = spa_seed {
        let target =
            spa_target.ok_or_else(|| Error::Config("--spa-seed requires --spa-target".into()))?;
        let seed = SpaSeed {
            spa_secret: secret,
            ..Default::default()
        };
        let sent = SpaKnocker::default()
            .knock_standard(&seed, &target, &client.config().device.device_id)
            .await?;
        eprintln!("sent SPA packet ({sent} bytes) to {target}");
    }
    if auth_info {
        let ac = client.auth_config(true).await?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "isLogin": ac.is_login,
                "methods": ac.methods,
                "defaultDomain": ac.default_domain,
                "csrfTokenPresent": !ac.csrf_token.is_empty(),
                "pubKeyPresent": !ac.pub_key.is_empty(),
            }))?
        );
        return Ok(());
    }
    let mut outcome = if let Some(session) = webview_session {
        client.login_with_webview_session(&session).await?
    } else if let Some(callback) = cas_callback {
        client.login_cas_callback(&callback).await?
    } else if let Some(ticket) = cas_ticket {
        client.login_cas_ticket(&ticket).await?
    } else if cas_login {
        let url = client.cas_login_url().await?;
        println!("Open this URL in a browser and complete CAS login:\n{url}\n");
        let callback = prompt("CAS callback URL (or ticket)")?;
        client.login_cas_callback(&callback).await?
    } else if let Some(phone) = sms_phone {
        client.login_sms(&phone).await?
    } else {
        client.login_password().await?
    };
    loop {
        match outcome {
            LoginOutcome::Online(session) => {
                eprintln!(
                    "online: user={} sid={} cookies={}",
                    session.username,
                    if session.sid.is_empty() {
                        "<none>"
                    } else {
                        &session.sid
                    },
                    session.cookies.len()
                );
                break;
            }
            LoginOutcome::Challenge(challenge) => {
                outcome = match challenge {
                    AuthChallenge::PrimarySms { phone, tips, .. } => {
                        eprintln!("primary SMS sent to {phone}: {tips}");
                        let code = if let Some(path) = &sms_code_file {
                            wait_for_sms_code(path).await?
                        } else {
                            prompt("SMS code")?
                        };
                        client.submit_primary_sms(&code).await?
                    }
                    AuthChallenge::Sms {
                        auth_id,
                        tips,
                        phone_numbers,
                        ..
                    } => {
                        eprintln!(
                            "SMS challenge: authId={auth_id} tips={tips} phones={phone_numbers:?}"
                        );
                        let code = if let Some(path) = &sms_code_file {
                            wait_for_sms_code(path).await?
                        } else {
                            prompt("SMS code")?
                        };
                        client.submit_sms(&code, false).await?
                    }
                    AuthChallenge::Totp { .. } => {
                        let code = prompt("TOTP code")?;
                        client.submit_totp(&code, false).await?
                    }
                    AuthChallenge::Radius { service, .. } => {
                        let code = prompt("RADIUS token")?;
                        client.submit_radius(&code, &service, false).await?
                    }
                    AuthChallenge::Enhanced { service, .. } => {
                        return Err(Error::UnsupportedAuthStep(format!(
                            "enhanced auth {service} requires an application-defined handler"
                        )));
                    }
                    AuthChallenge::BindDevice { raw } => {
                        let data = raw.get("data").cloned().unwrap_or(serde_json::Value::Null);
                        let message = raw
                            .get("message")
                            .and_then(serde_json::Value::as_str)
                            .unwrap_or("");
                        let bind_status = data
                            .get("bindStatus")
                            .and_then(serde_json::Value::as_i64)
                            .unwrap_or(0);
                        let cur = data
                            .get("curBindNum")
                            .and_then(serde_json::Value::as_i64)
                            .unwrap_or(0);
                        let limit = data
                            .get("bindNumLimit")
                            .and_then(serde_json::Value::as_i64)
                            .unwrap_or(0);
                        let devices = data
                            .get("trustedDeviceList")
                            .and_then(serde_json::Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        eprintln!(
                            "bindAuthDevice: {message} bindStatus={bind_status} cur={cur} limit={limit}"
                        );
                        for (idx, device) in devices.iter().enumerate() {
                            eprintln!(
                                "  [{idx}] id={} name={} type={} os={} bindTime={}",
                                device
                                    .get("id")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or(""),
                                device
                                    .get("deviceName")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or(""),
                                device
                                    .get("deviceType")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or(""),
                                device
                                    .get("os")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or(""),
                                device
                                    .get("bindTime")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or(""),
                            );
                        }
                        let need = (cur - limit + 1).max(1) as usize;
                        eprintln!(
                            "Need to unbind at least {need} trusted device(s). Enter indices or IDs, comma-separated (or 'auto' for the first {need})."
                        );
                        let input = prompt("Unbind devices")?;
                        if input.is_empty() {
                            return Err(Error::AuthRequired(
                                "device binding requires unbinding a trusted device".into(),
                            ));
                        }
                        let selected: Vec<String> = if input == "auto" {
                            devices
                                .iter()
                                .take(need)
                                .filter_map(|d| {
                                    d.get("id")
                                        .and_then(serde_json::Value::as_str)
                                        .map(str::to_string)
                                })
                                .collect()
                        } else {
                            input
                                .split(',')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(|s| {
                                    s.parse::<usize>()
                                        .ok()
                                        .and_then(|idx| devices.get(idx))
                                        .and_then(|d| {
                                            d.get("id").and_then(serde_json::Value::as_str)
                                        })
                                        .map(str::to_string)
                                        .unwrap_or_else(|| s.to_string())
                                })
                                .collect()
                        };
                        if selected.is_empty() {
                            return Err(Error::AuthRequired(
                                "no trusted device selected for unbinding".into(),
                            ));
                        }
                        client.submit_bind_device(&selected).await?
                    }
                };
            }
        }
    }
    let resources = client.fetch_client_resource().await?;
    eprintln!(
        "resources: {} apps, {} node groups, major={:?}, dns={:?}",
        resources.apps.len(),
        resources.node_groups.len(),
        resources.major_node_group,
        resources.dns_servers
    );
    for app in resources.apps.iter().take(20) {
        eprintln!(
            "  app {} {} model={} tcpPrefL3={} addrPretend={} addresses={:?}",
            app.id,
            app.name,
            app.access_model,
            app.enable_tcp_pref_l3,
            app.addr_pretend,
            app.addresses
        );
    }
    if list_resources {
        println!("{}", serde_json::to_string_pretty(&resources)?);
        return Ok(());
    }
    let proxy = client.start_socks5_proxy(&socks).await?;
    eprintln!("SOCKS5 proxy listening on {}", proxy.local_addr);
    let http_proxy = if let Some(addr) = http_proxy {
        let p = client.start_http_proxy(&addr).await?;
        eprintln!("HTTP CONNECT proxy listening on {}", p.local_addr);
        Some(p)
    } else {
        None
    };
    tokio::signal::ctrl_c().await?;
    proxy.abort();
    if let Some(p) = http_proxy {
        p.abort();
    }
    Ok(())
}
