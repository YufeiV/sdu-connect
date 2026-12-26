use std::sync::{Arc, Mutex};

use sdu_connect::{
    fetch_endpoint_strategy, fetch_process_rules, fetch_spa_config, fetch_terminal_policy,
    AtrustClient, AtrustConfig, CookieSnapshot, LoginOutcome, WebViewSession,
};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

#[derive(Debug, Clone)]
struct Recorded {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> std::io::Result<Recorded> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "client closed before headers",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[header_end..header_end + content_length]).to_string();
    Ok(Recorded {
        method,
        path,
        headers,
        body,
    })
}

async fn write_json(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    body: &Value,
    set_cookie: Option<&str>,
) -> std::io::Result<()> {
    let body = body.to_string();
    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json;charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(cookie) = set_cookie {
        resp.push_str(&format!("Set-Cookie: {cookie}\r\n"));
    }
    resp.push_str("\r\n");
    resp.push_str(&body);
    stream.write_all(resp.as_bytes()).await
}

fn start_mock() -> (String, Arc<Mutex<Vec<Recorded>>>, JoinHandle<()>) {
    start_mock_mode(false, false)
}

fn start_mock_cas() -> (String, Arc<Mutex<Vec<Recorded>>>, JoinHandle<()>) {
    start_mock_mode(false, true)
}

fn start_mock_mode(sms: bool, cas: bool) -> (String, Arc<Mutex<Vec<Recorded>>>, JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec = recorded.clone();
    let base_url = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        let listener = TcpListener::from_std(listener).unwrap();
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let rec = rec.clone();
            let base_url = base_url.clone();
            tokio::spawn(async move {
                let Ok(req) = read_request(&mut stream).await else {
                    return;
                };
                let path = req.path.split('?').next().unwrap_or("").to_string();
                rec.lock().unwrap().push(req.clone());
                if req.method == "GET" && path == "/passport/v1/auth/cas" {
                    let location = if req.path.contains("ticket=ST-test") {
                        format!(
                            "{base_url}/portal/shortcut.html?data=%7B%22ticket%22%3A%22portal-ticket-test%22%7D"
                        )
                    } else {
                        format!(
                            "{base_url}/portal/shortcut.html?err_info=%7B%22errorCode%22%3A75500000%2C%22errorMessage%22%3A%22bad%20ticket%22%7D"
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                let auth_methods = if cas {
                    json!([
                        {"loginDomain":"local","authId":"psw-1","authType":"auth/psw","authName":"Password","subType":"","loginUrl":""},
                        {"loginDomain":"pass.sdu.edu.cn","authId":"cas-1","authType":"auth/cas","authName":"CAS","subType":"default","loginUrl":"/passport/v1/public/casLogin"}
                    ])
                } else {
                    json!([
                        {"loginDomain":"local","authId":"psw-1","authType":"auth/psw","authName":"Password","subType":"","loginUrl":""}
                    ])
                };
                let (status, body, cookie) = match (req.method.as_str(), path.as_str()) {
                    ("GET", "/passport/v1/public/authConfig") => (
                        "200 OK",
                        json!({
                            "code": 0,
                            "data": {
                                "isLogin": 0,
                                "authServerInfoList": auth_methods,
                                "csrfToken": "csrf-test",
                                "security": {"csrfToken": "csrf-test"},
                                "pubKey": "ff".repeat(256),
                                "pubKeyExp": "65537",
                                "antiReplayRand": "replay-test",
                                "defaultDomain": "local",
                                "antiMITMAttackData": {"enable": 0}
                            }
                        }),
                        None,
                    ),
                    ("POST", "/passport/v1/auth/psw") => (
                        "200 OK",
                        json!({
                            "code": 0,
                            "message": "",
                            "data": {
                                "ticket": "ticket-test",
                                "nextService": if sms { "auth/sms" } else { "auth/authCheck" },
                                "antiReplayRand": "replay-test-2"
                            }
                        }),
                        None,
                    ),
                    ("POST", "/controller/v1/public/reportEnv") => {
                        ("200 OK", json!({"code":0,"message":"ok"}), None)
                    }
                    ("GET", "/passport/v1/auth/authCheck") => (
                        "200 OK",
                        json!({"code":0,"data":{"nextService":"","nextServiceList":[]}}),
                        None,
                    ),
                    ("GET", "/passport/v1/auth/sms") => (
                        "200 OK",
                        json!({"code":0,"message":"","data":{"tips":"code sent"}}),
                        None,
                    ),
                    ("POST", "/passport/v1/auth/sms") => (
                        "200 OK",
                        json!({"code":0,"data":{"nextService":"auth/authCheck","nextServiceList":[]}}),
                        None,
                    ),
                    ("GET", "/passport/v1/public/phoneNumber") => (
                        "200 OK",
                        json!({"code":0,"data":{"phoneNumber":"138****0000"}}),
                        None,
                    ),
                    ("GET", "/passport/v1/user/onlineInfo") => (
                        "200 OK",
                        json!({"code":0,"data":{"username":"alice@local","isOnline":true}}),
                        Some("sid=test-sid; Path=/; HttpOnly"),
                    ),
                    ("POST", "/controller/v1/user/clientResource") => (
                        "200 OK",
                        json!({
                            "code": 0,
                            "data": {
                                "appList": {
                                    "data": {
                                        "appInfo": [{
                                            "apps": [{
                                                "id": "app-1",
                                                "name": "SSH",
                                                "nodeGroupID": "ng-1",
                                                "accessModel": "L3VPN",
                                                "addrPretend": true,
                                                "addressList": [{
                                                    "protocol": "tcp",
                                                    "port": "22",
                                                    "host": "10.0.0.5",
                                                    "ip": ["10.0.0.5"]
                                                }]
                                            }]
                                        }],
                                        "config": {
                                            "nodeGroupConf": {
                                                "majorNodeGroup": {"id": "ng-1"},
                                                "nodeGroupList": [{
                                                    "id": "ng-1",
                                                    "addressInfo": [{"address":"{{sdpcHost}}","type":"wan"}]
                                                }]
                                            }
                                        }
                                    }
                                },
                                "sdpPolicy": {
                                    "data": {
                                        "clientOption": {
                                            "dnsOption": {"firstDNS":"10.0.0.53","secondDNS":"10.0.0.54"}
                                        }
                                    }
                                }
                            }
                        }),
                        None,
                    ),
                    ("GET", "/passport/v1/security/queryDevice") => (
                        "200 OK",
                        json!({"code":0,"data":{"selfId":"self-1","deviceTrusted":true}}),
                        None,
                    ),
                    ("GET", "/controller/v1/user/spaConfig") => (
                        "200 OK",
                        json!({"code":0,"data":{
                            "enable": 1,
                            "spaSecret": "0123456789abcdef0123456789abcdef",
                            "loginAddress": "https://portal.example",
                            "lastLoginAddress": "https://portal.example",
                            "tpResource": []
                        }}),
                        None,
                    ),
                    ("GET", "/controller/v1/public/policyInfo") => (
                        "200 OK",
                        json!({"code":0,"data":{"emmPolicy":{"data":{
                            "emmAppPolicy":{"com.example.app":{
                                "androidScreenIntercept":{"on-off":"on","direction":1,"settings":{}},
                                "waterMark":{"on-off":"on","direction":0,"settings":{}},
                                "clipboardIsolation":{"on-off":"on","direction":15,"settings":{}}
                            }},
                            "waterMark":{"waterMarkContent":"{userName}","waterMarkUserName":""}
                        }}}}),
                        None,
                    ),
                    ("GET", "/controller/v1/user/appProcessRules") => (
                        "200 OK",
                        json!({"code":0,"data":{"list":[{"packageName":"com.example.app","processName":"com.example.app:*","action":"allow"}]}}),
                        None,
                    ),
                    ("GET", "/controller/v1/public/endpointStrategy") => {
                        ("200 OK", json!({"code":0,"data":{"strategy":"mock"}}), None)
                    }
                    _ => (
                        "404 Not Found",
                        json!({"code":404,"message":format!("unexpected {} {}", req.method, path)}),
                        None,
                    ),
                };
                let _ = write_json(&mut stream, status, &body, cookie).await;
            });
        }
    });
    (format!("http://{addr}"), recorded, handle)
}

#[tokio::test]
async fn password_login_resource_and_device_query() {
    let (url, recorded, handle) = start_mock();
    let client = AtrustClient::new(
        AtrustConfig::new(&url, "alice")
            .password("secret-password")
            .insecure_tls(false),
    )
    .unwrap();
    let outcome = client.login_password().await.unwrap();
    let session = match outcome {
        LoginOutcome::Online(session) => session,
        other => panic!("expected online, got {other:?}"),
    };
    assert_eq!(session.username, "alice@local");
    assert_eq!(session.sid, "test-sid");
    assert_eq!(session.device_id, client.config().device.device_id);

    let resources = client.fetch_client_resource().await.unwrap();
    assert_eq!(resources.apps.len(), 1);
    assert_eq!(resources.apps[0].id, "app-1");
    assert!(resources.find_app("10.0.0.5", 22).is_some());
    assert!(resources.find_app("10.0.0.5", 23).is_none());
    assert_eq!(resources.node_address("ng-1").unwrap(), "127.0.0.1:441");
    assert_eq!(resources.dns_servers, vec!["10.0.0.53", "10.0.0.54"]);

    let device = client.query_device().await.unwrap();
    assert_eq!(device.self_id, "self-1");
    assert!(device.device_trusted);

    let records = recorded.lock().unwrap().clone();
    let psw = records
        .iter()
        .find(|r| r.path.starts_with("/passport/v1/auth/psw"))
        .unwrap();
    assert!(psw.path.contains("clientType=SDPClient"));
    assert!(psw.path.contains("platform=Android"));
    let psw_body: Value = serde_json::from_str(&psw.body).unwrap();
    assert_eq!(psw_body["username"], "alice@local");
    assert_eq!(psw_body["rememberPwd"], "0");
    assert!(psw_body["password"].as_str().unwrap().len() >= 512);
    assert!(psw
        .headers
        .iter()
        .any(|(k, v)| k == "x-sdp-env" && !v.is_empty()));
    assert!(psw
        .headers
        .iter()
        .any(|(k, v)| k == "x-csrf-token" && v == "csrf-test"));

    let report = records
        .iter()
        .find(|r| r.path.starts_with("/controller/v1/public/reportEnv"))
        .unwrap();
    let report_body: Value = serde_json::from_str(&report.body).unwrap();
    assert_eq!(report_body["ticket"], "ticket-test");
    assert_eq!(report_body["deviceId"], client.config().device.device_id);
    assert!(report
        .headers
        .iter()
        .any(|(k, v)| k == "x-request-sig" && v.len() == 64));
    let resource_req = records
        .iter()
        .find(|r| r.path.starts_with("/controller/v1/user/clientResource"))
        .unwrap();
    assert!(resource_req
        .headers
        .iter()
        .any(|(k, v)| k == "cookie" && v.contains("sid=test-sid")));
    handle.abort();
}

#[tokio::test]
async fn auth_config_exposes_offered_methods() {
    let (url, _recorded, handle) = start_mock();
    let client = AtrustClient::new(AtrustConfig::new(&url, "alice")).unwrap();
    let cfg = client.auth_config(true).await.unwrap();
    assert!(!cfg.is_login);
    assert_eq!(cfg.methods.len(), 1);
    assert_eq!(cfg.methods[0].auth_type, "auth/psw");
    assert_eq!(cfg.methods[0].login_domain, "local");
    assert_eq!(cfg.default_domain, "local");
    assert_eq!(cfg.anti_replay_rand, "replay-test");
    handle.abort();
}

#[tokio::test]
async fn sms_secondary_auth_flow() {
    let (url, recorded, handle) = start_mock_mode(true, false);
    let client = AtrustClient::new(
        AtrustConfig::new(&url, "alice")
            .password("secret-password")
            .insecure_tls(false),
    )
    .unwrap();
    let outcome = client.login_password().await.unwrap();
    match outcome {
        LoginOutcome::Challenge(sdu_connect::AuthChallenge::Sms {
            phone_numbers,
            tips,
            ..
        }) => {
            assert_eq!(tips, "code sent");
            assert_eq!(phone_numbers, vec!["138****0000"]);
        }
        other => panic!("expected SMS challenge, got {other:?}"),
    }
    let outcome = client.submit_sms("123456", false).await.unwrap();
    match outcome {
        LoginOutcome::Online(session) => {
            assert_eq!(session.username, "alice@local");
            assert_eq!(session.sid, "test-sid");
        }
        other => panic!("expected online after SMS, got {other:?}"),
    }
    let records = recorded.lock().unwrap().clone();
    let send = records
        .iter()
        .find(|r| r.method == "GET" && r.path.starts_with("/passport/v1/auth/sms"))
        .unwrap();
    assert!(send.path.contains("action=sendsms"));
    let check = records
        .iter()
        .find(|r| r.method == "POST" && r.path.starts_with("/passport/v1/auth/sms"))
        .unwrap();
    assert!(check.path.contains("action=checkcode"));
    assert!(check.body.contains("code=123456"));
    assert!(check.body.contains("skipSecondaryAuth=0"));
    handle.abort();
}

#[tokio::test]
async fn spa_and_terminal_endpoints() {
    let (url, _recorded, handle) = start_mock();
    let client = AtrustClient::new(AtrustConfig::new(&url, "alice")).unwrap();
    let spa = fetch_spa_config(&client).await.unwrap();
    assert!(spa.enabled);
    assert_eq!(spa.seeds.len(), 1);
    assert_eq!(spa.seeds[0].spa_secret, "0123456789abcdef0123456789abcdef");

    let policy = fetch_terminal_policy(&client).await.unwrap();
    let decision = policy.evaluate("com.example.app");
    assert!(!decision.allow_screenshot);
    assert!(!decision.allow_clipboard);
    assert!(decision.watermark_enabled);
    assert_eq!(policy.watermark.render_text("alice", "now"), "alice");

    let rules = fetch_process_rules(&client).await.unwrap();
    assert_eq!(
        rules.allows("com.example.app", "com.example.app:main"),
        Some(true)
    );
    let strategy = fetch_endpoint_strategy(&client).await.unwrap();
    assert_eq!(strategy["data"]["strategy"], "mock");
    handle.abort();
}

#[tokio::test]
async fn cas_login_callback_flow() {
    let (url, recorded, handle) = start_mock_cas();
    let client = AtrustClient::new(AtrustConfig::new(&url, "cas-user")).unwrap();
    let login_url = client.cas_login_url().await.unwrap();
    assert!(login_url.contains("/passport/v1/public/casLogin"));
    assert!(login_url.contains("clientType=SDPClient"));
    assert!(login_url.contains("platform=Android"));
    assert_eq!(
        login_url,
        client.auth_login_url_for_type("auth/cas").await.unwrap()
    );

    let callback = format!("{url}/passport/v1/auth/cas?sfDomain=pass.sdu.edu.cn&ticket=ST-test");
    let outcome = client.login_cas_callback(&callback).await.unwrap();
    match outcome {
        LoginOutcome::Online(session) => {
            assert_eq!(session.username, "alice@local");
            assert_eq!(session.sid, "test-sid");
        }
        other => panic!("expected online after CAS, got {other:?}"),
    }
    let records = recorded.lock().unwrap().clone();
    let cas = records
        .iter()
        .find(|r| r.path.starts_with("/passport/v1/auth/cas"))
        .unwrap();
    assert!(cas.path.contains("ticket=ST-test"));
    assert!(cas
        .headers
        .iter()
        .any(|(k, v)| k == "x-csrf-token" && v == "csrf-test"));
    assert!(records
        .iter()
        .any(|r| r.path.starts_with("/controller/v1/public/reportEnv")));
    assert!(records
        .iter()
        .any(|r| r.path.starts_with("/passport/v1/auth/authCheck")));
    handle.abort();
}

#[tokio::test]
async fn webview_session_restores_cookies_and_continues_auth() {
    let (url, recorded, handle) = start_mock();
    let client = AtrustClient::new(AtrustConfig::new(&url, "cas-user")).unwrap();
    let session = WebViewSession {
        portal_ticket: "portal-ticket-test".into(),
        cookies: vec![CookieSnapshot {
            name: "sid".into(),
            value: "webview-sid".into(),
            host: "127.0.0.1".into(),
            scheme: "http".into(),
        }],
        user_agent: None,
    };
    let outcome = client.login_with_webview_session(&session).await.unwrap();
    match outcome {
        LoginOutcome::Online(session) => {
            assert_eq!(session.username, "alice@local");
        }
        other => panic!("expected online after WebView session, got {other:?}"),
    }
    let records = recorded.lock().unwrap().clone();
    let auth_config = records
        .iter()
        .find(|r| r.path.starts_with("/passport/v1/public/authConfig"))
        .unwrap();
    assert!(auth_config
        .headers
        .iter()
        .any(|(k, v)| k == "cookie" && v.contains("sid=webview-sid")));
    let report = records
        .iter()
        .find(|r| r.path.starts_with("/controller/v1/public/reportEnv"))
        .unwrap();
    let body: Value = serde_json::from_str(&report.body).unwrap();
    assert_eq!(body["ticket"], "portal-ticket-test");
    assert!(records
        .iter()
        .any(|r| r.path.starts_with("/passport/v1/auth/authCheck")));
    handle.abort();
}
