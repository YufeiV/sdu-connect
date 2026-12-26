//! Minimal WebView2 CAS login helper.
//!
//! The WebView completes the CAS callback itself (the service ticket is
//! single-use), then exports the resulting portal session as JSON:
//! `{ "portalTicket": "...", "cookies": [...] }`.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sdu_connect::{AtrustClient, AtrustConfig, CookieSnapshot, WebViewSession};
use serde_json::Value;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoop};
use tao::window::WindowBuilder;
use url::Url;
use wry::WebViewBuilder;

fn usage() -> ! {
    eprintln!(
        "sdu-connect-webview - CAS login WebView\n\n\
         USAGE:\n  sdu-connect-webview --server <https://vpn.sdu.edu.cn> [options]\n\
         \nOPTIONS:\n\
         \x20 --server <url>       Portal URL (used to build the CAS login URL)\n\
         \x20 --url <url>          Use an already-built CAS login URL\n\
         \x20 --lang <lang>        Portal language (default: zh-CN)\n\
         \x20 --output <path>      Write the captured WebView session JSON here\n\
         \x20 --insecure           Disable TLS certificate verification\n\
         \x20 --title <text>       Window title\n\
         \x20 --help               Show this help\n\n\
         The output JSON contains portal cookies and the portal ticket. Treat it as a secret."
    );
    std::process::exit(2);
}

#[derive(Default)]
struct CaptureState {
    portal_ticket: Option<String>,
    error: Option<String>,
}

fn domain_matches(host: &str, domain: &str) -> bool {
    let d = domain.trim_start_matches('.').to_ascii_lowercase();
    let h = host.to_ascii_lowercase();
    h == d || h.ends_with(&format!(".{d}"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        usage();
    }
    let mut server: Option<String> = None;
    let mut url: Option<String> = None;
    let mut lang = "zh-CN".to_string();
    let mut output: Option<String> = None;
    let mut insecure = false;
    let mut title = "sdu-connect CAS login".to_string();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let mut next = || -> String {
            i += 1;
            args.get(i).cloned().unwrap_or_else(|| usage())
        };
        match arg.as_str() {
            "--server" => server = Some(next()),
            "--url" => url = Some(next()),
            "--lang" => lang = next(),
            "--output" => output = Some(next()),
            "--title" => title = next(),
            "--insecure" => insecure = true,
            other => {
                eprintln!("unknown argument: {other}");
                usage();
            }
        }
        i += 1;
    }

    let portal_host = server
        .as_deref()
        .or(url.as_deref())
        .and_then(|s| Url::parse(s).ok())
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default();

    let login_url = if let Some(url) = url {
        url
    } else {
        let server = server.unwrap_or_else(|| usage());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let client = AtrustClient::new(
            AtrustConfig::new(&server, "cas")
                .lang(lang)
                .insecure_tls(insecure)
                .timeout(Duration::from_secs(60)),
        )?;
        runtime.block_on(async {
            let mut last: Option<sdu_connect::Error> = None;
            for attempt in 1..=3 {
                match client.cas_login_url().await {
                    Ok(url) => return Ok(url),
                    Err(err) => {
                        eprintln!("authConfig attempt {attempt} failed: {err}");
                        last = Some(err);
                        if attempt < 3 {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        }
                    }
                }
            }
            Err(last.unwrap())
        })?
    };

    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title(title)
        .with_inner_size(tao::dpi::LogicalSize::new(1100.0, 820.0))
        .build(&event_loop)?;

    let state = Arc::new(Mutex::new(CaptureState::default()));
    let state_nav = state.clone();
    let webview = WebViewBuilder::new()
        .with_url(login_url)
        .with_navigation_handler(move |url| {
            let Ok(parsed) = Url::parse(&url) else {
                return true;
            };
            if parsed.path() == "/portal/shortcut.html" {
                let mut st = state_nav.lock().unwrap();
                for (key, value) in parsed.query_pairs() {
                    if key == "data" {
                        if let Ok(data) = serde_json::from_str::<Value>(value.as_ref()) {
                            if let Some(ticket) = data
                                .get("ticket")
                                .and_then(Value::as_str)
                                .filter(|t| !t.is_empty())
                            {
                                st.portal_ticket = Some(ticket.to_string());
                            }
                        }
                    } else if key == "err_info" {
                        if let Ok(data) = serde_json::from_str::<Value>(value.as_ref()) {
                            let code = data.get("errorCode").and_then(Value::as_i64).unwrap_or(-1);
                            let message = data
                                .get("errorMessage")
                                .and_then(Value::as_str)
                                .unwrap_or("CAS login failed");
                            st.error =
                                Some(format!("CAS login failed: code={code}, message={message}"));
                        } else {
                            st.error = Some(format!("CAS login failed: {value}"));
                        }
                    }
                }
            }
            // Allow the callback and the shortcut page to load: the callback
            // consumes the one-time CAS ticket and sets the portal session
            // cookies that we export below.
            true
        })
        .build(&window)?;

    let user_agent_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let user_agent_cb = user_agent_slot.clone();
    let _ = webview.evaluate_script_with_callback("navigator.userAgent", move |result| {
        let ua = serde_json::from_str::<String>(&result).unwrap_or(result);
        *user_agent_cb.lock().unwrap() = Some(ua);
    });

    let output_path = output.clone();
    let mut deadline: Option<Instant> = None;
    event_loop.run(move |event, _, control_flow| {
        if let Event::WindowEvent {
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            eprintln!("window closed before CAS login completed");
            std::process::exit(2);
        }
        let (ticket, error) = {
            let st = state.lock().unwrap();
            (st.portal_ticket.clone(), st.error.clone())
        };
        if let Some(err) = error {
            eprintln!("{err}");
            std::process::exit(1);
        }
        if let Some(ticket) = ticket {
            let dl = *deadline.get_or_insert_with(|| Instant::now() + Duration::from_millis(1500));
            if Instant::now() < dl {
                *control_flow = ControlFlow::WaitUntil(dl);
                return;
            }
            let cookies = match webview.cookies() {
                Ok(cookies) => cookies,
                Err(err) => {
                    eprintln!("failed to read WebView cookies: {err}");
                    std::process::exit(1);
                }
            };
            let snapshots: Vec<CookieSnapshot> = cookies
                .into_iter()
                .filter_map(|cookie| {
                    if let Some(domain) = cookie.domain() {
                        if !domain_matches(&portal_host, domain) {
                            return None;
                        }
                    }
                    let secure = cookie.secure().unwrap_or(true);
                    Some(CookieSnapshot {
                        name: cookie.name().to_string(),
                        value: cookie.value().to_string(),
                        host: portal_host.clone(),
                        scheme: if secure { "https" } else { "http" }.into(),
                    })
                })
                .collect();
            if snapshots.is_empty() {
                eprintln!("no portal cookies captured by WebView");
                std::process::exit(1);
            }
            let session = WebViewSession {
                portal_ticket: ticket,
                cookies: snapshots,
                user_agent: user_agent_slot.lock().unwrap().clone(),
            };
            let json = match serde_json::to_string_pretty(&session) {
                Ok(json) => json,
                Err(err) => {
                    eprintln!("failed to serialize WebView session: {err}");
                    std::process::exit(1);
                }
            };
            if let Some(path) = &output_path {
                if let Err(err) = std::fs::write(path, &json) {
                    eprintln!("failed to write session file {path}: {err}");
                    std::process::exit(1);
                }
            } else {
                println!("{json}");
            }
            println!(
                "CAS_SESSION={}",
                output_path.as_deref().unwrap_or("(stdout)")
            );
            let _ = io::stdout().flush();
            std::process::exit(0);
        }
        *control_flow = ControlFlow::WaitUntil(Instant::now() + Duration::from_millis(100));
    });
}
