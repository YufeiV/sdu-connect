//! aTrustMe desktop GUI.
//!
//! Built on eframe/egui. The GUI owns an `AtrustClient`, persists the Android
//! device identity and non-secret settings in `%APPDATA%\aTrustMe`, and stores
//! passwords/cookies in the Windows Credential Manager through `keyring`.

#[cfg(feature = "tun")]
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;

use eframe::egui;
use serde::{Deserialize, Serialize};

use crate::client::{
    AtrustClient, AtrustConfig, AuthChallenge, AuthMethod, CookieSnapshot, LoginOutcome,
    OnlineInfo, QueryDeviceResult, WebViewSession,
};
use crate::device::DeviceProfile;
use crate::error::Error;
use crate::proxy::{HttpConnectProxy, Socks5Proxy};
use crate::resource::ClientResources;
use crate::spa::{fetch_spa_config, SpaKnocker, SpaSeed};
use crate::system_proxy::{self, SystemProxyBackup};
use crate::terminal::{fetch_process_rules, fetch_terminal_policy};

const APP_NAME: &str = "aTrustMe";
const KEYRING_SERVICE: &str = "aTrustMe";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    #[default]
    SystemProxy,
    Tun,
    Socks5Only,
}

impl Mode {
    fn label(self) -> &'static str {
        match self {
            Self::SystemProxy => "系统代理",
            Self::Tun => "TUN",
            Self::Socks5Only => "仅 SOCKS5",
        }
    }
    fn detail(self) -> &'static str {
        match self {
            Self::SystemProxy => "设置 Windows 系统代理到本地 HTTP/HTTPS 代理",
            Self::Tun => "创建 Wintun 适配器，全局 IPv4/TCP/DNS 经本地 SOCKS5（需管理员）",
            Self::Socks5Only => "只监听本地 SOCKS5，由应用自行配置",
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
struct GuiConfig {
    server: String,
    username: String,
    login_domain: String,
    lang: String,
    auth_type: String,
    insecure_tls: bool,
    remember_password: bool,
    remember_session: bool,
    device_profile: DeviceProfile,
    mode: Mode,
    socks_port: u16,
    http_port: u16,
    proxy_bypass: String,
    qr_url: String,
    cert_path: String,
    manual_spa_seed: String,
    manual_spa_target: String,
    terminal_policy_json: String,
    process_rules_json: String,
    device_query_json: String,
}

impl Default for GuiConfig {
    fn default() -> Self {
        Self {
            server: "https://vpn.sdu.edu.cn".into(),
            username: String::new(),
            login_domain: String::new(),
            lang: "zh-CN".into(),
            auth_type: "auth/cas".into(),
            insecure_tls: false,
            remember_password: true,
            remember_session: true,
            device_profile: DeviceProfile::android_default(),
            mode: Mode::SystemProxy,
            socks_port: 1080,
            http_port: 18080,
            proxy_bypass: "vpn.sdu.edu.cn;pass.sdu.edu.cn;localhost;127.0.0.1;<local>".into(),
            qr_url: String::new(),
            cert_path: String::new(),
            manual_spa_seed: String::new(),
            manual_spa_target: String::new(),
            terminal_policy_json: String::new(),
            process_rules_json: String::new(),
            device_query_json: String::new(),
        }
    }
}

fn app_dir() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default())
        .join(APP_NAME)
}

fn config_path() -> PathBuf {
    app_dir().join("config.json")
}

fn load_config() -> GuiConfig {
    fs::read_to_string(config_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_config_file(cfg: &GuiConfig) -> Result<(), String> {
    fs::create_dir_all(app_dir()).map_err(|e| format!("create config dir: {e}"))?;
    let text = serde_json::to_string_pretty(cfg).map_err(|e| format!("serialize config: {e}"))?;
    fs::write(config_path(), text).map_err(|e| format!("write config: {e}"))
}

fn load_secret(name: &str) -> Option<String> {
    keyring::Entry::new(KEYRING_SERVICE, name)
        .ok()?
        .get_password()
        .ok()
}

fn save_secret(name: &str, value: &str) -> Result<(), String> {
    keyring::Entry::new(KEYRING_SERVICE, name)
        .map_err(|e| format!("open credential: {e}"))?
        .set_password(value)
        .map_err(|e| format!("write credential: {e}"))
}

fn delete_secret(name: &str) {
    if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, name) {
        let _ = entry.delete_credential();
    }
}

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    for path in [
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\msyhbd.ttc",
        "C:\\Windows\\Fonts\\simhei.ttf",
    ] {
        if let Ok(data) = fs::read(path) {
            fonts
                .font_data
                .insert("cjk".to_owned(), egui::FontData::from_owned(data).into());
            for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                if let Some(list) = fonts.families.get_mut(&family) {
                    list.insert(0, "cjk".to_owned());
                }
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
}

#[derive(Clone)]
enum UiError {
    Captcha(String),
    Other(String),
}

#[derive(Clone)]
enum LoginAction {
    Password(Option<String>),
    SmsPrimary(String),
    SubmitPrimarySms(String),
    SubmitSms(String),
    Totp(String),
    Radius { code: String, service: String },
    BindDevice(Vec<String>),
    Certificate,
    ThirdParty { auth_type: String, code: String },
    WebViewSession(WebViewSession),
}

enum UiMsg {
    Login(Result<LoginOutcome, UiError>),
    Captcha(Result<Vec<u8>, String>),
    AuthMethods(Result<Vec<AuthMethod>, String>),
    Resources(Result<ClientResources, String>),
    OnlineInfo(Result<OnlineInfo, String>),
    Restored(Result<OnlineInfo, String>),
    DeviceQuery(Result<QueryDeviceResult, String>),
    TerminalPolicy(Result<(String, String), String>),
    Spa(Result<String, String>),
    SpaKnock(Result<usize, String>),
    WebViewUrl(Result<String, String>),
    WebViewSession(Result<WebViewSession, String>),
    Connect(Result<ActiveConnection, String>),
    Logout(Result<(), String>),
}

struct ActiveConnection {
    mode: Mode,
    socks: Option<Socks5Proxy>,
    http: Option<HttpConnectProxy>,
    proxy_backup: Option<SystemProxyBackup>,
    #[cfg(feature = "tun")]
    tun: Option<crate::tun_mode::TunHandle>,
}

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        #[cfg(feature = "tun")]
        if let Some(tun) = self.tun.take() {
            tun.stop();
        }
        if let Some(backup) = self.proxy_backup.take() {
            let _ = system_proxy::restore(&backup);
        }
        if let Some(http) = self.http.take() {
            http.abort();
        }
        if let Some(socks) = self.socks.take() {
            socks.abort();
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Login,
    Identity,
    Spa,
    Terminal,
    Settings,
    Log,
}

pub struct ATrustMeApp {
    cfg: GuiConfig,
    device_json: String,
    password: String,
    cert_password: String,
    third_party_type: String,
    third_party_code: String,
    sms_phone: String,
    challenge_input: String,
    unbind_input: String,
    captcha_input: String,
    captcha_message: String,
    captcha_texture: Option<egui::TextureHandle>,
    auth_methods: Vec<AuthMethod>,
    resources: Option<ClientResources>,
    pending_challenge: Option<AuthChallenge>,
    client: Option<Arc<AtrustClient>>,
    active: Option<ActiveConnection>,
    online: bool,
    online_username: String,
    busy: bool,
    status: String,
    log: Vec<String>,
    tab: Tab,
    tx: Sender<UiMsg>,
    rx: Receiver<UiMsg>,
    runtime: tokio::runtime::Runtime,
    device_query_text: String,
    spa_text: String,
    webview_waiting: bool,
}

impl ATrustMeApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_fonts(&cc.egui_ctx);
        let cfg = load_config();
        let device_json =
            serde_json::to_string_pretty(&cfg.device_profile).unwrap_or_else(|_| "{}".into());
        let password = if cfg.remember_password {
            load_secret("password").unwrap_or_default()
        } else {
            String::new()
        };
        let cert_password = if cfg.remember_password {
            load_secret("cert_password").unwrap_or_default()
        } else {
            String::new()
        };
        let (tx, rx) = mpsc::channel();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("build tokio runtime");
        let mut app = Self {
            cfg,
            device_json,
            password,
            cert_password,
            third_party_type: "auth/dingtalk".into(),
            third_party_code: String::new(),
            sms_phone: String::new(),
            challenge_input: String::new(),
            unbind_input: String::new(),
            captcha_input: String::new(),
            captcha_message: String::new(),
            captcha_texture: None,
            auth_methods: Vec::new(),
            resources: None,
            pending_challenge: None,
            client: None,
            active: None,
            online: false,
            online_username: String::new(),
            busy: false,
            status: "就绪".into(),
            log: Vec::new(),
            tab: Tab::Login,
            tx,
            rx,
            runtime,
            device_query_text: String::new(),
            spa_text: String::new(),
            webview_waiting: false,
        };
        app.device_query_text = app.cfg.device_query_json.clone();
        app.spa_text = String::new();
        app.log("aTrustMe 启动；配置目录：".to_string() + &app_dir().display().to_string());
        if let Ok(client) = app.build_client() {
            app.client = Some(client.clone());
            app.spawn_auth_config(client.clone());
            if app.cfg.remember_session {
                if let Some(cookies) = load_secret("cookies")
                    .and_then(|s| serde_json::from_str::<Vec<CookieSnapshot>>(&s).ok())
                {
                    app.spawn_restore(client, cookies);
                }
            }
        }
        app
    }

    fn log(&mut self, message: impl Into<String>) {
        let message = message.into();
        let line = format!("{}  {}", chrono_stamp(), message);
        self.log.push(line);
        if self.log.len() > 500 {
            self.log.remove(0);
        }
    }

    fn build_client(&self) -> Result<Arc<AtrustClient>, String> {
        let device: DeviceProfile =
            serde_json::from_str(&self.device_json).map_err(|e| format!("设备 JSON 无效: {e}"))?;
        let server = self.cfg.server.trim();
        if server.is_empty() {
            return Err("服务器地址为空".into());
        }
        let mut cfg = AtrustConfig::new(server, self.cfg.username.trim())
            .device(device)
            .insecure_tls(self.cfg.insecure_tls)
            .lang(self.cfg.lang.clone());
        if !self.password.is_empty() {
            cfg = cfg.password(self.password.clone());
        }
        if !self.cfg.login_domain.trim().is_empty() {
            cfg = cfg.login_domain(self.cfg.login_domain.trim());
        }
        if !self.cfg.cert_path.trim().is_empty() {
            let der = fs::read(self.cfg.cert_path.trim())
                .map_err(|e| format!("读取客户端证书失败: {e}"))?;
            cfg = cfg.client_identity_p12(der, self.cert_password.clone());
        }
        AtrustClient::new(cfg)
            .map(Arc::new)
            .map_err(|e| format!("{e}"))
    }

    fn save_settings(&mut self) {
        if let Ok(device) = serde_json::from_str::<DeviceProfile>(&self.device_json) {
            self.cfg.device_profile = device;
        }
        match save_config_file(&self.cfg) {
            Ok(()) => self.log(format!("配置已保存到 {}", config_path().display())),
            Err(e) => self.log(format!("保存配置失败: {e}")),
        }
        if self.cfg.remember_password {
            if !self.password.is_empty() {
                if let Err(e) = save_secret("password", &self.password) {
                    self.log(format!("保存密码失败: {e}"));
                }
            }
            if !self.cert_password.is_empty() {
                if let Err(e) = save_secret("cert_password", &self.cert_password) {
                    self.log(format!("保存证书密码失败: {e}"));
                }
            }
        } else {
            delete_secret("password");
            delete_secret("cert_password");
        }
        if !self.cfg.remember_session {
            delete_secret("cookies");
        }
    }

    fn spawn_auth_config(&mut self, client: Arc<AtrustClient>) {
        let tx = self.tx.clone();
        self.runtime.spawn(async move {
            let res = client
                .auth_config(false)
                .await
                .map(|c| c.methods)
                .map_err(|e| format!("{e}"));
            let _ = tx.send(UiMsg::AuthMethods(res));
        });
    }

    fn spawn_restore(&mut self, client: Arc<AtrustClient>, cookies: Vec<CookieSnapshot>) {
        let tx = self.tx.clone();
        self.runtime.spawn(async move {
            let res = async {
                client
                    .restore_cookies(&cookies)
                    .await
                    .map_err(|e| format!("{e}"))?;
                client.online_info().await.map_err(|e| format!("{e}"))
            }
            .await;
            let _ = tx.send(UiMsg::Restored(res));
        });
    }

    fn spawn_resources_and_info(&mut self, client: Arc<AtrustClient>) {
        let tx = self.tx.clone();
        let tx2 = self.tx.clone();
        let c1 = client.clone();
        self.runtime.spawn(async move {
            let res = c1.fetch_client_resource().await.map_err(|e| format!("{e}"));
            let _ = tx.send(UiMsg::Resources(res));
        });
        self.runtime.spawn(async move {
            let res = client.online_info().await.map_err(|e| format!("{e}"));
            let _ = tx2.send(UiMsg::OnlineInfo(res));
        });
    }

    fn spawn_captcha(&mut self, client: Arc<AtrustClient>) {
        let tx = self.tx.clone();
        self.runtime.spawn(async move {
            let res = client.captcha_image().await.map_err(|e| format!("{e}"));
            let _ = tx.send(UiMsg::Captcha(res));
        });
    }

    fn start_login_task(&mut self, action: LoginAction) {
        let reuse_existing = matches!(
            action,
            LoginAction::Password(Some(_))
                | LoginAction::SubmitPrimarySms(_)
                | LoginAction::SubmitSms(_)
                | LoginAction::Totp(_)
                | LoginAction::Radius { .. }
                | LoginAction::BindDevice(_)
                | LoginAction::WebViewSession(_)
        );
        let client = if reuse_existing {
            match self.client.clone() {
                Some(client) => client,
                None => match self.build_client() {
                    Ok(client) => client,
                    Err(e) => {
                        self.status = format!("无法创建客户端: {e}");
                        self.log(self.status.clone());
                        return;
                    }
                },
            }
        } else {
            match self.build_client() {
                Ok(client) => client,
                Err(e) => {
                    self.status = format!("无法创建客户端: {e}");
                    self.log(self.status.clone());
                    return;
                }
            }
        };
        self.client = Some(client.clone());
        self.busy = true;
        self.pending_challenge = None;
        self.captcha_message.clear();
        self.captcha_texture = None;
        self.status = "认证中…".into();
        let tx = self.tx.clone();
        self.runtime.spawn(async move {
            let res = match action {
                LoginAction::Password(captcha) => {
                    client.login_password_with_captcha(captcha.as_deref()).await
                }
                LoginAction::SmsPrimary(phone) => client.login_sms(&phone).await,
                LoginAction::SubmitPrimarySms(code) => client.submit_primary_sms(&code).await,
                LoginAction::SubmitSms(code) => client.submit_sms(&code, false).await,
                LoginAction::Totp(code) => client.submit_totp(&code, false).await,
                LoginAction::Radius { code, service } => {
                    client.submit_radius(&code, &service, false).await
                }
                LoginAction::BindDevice(unbind) => client.submit_bind_device(&unbind).await,
                LoginAction::Certificate => client.login_certificate().await,
                LoginAction::ThirdParty { auth_type, code } => {
                    client.login_third_party_code(&auth_type, &code).await
                }
                LoginAction::WebViewSession(session) => {
                    client.login_with_webview_session(&session).await
                }
            };
            let res = match res {
                Ok(outcome) => Ok(outcome),
                Err(Error::CaptchaRequired(message)) => Err(UiError::Captcha(message)),
                Err(err) => Err(UiError::Other(format!("{err}"))),
            };
            let _ = tx.send(UiMsg::Login(res));
        });
    }

    fn start_webview_url(&mut self, auth_type: String) {
        let client = match self.build_client() {
            Ok(c) => c,
            Err(e) => {
                self.log(format!("无法创建客户端: {e}"));
                return;
            }
        };
        self.client = Some(client.clone());
        self.busy = true;
        self.status = "获取登录 URL…".into();
        let tx = self.tx.clone();
        self.runtime.spawn(async move {
            let res = client
                .auth_login_url_for_type(&auth_type)
                .await
                .map_err(|e| format!("{e}"));
            let _ = tx.send(UiMsg::WebViewUrl(res));
        });
    }

    fn start_webview_process(&mut self, url: String) {
        let Some(helper) = find_webview_helper() else {
            self.busy = false;
            self.status =
                "找不到 sdu-connect-webview.exe；请使用 --features gui,webview 构建".into();
            self.log(self.status.clone());
            return;
        };
        let session_path = app_dir().join("webview-session.json");
        let _ = fs::remove_file(&session_path);
        let insecure = self.cfg.insecure_tls;
        let tx = self.tx.clone();
        self.webview_waiting = true;
        self.busy = true;
        self.status = "等待 WebView 登录完成…".into();
        self.log("打开 WebView；完成登录后窗口会自动关闭".to_string());
        std::thread::spawn(move || {
            let mut cmd = std::process::Command::new(&helper);
            cmd.arg("--url")
                .arg(&url)
                .arg("--output")
                .arg(&session_path)
                .arg("--title")
                .arg("aTrustMe login");
            if insecure {
                cmd.arg("--insecure");
            }
            let res = match cmd.output() {
                Ok(output) if output.status.success() => {
                    let parsed = fs::read_to_string(&session_path)
                        .ok()
                        .and_then(|s| serde_json::from_str::<WebViewSession>(&s).ok());
                    match parsed {
                        Some(session) => Ok(session),
                        None => Err("WebView 没有输出会话（登录未完成或被取消）".to_string()),
                    }
                }
                Ok(output) => Err(format!(
                    "WebView 失败: {}",
                    String::from_utf8_lossy(&output.stderr)
                )),
                Err(e) => Err(format!("无法启动 WebView helper: {e}")),
            };
            let _ = fs::remove_file(&session_path);
            let _ = tx.send(UiMsg::WebViewSession(res));
        });
    }

    fn connect(&mut self) {
        if self.active.is_some() {
            return;
        }
        if !self.online {
            self.status = "请先登录".into();
            self.log(self.status.clone());
            return;
        }
        let Some(client) = self.client.clone() else {
            self.status = "没有活动客户端".into();
            return;
        };
        let mode = self.cfg.mode;
        let socks_port = self.cfg.socks_port;
        let http_port = self.cfg.http_port;
        let bypass = self.cfg.proxy_bypass.clone();
        let tx = self.tx.clone();
        self.busy = true;
        self.status = format!("启动{}…", mode.label());
        self.runtime.spawn(async move {
            let result = connect_mode(client, mode, socks_port, http_port, &bypass).await;
            let _ = tx.send(UiMsg::Connect(result));
        });
    }

    fn disconnect(&mut self) {
        if let Some(active) = self.active.take() {
            self.log(format!("已断开 {} 模式", active.mode.label()));
        }
        self.status = "已断开".into();
    }

    fn handle_messages(&mut self, ctx: &egui::Context) {
        let messages: Vec<UiMsg> = self.rx.try_iter().collect();
        for msg in messages {
            match msg {
                UiMsg::Login(result) => {
                    self.busy = false;
                    match result {
                        Ok(LoginOutcome::Online(session)) => {
                            self.online = true;
                            self.online_username = session.username.clone();
                            self.pending_challenge = None;
                            self.status = format!("已登录：{}", session.username);
                            self.log(self.status.clone());
                            if self.cfg.remember_session {
                                if let Ok(json) = serde_json::to_string(&session.cookies) {
                                    if let Err(e) = save_secret("cookies", &json) {
                                        self.log(format!("保存会话失败: {e}"));
                                    }
                                }
                            }
                            if let Some(client) = self.client.clone() {
                                self.spawn_resources_and_info(client);
                            }
                            self.save_settings();
                        }
                        Ok(LoginOutcome::Challenge(challenge)) => {
                            self.status = "需要继续认证".into();
                            self.log(describe_challenge(&challenge));
                            self.pending_challenge = Some(challenge);
                        }
                        Err(UiError::Captcha(message)) => {
                            self.captcha_message = message;
                            self.status = "需要图形验证码".into();
                            self.log("服务端要求图形验证码".to_string());
                            if let Some(client) = self.client.clone() {
                                self.spawn_captcha(client);
                            }
                        }
                        Err(UiError::Other(message)) => {
                            self.status = format!("登录失败: {message}");
                            self.log(self.status.clone());
                        }
                    }
                }
                UiMsg::Captcha(result) => match result {
                    Ok(bytes) => match image::load_from_memory(&bytes) {
                        Ok(img) => {
                            let rgba = img.to_rgba8();
                            let size = [rgba.width() as usize, rgba.height() as usize];
                            let color =
                                egui::ColorImage::from_rgba_unmultiplied(size, rgba.as_raw());
                            self.captcha_texture = Some(ctx.load_texture(
                                "captcha",
                                color,
                                egui::TextureOptions::LINEAR,
                            ));
                        }
                        Err(e) => self.log(format!("验证码图片解码失败: {e}")),
                    },
                    Err(e) => self.log(format!("获取验证码失败: {e}")),
                },
                UiMsg::AuthMethods(result) => match result {
                    Ok(methods) => {
                        let text = methods
                            .iter()
                            .map(|m| {
                                format!(
                                    "{} {} {}",
                                    m.auth_type,
                                    m.auth_name,
                                    if m.login_url.is_empty() {
                                        String::new()
                                    } else {
                                        "[loginUrl]".to_string()
                                    }
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(" | ");
                        self.log(format!("登录方式: {text}"));
                        if !methods.is_empty()
                            && !methods.iter().any(|m| m.auth_type == self.cfg.auth_type)
                        {
                            self.cfg.auth_type = methods[0].auth_type.clone();
                        }
                        self.auth_methods = methods;
                    }
                    Err(e) => self.log(format!("获取登录方式失败: {e}")),
                },
                UiMsg::Resources(result) => match result {
                    Ok(resources) => {
                        let text = format!(
                            "资源: {} 个应用，{} 个节点组",
                            resources.apps.len(),
                            resources.node_groups.len()
                        );
                        self.log(text);
                        self.resources = Some(resources);
                    }
                    Err(e) => self.log(format!("拉取资源失败: {e}")),
                },
                UiMsg::OnlineInfo(result) | UiMsg::Restored(result) => match result {
                    Ok(info) => {
                        if info.is_online {
                            self.online = true;
                            self.online_username = info.username.clone();
                            self.status = format!("在线：{}", info.username);
                            self.log(self.status.clone());
                            if let Some(client) = self.client.clone() {
                                self.spawn_resources_and_info(client);
                            }
                        } else {
                            self.log("门户报告当前不在线");
                        }
                    }
                    Err(e) => self.log(format!("在线状态检查失败: {e}")),
                },
                UiMsg::DeviceQuery(result) => match result {
                    Ok(result) => {
                        self.device_query_text =
                            serde_json::to_string_pretty(&result.raw).unwrap_or_default();
                        self.cfg.device_query_json = self.device_query_text.clone();
                        self.log(format!(
                            "设备查询：self_id={} trusted={}",
                            result.self_id, result.device_trusted
                        ));
                        let _ = save_config_file(&self.cfg);
                    }
                    Err(e) => self.log(format!("查询设备失败: {e}")),
                },
                UiMsg::TerminalPolicy(result) => match result {
                    Ok((policy, rules)) => {
                        self.cfg.terminal_policy_json = policy;
                        self.cfg.process_rules_json = rules;
                        self.log("终端策略/进程规则已更新并写入配置".to_string());
                        let _ = save_config_file(&self.cfg);
                    }
                    Err(e) => self.log(format!("获取终端策略失败: {e}")),
                },
                UiMsg::Spa(result) => match result {
                    Ok(text) => {
                        self.spa_text = text;
                        self.log("已获取 SPA 配置".to_string());
                    }
                    Err(e) => self.log(format!("获取 SPA 配置失败: {e}")),
                },
                UiMsg::SpaKnock(result) => match result {
                    Ok(n) => self.log(format!("SPA UDP 数据包已发送：{n} 字节")),
                    Err(e) => self.log(format!("SPA Knock 失败: {e}")),
                },
                UiMsg::WebViewUrl(result) => match result {
                    Ok(url) => self.start_webview_process(url),
                    Err(e) => {
                        self.busy = false;
                        self.status = format!("获取登录 URL 失败: {e}");
                        self.log(self.status.clone());
                    }
                },
                UiMsg::WebViewSession(result) => {
                    self.webview_waiting = false;
                    match result {
                        Ok(session) => self.start_login_task(LoginAction::WebViewSession(session)),
                        Err(e) => {
                            self.busy = false;
                            self.status = "WebView 登录未完成".into();
                            self.log(e);
                        }
                    }
                }
                UiMsg::Connect(result) => {
                    self.busy = false;
                    match result {
                        Ok(active) => {
                            self.status = format!("已连接：{}", active.mode.label());
                            self.log(self.status.clone());
                            self.active = Some(active);
                        }
                        Err(e) => {
                            self.status = format!("连接失败: {e}");
                            self.log(self.status.clone());
                        }
                    }
                }
                UiMsg::Logout(result) => match result {
                    Ok(()) => {
                        self.online = false;
                        self.online_username.clear();
                        delete_secret("cookies");
                        self.log("已登出".to_string());
                    }
                    Err(e) => self.log(format!("登出失败: {e}")),
                },
            }
        }
    }

    fn login_ui(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("登录配置");
            egui::Grid::new("login_grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("服务器");
                    ui.text_edit_singleline(&mut self.cfg.server);
                    ui.end_row();
                    ui.label("用户名");
                    ui.text_edit_singleline(&mut self.cfg.username);
                    ui.end_row();
                    ui.label("密码");
                    ui.add(egui::TextEdit::singleline(&mut self.password).password(true));
                    ui.end_row();
                    ui.label("登录域");
                    ui.text_edit_singleline(&mut self.cfg.login_domain);
                    ui.end_row();
                    ui.label("语言");
                    ui.text_edit_singleline(&mut self.cfg.lang);
                    ui.end_row();
                });
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.cfg.insecure_tls, "允许无效 TLS 证书（不安全）");
                ui.checkbox(&mut self.cfg.remember_password, "保存密码/证书密码");
                ui.checkbox(&mut self.cfg.remember_session, "保存会话 Cookie");
            });
            ui.separator();
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!self.busy, egui::Button::new("刷新登录方式"))
                    .clicked()
                {
                    if let Ok(client) = self.build_client() {
                        self.client = Some(client.clone());
                        self.spawn_auth_config(client);
                    } else if let Err(e) = self.build_client() {
                        self.log(e);
                    }
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new("保存配置"))
                    .clicked()
                {
                    self.save_settings();
                }
            });
            if !self.auth_methods.is_empty() {
                ui.label("门户提供：");
                for m in self.auth_methods.clone() {
                    let label = format!(
                        "{}  {}  {}",
                        m.auth_type, m.auth_name, m.login_domain
                    );
                    if ui.selectable_label(self.cfg.auth_type == m.auth_type, label).clicked() {
                        self.cfg.auth_type = m.auth_type.clone();
                    }
                }
            }
            ui.horizontal(|ui| {
                ui.label("浏览器/SSO 方式");
                egui::ComboBox::from_id_salt("auth_type_combo")
                    .selected_text(self.cfg.auth_type.clone())
                    .show_ui(ui, |ui| {
                        for t in [
                            "auth/cas",
                            "auth/oauth2",
                            "auth/httpsOauth2",
                            "auth/saml",
                            "auth/dingtalk",
                            "auth/qywechat",
                            "auth/feishu",
                            "auth/govDingtalk",
                            "auth/sangforId",
                            "auth/qrcode",
                        ] {
                            ui.selectable_value(&mut self.cfg.auth_type, t.to_string(), t);
                        }
                    });
            });
            ui.separator();
            ui.heading("快速登录");
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!self.busy, egui::Button::new("密码登录"))
                    .clicked()
                {
                    self.start_login_task(LoginAction::Password(None));
                }
                if ui
                    .add_enabled(!self.busy, egui::Button::new("证书登录 / 检查证书"))
                    .clicked()
                {
                    self.start_login_task(LoginAction::Certificate);
                }
            });
            ui.horizontal(|ui| {
                ui.label("短信手机号");
                ui.text_edit_singleline(&mut self.sms_phone);
                if ui
                    .add_enabled(!self.busy, egui::Button::new("发送短信并登录"))
                    .clicked()
                {
                    self.start_login_task(LoginAction::SmsPrimary(self.sms_phone.clone()));
                }
            });
            if !self.captcha_message.is_empty() {
                ui.group(|ui| {
                    ui.label(format!("图形验证码：{}", self.captcha_message));
                    if let Some(texture) = &self.captcha_texture {
                        let size = texture.resolution_vec2();
                        ui.add(egui::Image::new((texture.id(), size)));
                    }
                    ui.horizontal(|ui| {
                        ui.label("验证码");
                        ui.text_edit_singleline(&mut self.captcha_input);
                        if ui
                            .add_enabled(!self.busy, egui::Button::new("提交验证码并登录"))
                            .clicked()
                        {
                            self.start_login_task(LoginAction::Password(Some(
                                self.captcha_input.clone(),
                            )));
                        }
                    });
                });
            }
            ui.separator();
            ui.heading("浏览器 / CAS / 非 CAS SSO / 扫码");
            ui.label(
                "CAS、OAuth2、HTTPS OAuth2、SAML 等带 loginUrl 的方式会打开 WebView；\
                 auth/qrcode 会打开门户网页（二维码扫码后由 WebView 捕获会话）。",
            );
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!self.busy, egui::Button::new("用 WebView 登录"))
                    .clicked()
                {
                    if self.cfg.auth_type == "auth/qrcode" {
                        let url = if self.cfg.qr_url.trim().is_empty() {
                            format!("{}/portal/", self.cfg.server.trim_end_matches('/'))
                        } else {
                            self.cfg.qr_url.clone()
                        };
                        self.start_webview_process(url);
                    } else {
                        let auth_type = self.cfg.auth_type.clone();
                        self.start_webview_url(auth_type);
                    }
                }
                ui.label("扫码页面 URL");
                ui.text_edit_singleline(&mut self.cfg.qr_url);
            });
            ui.separator();
            ui.heading("第三方授权码（DingTalk / 企业微信 / 飞书 / OAuth）");
            ui.horizontal(|ui| {
                ui.label("方式");
                egui::ComboBox::from_id_salt("third_party_type")
                    .selected_text(self.third_party_type.clone())
                    .show_ui(ui, |ui| {
                        for t in [
                            "auth/dingtalk",
                            "auth/qywechat",
                            "auth/feishu",
                            "auth/govDingtalk",
                            "auth/sangforId",
                            "auth/oauth2",
                            "auth/httpsOauth2",
                            "auth/saml",
                        ] {
                            ui.selectable_value(&mut self.third_party_type, t.to_string(), t);
                        }
                    });
                ui.label("授权码");
                ui.text_edit_singleline(&mut self.third_party_code);
                if ui
                    .add_enabled(!self.busy, egui::Button::new("提交授权码"))
                    .clicked()
                {
                    self.start_login_task(LoginAction::ThirdParty {
                        auth_type: self.third_party_type.clone(),
                        code: self.third_party_code.clone(),
                    });
                }
            });
            ui.separator();
            ui.heading("客户端证书（mTLS）");
            ui.horizontal(|ui| {
                ui.label("PKCS#12 文件");
                ui.text_edit_singleline(&mut self.cfg.cert_path);
                if ui.button("选择…").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("PKCS#12", &["p12", "pfx"])
                        .pick_file()
                    {
                        self.cfg.cert_path = path.display().to_string();
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label("证书密码");
                ui.add(egui::TextEdit::singleline(&mut self.cert_password).password(true));
                ui.label("证书会作为 TLS 客户端身份发送；若门户未自动接受，请继续使用门户提供的浏览器/授权方式。");
            });
            ui.separator();
            if let Some(challenge) = self.pending_challenge.clone() {
                self.challenge_ui(ui, challenge);
            }
        });
    }

    fn challenge_ui(&mut self, ui: &mut egui::Ui, challenge: AuthChallenge) {
        ui.heading("继续认证");
        ui.group(|ui| match challenge {
            AuthChallenge::PrimarySms { phone, tips, raw } => {
                ui.label(format!("短信已发送到 {}：{}", phone, tips));
                ui.horizontal(|ui| {
                    ui.label("验证码");
                    ui.text_edit_singleline(&mut self.challenge_input);
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("提交短信验证码"))
                        .clicked()
                    {
                        self.start_login_task(LoginAction::SubmitPrimarySms(
                            self.challenge_input.clone(),
                        ));
                    }
                });
                ui.collapsing("原始响应", |ui| {
                    ui.monospace(serde_json::to_string_pretty(&raw).unwrap_or_default());
                });
            }
            AuthChallenge::Sms {
                auth_id,
                tips,
                phone_numbers,
                raw,
            } => {
                ui.label(format!("{} {}", tips, phone_numbers.join(", ")));
                ui.label(format!("authId: {}", auth_id));
                ui.horizontal(|ui| {
                    ui.label("验证码");
                    ui.text_edit_singleline(&mut self.challenge_input);
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("提交二次短信验证码"))
                        .clicked()
                    {
                        self.start_login_task(LoginAction::SubmitSms(self.challenge_input.clone()));
                    }
                });
                ui.collapsing("原始响应", |ui| {
                    ui.monospace(serde_json::to_string_pretty(&raw).unwrap_or_default());
                });
            }
            AuthChallenge::Totp { raw } => {
                ui.label("TOTP 动态码");
                ui.horizontal(|ui| {
                    ui.label("动态码");
                    ui.text_edit_singleline(&mut self.challenge_input);
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("提交 TOTP"))
                        .clicked()
                    {
                        self.start_login_task(LoginAction::Totp(self.challenge_input.clone()));
                    }
                });
                ui.collapsing("原始响应", |ui| {
                    ui.monospace(serde_json::to_string_pretty(&raw).unwrap_or_default());
                });
            }
            AuthChallenge::Radius {
                auth_id,
                service,
                raw,
            } => {
                ui.label(format!("RADIUS 认证（authId {}）", auth_id));
                ui.horizontal(|ui| {
                    ui.label("RADIUS 验证码");
                    ui.text_edit_singleline(&mut self.challenge_input);
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("提交 RADIUS"))
                        .clicked()
                    {
                        self.start_login_task(LoginAction::Radius {
                            code: self.challenge_input.clone(),
                            service: service.clone(),
                        });
                    }
                });
                ui.collapsing("原始响应", |ui| {
                    ui.monospace(serde_json::to_string_pretty(&raw).unwrap_or_default());
                });
            }
            AuthChallenge::BindDevice { raw } => {
                ui.label("门户要求绑定/选择设备。可填写要解绑的设备 ID（逗号分隔，可留空）。");
                ui.horizontal(|ui| {
                    ui.label("解绑 ID");
                    ui.text_edit_singleline(&mut self.unbind_input);
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("绑定并继续"))
                        .clicked()
                    {
                        let list = self
                            .unbind_input
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>();
                        self.start_login_task(LoginAction::BindDevice(list));
                    }
                });
                ui.collapsing("原始响应", |ui| {
                    ui.monospace(serde_json::to_string_pretty(&raw).unwrap_or_default());
                });
            }
            AuthChallenge::Enhanced { service, raw } => {
                ui.label(format!(
                    "增强认证 {} 需要门户特定的交互；请尝试浏览器登录或第三方授权。",
                    service
                ));
                ui.collapsing("原始响应", |ui| {
                    ui.monospace(serde_json::to_string_pretty(&raw).unwrap_or_default());
                });
            }
        });
    }

    fn identity_ui(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("Android 身份 / 设备配置");
            ui.label(
                "这些字段会持久化并用于 x-sdp-env、reportEnv 和 TCP 隧道认证。\
                 不要随意更换 device_id，否则门户可能要求重新绑定设备。",
            );
            ui.add(
                egui::TextEdit::multiline(&mut self.device_json)
                    .code_editor()
                    .desired_rows(18)
                    .desired_width(f32::INFINITY),
            );
            ui.horizontal(|ui| {
                if ui.button("保存设备配置").clicked() {
                    match serde_json::from_str::<DeviceProfile>(&self.device_json) {
                        Ok(device) => {
                            self.cfg.device_profile = device;
                            if let Err(e) = save_config_file(&self.cfg) {
                                self.log(format!("保存设备配置失败: {e}"));
                            } else {
                                self.log("设备配置已保存".to_string());
                            }
                        }
                        Err(e) => self.log(format!("设备 JSON 无效: {e}")),
                    }
                }
                if ui.button("重置为新的 Android 默认身份").clicked() {
                    let device = DeviceProfile::android_default();
                    self.device_json =
                        serde_json::to_string_pretty(&device).unwrap_or_else(|_| "{}".into());
                    self.cfg.device_profile = device;
                    self.log("已生成新的随机 Android 身份（可能触发重新绑定设备）".to_string());
                }
                if ui
                    .add_enabled(self.online && !self.busy, egui::Button::new("查询设备"))
                    .clicked()
                {
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.runtime.spawn(async move {
                            let res = client.query_device().await.map_err(|e| format!("{e}"));
                            let _ = tx.send(UiMsg::DeviceQuery(res));
                        });
                    }
                }
                if ui.button("刷新在线信息").clicked() {
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.runtime.spawn(async move {
                            let res = client.online_info().await.map_err(|e| format!("{e}"));
                            let _ = tx.send(UiMsg::OnlineInfo(res));
                        });
                    }
                }
                if ui
                    .add_enabled(self.online, egui::Button::new("登出"))
                    .clicked()
                {
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.runtime.spawn(async move {
                            let res = client.logout().await.map_err(|e| format!("{e}"));
                            let _ = tx.send(UiMsg::Logout(res));
                        });
                    }
                }
            });
            ui.separator();
            ui.heading("设备查询结果");
            ui.add(
                egui::TextEdit::multiline(&mut self.device_query_text)
                    .code_editor()
                    .desired_rows(12)
                    .desired_width(f32::INFINITY),
            );
        });
    }

    fn spa_ui(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("SPA（单包授权）");
            ui.label(
                "手动填写 seed 和目标 UDP 地址（例如 1.2.3.4:441）。\
                 SPA 是可选功能；没有 seed 时不要发送。",
            );
            ui.horizontal(|ui| {
                ui.label("SPA seed");
                ui.add(
                    egui::TextEdit::singleline(&mut self.cfg.manual_spa_seed).desired_width(520.0),
                );
            });
            ui.horizontal(|ui| {
                ui.label("目标 ip:port");
                ui.text_edit_singleline(&mut self.cfg.manual_spa_target);
            });
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        self.online && !self.busy,
                        egui::Button::new("获取门户 SPA 配置"),
                    )
                    .clicked()
                {
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.runtime.spawn(async move {
                            let res = match fetch_spa_config(&client).await {
                                Ok(cfg) => {
                                    let text = serde_json::to_string_pretty(&cfg.raw)
                                        .unwrap_or_else(|_| "{}".into());
                                    Ok(text)
                                }
                                Err(e) => Err(format!("{e}")),
                            };
                            let _ = tx.send(UiMsg::Spa(res));
                        });
                    }
                }
                if ui
                    .add_enabled(
                        !self.busy && !self.cfg.manual_spa_seed.is_empty(),
                        egui::Button::new("发送 SPA Knock"),
                    )
                    .clicked()
                {
                    let seed = SpaSeed {
                        login_address: self.cfg.manual_spa_target.clone(),
                        spa_secret: self.cfg.manual_spa_seed.clone(),
                        seed_type: String::new(),
                        expire_at: None,
                        raw: serde_json::Value::Null,
                    };
                    let target = self.cfg.manual_spa_target.clone();
                    let device_id = serde_json::from_str::<DeviceProfile>(&self.device_json)
                        .map(|d| d.device_id)
                        .unwrap_or_default();
                    let tx = self.tx.clone();
                    self.runtime.spawn(async move {
                        let res = SpaKnocker::default()
                            .knock_standard(&seed, &target, &device_id)
                            .await
                            .map_err(|e| format!("{e}"));
                        let _ = tx.send(UiMsg::SpaKnock(res));
                    });
                }
                if ui.button("保存 SPA 配置").clicked() {
                    self.save_settings();
                }
            });
            ui.separator();
            ui.heading("门户 SPA 配置原文");
            ui.add(
                egui::TextEdit::multiline(&mut self.spa_text)
                    .code_editor()
                    .desired_rows(18)
                    .desired_width(f32::INFINITY),
            );
        });
    }

    fn terminal_ui(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("终端管控策略 / 进程规则");
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        self.online && !self.busy,
                        egui::Button::new("刷新终端策略与进程规则"),
                    )
                    .clicked()
                {
                    if let Some(client) = self.client.clone() {
                        let tx = self.tx.clone();
                        self.runtime.spawn(async move {
                            let policy = fetch_terminal_policy(&client).await;
                            let rules = fetch_process_rules(&client).await;
                            let res = match (policy, rules) {
                                (Ok(policy), Ok(rules)) => Ok((
                                    serde_json::to_string_pretty(&policy.raw)
                                        .unwrap_or_else(|_| "{}".into()),
                                    serde_json::to_string_pretty(&rules.raw)
                                        .unwrap_or_else(|_| "{}".into()),
                                )),
                                (Err(e), _) | (_, Err(e)) => Err(format!("{e}")),
                            };
                            let _ = tx.send(UiMsg::TerminalPolicy(res));
                        });
                    }
                }
                if ui.button("保存当前策略文本").clicked() {
                    let _ = save_config_file(&self.cfg);
                    self.log("终端策略文本已写入配置".to_string());
                }
            });
            ui.separator();
            ui.heading("终端策略");
            ui.add(
                egui::TextEdit::multiline(&mut self.cfg.terminal_policy_json)
                    .code_editor()
                    .desired_rows(16)
                    .desired_width(f32::INFINITY),
            );
            ui.heading("进程规则");
            ui.add(
                egui::TextEdit::multiline(&mut self.cfg.process_rules_json)
                    .code_editor()
                    .desired_rows(16)
                    .desired_width(f32::INFINITY),
            );
        });
    }

    fn settings_ui(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.heading("连接设置");
            egui::Grid::new("settings_grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("SOCKS5 端口");
                    ui.add(egui::DragValue::new(&mut self.cfg.socks_port).range(1..=65535));
                    ui.end_row();
                    ui.label("系统代理 HTTP 端口");
                    ui.add(egui::DragValue::new(&mut self.cfg.http_port).range(1..=65535));
                    ui.end_row();
                    ui.label("系统代理绕过列表");
                    ui.text_edit_singleline(&mut self.cfg.proxy_bypass);
                    ui.end_row();
                    ui.label("TUN SOCKS5 端口");
                    ui.label(format!(
                        "使用上面的 SOCKS5 端口 {}（TUN 内部也连接它）",
                        self.cfg.socks_port
                    ));
                    ui.end_row();
                });
            ui.label(
                "系统代理会修改当前用户的 WinINET 设置，断开或退出时恢复原值。\
                 TUN 需要管理员权限，并会添加/删除默认路由。",
            );
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("保存配置").clicked() {
                    self.save_settings();
                }
                if ui.button("清除保存的密码与 Cookie").clicked() {
                    delete_secret("password");
                    delete_secret("cookies");
                    delete_secret("cert_password");
                    self.password.clear();
                    self.cert_password.clear();
                    self.log("已清除 Credential Manager 中保存的密码和 Cookie".to_string());
                }
                if ui.button("恢复上次会话").clicked() {
                    if let Some(cookies) = load_secret("cookies")
                        .and_then(|s| serde_json::from_str::<Vec<CookieSnapshot>>(&s).ok())
                    {
                        if let Ok(client) = self.build_client() {
                            self.client = Some(client.clone());
                            self.spawn_restore(client, cookies);
                        }
                    } else {
                        self.log("没有保存的会话".to_string());
                    }
                }
            });
            ui.separator();
            ui.label(format!("配置目录：{}", app_dir().display()));
            ui.label(format!("配置文件：{}", config_path().display()));
            ui.label("Cookie/密码保存在 Windows Credential Manager（服务名 aTrustMe）。");
        });
    }

    fn connection_ui(&mut self, ui: &mut egui::Ui) {
        ui.heading("aTrustMe");
        ui.label(if self.online {
            format!("● 在线  {}", self.online_username)
        } else {
            "○ 未登录".to_string()
        });
        ui.separator();
        ui.heading("连接模式");
        for mode in [Mode::SystemProxy, Mode::Tun, Mode::Socks5Only] {
            ui.radio_value(&mut self.cfg.mode, mode, mode.label());
        }
        ui.label(self.cfg.mode.detail());
        ui.add_space(4.0);
        match self.cfg.mode {
            Mode::SystemProxy => {
                ui.horizontal(|ui| {
                    ui.label("HTTP 端口");
                    ui.add(egui::DragValue::new(&mut self.cfg.http_port).range(1..=65535));
                });
                ui.label(format!("系统代理 → 127.0.0.1:{}", self.cfg.http_port));
            }
            Mode::Tun => {
                ui.label(format!(
                    "Wintun 适配器 aTrustMe → 127.0.0.1:{}",
                    self.cfg.socks_port
                ));
                ui.label("需要管理员权限；IPv4 TCP + DNS 映射；UDP 数据不保证。");
            }
            Mode::Socks5Only => {
                ui.horizontal(|ui| {
                    ui.label("SOCKS5 端口");
                    ui.add(egui::DragValue::new(&mut self.cfg.socks_port).range(1..=65535));
                });
                ui.label(format!("SOCKS5 → 127.0.0.1:{}", self.cfg.socks_port));
            }
        }
        ui.add_space(8.0);
        if self.active.is_some() {
            if ui.button("断开连接").clicked() {
                self.disconnect();
            }
        } else if ui
            .add_enabled(self.online && !self.busy, egui::Button::new("一键连接"))
            .clicked()
        {
            self.connect();
        }
        if !self.online {
            ui.label("请先在“登录”页登录。");
        }
        ui.separator();
        ui.label("状态");
        ui.label(if self.busy {
            "处理中…".to_string()
        } else {
            self.status.clone()
        });
        if let Some(active) = &self.active {
            ui.label(format!("当前：{}", active.mode.label()));
        }
        ui.separator();
        ui.label("最近日志");
        egui::ScrollArea::vertical()
            .max_height(240.0)
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for line in self.log.iter().rev().take(30) {
                    ui.monospace(line);
                }
            });
    }
}

impl eframe::App for ATrustMeApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.handle_messages(&ctx);
        if self.busy || self.webview_waiting {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        egui::Panel::top("top").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("aTrustMe");
                ui.separator();
                ui.label(if self.online {
                    "● 已登录"
                } else {
                    "○ 未登录"
                });
                ui.label(self.cfg.server.clone());
                ui.separator();
                ui.label(if self.busy {
                    "处理中…".to_string()
                } else {
                    self.status.clone()
                });
            });
        });
        egui::Panel::left("side")
            .resizable(true)
            .default_size(330.0)
            .show(ui, |ui| self.connection_ui(ui));
        egui::CentralPanel::default().show(ui, |ui| {
            ui.horizontal(|ui| {
                for (tab, label) in [
                    (Tab::Login, "登录"),
                    (Tab::Identity, "身份/设备"),
                    (Tab::Spa, "SPA"),
                    (Tab::Terminal, "终端策略"),
                    (Tab::Settings, "设置"),
                    (Tab::Log, "日志"),
                ] {
                    if ui.selectable_label(self.tab == tab, label).clicked() {
                        self.tab = tab;
                    }
                }
            });
            ui.separator();
            match self.tab {
                Tab::Login => self.login_ui(ui),
                Tab::Identity => self.identity_ui(ui),
                Tab::Spa => self.spa_ui(ui),
                Tab::Terminal => self.terminal_ui(ui),
                Tab::Settings => self.settings_ui(ui),
                Tab::Log => {
                    egui::ScrollArea::vertical()
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for line in &self.log {
                                ui.monospace(line);
                            }
                        });
                }
            }
        });
    }
}

impl Drop for ATrustMeApp {
    fn drop(&mut self) {
        self.active.take();
    }
}

async fn connect_mode(
    client: Arc<AtrustClient>,
    mode: Mode,
    socks_port: u16,
    http_port: u16,
    bypass: &str,
) -> Result<ActiveConnection, String> {
    match mode {
        Mode::Socks5Only => {
            let addr = format!("127.0.0.1:{socks_port}");
            let proxy = client
                .start_socks5_proxy(&addr)
                .await
                .map_err(|e| format!("{e}"))?;
            Ok(ActiveConnection {
                mode,
                socks: Some(proxy),
                http: None,
                proxy_backup: None,
                #[cfg(feature = "tun")]
                tun: None,
            })
        }
        Mode::SystemProxy => {
            let addr = format!("127.0.0.1:{http_port}");
            let proxy = client
                .start_http_proxy(&addr)
                .await
                .map_err(|e| format!("{e}"))?;
            let backup = match system_proxy::enable(&addr, bypass) {
                Ok(backup) => backup,
                Err(e) => {
                    proxy.abort();
                    return Err(format!("{e}"));
                }
            };
            Ok(ActiveConnection {
                mode,
                socks: None,
                http: Some(proxy),
                proxy_backup: Some(backup),
                #[cfg(feature = "tun")]
                tun: None,
            })
        }
        Mode::Tun => {
            #[cfg(not(feature = "tun"))]
            {
                let _ = (client, socks_port, bypass);
                Err("此构建未启用 tun 特性；请用 --features gui,tun,webview 重新构建".into())
            }
            #[cfg(feature = "tun")]
            {
                let resources = match client.fetch_client_resource().await {
                    Ok(resources) => resources,
                    Err(e) => return Err(format!("拉取资源失败: {e}")),
                };
                let mut bypass_ips: BTreeSet<String> = BTreeSet::new();
                if let Some(host) = client.base_url().host_str() {
                    if let Ok(addrs) = tokio::net::lookup_host((host, 443)).await {
                        for addr in addrs {
                            if let std::net::IpAddr::V4(ip) = addr.ip() {
                                bypass_ips.insert(ip.to_string());
                            }
                        }
                    }
                }
                for group in &resources.node_groups {
                    for value in group.wan.iter().chain(group.lan.iter()) {
                        if let Some(ip) = host_ip(value) {
                            bypass_ips.insert(ip);
                        }
                    }
                }
                let addr = format!("127.0.0.1:{socks_port}");
                let proxy = client
                    .start_socks5_proxy(&addr)
                    .await
                    .map_err(|e| format!("{e}"))?;
                let bypass_vec: Vec<String> = bypass_ips.into_iter().collect();
                let tun = match tokio::task::spawn_blocking(move || {
                    crate::tun_mode::start(socks_port, &bypass_vec)
                })
                .await
                {
                    Ok(Ok(tun)) => tun,
                    Ok(Err(e)) => {
                        proxy.abort();
                        return Err(format!("{e}"));
                    }
                    Err(e) => {
                        proxy.abort();
                        return Err(format!("TUN task failed: {e}"));
                    }
                };
                Ok(ActiveConnection {
                    mode,
                    socks: Some(proxy),
                    http: None,
                    proxy_backup: None,
                    tun: Some(tun),
                })
            }
        }
    }
}

#[cfg(feature = "tun")]
fn host_ip(value: &str) -> Option<String> {
    let value = value.trim();
    let host = if let Some(rest) = value.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        value.rsplit_once(':').map(|(h, _)| h).unwrap_or(value)
    };
    host.parse::<std::net::Ipv4Addr>()
        .ok()
        .map(|ip| ip.to_string())
}

fn find_webview_helper() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    for name in ["sdu-connect-webview.exe", "sdu-connect-webview"] {
        let candidate = dir.join(name);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn chrono_stamp() -> String {
    // Avoid an extra chrono dependency: seconds since epoch is enough for logs.
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{secs}")
}

fn describe_challenge(challenge: &AuthChallenge) -> String {
    match challenge {
        AuthChallenge::PrimarySms { phone, .. } => format!("需要主短信验证码（{}）", phone),
        AuthChallenge::Sms { phone_numbers, .. } => {
            format!("需要二次短信验证码（{}）", phone_numbers.join(", "))
        }
        AuthChallenge::Totp { .. } => "需要 TOTP 动态码".into(),
        AuthChallenge::Radius { .. } => "需要 RADIUS 验证码".into(),
        AuthChallenge::Enhanced { service, .. } => format!("需要增强认证：{service}"),
        AuthChallenge::BindDevice { .. } => "需要绑定/选择设备".into(),
    }
}

pub fn run() -> Result<(), eframe::Error> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 820.0])
            .with_min_inner_size([900.0, 600.0])
            .with_title("aTrustMe"),
        ..Default::default()
    };
    eframe::run_native(
        "aTrustMe",
        options,
        Box::new(|cc| Ok(Box::new(ATrustMeApp::new(cc)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyring_roundtrip() {
        let name = "__atrustme_test__";
        delete_secret(name);
        save_secret(name, "roundtrip-secret").unwrap();
        assert_eq!(load_secret(name).as_deref(), Some("roundtrip-secret"));
        delete_secret(name);
    }
}
