use std::sync::Arc;
use std::time::Duration;

use reqwest::cookie::{CookieStore, Jar};
use reqwest::header::{
    HeaderMap, HeaderValue, ACCEPT, CONTENT_TYPE, LOCATION, ORIGIN, REFERER, USER_AGENT,
};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::RwLock;
use url::Url;

use crate::crypto::{
    base64_encode, hmac_sha256_hex_upper, random_hex_chars, rsa_encrypt_hex, sangfor_signature_key,
};
use crate::device::DeviceProfile;
use crate::error::{Error, Result};
use crate::resource::ClientResources;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthMethod {
    #[serde(alias = "LoginDomain", default)]
    pub login_domain: String,
    #[serde(alias = "AuthID", default)]
    pub auth_id: String,
    #[serde(alias = "AuthType", default)]
    pub auth_type: String,
    #[serde(alias = "AuthName", default)]
    pub auth_name: String,
    #[serde(alias = "SubType", default)]
    pub sub_type: String,
    #[serde(alias = "LoginURL", default)]
    pub login_url: String,
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub is_login: bool,
    pub methods: Vec<AuthMethod>,
    pub pub_key: String,
    pub pub_key_exp: String,
    pub anti_replay_rand: String,
    pub csrf_token: String,
    pub default_domain: String,
    pub raw: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieSnapshot {
    pub name: String,
    pub value: String,
    pub host: String,
    pub scheme: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebViewSession {
    #[serde(rename = "portalTicket")]
    pub portal_ticket: String,
    pub cookies: Vec<CookieSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginSession {
    pub username: String,
    pub sid: String,
    pub cookies: Vec<CookieSnapshot>,
    pub device_id: String,
}

#[derive(Debug, Clone)]
pub enum AuthChallenge {
    PrimarySms {
        phone: String,
        tips: String,
        raw: Value,
    },
    Sms {
        auth_id: String,
        tips: String,
        phone_numbers: Vec<String>,
        raw: Value,
    },
    Totp {
        raw: Value,
    },
    Radius {
        auth_id: String,
        service: String,
        raw: Value,
    },
    Enhanced {
        service: String,
        raw: Value,
    },
    BindDevice {
        raw: Value,
    },
}

#[derive(Debug, Clone)]
pub enum LoginOutcome {
    Online(LoginSession),
    Challenge(AuthChallenge),
}

#[derive(Debug, Clone)]
pub struct OnlineInfo {
    pub username: String,
    pub is_online: bool,
    pub raw: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryDeviceResult {
    pub self_id: String,
    pub device_trusted: bool,
    pub raw: Value,
}

#[derive(Debug, Clone)]
struct AuthStep {
    service: String,
    auth_id: String,
}

#[derive(Debug, Clone)]
struct PendingStep {
    service: String,
    auth_id: String,
}

#[derive(Debug, Clone)]
struct SessionState {
    csrf_token: String,
    pub_key: String,
    pub_key_exp: String,
    anti_replay_rand: String,
    ticket: String,
    next_service: String,
    auth_methods: Vec<AuthMethod>,
    is_login: bool,
    default_domain: String,
    sign_key: Vec<u8>,
    username: Option<String>,
    sid: Option<String>,
    connection_id: String,
    tunnel_sign_key_hex: String,
    resources: Option<ClientResources>,
    pending: Option<PendingStep>,
    primary_sms_phone: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AtrustConfig {
    pub server_url: String,
    pub username: String,
    pub password: Option<String>,
    pub login_domain: Option<String>,
    pub lang: String,
    pub client_type: String,
    pub platform: String,
    pub device: DeviceProfile,
    pub insecure_tls: bool,
    pub timeout: Duration,
    pub user_agent: Option<String>,
    pub zero_rtt: bool,
    pub client_identity_p12: Option<Vec<u8>>,
    pub client_identity_password: Option<String>,
}

impl AtrustConfig {
    pub fn new(server_url: impl Into<String>, username: impl Into<String>) -> Self {
        Self {
            server_url: server_url.into(),
            username: username.into(),
            password: None,
            login_domain: None,
            lang: "zh-CN".into(),
            client_type: "SDPClient".into(),
            platform: "Android".into(),
            device: DeviceProfile::android_default(),
            insecure_tls: true,
            timeout: Duration::from_secs(25),
            user_agent: None,
            zero_rtt: false,
            client_identity_p12: None,
            client_identity_password: None,
        }
    }
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }
    pub fn login_domain(mut self, domain: impl Into<String>) -> Self {
        self.login_domain = Some(domain.into());
        self
    }
    pub fn device(mut self, device: DeviceProfile) -> Self {
        self.device = device;
        self
    }
    pub fn insecure_tls(mut self, insecure: bool) -> Self {
        self.insecure_tls = insecure;
        self
    }
    pub fn lang(mut self, lang: impl Into<String>) -> Self {
        self.lang = lang.into();
        self
    }
    pub fn platform(mut self, platform: impl Into<String>) -> Self {
        self.platform = platform.into();
        self
    }
    pub fn user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }
    pub fn zero_rtt(mut self, zero_rtt: bool) -> Self {
        self.zero_rtt = zero_rtt;
        self
    }
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
    pub fn client_identity_p12(mut self, der: Vec<u8>, password: impl Into<String>) -> Self {
        self.client_identity_p12 = Some(der);
        self.client_identity_password = Some(password.into());
        self
    }
}

pub struct AtrustClient {
    cfg: AtrustConfig,
    http: reqwest::Client,
    jar: Arc<Jar>,
    base_url: Url,
    host_header: String,
    state: RwLock<SessionState>,
}

impl AtrustClient {
    pub fn new(cfg: AtrustConfig) -> Result<Self> {
        let mut raw = cfg.server_url.trim().to_string();
        if !raw.starts_with("http://") && !raw.starts_with("https://") {
            raw = format!("https://{raw}");
        }
        let base_url =
            Url::parse(&raw).map_err(|e| Error::Config(format!("invalid server URL: {e}")))?;
        if base_url.host_str().is_none() {
            return Err(Error::Config("server URL has no host".into()));
        }
        let port = base_url.port_or_known_default().unwrap_or(443);
        let host = base_url.host_str().unwrap_or_default();
        let host_header = if port == 443 || port == 80 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        let jar = Arc::new(Jar::default());
        let mut builder = reqwest::Client::builder()
            .timeout(cfg.timeout)
            .cookie_provider(jar.clone())
            .redirect(reqwest::redirect::Policy::limited(10));
        if cfg.insecure_tls {
            builder = builder.danger_accept_invalid_certs(true);
        }
        if let Some(identity_der) = &cfg.client_identity_p12 {
            let password = cfg.client_identity_password.as_deref().unwrap_or("");
            let identity = reqwest::Identity::from_pkcs12_der(identity_der, password)
                .map_err(|e| Error::Tls(format!("invalid PKCS#12 client identity: {e}")))?;
            builder = builder.identity(identity);
        }
        let http = builder.build()?;
        let device = cfg.device.clone();
        let state = SessionState {
            csrf_token: String::new(),
            pub_key: String::new(),
            pub_key_exp: "65537".into(),
            anti_replay_rand: String::new(),
            ticket: String::new(),
            next_service: String::new(),
            auth_methods: Vec::new(),
            is_login: false,
            default_domain: "local".into(),
            sign_key: Vec::new(),
            username: None,
            sid: None,
            connection_id: device.connection_id(),
            tunnel_sign_key_hex: random_hex_chars(64),
            resources: None,
            pending: None,
            primary_sms_phone: None,
        };
        Ok(Self {
            cfg,
            http,
            jar,
            base_url,
            host_header,
            state: RwLock::new(state),
        })
    }

    pub fn config(&self) -> &AtrustConfig {
        &self.cfg
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    fn common_query(&self, extra: &[(&str, String)]) -> Vec<(String, String)> {
        let mut q = vec![
            ("clientType".to_string(), self.cfg.client_type.clone()),
            ("platform".to_string(), self.cfg.platform.clone()),
            ("lang".to_string(), self.cfg.lang.clone()),
        ];
        for (k, v) in extra {
            q.push(((*k).to_string(), v.clone()));
        }
        q
    }

    fn build_url(&self, path: &str, query: &[(String, String)]) -> String {
        let qs = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(query.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .finish();
        let base = self.base_url.as_str().trim_end_matches('/');
        format!("{base}{path}?{qs}")
    }

    async fn request_raw(
        &self,
        method: Method,
        path: &str,
        extra: &[(&str, String)],
        json_body: Option<&Value>,
        form_body: Option<String>,
        sign_path_body: bool,
    ) -> Result<Value> {
        let query = self.common_query(extra);
        let url = self.build_url(path, &query);
        let body_bytes = if let Some(v) = json_body {
            Some(serde_json::to_vec(v)?)
        } else {
            form_body.as_ref().map(|s| s.as_bytes().to_vec())
        };
        let mut headers = HeaderMap::new();
        let ua = self
            .cfg
            .user_agent
            .clone()
            .unwrap_or_else(|| self.cfg.device.user_agent());
        headers.insert(
            USER_AGENT,
            HeaderValue::from_str(&ua)
                .unwrap_or_else(|_| HeaderValue::from_static("sdu-connect/0.1")),
        );
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/plain, */*"),
        );
        headers.insert(
            REFERER,
            HeaderValue::from_str(self.base_url.as_str())
                .unwrap_or_else(|_| HeaderValue::from_static("https://localhost/")),
        );
        headers.insert(
            ORIGIN,
            HeaderValue::from_str(self.base_url.as_str().trim_end_matches('/'))
                .unwrap_or_else(|_| HeaderValue::from_static("https://localhost")),
        );
        headers.insert(
            "x-sdp-rid",
            HeaderValue::from_str(&base64_encode(self.host_header.as_bytes()))
                .unwrap_or_else(|_| HeaderValue::from_static("")),
        );
        headers.insert(
            "x-sdp-traceid",
            HeaderValue::from_str(&random_hex_chars(8))
                .unwrap_or_else(|_| HeaderValue::from_static("00000000")),
        );
        headers.insert(
            "x-sdp-env",
            HeaderValue::from_str(&self.cfg.device.x_sdp_env())
                .unwrap_or_else(|_| HeaderValue::from_static("")),
        );
        let (csrf, sign_key) = {
            let st = self.state.read().await;
            (st.csrf_token.clone(), st.sign_key.clone())
        };
        if !csrf.is_empty() {
            if let Ok(v) = HeaderValue::from_str(&csrf) {
                headers.insert("x-csrf-token", v);
            }
        }
        if form_body.is_some() {
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded"),
            );
        } else if json_body.is_some() {
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/json;charset=utf-8"),
            );
        }
        if sign_path_body {
            let qs = url.split_once('?').map(|(_, q)| q).unwrap_or("");
            let mut signed = format!("{path}?{qs}").into_bytes();
            if let Some(b) = &body_bytes {
                signed.extend_from_slice(b);
            }
            let sig = hmac_sha256_hex_upper(&sign_key, &signed);
            if let Ok(v) = HeaderValue::from_str(&sig) {
                headers.insert("X-Request-Sig", v);
            }
        }
        let mut req = self.http.request(method, &url).headers(headers);
        if let Some(b) = body_bytes {
            req = req.body(b);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if text.trim().is_empty() {
            return Err(Error::Protocol(format!("HTTP {status}: empty response")));
        }
        let value: Value = serde_json::from_str(&text).map_err(|_| {
            Error::Protocol(format!(
                "HTTP {status}: non-JSON response: {}",
                text.chars().take(200).collect::<String>()
            ))
        })?;
        Ok(value)
    }

    fn ensure_code_zero(value: &Value) -> Result<()> {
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
        Ok(())
    }

    pub async fn auth_config(&self, need_ticket: bool) -> Result<AuthConfig> {
        self.auth_config_ex(need_ticket, false).await
    }

    async fn auth_config_ex(&self, need_ticket: bool, mod_: bool) -> Result<AuthConfig> {
        let mut extra: Vec<(&str, String)> = Vec::new();
        if need_ticket {
            extra.push(("needTicket", "1".into()));
        }
        if mod_ {
            extra.push(("mod", "1".into()));
        }
        let mut attempt = 0;
        let resp = loop {
            attempt += 1;
            match self
                .request_raw(
                    Method::GET,
                    "/passport/v1/public/authConfig",
                    &extra,
                    None,
                    None,
                    false,
                )
                .await
            {
                Ok(resp) => break resp,
                Err(Error::Http(err)) if attempt < 3 && (err.is_timeout() || err.is_connect()) => {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                Err(err) => return Err(err),
            }
        };
        Self::ensure_code_zero(&resp)?;
        let data = resp.get("data").cloned().unwrap_or(Value::Null);
        let methods: Vec<AuthMethod> = data
            .get("authServerInfoList")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?
            .unwrap_or_default();
        let csrf = data
            .get("csrfToken")
            .and_then(Value::as_str)
            .or_else(|| {
                data.get("security")
                    .and_then(|s| s.get("csrfToken"))
                    .and_then(Value::as_str)
            })
            .unwrap_or_default()
            .to_string();
        let pub_key = data
            .get("pubKey")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let pub_key_exp = data
            .get("pubKeyExp")
            .and_then(Value::as_str)
            .unwrap_or("65537")
            .to_string();
        let anti_replay_rand = data
            .get("antiReplayRand")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let default_domain = data
            .get("defaultDomain")
            .and_then(Value::as_str)
            .unwrap_or("local")
            .to_string();
        let is_login = data.get("isLogin").and_then(Value::as_i64).unwrap_or(0) == 1;
        let sign_key = data
            .get("antiMITMAttackData")
            .and_then(|a| {
                let m = a.get("devicePubKeyMod").and_then(Value::as_str)?;
                let e = a.get("devicePubKeyExp").and_then(Value::as_str)?;
                let c = a.get("challenge").and_then(Value::as_str)?;
                Some(sangfor_signature_key(m, e, c).to_vec())
            })
            .unwrap_or_default();
        {
            let mut st = self.state.write().await;
            st.csrf_token = csrf.clone();
            st.pub_key = pub_key.clone();
            st.pub_key_exp = pub_key_exp.clone();
            st.anti_replay_rand = anti_replay_rand.clone();
            st.auth_methods = methods.clone();
            st.is_login = is_login;
            st.default_domain = default_domain.clone();
            st.sign_key = sign_key;
        }
        Ok(AuthConfig {
            is_login,
            methods,
            pub_key,
            pub_key_exp,
            anti_replay_rand,
            csrf_token: csrf,
            default_domain,
            raw: resp,
        })
    }

    pub async fn online_info(&self) -> Result<OnlineInfo> {
        let resp = self
            .request_raw(
                Method::GET,
                "/passport/v1/user/onlineInfo",
                &[],
                None,
                None,
                false,
            )
            .await?;
        Self::ensure_code_zero(&resp)?;
        let data = resp.get("data").cloned().unwrap_or(Value::Null);
        let username = data
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let is_online = data
            .get("isOnline")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        Ok(OnlineInfo {
            username,
            is_online,
            raw: resp,
        })
    }

    async fn snapshot_cookies(&self) -> Vec<CookieSnapshot> {
        let mut out = Vec::new();
        let url = self.base_url.clone();
        if let Some(header) = self.jar.cookies(&url) {
            if let Ok(text) = header.to_str() {
                for part in text.split(';') {
                    if let Some((name, value)) = part.trim().split_once('=') {
                        out.push(CookieSnapshot {
                            name: name.to_string(),
                            value: value.to_string(),
                            host: self.host_header.clone(),
                            scheme: url.scheme().to_string(),
                        });
                    }
                }
            }
        }
        out
    }

    async fn finish_login(&self) -> Result<LoginOutcome> {
        let info = self.online_info().await?;
        let cookies = self.snapshot_cookies().await;
        let sid = cookies
            .iter()
            .find(|c| c.name == "sid")
            .map(|c| c.value.clone())
            .unwrap_or_default();
        {
            let mut st = self.state.write().await;
            st.username = Some(info.username.clone());
            st.sid = Some(sid.clone());
            st.is_login = true;
            st.next_service.clear();
            st.pending = None;
        }
        Ok(LoginOutcome::Online(LoginSession {
            username: info.username,
            sid,
            cookies,
            device_id: self.cfg.device.device_id.clone(),
        }))
    }

    fn step_from_data(data: &Value) -> AuthStep {
        let mut service = data
            .get("nextService")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let mut auth_id = String::new();
        let list = data
            .get("nextServiceList")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let selected = if !service.is_empty() {
            list.iter()
                .find(|m| m.get("authType").and_then(Value::as_str) == Some(service.as_str()))
        } else {
            None
        }
        .or_else(|| list.first());
        if let Some(m) = selected {
            auth_id = m
                .get("authId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if service.is_empty() {
                service = m
                    .get("authType")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
            } else if service == "auth/token" {
                let auth_type = m
                    .get("authType")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match auth_type {
                    "auth/totp" | "auth/radius" | "auth/challenge" => {
                        service = auth_type.to_string()
                    }
                    "auth/token" if m.get("subType").and_then(Value::as_str) == Some("totp") => {
                        service = "auth/totp".into()
                    }
                    _ => {}
                }
            }
        }
        if service == "auth/sendSms" {
            service = "auth/sms".into();
        }
        if service.is_empty() && !auth_id.is_empty() {
            service = "auth/sms".into();
        }
        AuthStep { service, auth_id }
    }

    async fn apply_step_and_continue(&self, data: &Value) -> Result<LoginOutcome> {
        let step = Self::step_from_data(data);
        {
            let mut st = self.state.write().await;
            st.next_service = step.service.clone();
            st.pending = Some(PendingStep {
                service: step.service.clone(),
                auth_id: step.auth_id.clone(),
            });
        }
        self.continue_auth_chain().await
    }

    async fn continue_auth_chain(&self) -> Result<LoginOutcome> {
        for _ in 0..16 {
            let (service, auth_id) = {
                let st = self.state.read().await;
                let s = st
                    .pending
                    .clone()
                    .map(|p| p.service)
                    .unwrap_or_else(|| st.next_service.clone());
                let a = st
                    .pending
                    .as_ref()
                    .map(|p| p.auth_id.clone())
                    .unwrap_or_default();
                (s, a)
            };
            if service.is_empty() {
                return self.finish_login().await;
            }
            match service.as_str() {
                "auth/authCheck" => {
                    let mut attempt = 0;
                    let resp = loop {
                        attempt += 1;
                        match self
                            .request_raw(
                                Method::GET,
                                "/passport/v1/auth/authCheck",
                                &[],
                                None,
                                None,
                                false,
                            )
                            .await
                        {
                            Ok(resp) => break resp,
                            Err(Error::Http(err))
                                if attempt < 3 && (err.is_timeout() || err.is_connect()) =>
                            {
                                tokio::time::sleep(Duration::from_secs(1)).await;
                            }
                            Err(err) => return Err(err),
                        }
                    };
                    let code = resp.get("code").and_then(Value::as_i64).unwrap_or(0);
                    let data = resp.get("data").cloned().unwrap_or(Value::Null);
                    let step = Self::step_from_data(&data);
                    // SDU's portal returns code 10000006 together with a valid
                    // next step (auth/bindAuthDevice) after CAS login.
                    if code != 0 && !(code == 10000006 && !step.service.is_empty()) {
                        Self::ensure_code_zero(&resp)?;
                    }
                    let mut st = self.state.write().await;
                    st.next_service = step.service.clone();
                    st.pending = Some(PendingStep {
                        service: step.service,
                        auth_id: step.auth_id,
                    });
                }
                "auth/accessCheck" => {
                    let resp = self
                        .request_raw(
                            Method::GET,
                            "/passport/v1/auth/accessCheck",
                            &[],
                            None,
                            None,
                            false,
                        )
                        .await?;
                    Self::ensure_code_zero(&resp)?;
                    let data = resp.get("data").cloned().unwrap_or(Value::Null);
                    let step = Self::step_from_data(&data);
                    let mut st = self.state.write().await;
                    st.next_service = step.service.clone();
                    st.pending = Some(PendingStep {
                        service: step.service,
                        auth_id: step.auth_id,
                    });
                }
                "auth/sms" => {
                    if !auth_id.is_empty() {
                        // Some gateways require a fresh authConfig(mod=1,
                        // needTicket=1) before the authId-scoped SMS flow.
                        let _ = self.auth_config_ex(true, true).await?;
                    }
                    let mut extra: Vec<(&str, String)> = vec![("action", "sendsms".into())];
                    if !auth_id.is_empty() {
                        extra.push(("isPrevEffect", "0".into()));
                        extra.push(("taskId", String::new()));
                        extra.push(("authId", auth_id.clone()));
                    }
                    let send = self
                        .request_raw(
                            Method::GET,
                            "/passport/v1/auth/sms",
                            &extra,
                            None,
                            None,
                            false,
                        )
                        .await?;
                    let send_code = send.get("code").and_then(Value::as_i64).unwrap_or(0);
                    if send_code != 0 && send_code != 75500401 {
                        return Err(Error::Portal {
                            code: send_code,
                            message: send
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_string(),
                            data: send.get("data").cloned(),
                        });
                    }
                    let tips = send
                        .get("data")
                        .and_then(|d| d.get("tips"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let phones = self.phone_numbers(&auth_id).await.unwrap_or_default();
                    return Ok(LoginOutcome::Challenge(AuthChallenge::Sms {
                        auth_id,
                        tips,
                        phone_numbers: phones,
                        raw: send,
                    }));
                }
                "auth/totp" => {
                    return Ok(LoginOutcome::Challenge(AuthChallenge::Totp {
                        raw: json!({ "service": "auth/token", "authId": auth_id }),
                    }));
                }
                "auth/radius" | "auth/challenge" => {
                    let service = if service == "auth/radius" {
                        "auth/token".to_string()
                    } else {
                        "auth/challenge".to_string()
                    };
                    return Ok(LoginOutcome::Challenge(AuthChallenge::Radius {
                        auth_id: auth_id.clone(),
                        service,
                        raw: json!({ "authId": auth_id }),
                    }));
                }
                "auth/preEnhancedAuth" | "auth/enhancedConfirm" | "auth/enhancedDone" => {
                    let extra: Vec<(&str, String)> = if auth_id.is_empty() {
                        Vec::new()
                    } else {
                        vec![("authId", auth_id.clone())]
                    };
                    let path = format!("/passport/v1/{service}");
                    let resp = self
                        .request_raw(Method::GET, &path, &extra, None, None, false)
                        .await?;
                    Self::ensure_code_zero(&resp)?;
                    let data = resp.get("data").cloned().unwrap_or(Value::Null);
                    let step = Self::step_from_data(&data);
                    let mut st = self.state.write().await;
                    st.next_service = step.service.clone();
                    st.pending = Some(PendingStep {
                        service: step.service,
                        auth_id: step.auth_id,
                    });
                }
                "auth/bindAuthDevice" => {
                    let resp = self.request_bind_auth_device(&[]).await?;
                    let data = resp.get("data").cloned().unwrap_or(Value::Null);
                    let bind_status = data.get("bindStatus").and_then(Value::as_i64).unwrap_or(0);
                    let has_devices = data
                        .get("trustedDeviceList")
                        .and_then(Value::as_array)
                        .map(|a| !a.is_empty())
                        .unwrap_or(false);
                    if bind_status == 1 && has_devices {
                        return Ok(LoginOutcome::Challenge(AuthChallenge::BindDevice {
                            raw: resp,
                        }));
                    }
                    let step = Self::step_from_data(&data);
                    let mut st = self.state.write().await;
                    st.next_service = step.service.clone();
                    st.pending = Some(PendingStep {
                        service: step.service,
                        auth_id: step.auth_id,
                    });
                }
                other => return Err(Error::UnsupportedAuthStep(other.to_string())),
            }
        }
        Err(Error::Protocol(
            "authentication chain exceeded 16 steps".into(),
        ))
    }

    async fn phone_numbers(&self, auth_id: &str) -> Result<Vec<String>> {
        let mut extra: Vec<(&str, String)> = Vec::new();
        if !auth_id.is_empty() {
            extra.push(("authId", auth_id.to_string()));
        }
        let resp = self
            .request_raw(
                Method::GET,
                "/passport/v1/public/phoneNumber",
                &extra,
                None,
                None,
                false,
            )
            .await?;
        if resp.get("code").and_then(Value::as_i64).unwrap_or(0) != 0 {
            return Ok(Vec::new());
        }
        let data = resp.get("data").cloned().unwrap_or(Value::Null);
        let raw = data.get("phoneNumber").cloned().unwrap_or(Value::Null);
        let mut out = Vec::new();
        match raw {
            Value::String(s) if !s.is_empty() => out.push(s),
            Value::Array(a) => {
                out.extend(a.into_iter().filter_map(|v| v.as_str().map(str::to_string)))
            }
            _ => {}
        }
        if out.is_empty() {
            if let Some(s) = data.get("maskIdentifierValue").and_then(Value::as_str) {
                if !s.is_empty() {
                    out.push(s.to_string());
                }
            }
        }
        Ok(out)
    }

    pub async fn login_password(&self) -> Result<LoginOutcome> {
        self.login_password_with_captcha(None).await
    }

    /// Password login with an optional graphic captcha code.
    pub async fn login_password_with_captcha(
        &self,
        graph_check_code: Option<&str>,
    ) -> Result<LoginOutcome> {
        let password = self
            .cfg
            .password
            .clone()
            .ok_or_else(|| Error::AuthRequired("password is not configured".into()))?;
        let config = self.auth_config(true).await?;
        if config.is_login {
            return self.finish_login().await;
        }
        let method = config
            .methods
            .iter()
            .find(|m| {
                m.auth_type == "auth/psw"
                    && self
                        .cfg
                        .login_domain
                        .as_deref()
                        .map(|d| d == m.login_domain)
                        .unwrap_or(true)
            })
            .or_else(|| config.methods.iter().find(|m| m.auth_type == "auth/psw"))
            .cloned()
            .ok_or_else(|| {
                Error::AuthRequired(format!(
                    "no auth/psw method offered; available: {:?}",
                    config
                        .methods
                        .iter()
                        .map(|m| m.auth_type.clone())
                        .collect::<Vec<_>>()
                ))
            })?;
        let domain = self.cfg.login_domain.clone().unwrap_or_else(|| {
            if method.login_domain.is_empty() {
                config.default_domain.clone()
            } else {
                method.login_domain.clone()
            }
        });
        let qualified = if self.cfg.username.contains('@') {
            self.cfg.username.clone()
        } else {
            format!("{}@{}", self.cfg.username, domain)
        };
        let plaintext = format!("{password}_{}", config.anti_replay_rand);
        let encrypted =
            rsa_encrypt_hex(&config.pub_key, &config.pub_key_exp, plaintext.as_bytes())?;
        let mut body = json!({
            "username": qualified,
            "password": encrypted,
            "rememberPwd": "0"
        });
        if let Some(code) = graph_check_code.filter(|c| !c.is_empty()) {
            body["graphCheckCode"] = json!(code);
        }
        let resp = self
            .request_raw(
                Method::POST,
                "/passport/v1/auth/psw",
                &[],
                Some(&body),
                None,
                false,
            )
            .await?;
        let code = resp.get("code").and_then(Value::as_i64).unwrap_or(-1);
        let message = resp
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let data = resp.get("data").cloned().unwrap_or(Value::Null);
        if code != 0 {
            if data.get("graphCheckCodeEnable").and_then(Value::as_i64) == Some(1) {
                return Err(Error::CaptchaRequired(message));
            }
            return Err(Error::Portal {
                code,
                message,
                data: Some(data),
            });
        }
        let ticket = data
            .get("ticket")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let next_service = data
            .get("nextService")
            .and_then(Value::as_str)
            .unwrap_or("auth/authCheck")
            .to_string();
        let new_rand = data
            .get("antiReplayRand")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        {
            let mut st = self.state.write().await;
            st.ticket = ticket.clone();
            st.next_service = next_service.clone();
            st.pending = Some(PendingStep {
                service: next_service.clone(),
                auth_id: String::new(),
            });
            st.username = Some(qualified);
            if !new_rand.is_empty() {
                st.anti_replay_rand = new_rand;
            }
        }
        self.report_env().await?;
        self.continue_auth_chain().await
    }

    /// Attempt a certificate-based login. The client certificate is supplied
    /// through `AtrustConfig::client_identity_p12` and is presented during the
    /// TLS handshake. Portals that map a client certificate to a session will
    /// return `isLogin=true` from authConfig; otherwise the offered auth
    /// methods are reported so the GUI can continue with a browser/OAuth flow.
    pub async fn login_certificate(&self) -> Result<LoginOutcome> {
        let config = self.auth_config(true).await?;
        if config.is_login {
            return self.finish_login().await;
        }
        let offered = config
            .methods
            .iter()
            .map(|m| {
                if m.login_url.is_empty() {
                    m.auth_type.clone()
                } else {
                    format!("{} ({})", m.auth_type, m.login_url)
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        Err(Error::AuthRequired(format!(
            "portal did not authenticate the client certificate automatically; offered methods: {offered}"
        )))
    }

    /// Start a primary SMS login (`auth/smsCheckCode`). The caller receives
    /// `AuthChallenge::PrimarySms` and must finish with `submit_primary_sms`.
    pub async fn login_sms(&self, phone: &str) -> Result<LoginOutcome> {
        let config = self.auth_config(true).await?;
        if config.is_login {
            return self.finish_login().await;
        }
        let method = config
            .methods
            .iter()
            .find(|m| {
                (m.auth_type == "auth/smsCheckCode" || m.auth_type == "auth/sms")
                    && self
                        .cfg
                        .login_domain
                        .as_deref()
                        .map(|d| d == m.login_domain)
                        .unwrap_or(true)
            })
            .or_else(|| {
                config
                    .methods
                    .iter()
                    .find(|m| m.auth_type == "auth/smsCheckCode" || m.auth_type == "auth/sms")
            })
            .cloned()
            .ok_or_else(|| Error::AuthRequired("no primary SMS auth method offered".into()))?;
        let domain = self.cfg.login_domain.clone().unwrap_or_else(|| {
            if method.login_domain.is_empty() {
                config.default_domain.clone()
            } else {
                method.login_domain.clone()
            }
        });
        let qualified = if phone.contains('@') {
            phone.to_string()
        } else {
            format!("{phone}@{domain}")
        };
        let body = json!({ "phone": qualified, "graphCheckCode": "" });
        let resp = self
            .request_raw(
                Method::POST,
                "/passport/v1/public/sendSms",
                &[],
                Some(&body),
                None,
                false,
            )
            .await?;
        let code = resp.get("code").and_then(Value::as_i64).unwrap_or(-1);
        let data = resp.get("data").cloned().unwrap_or(Value::Null);
        if code != 0 {
            if data.get("graphCheckCodeEnable").and_then(Value::as_i64) == Some(1) {
                return Err(Error::CaptchaRequired(
                    resp.get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                ));
            }
            return Err(Error::Portal {
                code,
                message: resp
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                data: Some(data),
            });
        }
        {
            let mut st = self.state.write().await;
            st.primary_sms_phone = Some(qualified.clone());
            st.username = Some(qualified.clone());
        }
        Ok(LoginOutcome::Challenge(AuthChallenge::PrimarySms {
            phone: qualified,
            tips: data
                .get("tips")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            raw: resp,
        }))
    }

    /// Submit the verification code for a primary SMS login started with
    /// `login_sms`.
    pub async fn submit_primary_sms(&self, code: &str) -> Result<LoginOutcome> {
        let phone = self
            .state
            .read()
            .await
            .primary_sms_phone
            .clone()
            .ok_or_else(|| Error::Protocol("no pending primary SMS login".into()))?;
        let body = json!({ "code": code, "phone": phone });
        let resp = self
            .request_raw(
                Method::POST,
                "/passport/v1/auth/smsCheckCode",
                &[],
                Some(&body),
                None,
                false,
            )
            .await?;
        let resp_code = resp.get("code").and_then(Value::as_i64).unwrap_or(-1);
        let data = resp.get("data").cloned().unwrap_or(Value::Null);
        if resp_code != 0 {
            if data.get("graphCheckCodeEnable").and_then(Value::as_i64) == Some(1) {
                return Err(Error::CaptchaRequired(
                    resp.get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                ));
            }
            return Err(Error::Portal {
                code: resp_code,
                message: resp
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                data: Some(data),
            });
        }
        let ticket = data
            .get("ticket")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if ticket.is_empty() {
            return Err(Error::Protocol(
                "primary SMS authentication succeeded without a ticket".into(),
            ));
        }
        let next_service = data
            .get("nextService")
            .and_then(Value::as_str)
            .unwrap_or("auth/authCheck")
            .to_string();
        {
            let mut st = self.state.write().await;
            st.ticket = ticket;
            st.next_service = next_service.clone();
            st.pending = Some(PendingStep {
                service: next_service,
                auth_id: String::new(),
            });
            st.primary_sms_phone = None;
        }
        self.report_env().await?;
        self.continue_auth_chain().await
    }

    async fn cas_method(&self) -> Result<AuthMethod> {
        let mut methods = { self.state.read().await.auth_methods.clone() };
        if methods.is_empty() {
            methods = self.auth_config(true).await?.methods;
        }
        methods
            .into_iter()
            .find(|m| m.auth_type == "auth/cas")
            .ok_or_else(|| Error::AuthRequired("no auth/cas method offered".into()))
    }

    /// Return the CAS login URL to open in a browser.
    ///
    /// After the user completes CAS login, the browser is redirected to
    /// `/passport/v1/auth/cas?sfDomain=...&ticket=...`; pass that full URL to
    /// [`AtrustClient::login_cas_callback`] (or pass only the ticket to
    /// [`AtrustClient::login_cas_ticket`]).
    pub async fn cas_login_url(&self) -> Result<String> {
        let cfg = self.auth_config(true).await?;
        let method = cfg
            .methods
            .iter()
            .find(|m| m.auth_type == "auth/cas")
            .cloned()
            .ok_or_else(|| Error::AuthRequired("no auth/cas method offered".into()))?;
        self.build_method_login_url(&method)
    }

    /// Build the browser login URL for any auth method that exposes
    /// `loginUrl` (CAS, OAuth2, HTTPS OAuth2, SAML, or a portal-specific SSO
    /// method). After the browser completes the flow, use
    /// [`AtrustClient::login_with_webview_session`] with the exported
    /// WebView session.
    pub async fn auth_login_url_for_type(&self, auth_type: &str) -> Result<String> {
        let cfg = self.auth_config(true).await?;
        let method = cfg
            .methods
            .iter()
            .find(|m| m.auth_type == auth_type)
            .cloned()
            .ok_or_else(|| Error::AuthRequired(format!("no {auth_type} method offered")))?;
        self.build_method_login_url(&method)
    }

    fn build_method_login_url(&self, method: &AuthMethod) -> Result<String> {
        if method.login_url.trim().is_empty() {
            return Err(Error::AuthRequired(format!(
                "{} method has no loginUrl; portal-specific interactive flow required",
                method.auth_type
            )));
        }
        let base = if method.login_url.starts_with("http://")
            || method.login_url.starts_with("https://")
        {
            method.login_url.clone()
        } else if method.login_url.starts_with('/') {
            format!(
                "{}{}",
                self.base_url.as_str().trim_end_matches('/'),
                method.login_url
            )
        } else {
            format!(
                "{}/{}",
                self.base_url.as_str().trim_end_matches('/'),
                method.login_url
            )
        };
        let mut url =
            Url::parse(&base).map_err(|e| Error::Config(format!("invalid loginUrl: {e}")))?;
        let existing: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in self.common_query(&[]) {
                if !existing.iter().any(|e| e == &k) {
                    pairs.append_pair(&k, &v);
                }
            }
        }
        Ok(url.to_string())
    }

    /// Finish CAS login using a portal callback URL containing `ticket=...`.
    pub async fn login_cas_callback(&self, callback_url: &str) -> Result<LoginOutcome> {
        let input = callback_url.trim();
        if input.is_empty() {
            return Err(Error::Config("empty CAS callback URL".into()));
        }
        if input.contains("://") {
            let callback = Url::parse(input)
                .map_err(|e| Error::Config(format!("invalid CAS callback URL: {e}")))?;
            self.complete_cas_callback(callback).await
        } else if input.starts_with('/') {
            let callback = self
                .base_url
                .join(input)
                .map_err(|e| Error::Config(format!("invalid CAS callback path: {e}")))?;
            self.complete_cas_callback(callback).await
        } else {
            self.login_cas_ticket(input).await
        }
    }

    /// Finish CAS login using only the CAS service ticket.
    pub async fn login_cas_ticket(&self, ticket: &str) -> Result<LoginOutcome> {
        let method = self.cas_method().await?;
        let mut url = self.base_url.clone();
        url.set_path("/passport/v1/auth/cas");
        url.query_pairs_mut()
            .append_pair("sfDomain", &method.login_domain)
            .append_pair("ticket", ticket.trim());
        self.complete_cas_callback(url).await
    }

    /// Submit an authorization code obtained from a third-party identity
    /// provider (DingTalk, WeCom, Feishu, GovDingTalk, Sangfor ID, or an
    /// OAuth2/SAML provider). Some portals instead use a browser loginUrl;
    /// in that case use `auth_login_url_for_type` + WebView session handoff.
    pub async fn login_third_party_code(
        &self,
        auth_type: &str,
        code: &str,
    ) -> Result<LoginOutcome> {
        let config = self.auth_config(true).await?;
        if config.is_login {
            return self.finish_login().await;
        }
        let method = config
            .methods
            .iter()
            .find(|m| m.auth_type == auth_type)
            .cloned()
            .ok_or_else(|| Error::AuthRequired(format!("no {auth_type} method offered")))?;
        let path = match auth_type {
            "auth/dingtalk" => "/passport/v1/auth/dingtalk",
            "auth/govDingtalk" => "/passport/v1/auth/govDingtalk",
            "auth/qywechat" => "/passport/v1/auth/qywechat",
            "auth/feishu" => "/passport/v1/auth/feishu",
            "auth/sangforId" => "/passport/v1/auth/sangforId",
            "auth/oauth2" => "/passport/v1/auth/oauth2",
            "auth/httpsOauth2" => "/passport/v1/auth/httpsOauth2",
            "auth/saml" => "/passport/v1/auth/saml",
            other => {
                return Err(Error::UnsupportedAuthStep(format!(
                    "third-party code login is not implemented for {other}"
                )))
            }
        };
        let body = json!({
            "code": code,
            "authId": method.auth_id,
        });
        let resp = self
            .request_raw(Method::POST, path, &[], Some(&body), None, false)
            .await?;
        let resp_code = resp.get("code").and_then(Value::as_i64).unwrap_or(-1);
        let message = resp
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let data = resp.get("data").cloned().unwrap_or(Value::Null);
        if resp_code != 0 {
            return Err(Error::Portal {
                code: resp_code,
                message,
                data: Some(data),
            });
        }
        if let Some(ticket) = data
            .get("ticket")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
        {
            let next_service = data
                .get("nextService")
                .and_then(Value::as_str)
                .unwrap_or("auth/authCheck")
                .to_string();
            let new_rand = data
                .get("antiReplayRand")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            {
                let mut st = self.state.write().await;
                st.ticket = ticket.to_string();
                st.next_service = next_service.clone();
                st.pending = Some(PendingStep {
                    service: next_service,
                    auth_id: String::new(),
                });
                st.username = Some(self.cfg.username.clone());
                if !new_rand.is_empty() {
                    st.anti_replay_rand = new_rand;
                }
            }
            self.report_env().await?;
            self.continue_auth_chain().await
        } else {
            self.apply_step_and_continue(&data).await
        }
    }

    /// Finish login after the WebView has already completed the CAS callback.
    ///
    /// The WebView consumes the one-time CAS service ticket and lands on
    /// `/portal/shortcut.html?data={"ticket":"..."}`. It then exports the
    /// portal cookies plus this portal ticket. We restore the cookies, seed the
    /// portal ticket, and continue the same reportEnv -> authCheck chain.
    pub async fn login_with_webview_session(
        &self,
        session: &WebViewSession,
    ) -> Result<LoginOutcome> {
        let debug = std::env::var_os("SDU_DEBUG").is_some();
        if debug {
            eprintln!(
                "webview-session: restoring {} cookies, portal_ticket_len={}",
                session.cookies.len(),
                session.portal_ticket.len()
            );
            for c in &session.cookies {
                eprintln!(
                    "webview-session: cookie {} host={} scheme={}",
                    c.name, c.host, c.scheme
                );
            }
        }
        let preauth = std::env::var_os("SDU_WEBVIEW_PREAUTH").is_some();
        if preauth {
            if debug {
                eprintln!("webview-session: preauth authConfig before restoring cookies");
            }
            let _ = self.auth_config(true).await?;
        }
        self.restore_cookies(&session.cookies).await?;
        if debug {
            if let Some(header) = self.jar.cookies(&self.base_url) {
                if let Ok(text) = header.to_str() {
                    let names: Vec<&str> = text
                        .split(';')
                        .filter_map(|part| part.trim().split_once('=').map(|(name, _)| name))
                        .collect();
                    eprintln!("webview-session: jar cookie names={names:?}");
                }
            }
        }
        {
            let mut st = self.state.write().await;
            st.ticket = session.portal_ticket.clone();
            st.next_service = "auth/authCheck".into();
            st.pending = Some(PendingStep {
                service: "auth/authCheck".into(),
                auth_id: String::new(),
            });
            st.username = None;
        }
        if !preauth {
            if debug {
                eprintln!("webview-session: authConfig");
            }
            let cookie_header_before = self
                .jar
                .cookies(&self.base_url)
                .and_then(|h| h.to_str().ok().map(str::to_string));
            // Reference CAS flow calls authConfig(mod=true, needTicket=false)
            // after the CAS callback, unlike the initial authConfig request.
            let cfg = self.auth_config_ex(false, true).await?;
            let cookie_header_after = self
                .jar
                .cookies(&self.base_url)
                .and_then(|h| h.to_str().ok().map(str::to_string));
            if debug {
                eprintln!(
                    "webview-session: authConfig isLogin={} methods={}",
                    cfg.is_login,
                    cfg.methods.len()
                );
                eprintln!(
                    "webview-session: authConfig changed cookies={}",
                    cookie_header_before != cookie_header_after
                );
                let parse = |text: Option<String>| -> Vec<(String, String)> {
                    text.unwrap_or_default()
                        .split(';')
                        .filter_map(|part| {
                            part.trim()
                                .split_once('=')
                                .map(|(name, value)| (name.to_string(), value.to_string()))
                        })
                        .collect()
                };
                let before_pairs = parse(cookie_header_before.clone());
                let after_pairs = parse(cookie_header_after.clone());
                let changed: Vec<String> = before_pairs
                    .iter()
                    .filter(|(name, value)| {
                        after_pairs
                            .iter()
                            .any(|(other, other_value)| other == name && other_value != value)
                    })
                    .map(|(name, _)| name.clone())
                    .collect();
                eprintln!("webview-session: changed cookie names={changed:?}");
                eprintln!("webview-session: restoring original WebView cookies again");
                eprintln!("webview-session: reportEnv");
            }
            // authConfig rotates the portal session cookies. By default keep
            // the rotated cookies for reportEnv; an override is available for
            // diagnosis.
            if std::env::var_os("SDU_WEBVIEW_RESTORE_AFTER_AUTH").is_some() {
                self.restore_cookies(&session.cookies).await?;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        let mut attempts = 0;
        loop {
            attempts += 1;
            match self.report_env().await {
                Ok(_) => break,
                Err(Error::Portal { code: 10000004, .. }) if attempts < 15 => {
                    if debug {
                        eprintln!("webview-session: reportEnv session not found; retry {attempts}");
                    }
                    tokio::time::sleep(Duration::from_millis(1000)).await;
                }
                Err(Error::Http(err))
                    if attempts < 15 && (err.is_timeout() || err.is_connect()) =>
                {
                    if debug {
                        eprintln!("webview-session: reportEnv network error; retry {attempts}");
                    }
                    tokio::time::sleep(Duration::from_millis(1000)).await;
                }
                Err(err) => return Err(err),
            }
        }
        if debug {
            eprintln!("webview-session: continueAuth");
        }
        self.continue_auth_chain().await
    }

    async fn complete_cas_callback(&self, mut callback: Url) -> Result<LoginOutcome> {
        let base_host = self.base_url.host_str().unwrap_or_default();
        let base_port = self.base_url.port_or_known_default();
        if callback.host_str() != Some(base_host) || callback.port_or_known_default() != base_port {
            return Err(Error::Config(
                "CAS callback host must match the portal host".into(),
            ));
        }
        if callback.path() != "/passport/v1/auth/cas" {
            return Err(Error::Config(
                "CAS callback path must be /passport/v1/auth/cas".into(),
            ));
        }
        let _ticket = callback
            .query_pairs()
            .find(|(k, _)| k == "ticket")
            .map(|(_, v)| v.into_owned())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Error::Config("CAS callback has no ticket parameter".into()))?;
        if self.state.read().await.auth_methods.is_empty() {
            let _ = self.auth_config(true).await?;
        }
        let has_domain = callback.query_pairs().any(|(k, _)| k == "sfDomain");
        if !has_domain {
            let method = self.cas_method().await?;
            callback
                .query_pairs_mut()
                .append_pair("sfDomain", &method.login_domain);
        }

        let (status, location, body) = self.cas_callback_get(&callback).await?;
        if status != StatusCode::FOUND {
            return Err(Error::Protocol(format!(
                "CAS callback expected HTTP 302, got {status}: {}",
                body.chars().take(200).collect::<String>()
            )));
        }
        let location = location
            .ok_or_else(|| Error::Protocol("CAS callback response has no Location".into()))?;
        let redirect = callback
            .join(&location)
            .map_err(|e| Error::Protocol(format!("invalid CAS redirect Location: {e}")))?;
        if redirect.host_str() != Some(base_host) || redirect.port_or_known_default() != base_port {
            return Err(Error::Protocol(
                "CAS redirect host does not match the portal host".into(),
            ));
        }
        let data = redirect
            .query_pairs()
            .find(|(k, _)| k == "data")
            .map(|(_, v)| v.into_owned());
        let data = match data {
            Some(data) => data,
            None => {
                if let Some(err) = redirect
                    .query_pairs()
                    .find(|(k, _)| k == "err_info")
                    .map(|(_, v)| v.into_owned())
                {
                    if let Ok(value) = serde_json::from_str::<Value>(&err) {
                        let code = value.get("errorCode").and_then(Value::as_i64).unwrap_or(-1);
                        let message = value
                            .get("errorMessage")
                            .and_then(Value::as_str)
                            .unwrap_or("CAS login failed")
                            .to_string();
                        return Err(Error::Portal {
                            code,
                            message,
                            data: Some(value),
                        });
                    }
                    return Err(Error::Protocol(format!("CAS login failed: {err}")));
                }
                return Err(Error::Protocol("CAS redirect has no data parameter".into()));
            }
        };
        let value: Value = serde_json::from_str(&data)
            .map_err(|e| Error::Protocol(format!("CAS redirect data is not JSON: {e}")))?;
        let portal_ticket = value
            .get("ticket")
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| Error::Protocol("CAS redirect data has no portal ticket".into()))?
            .to_string();
        {
            let mut st = self.state.write().await;
            st.ticket = portal_ticket;
            st.next_service = "auth/authCheck".into();
            st.pending = Some(PendingStep {
                service: "auth/authCheck".into(),
                auth_id: String::new(),
            });
            st.username = None;
        }
        // Refresh CSRF/anti-MITM state with the CAS session cookies, then
        // follow the same reportEnv -> authCheck -> onlineInfo chain as the
        // password flow.
        let _ = self.auth_config_ex(false, true).await?;
        self.report_env().await?;
        self.continue_auth_chain().await
    }

    async fn cas_callback_get(&self, url: &Url) -> Result<(StatusCode, Option<String>, String)> {
        let mut builder = reqwest::Client::builder()
            .timeout(self.cfg.timeout)
            .cookie_provider(self.jar.clone())
            .redirect(reqwest::redirect::Policy::none());
        if self.cfg.insecure_tls {
            builder = builder.danger_accept_invalid_certs(true);
        }
        let http = builder.build()?;
        let mut headers = HeaderMap::new();
        let ua = self
            .cfg
            .user_agent
            .clone()
            .unwrap_or_else(|| self.cfg.device.user_agent());
        headers.insert(
            USER_AGENT,
            HeaderValue::from_str(&ua)
                .unwrap_or_else(|_| HeaderValue::from_static("sdu-connect/0.1")),
        );
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/plain, */*"),
        );
        let csrf = { self.state.read().await.csrf_token.clone() };
        if !csrf.is_empty() {
            if let Ok(v) = HeaderValue::from_str(&csrf) {
                headers.insert("x-csrf-token", v);
            }
        }
        headers.insert(
            "x-sdp-traceid",
            HeaderValue::from_str(&random_hex_chars(8))
                .unwrap_or_else(|_| HeaderValue::from_static("00000000")),
        );
        let resp = http.get(url.clone()).headers(headers).send().await?;
        let status = resp.status();
        let location = resp
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let text = resp.text().await.unwrap_or_default();
        Ok((status, location, text))
    }

    pub async fn report_env(&self) -> Result<Value> {
        let ticket = { self.state.read().await.ticket.clone() };
        if ticket.is_empty() {
            return Err(Error::Protocol("cannot report env without a ticket".into()));
        }
        let body = self.cfg.device.report_env(&ticket);
        let resp = self
            .request_raw(
                Method::POST,
                "/controller/v1/public/reportEnv",
                &[],
                Some(&body),
                None,
                true,
            )
            .await?;
        Self::ensure_code_zero(&resp)?;
        Ok(resp)
    }

    pub async fn submit_sms(&self, code: &str, skip_secondary_auth: bool) -> Result<LoginOutcome> {
        let pending = self
            .state
            .read()
            .await
            .pending
            .clone()
            .filter(|p| p.service == "auth/sms")
            .ok_or_else(|| Error::Protocol("no pending SMS authentication".into()))?;
        let skip = if skip_secondary_auth { "1" } else { "0" };
        let resp = if pending.auth_id.is_empty() {
            let form = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("code", code)
                .append_pair("skipSecondaryAuth", skip)
                .finish();
            self.request_raw(
                Method::POST,
                "/passport/v1/auth/sms",
                &[("action", "checkcode".into())],
                None,
                Some(form),
                false,
            )
            .await?
        } else {
            let body = json!({
                "isPrevEffect": false,
                "code": code,
                "skipSecondaryAuth": skip,
                "taskId": "",
                "authId": pending.auth_id
            });
            self.request_raw(
                Method::POST,
                "/passport/v1/auth/sms",
                &[("action", "checkcode".into())],
                Some(&body),
                None,
                false,
            )
            .await?
        };
        Self::ensure_code_zero(&resp)?;
        let data = resp.get("data").cloned().unwrap_or(Value::Null);
        self.apply_step_and_continue(&data).await
    }

    pub async fn submit_totp(&self, code: &str, skip_secondary_auth: bool) -> Result<LoginOutcome> {
        let username = { self.state.read().await.username.clone().unwrap_or_default() };
        let body = json!({
            "action": "auth",
            "totpToken": code,
            "isPrevEffect": false,
            "skipSecondaryAuth": if skip_secondary_auth { 1 } else { 0 },
            "username": username
        });
        let resp = self
            .request_raw(
                Method::POST,
                "/passport/v1/auth/token",
                &[],
                Some(&body),
                None,
                false,
            )
            .await?;
        Self::ensure_code_zero(&resp)?;
        let data = resp.get("data").cloned().unwrap_or(Value::Null);
        self.apply_step_and_continue(&data).await
    }

    pub async fn submit_radius(
        &self,
        code: &str,
        service: &str,
        skip_secondary_auth: bool,
    ) -> Result<LoginOutcome> {
        let (username, pub_key, pub_key_exp, rand) = {
            let st = self.state.read().await;
            (
                st.username.clone().unwrap_or_default(),
                st.pub_key.clone(),
                st.pub_key_exp.clone(),
                st.anti_replay_rand.clone(),
            )
        };
        let mut body = serde_json::Map::new();
        if service == "auth/challenge" {
            let encrypted =
                rsa_encrypt_hex(&pub_key, &pub_key_exp, format!("{code}_{rand}").as_bytes())?;
            body.insert("radiusToken".into(), Value::String(encrypted));
        } else {
            body.insert("radiusToken".into(), Value::String(code.to_string()));
            body.insert(
                "skipSecondaryAuth".into(),
                json!(if skip_secondary_auth { 1 } else { 0 }),
            );
        }
        if !username.is_empty() {
            body.insert("username".into(), Value::String(username));
        }
        let path = format!("/passport/v1/{service}");
        let resp = self
            .request_raw(
                Method::POST,
                &path,
                &[],
                Some(&Value::Object(body)),
                None,
                false,
            )
            .await?;
        Self::ensure_code_zero(&resp)?;
        let data = resp.get("data").cloned().unwrap_or(Value::Null);
        self.apply_step_and_continue(&data).await
    }

    async fn request_bind_auth_device(&self, unbind_list: &[String]) -> Result<Value> {
        let body = json!({
            "unbindList": serde_json::to_string(unbind_list)?,
            "reason": ""
        });
        let resp = self
            .request_raw(
                Method::POST,
                "/passport/v1/auth/bindAuthDevice",
                &[],
                Some(&body),
                None,
                false,
            )
            .await?;
        Self::ensure_code_zero(&resp)?;
        Ok(resp)
    }

    /// Complete a `bindAuthDevice` step. Pass the IDs of trusted devices to
    /// unbind (as listed in the `AuthChallenge::BindDevice` raw response).
    pub async fn submit_bind_device(&self, unbind_list: &[String]) -> Result<LoginOutcome> {
        let resp = self.request_bind_auth_device(unbind_list).await?;
        let data = resp.get("data").cloned().unwrap_or(Value::Null);
        let step = Self::step_from_data(&data);
        {
            let mut st = self.state.write().await;
            st.next_service = step.service.clone();
            st.pending = Some(PendingStep {
                service: step.service,
                auth_id: step.auth_id,
            });
        }
        self.continue_auth_chain().await
    }

    pub async fn get_sdp_token(&self) -> Result<Value> {
        let resp = self
            .request_raw(
                Method::GET,
                "/passport/v1/user/getSdpToken",
                &[],
                None,
                None,
                false,
            )
            .await?;
        Self::ensure_code_zero(&resp)?;
        Ok(resp.get("data").cloned().unwrap_or(Value::Null))
    }

    pub async fn logout(&self) -> Result<()> {
        let _ = self
            .request_raw(
                Method::GET,
                "/passport/v1/user/logout",
                &[],
                None,
                None,
                false,
            )
            .await;
        let mut st = self.state.write().await;
        st.is_login = false;
        st.ticket.clear();
        st.sid = None;
        st.next_service.clear();
        st.pending = None;
        Ok(())
    }

    pub async fn query_device(&self) -> Result<QueryDeviceResult> {
        let resp = self
            .request_raw(
                Method::GET,
                "/passport/v1/security/queryDevice",
                &[("status", "trust".into())],
                None,
                None,
                false,
            )
            .await?;
        Self::ensure_code_zero(&resp)?;
        let data = resp.get("data").cloned().unwrap_or(Value::Null);
        Ok(QueryDeviceResult {
            self_id: data
                .get("selfId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            device_trusted: data
                .get("deviceTrusted")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            raw: resp,
        })
    }

    pub async fn trust_device(&self, id_list: &[String]) -> Result<()> {
        let body = json!({ "idList": id_list });
        let resp = self
            .request_raw(
                Method::POST,
                "/passport/v1/security/trustDevice",
                &[],
                Some(&body),
                None,
                false,
            )
            .await?;
        Self::ensure_code_zero(&resp)
    }

    pub async fn untrust_device(&self, id_list: &[String]) -> Result<()> {
        let body = json!({ "idList": id_list });
        let resp = self
            .request_raw(
                Method::POST,
                "/passport/v1/security/untrustDevice",
                &[],
                Some(&body),
                None,
                false,
            )
            .await?;
        Self::ensure_code_zero(&resp)
    }

    pub async fn fetch_client_resource(&self) -> Result<ClientResources> {
        let body = json!({
            "resourceType": {
                "sdpPolicy": {},
                "appList": {},
                "favoriteAppList": {},
                "featureCenter": {},
                "uemSpace": { "params": { "action": "login" } }
            }
        });
        let resp = self
            .request_raw(
                Method::POST,
                "/controller/v1/user/clientResource",
                &[],
                Some(&body),
                None,
                false,
            )
            .await?;
        let host = self.base_url.host_str().unwrap_or_default();
        let resources = ClientResources::from_value(&resp, host)?;
        {
            self.state.write().await.resources = Some(resources.clone());
        }
        Ok(resources)
    }

    pub async fn resources(&self) -> Option<ClientResources> {
        self.state.read().await.resources.clone()
    }

    pub async fn captcha_image(&self) -> Result<Vec<u8>> {
        let query = self.common_query(&[(
            "rnd",
            format!(
                "{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis()
            ),
        )]);
        let url = self.build_url("/passport/v1/public/checkCode", &query);
        let resp = self
            .http
            .get(url)
            .header(
                USER_AGENT,
                self.cfg
                    .user_agent
                    .clone()
                    .unwrap_or_else(|| self.cfg.device.user_agent()),
            )
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(Error::Protocol(format!("captcha HTTP {}", resp.status())));
        }
        Ok(resp.bytes().await?.to_vec())
    }

    /// Low-level escape hatch for newer portal endpoints. The common aTrust
    /// query parameters and Android device headers are attached automatically.
    pub async fn request_json(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<Value> {
        self.request_raw(method, path, query, body, None, false)
            .await
    }

    /// Return a snapshot of the cookie jar for persistence in a caller's secret
    /// store. Do not log these values.
    pub async fn cookies(&self) -> Vec<CookieSnapshot> {
        self.snapshot_cookies().await
    }

    /// Restore a previously persisted cookie jar.
    pub async fn restore_cookies(&self, cookies: &[CookieSnapshot]) -> Result<()> {
        let mut url = self.base_url.clone();
        url.set_path("/");
        for c in cookies {
            let secure = if c.scheme == "http" { "" } else { "; Secure" };
            self.jar
                .add_cookie_str(&format!("{}={}; Path=/{secure}", c.name, c.value), &url);
        }
        Ok(())
    }

    pub async fn is_online(&self) -> bool {
        self.online_info()
            .await
            .map(|i| i.is_online)
            .unwrap_or(false)
    }

    /// Re-read the portal auth config without requesting a new ticket. Returns
    /// whether the server still considers the current cookie session online.
    pub async fn refresh_session(&self) -> Result<bool> {
        let config = self.auth_config(false).await?;
        Ok(config.is_login)
    }

    pub(crate) async fn tunnel_credentials(&self) -> Result<(String, String, String, String)> {
        let st = self.state.read().await;
        let sid = st
            .sid
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or(Error::NotOnline)?;
        let username = st
            .username
            .clone()
            .unwrap_or_else(|| self.cfg.username.clone());
        Ok((
            sid,
            username,
            st.connection_id.clone(),
            st.tunnel_sign_key_hex.clone(),
        ))
    }
}
