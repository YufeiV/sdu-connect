//! Terminal-control policy models recovered from the Android SDK.
//!
//! The original app combines Java `VpnService`/UI hooks with native policy
//! evaluation. This module reproduces the policy data model and the decision
//! logic a host application needs; actually blocking screenshots, clipboard,
//! file sharing, network access, or launching apps remains the responsibility
//! of the embedding Android app / OS.

use std::collections::HashMap;

use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::client::AtrustClient;
use crate::endpoints;
use crate::error::{Error, Result};

fn find_key<'a>(value: &'a Value, key: &str, depth: usize) -> Option<&'a Value> {
    if depth == 0 {
        return None;
    }
    if let Some(v) = value.get(key) {
        return Some(v);
    }
    match value {
        Value::Object(map) => map.values().find_map(|v| find_key(v, key, depth - 1)),
        Value::Array(items) => items.iter().find_map(|v| find_key(v, key, depth - 1)),
        _ => None,
    }
}

fn switch_enabled(value: Option<&Value>) -> bool {
    let Some(v) = value else {
        return false;
    };
    if let Some(b) = v.as_bool() {
        return b;
    }
    if let Some(n) = v.as_i64() {
        return n != 0;
    }
    if let Some(s) = v.as_str() {
        return s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("on");
    }
    let obj = v.as_object();
    obj.and_then(|o| o.get("on-off"))
        .or_else(|| obj.and_then(|o| o.get("onOff")))
        .or_else(|| obj.and_then(|o| o.get("enable")))
        .or_else(|| obj.and_then(|o| o.get("enabled")))
        .map(|x| switch_enabled(Some(x)))
        .unwrap_or(false)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PolicySwitch {
    pub enabled: bool,
    pub direction: i64,
    pub settings: Value,
}

impl PolicySwitch {
    pub fn from_value(value: &Value) -> Self {
        let obj = value.as_object();
        let direction = obj
            .and_then(|o| o.get("direction"))
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            })
            .unwrap_or(0);
        let settings = obj
            .and_then(|o| o.get("settings"))
            .cloned()
            .unwrap_or(Value::Null);
        Self {
            enabled: switch_enabled(Some(value)),
            direction,
            settings,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppControlPolicy {
    pub package_name: String,
    pub screen_intercept: PolicySwitch,
    pub watermark: PolicySwitch,
    pub network_isolation: PolicySwitch,
    pub background_blur: PolicySwitch,
    pub share_isolation: PolicySwitch,
    pub clipboard_isolation: PolicySwitch,
    pub file_isolation: PolicySwitch,
    pub app_lock: PolicySwitch,
    pub client_debugger: PolicySwitch,
    #[serde(skip)]
    pub raw: Value,
}

impl Default for AppControlPolicy {
    fn default() -> Self {
        Self {
            package_name: "*".into(),
            screen_intercept: PolicySwitch::default(),
            watermark: PolicySwitch::default(),
            network_isolation: PolicySwitch::default(),
            background_blur: PolicySwitch::default(),
            share_isolation: PolicySwitch::default(),
            clipboard_isolation: PolicySwitch::default(),
            file_isolation: PolicySwitch::default(),
            app_lock: PolicySwitch::default(),
            client_debugger: PolicySwitch::default(),
            raw: Value::Null,
        }
    }
}

impl AppControlPolicy {
    pub fn from_value(package_name: &str, value: &Value) -> Self {
        let sw = |keys: &[&str]| {
            keys.iter()
                .find_map(|k| value.get(*k))
                .map(PolicySwitch::from_value)
                .unwrap_or_default()
        };
        Self {
            package_name: package_name.to_string(),
            screen_intercept: sw(&[
                "androidScreenIntercept",
                "screenIntercept",
                "screen_intercept",
            ]),
            watermark: sw(&["waterMark", "watermark", "waterMarkPolicy"]),
            network_isolation: sw(&["networkIsolation", "network_isolation"]),
            background_blur: sw(&["backgroudBlur", "backgroundBlur", "background_blur"]),
            share_isolation: sw(&["shareIsolation", "share_isolation"]),
            clipboard_isolation: sw(&["clipboardIsolation", "clipboard_isolation"]),
            file_isolation: sw(&["fileIsolation", "file_isolation"]),
            app_lock: sw(&["appLock", "app_lock", "applock"]),
            client_debugger: sw(&["clientDebugger", "client_debugger"]),
            raw: value.clone(),
        }
    }

    pub fn decision(&self) -> ControlDecision {
        let mut reasons = Vec::new();
        if self.screen_intercept.enabled {
            reasons.push("screen_intercept");
        }
        if self.watermark.enabled {
            reasons.push("watermark");
        }
        if self.network_isolation.enabled {
            reasons.push("network_isolation");
        }
        if self.background_blur.enabled {
            reasons.push("background_blur");
        }
        if self.share_isolation.enabled {
            reasons.push("share_isolation");
        }
        if self.clipboard_isolation.enabled {
            reasons.push("clipboard_isolation");
        }
        if self.file_isolation.enabled {
            reasons.push("file_isolation");
        }
        if self.app_lock.enabled {
            reasons.push("app_lock");
        }
        if self.client_debugger.enabled {
            reasons.push("client_debugger");
        }
        ControlDecision {
            allow_launch: !self.app_lock.enabled,
            allow_clipboard: !self.clipboard_isolation.enabled,
            allow_screenshot: !self.screen_intercept.enabled,
            allow_file_share: !self.file_isolation.enabled && !self.share_isolation.enabled,
            allow_network: !self.network_isolation.enabled,
            require_app_lock: self.app_lock.enabled,
            require_background_blur: self.background_blur.enabled,
            watermark_enabled: self.watermark.enabled,
            reasons: reasons.into_iter().map(str::to_string).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ControlDecision {
    pub allow_launch: bool,
    pub allow_clipboard: bool,
    pub allow_screenshot: bool,
    pub allow_file_share: bool,
    pub allow_network: bool,
    pub require_app_lock: bool,
    pub require_background_blur: bool,
    pub watermark_enabled: bool,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WatermarkSettings {
    pub content: String,
    pub user_name: String,
    pub border_color: String,
    pub content_color: String,
    pub font_size: String,
    pub interval_x: String,
    pub interval_y: String,
    pub timestamp_on_off: bool,
    #[serde(skip)]
    pub raw: Value,
}

impl WatermarkSettings {
    pub fn from_value(value: &Value) -> Self {
        let s = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        Self {
            content: s("waterMarkContent"),
            user_name: s("waterMarkUserName"),
            border_color: s("waterMarkBorderColor"),
            content_color: s("waterMarkContentColor"),
            font_size: s("waterMarkFontSize"),
            interval_x: s("waterMarkIntervalX"),
            interval_y: s("waterMarkIntervalY"),
            timestamp_on_off: value
                .get("waterMarkTimestampOnOff")
                .map(|v| switch_enabled(Some(v)))
                .unwrap_or(false),
            raw: value.clone(),
        }
    }

    /// Expand the placeholders used by the Android watermark renderer.
    pub fn render_text(&self, user_name: &str, now: &str) -> String {
        let user = if self.user_name.is_empty() {
            user_name
        } else {
            &self.user_name
        };
        self.content
            .replace("{userName}", user)
            .replace("{username}", user)
            .replace("{user}", user)
            .replace("{time}", now)
            .replace("{date}", now)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TerminalPolicy {
    pub app_policies: HashMap<String, AppControlPolicy>,
    pub default_policy: AppControlPolicy,
    pub watermark: WatermarkSettings,
    #[serde(skip)]
    pub raw: Value,
}

impl TerminalPolicy {
    pub fn from_value(value: &Value) -> Self {
        let root = value.get("data").unwrap_or(value);
        let emm = find_key(root, "emmPolicy", 5).unwrap_or(root);
        let app_map =
            find_key(emm, "emmAppPolicy", 5).or_else(|| find_key(root, "emmAppPolicy", 5));
        let mut app_policies = HashMap::new();
        if let Some(map) = app_map.and_then(Value::as_object) {
            for (package, policy) in map {
                app_policies.insert(
                    package.clone(),
                    AppControlPolicy::from_value(package, policy),
                );
            }
        }
        let default_policy = app_policies
            .get("*")
            .cloned()
            .unwrap_or_else(AppControlPolicy::default);
        let watermark = root
            .get("waterMark")
            .or_else(|| root.get("watermark"))
            .or_else(|| find_key(root, "waterMark", 6))
            .or_else(|| find_key(root, "watermark", 6))
            .map(WatermarkSettings::from_value)
            .unwrap_or_default();
        let mut policy = Self {
            app_policies,
            default_policy,
            watermark,
            raw: value.clone(),
        };
        if let Some(v) = root.get("appLock").or_else(|| find_key(root, "appLock", 2)) {
            policy.default_policy.app_lock = PolicySwitch::from_value(v);
        }
        if let Some(v) = root
            .get("clientDebugger")
            .or_else(|| find_key(root, "clientDebugger", 2))
        {
            policy.default_policy.client_debugger = PolicySwitch::from_value(v);
        }
        policy
    }

    pub fn for_app(&self, package_name: &str) -> &AppControlPolicy {
        self.app_policies
            .get(package_name)
            .or_else(|| self.app_policies.get("*"))
            .unwrap_or(&self.default_policy)
    }

    pub fn evaluate(&self, package_name: &str) -> ControlDecision {
        self.for_app(package_name).decision()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum RuleAction {
    Allow,
    Deny,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcessRule {
    pub package: Option<String>,
    pub process: Option<String>,
    pub action: RuleAction,
    pub enabled: bool,
    #[serde(skip)]
    pub raw: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcessRules {
    pub rules: Vec<ProcessRule>,
    #[serde(skip)]
    pub raw: Value,
}

fn pattern_matches(pattern: &str, value: &str) -> bool {
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    pattern.eq_ignore_ascii_case(value)
}

impl ProcessRules {
    pub fn from_value(value: &Value) -> Self {
        let root = value.get("data").unwrap_or(value);
        let mut items: Vec<&Value> = Vec::new();
        if let Some(arr) = root.as_array() {
            items.extend(arr);
        } else if let Some(arr) = root.get("list").and_then(Value::as_array) {
            items.extend(arr);
        } else if let Some(arr) = root.get("rules").and_then(Value::as_array) {
            items.extend(arr);
        } else if let Some(arr) = root.get("appProcessRules").and_then(Value::as_array) {
            items.extend(arr);
        } else if let Some(arr) = root.get("data").and_then(Value::as_array) {
            items.extend(arr);
        }
        let rules = items
            .into_iter()
            .filter_map(|item| {
                let get = |keys: &[&str]| {
                    keys.iter()
                        .find_map(|k| item.get(*k))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                };
                let package = get(&["packageName", "package", "pkg"]);
                let process = get(&["processName", "process", "name"]);
                if package.is_none() && process.is_none() {
                    return None;
                }
                let raw_action =
                    get(&["action", "ruleType", "type", "result", "effect"]).unwrap_or_default();
                let action = match raw_action.to_ascii_lowercase().as_str() {
                    "allow" | "permit" | "trust" | "1" => RuleAction::Allow,
                    "deny" | "block" | "forbid" | "reject" | "0" => RuleAction::Deny,
                    _ => RuleAction::Unknown,
                };
                let enabled = item
                    .get("enabled")
                    .or_else(|| item.get("enable"))
                    .map(|v| switch_enabled(Some(v)))
                    .unwrap_or(true);
                Some(ProcessRule {
                    package,
                    process,
                    action,
                    enabled,
                    raw: item.clone(),
                })
            })
            .collect();
        Self {
            rules,
            raw: value.clone(),
        }
    }

    /// Evaluate matching rules in order; the last matching rule wins.
    pub fn allows(&self, package: &str, process: &str) -> Option<bool> {
        let mut result = None;
        for rule in &self.rules {
            if !rule.enabled || rule.action == RuleAction::Unknown {
                continue;
            }
            let pkg_ok = rule
                .package
                .as_deref()
                .map(|p| pattern_matches(p, package))
                .unwrap_or(true);
            let proc_ok = rule
                .process
                .as_deref()
                .map(|p| pattern_matches(p, process))
                .unwrap_or(true);
            if pkg_ok && proc_ok {
                result = Some(rule.action == RuleAction::Allow);
            }
        }
        result
    }
}

fn ensure_ok(value: &Value) -> Result<()> {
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

/// Fetch and parse `/controller/v1/public/policyInfo`.
pub async fn fetch_terminal_policy(client: &AtrustClient) -> Result<TerminalPolicy> {
    let value = client
        .request_json(
            Method::GET,
            endpoints::controller::PUBLIC_POLICY_INFO,
            &[],
            None,
        )
        .await?;
    ensure_ok(&value)?;
    Ok(TerminalPolicy::from_value(&value))
}

/// Fetch `/controller/v1/user/appProcessRules` and parse the process rules.
pub async fn fetch_process_rules(client: &AtrustClient) -> Result<ProcessRules> {
    let value = client
        .request_json(
            Method::GET,
            endpoints::controller::USER_APP_PROCESS_RULES,
            &[],
            None,
        )
        .await?;
    ensure_ok(&value)?;
    Ok(ProcessRules::from_value(&value))
}

/// Fetch `/controller/v1/public/endpointStrategy` raw JSON (kept generic
/// because different gateways return different strategy documents).
pub async fn fetch_endpoint_strategy(client: &AtrustClient) -> Result<Value> {
    let value = client
        .request_json(
            Method::GET,
            endpoints::controller::PUBLIC_ENDPOINT_STRATEGY,
            &[],
            None,
        )
        .await?;
    ensure_ok(&value)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_terminal_policy_template() {
        let v = json!({
            "code": 0,
            "data": {
                "emmPolicy": {
                    "data": {
                        "emmAppPolicy": {
                            "com.example.app": {
                                "androidScreenIntercept": {"on-off": "on", "direction": 1, "settings": {}},
                                "waterMark": {"on-off": "on", "direction": 0, "settings": {}},
                                "clipboardIsolation": {"on-off": "on", "direction": 15, "settings": {"allowCopySize": 0}},
                                "fileIsolation": {"on-off": "off", "direction": 0, "settings": {}},
                                "appLock": {"on-off": "on", "direction": 0, "settings": {}}
                            }
                        },
                        "waterMark": {
                            "waterMarkContent": "{userName} {time}",
                            "waterMarkUserName": "",
                            "waterMarkIntervalX": "300",
                            "waterMarkTimestampOnOff": "off"
                        }
                    }
                }
            }
        });
        let policy = TerminalPolicy::from_value(&v);
        let decision = policy.evaluate("com.example.app");
        assert!(!decision.allow_screenshot);
        assert!(!decision.allow_clipboard);
        assert!(decision.allow_file_share);
        assert!(decision.require_app_lock);
        assert!(decision.watermark_enabled);
        assert_eq!(
            policy.watermark.render_text("alice", "2026-01-01"),
            "alice 2026-01-01"
        );
    }

    #[test]
    fn parses_and_evaluates_process_rules() {
        let v = json!({
            "code": 0,
            "data": {"list": [
                {"packageName": "com.example.app", "processName": "com.example.app:*", "action": "allow"},
                {"packageName": "com.example.app", "processName": "com.example.app:debug", "action": "deny"}
            ]}
        });
        let rules = ProcessRules::from_value(&v);
        assert_eq!(
            rules.allows("com.example.app", "com.example.app:main"),
            Some(true)
        );
        assert_eq!(
            rules.allows("com.example.app", "com.example.app:debug"),
            Some(false)
        );
        assert_eq!(rules.allows("other", "x"), None);
    }
}
