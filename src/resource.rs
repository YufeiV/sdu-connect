use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResourceAddress {
    pub protocol: String,
    pub port: String,
    pub host: String,
    #[serde(default)]
    pub ip: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ResourceApp {
    pub id: String,
    pub name: String,
    pub node_group_id: String,
    pub access_model: String,
    #[serde(default)]
    pub enable_tcp_pref_l3: bool,
    #[serde(default = "default_true")]
    pub addr_pretend: bool,
    #[serde(default)]
    pub addresses: Vec<ResourceAddress>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NodeGroup {
    pub id: String,
    pub wan: Vec<String>,
    pub lan: Vec<String>,
}

impl NodeGroup {
    pub fn preferred_address(&self) -> Option<&str> {
        self.wan
            .first()
            .or_else(|| self.lan.first())
            .map(String::as_str)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClientResources {
    pub apps: Vec<ResourceApp>,
    pub node_groups: Vec<NodeGroup>,
    pub major_node_group: Option<String>,
    pub dns_servers: Vec<String>,
}

impl ClientResources {
    pub fn from_value(value: &Value, server_host: &str) -> Result<Self> {
        let root = value.get("data").unwrap_or(value);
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
        let app_list = get_any(root, &["appList", "AppList"])
            .and_then(|v| get_any(v, &["data", "Data"]))
            .unwrap_or(root);
        let mut apps = Vec::new();
        if let Some(app_info) = get_any(app_list, &["appInfo", "AppInfo"]).and_then(Value::as_array)
        {
            for group in app_info {
                let list = get_any(group, &["apps", "Apps"])
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for app in list {
                    let mut addresses = Vec::new();
                    for addr in get_any(&app, &["addressList", "AddressList"])
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                    {
                        let ip = get_any(addr, &["ip", "IP"])
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        addresses.push(ResourceAddress {
                            protocol: str_field(addr, &["protocol", "Protocol"]),
                            port: str_field(addr, &["port", "Port"]),
                            host: str_field(addr, &["host", "Host"]),
                            ip,
                        });
                    }
                    let addr_pretend = match get_any(&app, &["addrPretend", "AddrPretend"]) {
                        Some(Value::Bool(b)) => *b,
                        Some(Value::Null) | None => true,
                        Some(_) => true,
                    };
                    apps.push(ResourceApp {
                        id: str_field(&app, &["id", "ID"]),
                        name: str_field(&app, &["name", "Name", "appName", "AppName"]),
                        node_group_id: str_field(
                            &app,
                            &["nodeGroupID", "nodeGroupId", "NodeGroupID", "NodeGroupId"],
                        ),
                        access_model: str_field(&app, &["accessModel", "AccessModel"]),
                        enable_tcp_pref_l3: get_any(&app, &["enableTCPPrefL3", "EnableTCPPrefL3"])
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                        addr_pretend,
                        addresses,
                    });
                }
            }
        }

        let config = get_any(app_list, &["config", "Config"])
            .and_then(|v| get_any(v, &["nodeGroupConf", "NodeGroupConf"]));
        let mut major_node_group = None;
        let mut node_groups = Vec::new();
        if let Some(conf) = config {
            major_node_group = get_any(conf, &["majorNodeGroup", "MajorNodeGroup"])
                .map(|v| str_field(v, &["id", "ID"]))
                .filter(|s| !s.is_empty());
            for ng in get_any(conf, &["nodeGroupList", "NodeGroupList"])
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let mut wan = Vec::new();
                let mut lan = Vec::new();
                for ai in get_any(ng, &["addressInfo", "AddressInfo"])
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let mut address = str_field(ai, &["address", "Address"]);
                    if address == "{{sdpcHost}}" {
                        address = server_host.to_string();
                    }
                    if address.is_empty() {
                        continue;
                    }
                    if !address.contains(':') {
                        address.push_str(":441");
                    }
                    match str_field(ai, &["type", "Type"])
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "wan" => wan.push(address),
                        "lan" => lan.push(address),
                        _ => {}
                    }
                }
                node_groups.push(NodeGroup {
                    id: str_field(ng, &["id", "ID"]),
                    wan,
                    lan,
                });
            }
        }

        let mut dns_servers = Vec::new();
        if let Some(policy) =
            get_any(root, &["sdpPolicy", "SdpPolicy"]).and_then(|v| get_any(v, &["data", "Data"]))
        {
            let option = get_any(policy, &["clientOption", "ClientOption"]);
            if let Some(opt) = option {
                let dns = get_any(
                    opt,
                    &["dnsOption", "DNSOption", "dnsOptionV2", "DNSOptionV2"],
                );
                if let Some(dns) = dns {
                    for key in ["firstDNS", "FirstDNS", "secondDNS", "SecondDNS"] {
                        if let Some(s) = dns.get(key).and_then(Value::as_str) {
                            if !s.is_empty() {
                                dns_servers.push(s.to_string());
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            apps,
            node_groups,
            major_node_group,
            dns_servers,
        })
    }

    pub fn node_address(&self, node_group_id: &str) -> Option<String> {
        let group = self
            .node_groups
            .iter()
            .find(|g| g.id == node_group_id)
            .or_else(|| {
                self.major_node_group
                    .as_deref()
                    .and_then(|id| self.node_groups.iter().find(|g| g.id == id))
            })
            .or_else(|| self.node_groups.first());
        group
            .and_then(|g| g.preferred_address())
            .map(str::to_string)
    }

    pub fn find_app(&self, host: &str, port: u16) -> Option<&ResourceApp> {
        self.apps.iter().find(|app| app.matches(host, port))
    }
}

impl ResourceApp {
    pub fn matches(&self, host: &str, port: u16) -> bool {
        self.addresses.iter().any(|a| a.matches(host, port))
    }
}

impl ResourceAddress {
    pub fn matches(&self, host: &str, port: u16) -> bool {
        let proto = self.protocol.to_ascii_lowercase();
        if !(proto == "tcp" || proto == "all" || proto.is_empty()) {
            return false;
        }
        if !port_in_range(port, &self.port) {
            return false;
        }
        if self.ip.iter().any(|ip| ip == host) {
            return true;
        }
        host_matches(&self.host, host) || self.ip.iter().any(|ip| host_matches(ip, host))
    }
}

fn port_in_range(port: u16, spec: &str) -> bool {
    let spec = spec.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("all") {
        return true;
    }
    if let Some((a, b)) = spec.split_once('-') {
        let (Ok(a), Ok(b)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) else {
            return false;
        };
        return (a..=b).contains(&port);
    }
    spec.parse::<u16>().map(|p| p == port).unwrap_or(false)
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim();
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if pattern.is_empty() {
        return false;
    }
    let p = pattern.to_ascii_lowercase();
    if p == host {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        return host == suffix || host.ends_with(&format!(".{suffix}"));
    }
    if let Some((min, max)) = p.split_once('-') {
        if let (Some(a), Some(b)) = (ipv4_to_u32(min), ipv4_to_u32(max)) {
            if let Some(h) = ipv4_to_u32(&host) {
                return h >= a && h <= b;
            }
        }
    }
    if let Some((net, prefix)) = p.split_once('/') {
        if let (Some(a), Ok(bits)) = (ipv4_to_u32(net), prefix.parse::<u32>()) {
            if let Some(h) = ipv4_to_u32(&host) {
                if bits <= 32 {
                    let mask = if bits == 0 {
                        0
                    } else {
                        u32::MAX << (32 - bits)
                    };
                    return (a & mask) == (h & mask);
                }
            }
        }
    }
    false
}

fn ipv4_to_u32(s: &str) -> Option<u32> {
    let parts: Vec<_> = s.trim().split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = 0u32;
    for part in parts {
        let n: u8 = part.parse().ok()?;
        out = (out << 8) | n as u32;
    }
    Some(out)
}

fn get_any<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    let obj = value.as_object()?;
    keys.iter().find_map(|k| obj.get(*k))
}

fn str_field(value: &Value, keys: &[&str]) -> String {
    get_any(value, keys)
        .and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .unwrap_or_default()
}
