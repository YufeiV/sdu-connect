//! # sdu-connect
//!
//! A Rust SDK for Sangfor aTrust networks, built from the Android 2.710.2
//! client's public portal, authentication, resource, and TCP-tunnel protocols.
//!
//! The SDK is deliberately layered:
//!
//! * [`DeviceProfile`] models the Android identity fields collected by
//!   `com.sangfor.sdk.device.DeviceIdCacheManager` and `JniTool`.
//! * [`AtrustClient`] implements the HTTPS portal, password/SMS/TOTP/RADIUS
//!   authentication chain, device trust queries, and client resource discovery.
//! * [`connect_tunnel`] and [`TcpTunnelAuth`] implement the TLS TCP-tunnel
//!   handshake and data framing.
//! * [`Socks5Proxy`] exposes a local SOCKS5 endpoint for arbitrary applications.
//!
//! The crate never claims to bypass server-side policy. Device posture checks,
//! account permissions, resource ACLs, and server authentication remain in force.

pub mod client;
pub mod crypto;
pub mod device;
pub mod endpoints;
pub mod error;
#[cfg(feature = "gui")]
pub mod gui;
pub mod proxy;
pub mod resource;
pub mod spa;
#[cfg(feature = "gui")]
pub mod system_proxy;
pub mod terminal;
#[cfg(all(feature = "tun", windows))]
pub mod tun_mode;
pub mod tunnel;

pub use client::{
    AtrustClient, AtrustConfig, AuthChallenge, AuthConfig, AuthMethod, CookieSnapshot,
    LoginOutcome, LoginSession, OnlineInfo, QueryDeviceResult, WebViewSession,
};
pub use device::DeviceProfile;
pub use error::{Error, Result};
pub use proxy::{HttpConnectProxy, Socks5Proxy};
pub use resource::{ClientResources, NodeGroup, ResourceAddress, ResourceApp};
pub use spa::{
    build_spa_packet, build_spa_packet_with, fetch_spa_config, RawSpaPacket, SpaConfig, SpaKnocker,
    SpaManager, SpaPacketBuilder, SpaSeed, StandardSpaPacket,
};
pub use terminal::{
    fetch_endpoint_strategy, fetch_process_rules, fetch_terminal_policy, AppControlPolicy,
    ControlDecision, PolicySwitch, ProcessRule, ProcessRules, RuleAction, TerminalPolicy,
    WatermarkSettings,
};
pub use tunnel::{connect_tunnel, encode_tcp_destination, TcpTunnelAuth, TunnelStream};
