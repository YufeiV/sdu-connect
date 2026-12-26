//! Live, unauthenticated probe of a real aTrust portal.
//! Usage: cargo run --example live_probe -- https://vpn.sdu.edu.cn

use sdu_connect::{
    fetch_process_rules, fetch_spa_config, fetch_terminal_policy, AtrustClient, AtrustConfig,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let server = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://vpn.sdu.edu.cn".to_string());
    let client = AtrustClient::new(
        AtrustConfig::new(&server, "probe")
            .insecure_tls(false)
            .lang("zh-CN"),
    )?;
    let cfg = client.auth_config(true).await?;
    println!(
        "authConfig: methods={} defaultDomain={} isLogin={} csrf={} pubKeyLen={} antiReplayRand={}",
        cfg.methods.len(),
        cfg.default_domain,
        cfg.is_login,
        !cfg.csrf_token.is_empty(),
        cfg.pub_key.len(),
        !cfg.anti_replay_rand.is_empty()
    );
    for m in &cfg.methods {
        println!(
            "  method authId={} authType={} authName={} loginDomain={} loginUrl={}",
            m.auth_id, m.auth_type, m.auth_name, m.login_domain, m.login_url
        );
    }
    match client.online_info().await {
        Ok(info) => println!(
            "onlineInfo: username={} isOnline={}",
            info.username, info.is_online
        ),
        Err(e) => println!("onlineInfo (unauthenticated): {e}"),
    }
    match client.fetch_client_resource().await {
        Ok(r) => println!(
            "clientResource: apps={} nodes={}",
            r.apps.len(),
            r.node_groups.len()
        ),
        Err(e) => println!("clientResource (unauthenticated): {e}"),
    }
    match fetch_spa_config(&client).await {
        Ok(s) => println!("spaConfig: enabled={} seeds={}", s.enabled, s.seeds.len()),
        Err(e) => println!("spaConfig (unauthenticated): {e}"),
    }
    match fetch_terminal_policy(&client).await {
        Ok(p) => println!("policyInfo: appPolicies={}", p.app_policies.len()),
        Err(e) => println!("policyInfo (unauthenticated): {e}"),
    }
    match fetch_process_rules(&client).await {
        Ok(r) => println!("appProcessRules: rules={}", r.rules.len()),
        Err(e) => println!("appProcessRules (unauthenticated): {e}"),
    }
    match client.query_device().await {
        Ok(d) => println!(
            "queryDevice: selfId={} trusted={}",
            d.self_id, d.device_trusted
        ),
        Err(e) => println!("queryDevice (unauthenticated): {e}"),
    }
    Ok(())
}
