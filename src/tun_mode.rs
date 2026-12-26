//! Windows TUN mode built on hev-socks5-tunnel (the `tun2socks` crate).
//!
//! The helper creates a Wintun adapter, maps DNS to fake IPs, and forwards TCP
//! connections to the local aTrust SOCKS5 proxy. Route changes require
//! Administrator privileges.

use std::process::Command;
use std::thread::JoinHandle;

use crate::error::{Error, Result};

pub struct TunHandle {
    thread: Option<JoinHandle<()>>,
    orig_if: String,
    orig_gw: String,
    bypass_routes: Vec<String>,
}

impl TunHandle {
    pub fn stop(mut self) {
        tun2socks::quit();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let mut ps = String::from(
            "$ErrorActionPreference='SilentlyContinue';\
             Remove-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceAlias 'aTrustMe' -Confirm:$false | Out-Null;\
             ",
        );
        for prefix in &self.bypass_routes {
            ps.push_str(&format!(
                "Remove-NetRoute -DestinationPrefix '{prefix}' -InterfaceIndex {} -NextHop '{}' -Confirm:$false | Out-Null;",
                self.orig_if, self.orig_gw
            ));
        }
        let _ = run_powershell(&ps);
    }
}

fn run_powershell(script: &str) -> Result<String> {
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .map_err(|e| Error::Config(format!("cannot run PowerShell: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(Error::Config(format!(
            "TUN route setup failed: {} {}",
            stdout.trim(),
            stderr.trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Start the Wintun adapter and redirect IPv4 traffic through it.
///
/// `bypass_ips` should contain the portal IP and every aTrust node IP so the
/// SDK's own tunnel connection does not loop through the TUN adapter.
pub fn start(socks_port: u16, bypass_ips: &[String]) -> Result<TunHandle> {
    let mut config = format!(
        "tunnel:\n  name: aTrustMe\n  mtu: 1500\n  multi-queue: false\n  ipv4: 198.18.0.1\n  icmp: 'reply'\n\
         socks5:\n  port: {socks_port}\n  address: 127.0.0.1\n  udp: 'udp'\n\
         mapdns:\n  address: 198.18.0.2\n  port: 53\n  network: 100.64.0.0\n  netmask: 255.192.0.0\n  cache-size: 10000\n\
         misc:\n  log-level: warn\n"
    );
    if config.is_empty() {
        config.clear();
    }
    let thread_config = config.clone();
    let thread = std::thread::spawn(move || {
        let _ = tun2socks::main_from_str(&thread_config, -1);
    });

    let bypass_list = bypass_ips
        .iter()
        .filter(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    let bypass_ps = bypass_list
        .iter()
        .map(|ip| format!("'{ip}'"))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "$ErrorActionPreference='Stop';\
         $tun='aTrustMe';\
         $adapter=$null;\
         for($i=0;$i -lt 100;$i++){{ $adapter=Get-NetAdapter -Name $tun -ErrorAction SilentlyContinue; if($adapter){{break}}; Start-Sleep -Milliseconds 150 }};\
         if(-not $adapter){{ throw 'TUN adapter aTrustMe did not appear' }};\
         $orig=Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object {{$_.InterfaceAlias -ne $tun}} | Sort-Object RouteMetric,InterfaceMetric | Select-Object -First 1;\
         if(-not $orig){{ throw 'No original IPv4 default route found' }};\
         $added=@();\
         foreach($ip in @({bypass_ps})){{ if($ip){{ New-NetRoute -DestinationPrefix \"$ip/32\" -InterfaceIndex $orig.InterfaceIndex -NextHop $orig.NextHop -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null; $added += \"$ip/32\" }} }};\
         Set-NetIPInterface -InterfaceAlias $tun -InterfaceMetric 1 -ErrorAction SilentlyContinue | Out-Null;\
         Set-DnsClientServerAddress -InterfaceAlias $tun -ServerAddresses 198.18.0.2 -ErrorAction SilentlyContinue | Out-Null;\
         New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceAlias $tun -NextHop '0.0.0.0' -RouteMetric 1 -PolicyStore ActiveStore -ErrorAction Stop | Out-Null;\
         [pscustomobject]@{{orig_if=[string]$orig.InterfaceIndex;orig_gw=[string]$orig.NextHop;bypass=$added}} | ConvertTo-Json -Compress"
    );
    let output = match run_powershell(&script) {
        Ok(output) => output,
        Err(err) => {
            tun2socks::quit();
            let _ = thread.join();
            return Err(err);
        }
    };
    let value: serde_json::Value = serde_json::from_str(&output)
        .map_err(|e| Error::Config(format!("invalid TUN route JSON: {e}: {output}")))?;
    let orig_if = value
        .get("orig_if")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let orig_gw = value
        .get("orig_gw")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let bypass_routes = value
        .get("bypass")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Ok(TunHandle {
        thread: Some(thread),
        orig_if,
        orig_gw,
        bypass_routes,
    })
}
