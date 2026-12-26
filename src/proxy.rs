use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use url::Url;

use crate::client::AtrustClient;
use crate::error::{Error, Result};
use crate::tunnel::{connect_tunnel, TcpTunnelAuth, TunnelStream};

pub struct Socks5Proxy {
    pub local_addr: SocketAddr,
    handle: JoinHandle<()>,
}

impl Socks5Proxy {
    pub fn abort(&self) {
        self.handle.abort();
    }
}

pub struct HttpConnectProxy {
    pub local_addr: SocketAddr,
    handle: JoinHandle<()>,
}

impl HttpConnectProxy {
    pub fn abort(&self) {
        self.handle.abort();
    }
}

impl AtrustClient {
    /// Open a TCP stream to a destination that is covered by the portal's
    /// clientResource policy. The connection is carried inside the aTrust
    /// TLS/TCP tunnel and is authenticated as the configured Android device.
    pub async fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        app_id: Option<&str>,
    ) -> Result<TunnelStream> {
        let resources = match self.resources().await {
            Some(r) => r,
            None => self.fetch_client_resource().await?,
        };
        let app = if let Some(id) = app_id {
            resources
                .apps
                .iter()
                .find(|a| a.id == id)
                .cloned()
                .ok_or_else(|| Error::ResourceNotFound {
                    host: id.to_string(),
                    port,
                })?
        } else {
            resources
                .find_app(host, port)
                .cloned()
                .ok_or_else(|| Error::ResourceNotFound {
                    host: host.to_string(),
                    port,
                })?
        };
        let node = resources
            .node_address(&app.node_group_id)
            .ok_or_else(|| Error::Protocol(format!("no aTrust node for app {}", app.id)))?;
        let (sid, username, connection_id, sign_key_hex) = self.tunnel_credentials().await?;
        let sign_key = hex::decode(&sign_key_hex)
            .map_err(|_| Error::Protocol("invalid tunnel signing key".into()))?;
        let dest_addr = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let auth = TcpTunnelAuth::android(
            sid,
            username,
            self.config().device.device_id.clone(),
            connection_id,
            app.id,
            dest_addr,
            None,
            self.config().lang.clone(),
        );
        connect_tunnel(
            &node,
            &auth,
            &sign_key,
            self.config().zero_rtt,
            self.config().timeout,
        )
        .await
    }

    /// Bind a local unauthenticated SOCKS5 proxy whose CONNECT requests are
    /// forwarded through the aTrust TCP tunnel.
    pub async fn start_socks5_proxy(self: &Arc<Self>, bind: &str) -> Result<Socks5Proxy> {
        let listener = TcpListener::bind(bind).await?;
        let local_addr = listener.local_addr()?;
        let client = self.clone();
        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _peer)) => {
                        let c = client.clone();
                        tokio::spawn(async move {
                            let _ = handle_socks5(c, stream).await;
                        });
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        });
        Ok(Socks5Proxy { local_addr, handle })
    }

    /// Bind a local HTTP CONNECT proxy. Unlike a forward HTTP proxy, CONNECT
    /// tunnels arbitrary TCP streams (HTTPS, SSH, WebSocket, ...) through the
    /// aTrust TCP tunnel and works with clients that do not support SOCKS5.
    pub async fn start_http_proxy(self: &Arc<Self>, bind: &str) -> Result<HttpConnectProxy> {
        let listener = TcpListener::bind(bind).await?;
        let local_addr = listener.local_addr()?;
        let client = self.clone();
        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _peer)) => {
                        let c = client.clone();
                        tokio::spawn(async move {
                            let _ = handle_http_connect(c, stream).await;
                        });
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                }
            }
        });
        Ok(HttpConnectProxy { local_addr, handle })
    }
}

async fn handle_http_connect(client: Arc<AtrustClient>, mut stream: TcpStream) -> Result<()> {
    stream.set_nodelay(true).ok();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(Error::Protocol("HTTP proxy client closed early".into()));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return Err(Error::Protocol(
                "HTTP proxy request header too large".into(),
            ));
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]);
    let first = head.lines().next().unwrap_or_default();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let (host, port, forward_request) = if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = if let Some(rest) = target.strip_prefix('[') {
            let (h, tail) = rest
                .split_once(']')
                .ok_or_else(|| Error::Protocol("bad IPv6 CONNECT target".into()))?;
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .ok_or_else(|| Error::Protocol("bad CONNECT port".into()))?;
            (h.to_string(), port)
        } else {
            let (h, p) = target
                .rsplit_once(':')
                .ok_or_else(|| Error::Protocol("CONNECT target must be host:port".into()))?;
            (
                h.to_string(),
                p.parse::<u16>()
                    .map_err(|_| Error::Protocol("bad CONNECT port".into()))?,
            )
        };
        (host, port, None)
    } else {
        let url = match Url::parse(target) {
            Ok(url) if url.scheme() == "http" => url,
            _ => {
                stream
                    .write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await?;
                return Ok(());
            }
        };
        let host = url
            .host_str()
            .ok_or_else(|| Error::Protocol("HTTP proxy target has no host".into()))?
            .to_string();
        let port = url.port().unwrap_or(80);
        let mut path = url.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        let mut rebuilt = format!("{method} {path} HTTP/1.1\r\n");
        for line in head.lines().skip(1) {
            if line.is_empty() {
                continue;
            }
            let name = line.split(':').next().unwrap_or_default().trim();
            if name.eq_ignore_ascii_case("proxy-connection")
                || name.eq_ignore_ascii_case("proxy-authorization")
            {
                continue;
            }
            rebuilt.push_str(line);
            rebuilt.push_str("\r\n");
        }
        rebuilt.push_str("\r\n");
        let mut request = rebuilt.into_bytes();
        request.extend_from_slice(&buf[header_end..]);
        (host, port, Some(request))
    };
    let mut tunnel = match client.connect_tcp(&host, port, None).await {
        Ok(t) => t,
        Err(_) => {
            stream
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            return Ok(());
        }
    };
    if let Some(request) = forward_request {
        tunnel.write_all(&request).await?;
        tunnel.flush().await?;
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut tunnel).await;
        let _ = tunnel.shutdown().await;
        return Ok(());
    }
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: sdu-connect\r\n\r\n")
        .await?;
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut tunnel).await;
    let _ = tunnel.shutdown().await;
    Ok(())
}

async fn handle_socks5(client: Arc<AtrustClient>, mut stream: TcpStream) -> Result<()> {
    stream.set_nodelay(true).ok();
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    if greeting[0] != 0x05 {
        return Err(Error::Protocol("not a SOCKS5 client".into()));
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Err(Error::Protocol("bad SOCKS5 request version".into()));
    }
    if req[1] != 0x01 {
        reply(&mut stream, 0x07).await?;
        return Ok(());
    }
    let host = match req[3] {
        0x01 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).to_string()
        }
        0x04 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            Ipv6Addr::from(octets).to_string()
        }
        _ => {
            reply(&mut stream, 0x08).await?;
            return Ok(());
        }
    };
    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);
    let mut tunnel = match client.connect_tcp(&host, port, None).await {
        Ok(t) => t,
        Err(Error::ResourceNotFound { .. }) => {
            reply(&mut stream, 0x02).await?;
            return Ok(());
        }
        Err(_) => {
            reply(&mut stream, 0x05).await?;
            return Ok(());
        }
    };
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut tunnel).await;
    let _ = tunnel.shutdown().await;
    Ok(())
}

async fn reply(stream: &mut TcpStream, code: u8) -> std::io::Result<()> {
    stream
        .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
}
