use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use native_tls::TlsConnector as NativeTlsConnector;
use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_native_tls::TlsConnector;

use crate::crypto::{hmac_sha256_hex_upper, sha256_hex_upper};
use crate::error::{Error, Result};

fn split_host_port(addr: &str) -> Result<(String, u16)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| Error::Protocol(format!("invalid IPv6 address: {addr}")))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| Error::Protocol(format!("missing port in {addr}")))?
            .parse()
            .map_err(|_| Error::Protocol(format!("invalid port in {addr}")))?;
        return Ok((host.to_string(), port));
    }
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| Error::Protocol(format!("missing port in {addr}")))?;
    if host.contains(':') {
        return Err(Error::Protocol(format!(
            "IPv6 addresses must be bracketed: {addr}"
        )));
    }
    let port = port
        .parse()
        .map_err(|_| Error::Protocol(format!("invalid port in {addr}")))?;
    Ok((host.to_string(), port))
}

async fn tls_connect(
    addr: &str,
    timeout: Duration,
) -> Result<tokio_native_tls::TlsStream<TcpStream>> {
    let (host, port) = split_host_port(addr)?;
    let tcp = tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| Error::Protocol(format!("timed out connecting to {addr}")))??;
    tcp.set_nodelay(true).ok();
    let connector = NativeTlsConnector::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|e| Error::Tls(e.to_string()))?;
    let connector = TlsConnector::from(connector);
    let stream = tokio::time::timeout(timeout, connector.connect(&host, tcp))
        .await
        .map_err(|_| Error::Protocol(format!("timed out in TLS handshake with {addr}")))?
        .map_err(|e| Error::Tls(e.to_string()))?;
    Ok(stream)
}

#[derive(Debug, Clone, Serialize)]
struct ProcessInfo<'a> {
    name: &'a str,
    digital_signature: &'a str,
    platform: &'a str,
    fingerprint: &'a str,
    description: &'a str,
    path: &'a str,
    version: &'a str,
    security_env: &'a str,
}

#[derive(Debug, Clone, Serialize)]
struct RuntimeInfo<'a> {
    process: ProcessInfo<'a>,
    process_trusted: &'a str,
}

#[derive(Debug, Clone, Serialize)]
struct ApplicationInfo<'a> {
    runtime: RuntimeInfo<'a>,
}

#[derive(Debug, Clone, Serialize)]
struct EnvInfo<'a> {
    application: ApplicationInfo<'a>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct TcpAuthRequest<'a> {
    sid: &'a str,
    app_id: &'a str,
    url: &'a str,
    device_id: &'a str,
    connection_id: &'a str,
    proc_hash: &'a str,
    user_name: &'a str,
    rc_applied_info: u32,
    lang: &'a str,
    dest_addr: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    dest_ip: Option<&'a str>,
    env: EnvInfo<'a>,
    #[serde(rename = "xRequestSig")]
    x_request_sig: &'a str,
}

#[derive(Debug, Clone)]
pub struct TcpTunnelAuth {
    pub sid: String,
    pub app_id: String,
    pub url: String,
    pub device_id: String,
    pub connection_id: String,
    pub proc_hash: String,
    pub user_name: String,
    pub lang: String,
    pub dest_addr: String,
    pub dest_ip: Option<String>,
    pub process_name: String,
    pub process_path: String,
    pub process_platform: String,
    pub process_version: String,
    pub security_env: String,
}

impl TcpTunnelAuth {
    /// Build an Android-like process description for the target application.
    #[allow(clippy::too_many_arguments)]
    pub fn android(
        sid: impl Into<String>,
        user_name: impl Into<String>,
        device_id: impl Into<String>,
        connection_id: impl Into<String>,
        app_id: impl Into<String>,
        dest_addr: impl Into<String>,
        dest_ip: Option<String>,
        lang: impl Into<String>,
    ) -> Self {
        let proc_name = "com.sangfor.atrust";
        let proc_path = "/data/app/com.sangfor.atrust/base.apk";
        let proc_hash = sha256_hex_upper(proc_path.as_bytes());
        let dest_addr = dest_addr.into();
        Self {
            sid: sid.into(),
            app_id: app_id.into(),
            url: format!("tcp://{dest_addr}"),
            device_id: device_id.into(),
            connection_id: connection_id.into(),
            proc_hash,
            user_name: user_name.into(),
            lang: lang.into(),
            dest_addr,
            dest_ip,
            process_name: proc_name.into(),
            process_path: proc_path.into(),
            process_platform: "Android".into(),
            process_version: "2.710.2".into(),
            security_env: "normal".into(),
        }
    }

    pub fn to_signed_json(&self, sign_key: &[u8]) -> Result<Vec<u8>> {
        let env = EnvInfo {
            application: ApplicationInfo {
                runtime: RuntimeInfo {
                    process: ProcessInfo {
                        name: &self.process_name,
                        digital_signature: "TrustAppClosed",
                        platform: &self.process_platform,
                        fingerprint: &self.proc_hash,
                        description: "TrustAppClosed",
                        path: &self.process_path,
                        version: &self.process_version,
                        security_env: &self.security_env,
                    },
                    process_trusted: "TRUSTED",
                },
            },
        };
        let mut req = TcpAuthRequest {
            sid: &self.sid,
            app_id: &self.app_id,
            url: &self.url,
            device_id: &self.device_id,
            connection_id: &self.connection_id,
            proc_hash: &self.proc_hash,
            user_name: &self.user_name,
            rc_applied_info: 0,
            lang: &self.lang,
            dest_addr: &self.dest_addr,
            dest_ip: self.dest_ip.as_deref(),
            env,
            x_request_sig: "",
        };
        let unsigned = serde_json::to_vec(&req)?;
        let sig = hmac_sha256_hex_upper(sign_key, &unsigned);
        req.x_request_sig = &sig;
        Ok(serde_json::to_vec(&req)?)
    }
}

pub fn encode_tcp_destination(host: &str, port: u16, zero_rtt: bool) -> Result<Vec<u8>> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&[0x05, 0x01, if zero_rtt { 0x01 } else { 0x00 }]);
    if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                msg.push(0x01);
                msg.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                msg.push(0x04);
                msg.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let bytes = host.as_bytes();
        if bytes.len() > 255 {
            return Err(Error::Protocol("destination host name is too long".into()));
        }
        msg.push(0x03);
        msg.push(bytes.len() as u8);
        msg.extend_from_slice(bytes);
    }
    msg.extend_from_slice(&port.to_be_bytes());
    Ok(msg)
}

pub struct TunnelStream {
    inner: tokio_native_tls::TlsStream<TcpStream>,
    framed: bool,
    read_buf: Vec<u8>,
    read_pos: usize,
    header: [u8; 4],
    header_pos: usize,
    frame_remaining: usize,
    pending_write: Vec<u8>,
    pending_write_pos: usize,
    pending_payload_len: usize,
    close_pos: usize,
    close_sent: bool,
    reuse: bool,
    closed: bool,
}

impl TunnelStream {
    pub fn is_framed(&self) -> bool {
        self.framed
    }

    pub fn is_reused(&self) -> bool {
        self.reuse
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_write_pos < self.pending_write.len() {
            let pos = self.pending_write_pos;
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending_write[pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "tunnel write returned zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.pending_write_pos += n,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if me.read_pos < me.read_buf.len() {
            let n = buf.remaining().min(me.read_buf.len() - me.read_pos);
            buf.put_slice(&me.read_buf[me.read_pos..me.read_pos + n]);
            me.read_pos += n;
            if me.read_pos == me.read_buf.len() {
                me.read_buf.clear();
                me.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if !me.framed {
            return Pin::new(&mut me.inner).poll_read(cx, buf);
        }
        loop {
            if me.frame_remaining > 0 {
                let max = buf.remaining().min(me.frame_remaining).min(8192);
                let mut tmp = [0u8; 8192];
                let mut rb = ReadBuf::new(&mut tmp[..max]);
                match Pin::new(&mut me.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
                let n = rb.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "tunnel ended inside a frame",
                    )));
                }
                buf.put_slice(rb.filled());
                me.frame_remaining -= n;
                return Poll::Ready(Ok(()));
            }
            if me.header_pos < 4 {
                let mut rb = ReadBuf::new(&mut me.header[me.header_pos..]);
                match Pin::new(&mut me.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {}
                }
                let n = rb.filled().len();
                if n == 0 {
                    return Poll::Ready(Ok(())); // clean EOF before next header
                }
                me.header_pos += n;
                if me.header_pos < 4 {
                    continue;
                }
                let header = me.header;
                me.header_pos = 0;
                if header[0] != 0x01 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected tunnel frame header: {:02x?}", header),
                    )));
                }
                if header[1] == 0x01 {
                    me.closed = true;
                    return Poll::Ready(Ok(())); // EOF
                }
                if header[1] != 0x00 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected tunnel frame type: {:02x?}", header),
                    )));
                }
                me.frame_remaining = u16::from_be_bytes([header[2], header[3]]) as usize;
                if me.frame_remaining == 0 {
                    continue;
                }
            }
        }
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !me.framed {
            return Pin::new(&mut me.inner).poll_write(cx, buf);
        }
        if !me.pending_write.is_empty() {
            match me.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
            let n = me.pending_payload_len;
            me.pending_write.clear();
            me.pending_write_pos = 0;
            me.pending_payload_len = 0;
            return Poll::Ready(Ok(n));
        }
        let chunk_len = buf.len().min(0xFFFF);
        let mut frame = Vec::with_capacity(4 + chunk_len);
        frame.push(0x01);
        frame.push(0x00);
        frame.extend_from_slice(&(chunk_len as u16).to_be_bytes());
        frame.extend_from_slice(&buf[..chunk_len]);
        me.pending_write = frame;
        me.pending_write_pos = 0;
        me.pending_payload_len = chunk_len;
        match me.poll_flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                me.pending_write.clear();
                me.pending_write_pos = 0;
                me.pending_payload_len = 0;
                Poll::Ready(Ok(chunk_len))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.poll_flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if me.framed && !me.close_sent {
            let close = [0x01, 0x01, 0x00, 0x00];
            while me.close_pos < close.len() {
                match Pin::new(&mut me.inner).poll_write(cx, &close[me.close_pos..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "tunnel close frame write returned zero",
                        )))
                    }
                    Poll::Ready(Ok(n)) => me.close_pos += n,
                }
            }
            me.close_sent = true;
        }
        Pin::new(&mut me.inner).poll_shutdown(cx)
    }
}

async fn read_u16_len_json<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Result<Value> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let len = u16::from_be_bytes(len) as usize;
    if len > 16 * 1024 {
        return Err(Error::Protocol("tunnel auth response is too large".into()));
    }
    let mut data = vec![0u8; len];
    stream.read_exact(&mut data).await?;
    Ok(serde_json::from_slice(&data)?)
}

/// Open a TCP connection through an aTrust node using the protocol implemented
/// by the official Android client's TCP tunnel gateway.
pub async fn connect_tunnel(
    node_addr: &str,
    auth: &TcpTunnelAuth,
    sign_key: &[u8],
    zero_rtt: bool,
    timeout: Duration,
) -> Result<TunnelStream> {
    let mut stream = tls_connect(node_addr, timeout).await?;
    let json = auth.to_signed_json(sign_key)?;
    if json.len() > u16::MAX as usize {
        return Err(Error::Protocol(
            "TCP tunnel auth request is too large".into(),
        ));
    }
    let host_port = auth
        .dest_addr
        .rsplit_once(':')
        .ok_or_else(|| Error::Protocol("destination address has no port".into()))?;
    let port: u16 = host_port
        .1
        .parse()
        .map_err(|_| Error::Protocol("invalid destination port".into()))?;
    let dest = encode_tcp_destination(host_port.0.trim_matches(['[', ']']), port, zero_rtt)?;
    let mut init = Vec::with_capacity(7 + json.len() + dest.len());
    init.extend_from_slice(&[0x05, 0x01, 0x81, 0x53, 0x03]);
    init.extend_from_slice(&(json.len() as u16).to_be_bytes());
    init.extend_from_slice(&json);
    init.extend_from_slice(&dest);
    stream.write_all(&init).await?;
    stream.flush().await?;

    let mut hello = [0u8; 2];
    stream.read_exact(&mut hello).await?;
    if hello != [0x05, 0x81] {
        return Err(Error::Protocol(format!(
            "unexpected tunnel server hello: {:02x?}",
            hello
        )));
    }
    let mut auth_header = [0u8; 2];
    stream.read_exact(&mut auth_header).await?;
    if auth_header != [0x53, 0x00] {
        return Err(Error::Protocol(format!(
            "unexpected tunnel auth header: {:02x?}",
            auth_header
        )));
    }
    let resp = read_u16_len_json(&mut stream).await?;
    let code = resp.get("code").and_then(Value::as_i64).unwrap_or(-1);
    if code != 0 {
        return Err(Error::Portal {
            code,
            message: resp
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            data: Some(resp),
        });
    }
    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 0x05 {
        return Err(Error::Protocol(format!(
            "unexpected SOCKS5 reply version: {}",
            reply[0]
        )));
    }
    let status = reply[1];
    let reuse = reply[2] == 0x01;
    if status != 0 {
        return Err(Error::Protocol(format!(
            "tunnel connect failed with SOCKS5 status 0x{status:02x}"
        )));
    }
    let extra = match reply[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            len[0] as usize + 2
        }
        other => {
            return Err(Error::Protocol(format!(
                "unexpected tunnel bind address type 0x{other:02x}"
            )))
        }
    };
    let mut discard = vec![0u8; extra];
    stream.read_exact(&mut discard).await?;
    Ok(TunnelStream {
        inner: stream,
        // The reference client uses raw TLS bytes when zero-RTT is disabled,
        // and 4-byte framed messages only when zero-RTT is enabled.
        framed: zero_rtt,
        read_buf: Vec::new(),
        read_pos: 0,
        header: [0; 4],
        header_pos: 0,
        frame_remaining: 0,
        pending_write: Vec::new(),
        pending_write_pos: 0,
        pending_payload_len: 0,
        close_pos: 0,
        close_sent: false,
        reuse: zero_rtt && reuse,
        closed: false,
    })
}
