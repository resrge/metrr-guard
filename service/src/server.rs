//! UDP and TCP listeners.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::resolver::{Proto, Resolver};

const TCP_IDLE: Duration = Duration::from_secs(10);

/// Bind every address in `listen`. Addresses that fail (no IPv6, port in use)
/// are logged; at least one must succeed.
pub async fn start(listen: &[SocketAddr], resolver: Arc<Resolver>) -> Result<Vec<SocketAddr>> {
    let mut bound = Vec::new();
    for addr in listen {
        match bind(*addr, resolver.clone()).await {
            Ok(()) => {
                tracing::info!("listening on {addr} (udp + tcp)");
                bound.push(*addr);
            }
            Err(e) => tracing::warn!("could not listen on {addr}: {e:#}"),
        }
    }
    if bound.is_empty() {
        bail!(
            "could not listen on any address. Port 53 needs administrator rights, \
             and another DNS program may already be using it."
        );
    }
    Ok(bound)
}

async fn bind(addr: SocketAddr, resolver: Arc<Resolver>) -> Result<()> {
    let udp = Arc::new(UdpSocket::bind(addr).await?);
    let tcp = TcpListener::bind(addr).await?;

    let r = resolver.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let (n, peer) = match udp.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    // Windows reports ICMP "port unreachable" from earlier sends as
                    // a recv error (WSAECONNRESET); just keep going.
                    tracing::debug!("udp recv: {e}");
                    continue;
                }
            };
            let packet = buf[..n].to_vec();
            let (r, udp) = (r.clone(), udp.clone());
            tokio::spawn(async move {
                if let Some(resp) = r.handle(&packet, peer, Proto::Udp).await {
                    let _ = udp.send_to(&resp, peer).await;
                }
            });
        }
    });

    tokio::spawn(async move {
        loop {
            match tcp.accept().await {
                Ok((stream, peer)) => {
                    let r = resolver.clone();
                    tokio::spawn(async move {
                        if let Err(e) = tcp_conn(stream, peer, r).await {
                            tracing::debug!("tcp {peer}: {e}");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!("tcp accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });
    Ok(())
}

async fn tcp_conn(mut stream: TcpStream, peer: SocketAddr, resolver: Arc<Resolver>) -> Result<()> {
    loop {
        let len = match tokio::time::timeout(TCP_IDLE, stream.read_u16()).await {
            Ok(Ok(n)) => n as usize,
            _ => return Ok(()),
        };
        let mut packet = vec![0u8; len];
        tokio::time::timeout(TCP_IDLE, stream.read_exact(&mut packet)).await??;
        if let Some(resp) = resolver.handle(&packet, peer, Proto::Tcp).await {
            let mut out = Vec::with_capacity(resp.len() + 2);
            out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
            out.extend_from_slice(&resp);
            stream.write_all(&out).await?;
        }
    }
}
