mod stream;
mod udp;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::sync::lock;
use concord_common::{
    Address, BoxStream, DialCx, DialEnv, HostResolver, Initiator, IpVersion, Outbound,
    OutboundInfo, OutboundKind, PacketSession, RawSocket, SockOpts, Tasks,
};
use concord_config::proxy::{ProxyDef, WeftOpts};
use concord_weft::{Host, LogLevel, Node, NodeConfig, ip_version_code};

use self::stream::{StreamWakers, WeftStream};
use self::udp::{UdpWaker, WeftPacketSession};
use crate::ctx::{BuildCtx, BuildError, Underlay};
use crate::node::Egress;

pub fn build(
    def: &ProxyDef,
    opts: &WeftOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let egress = Egress::new(&def.name, &def.common);
    let ip_version = egress.version();
    let share = format!(
        "{}/{}/{}",
        def.common.interface_name,
        def.common.routing_mark,
        ip_version_code(ip_version)
    );
    let config = NodeConfig {
        name: def.name.clone(),
        user: opts.user.clone(),
        password: opts.password.clone(),
        chain_password: opts.chain_password.clone(),
        entries: opts.entries.clone(),
        paths: opts.paths,
        hop: opts.hop.clone(),
        always_on: opts.always_on,
        look: opts.look.clone(),
        look_name: opts.look_name.clone(),
        ip_version: ip_version_code(ip_version),
        share,
    };
    let info = OutboundInfo {
        name: Arc::from(def.name.as_str()),
        kind: OutboundKind::Weft,
        addr: Arc::from(opts.first_entry().unwrap_or_default()),
        udp: true,
        provider: None,
        ip_version,
    };
    let outbound = Arc::new(Weft {
        info,
        egress,
        config,
        underlay: ctx.underlay.clone(),
        tasks: ctx.tasks.clone(),
        node: Mutex::new(None),
    });
    if opts.always_on {
        let start_node = Arc::clone(&outbound);
        ctx.tasks.spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if let Ok(node) = start_node.ensure_node(None) {
                node.start();
            }
        });
    }
    Ok(outbound)
}

struct Weft {
    info: OutboundInfo,
    egress: Egress,
    config: NodeConfig,
    underlay: Underlay,
    tasks: Tasks,
    node: Mutex<Option<Arc<Node>>>,
}

impl Weft {
    fn ensure_node(&self, fallback_env: Option<&DialEnv>) -> io::Result<Arc<Node>> {
        let mut slot = lock(&self.node);
        if let Some(existing) = slot.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let env = self
            .underlay
            .env()
            .or(fallback_env)
            .ok_or_else(|| io::Error::other("weft: dial environment is not ready"))?
            .clone();
        let resolver = self
            .underlay
            .outside_mesh()
            .cloned()
            .unwrap_or_else(|| Arc::clone(&env.resolver));
        let sock_opts = self.egress.sock_opts(&env);
        let host = Arc::new(ConcordWeftHost {
            name: Arc::clone(&self.info.name),
            env,
            resolver,
            sock_opts,
            tasks: self.tasks.clone(),
        });
        let opened = Arc::new(Node::open(&self.config, host)?);
        *slot = Some(Arc::clone(&opened));
        Ok(opened)
    }
}

struct ConcordWeftHost {
    name: Arc<str>,
    env: DialEnv,
    resolver: Arc<dyn HostResolver>,
    sock_opts: SockOpts,
    tasks: Tasks,
}

impl Host for ConcordWeftHost {
    fn resolve(&self, host: &str, version: IpVersion) -> Option<Vec<IpAddr>> {
        let resolver = Arc::clone(&self.resolver);
        let host = host.to_string();
        let (tx, rx) = mpsc::sync_channel(1);
        self.tasks.spawn(async move {
            let result = resolver.lookup(&host, version, Initiator::Proxy).await.ok();
            let _ = tx.send(result);
        });
        let found = rx.recv().ok()??;
        let mut out = Vec::new();
        match version {
            IpVersion::Ipv4 => out.extend(found.v4),
            IpVersion::Ipv6 => out.extend(found.v6),
            IpVersion::Ipv6Prefer => {
                out.extend(found.v6);
                out.extend(found.v4);
            }
            IpVersion::Dual | IpVersion::Ipv4Prefer => {
                out.extend(found.v4);
                out.extend(found.v6);
            }
        }
        (!out.is_empty()).then_some(out)
    }

    fn prepare_socket(&self, socket: RawSocket, ipv6: bool, dest: Option<&str>) -> bool {
        let dest_ip = dest
            .and_then(|text| text.parse::<SocketAddr>().ok())
            .map(|addr| addr.ip())
            .filter(|ip| !ip.is_unspecified());
        let sockets = Arc::clone(&self.env.sockets);
        let sock_opts = self.sock_opts.clone();
        let name = Arc::clone(&self.name);
        let (tx, rx) = mpsc::sync_channel(1);
        drop(self.tasks.spawn_blocking(move || {
            let ok = match sockets.prepare_foreign(socket, ipv6, dest_ip, &sock_opts) {
                Ok(()) => true,
                Err(err) => {
                    tracing::warn!("[Weft]({name}) preparing socket failed: {err}");
                    false
                }
            };
            let _ = tx.send(ok);
        }));
        rx.recv().unwrap_or(false)
    }

    fn log(&self, level: LogLevel, line: &str) {
        match level {
            LogLevel::Warn => tracing::warn!("[Weft]({}) {line}", self.name),
            LogLevel::Info => tracing::info!("[Weft]({}) {line}", self.name),
            LogLevel::Debug => tracing::debug!("[Weft]({}) {line}", self.name),
        }
    }
}

#[async_trait]
impl Outbound for Weft {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let node = self.ensure_node(Some(cx.env))?;
        let (host, port) = match dst {
            Address::Socket(addr) => (addr.ip().to_string(), addr.port()),
            Address::Domain(host, port) => (host.to_string(), *port),
        };
        let timeout = cx.remaining();
        let wakers = Arc::new(StreamWakers::default());
        let cb_wakers = Arc::clone(&wakers);
        let dial_node = Arc::clone(&node);
        let conn = self
            .tasks
            .spawn_blocking(move || {
                dial_node.dial_tcp(
                    &host,
                    port,
                    timeout,
                    Box::new(move |events| cb_wakers.wake(events)),
                )
            })
            .await
            .map_err(|err| io::Error::other(format!("weft dial task failed: {err}")))??;
        Ok(Box::new(WeftStream::new(conn, wakers, node)))
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        _dst: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let node = self.ensure_node(Some(cx.env))?;
        let waker = Arc::new(UdpWaker::default());
        let cb_waker = Arc::clone(&waker);
        let open_node = Arc::clone(&node);
        let assoc = self
            .tasks
            .spawn_blocking(move || {
                open_node.open_udp(Box::new(move |events| cb_waker.wake(events)))
            })
            .await
            .map_err(|err| io::Error::other(format!("weft udp task failed: {err}")))??;
        Ok(Arc::new(WeftPacketSession::new(assoc, waker, node)))
    }
}
