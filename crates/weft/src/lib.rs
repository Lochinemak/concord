#![allow(
    unsafe_code,
    reason = "the weft transport runs in a Go library behind a C ABI, loaded at run time"
)]

mod host;
mod load;

use std::collections::HashMap;
use std::ffi::{c_char, c_void};
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{IpVersion, RawSocket};
use serde::Serialize;

pub use host::{Host, Io, LogLevel};
pub use load::{LIBRARY_NAME, LoadError};

pub const ABI_VERSION: i32 = 1;
pub const EVENT_READ: i32 = 1;
pub const EVENT_WRITE: i32 = 2;
pub const EVENT_CLOSE: i32 = 4;

const IO_AGAIN: i64 = -1;
const IO_CLOSED: i64 = -3;

const IP_DUAL: i32 = 0;
const IP_V4: i32 = 1;
const IP_V6: i32 = 2;
const IP_V4_PREFER: i32 = 3;
const IP_V6_PREFER: i32 = 4;

const LOG_INFO: i32 = 1;
const LOG_WARN: i32 = 2;

const ERR_BUF_LEN: usize = 512;
const UDP_ADDR_BUF_LEN: usize = 300;

#[repr(C)]
struct Callbacks {
    user: *const c_void,
    resolve:
        unsafe extern "C" fn(*const c_void, *const c_char, usize, i32, *mut c_char, usize) -> i64,
    prepare_socket: unsafe extern "C" fn(*const c_void, i64, i32, *const c_char, usize) -> i32,
    log: unsafe extern "C" fn(*const c_void, i32, *const c_char, usize),
}

type ReadyFn = unsafe extern "C" fn(*const c_void, i32);

pub(crate) type NodeOpenFn =
    unsafe extern "C" fn(*const c_char, usize, *const Callbacks, *mut c_char, *mut usize) -> i64;
pub(crate) type NodeStartFn = unsafe extern "C" fn(i64);
pub(crate) type NodeCloseFn = unsafe extern "C" fn(i64);
pub(crate) type TcpDialFn = unsafe extern "C" fn(
    i64,
    *const c_char,
    usize,
    u16,
    i64,
    ReadyFn,
    *const c_void,
    *mut c_char,
    *mut usize,
) -> i64;
pub(crate) type TcpReadFn = unsafe extern "C" fn(i64, *mut u8, usize) -> i64;
pub(crate) type TcpWriteFn = unsafe extern "C" fn(i64, *const u8, usize) -> i64;
pub(crate) type TcpCloseWriteFn = unsafe extern "C" fn(i64) -> i32;
pub(crate) type TcpCloseFn = unsafe extern "C" fn(i64);
pub(crate) type UdpOpenFn =
    unsafe extern "C" fn(i64, ReadyFn, *const c_void, *mut c_char, *mut usize) -> i64;
pub(crate) type UdpRecvFn =
    unsafe extern "C" fn(i64, *mut u8, usize, *mut c_char, usize, *mut usize) -> i64;
pub(crate) type UdpSendFn =
    unsafe extern "C" fn(i64, *const u8, usize, *const c_char, usize) -> i64;
pub(crate) type UdpCloseFn = unsafe extern "C" fn(i64);

pub(crate) struct Functions {
    pub(crate) node_open: NodeOpenFn,
    pub(crate) node_start: NodeStartFn,
    pub(crate) node_close: NodeCloseFn,
    pub(crate) tcp_dial: TcpDialFn,
    pub(crate) tcp_read: TcpReadFn,
    pub(crate) tcp_write: TcpWriteFn,
    pub(crate) tcp_close_write: TcpCloseWriteFn,
    pub(crate) tcp_close: TcpCloseFn,
    pub(crate) udp_open: UdpOpenFn,
    pub(crate) udp_recv: UdpRecvFn,
    pub(crate) udp_send: UdpSendFn,
    pub(crate) udp_close: UdpCloseFn,
}

pub struct Library {
    pub(crate) fns: Functions,
    pub(crate) _lib: concord_dylib::Library,
}

static LOADED: OnceLock<Result<&'static Library, LoadError>> = OnceLock::new();

impl Library {
    pub fn global() -> Result<&'static Library, io::Error> {
        let res = LOADED.get_or_init(|| load::load().map(|lib| &*Box::leak(Box::new(lib))));
        match res {
            Ok(lib) => Ok(*lib),
            Err(err) => Err(io::Error::other(err.to_string())),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct NodeConfig {
    pub name: String,
    pub user: String,
    pub password: String,
    pub chain_password: String,
    pub entries: Vec<String>,
    pub paths: u8,
    pub hop: String,
    pub always_on: bool,
    pub look: String,
    pub look_name: String,
    pub ip_version: i32,
    pub share: String,
}

pub fn ip_version_code(v: IpVersion) -> i32 {
    match v {
        IpVersion::Dual => IP_DUAL,
        IpVersion::Ipv4 => IP_V4,
        IpVersion::Ipv6 => IP_V6,
        IpVersion::Ipv4Prefer => IP_V4_PREFER,
        IpVersion::Ipv6Prefer => IP_V6_PREFER,
    }
}

fn code_to_ip_version(code: i32) -> IpVersion {
    match code {
        IP_V4 => IpVersion::Ipv4,
        IP_V6 => IpVersion::Ipv6,
        IP_V4_PREFER => IpVersion::Ipv4Prefer,
        IP_V6_PREFER => IpVersion::Ipv6Prefer,
        _ => IpVersion::Dual,
    }
}

type ReadyCallback = Arc<dyn Fn(i32) + Send + Sync>;

static NEXT_TOKEN: AtomicUsize = AtomicUsize::new(1);
static HOSTS: OnceLock<Mutex<HashMap<usize, Arc<dyn Host>>>> = OnceLock::new();
static READIES: OnceLock<Mutex<HashMap<usize, ReadyCallback>>> = OnceLock::new();

fn hosts_map() -> &'static Mutex<HashMap<usize, Arc<dyn Host>>> {
    HOSTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn readies_map() -> &'static Mutex<HashMap<usize, ReadyCallback>> {
    READIES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_host(host: Arc<dyn Host>) -> usize {
    let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
    lock(hosts_map()).insert(token, host);
    token
}

fn unregister_host(token: usize) {
    lock(hosts_map()).remove(&token);
}

fn lookup_host(token: usize) -> Option<Arc<dyn Host>> {
    lock(hosts_map()).get(&token).cloned()
}

fn register_ready(on_ready: Box<dyn Fn(i32) + Send + Sync>) -> usize {
    let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
    lock(readies_map()).insert(token, Arc::from(on_ready));
    token
}

fn unregister_ready(token: usize) {
    lock(readies_map()).remove(&token);
}

fn lookup_ready(token: usize) -> Option<ReadyCallback> {
    lock(readies_map()).get(&token).cloned()
}

pub struct Node {
    lib: &'static Library,
    id: i64,
    host_token: usize,
}

impl Node {
    pub fn open(config: &NodeConfig, host: Arc<dyn Host>) -> io::Result<Self> {
        let lib = Library::global()?;
        let json = serde_json::to_vec(config)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
        let host_token = register_host(host);
        let cb = Callbacks {
            user: host_token as *const c_void,
            resolve: cb_resolve,
            prepare_socket: cb_prepare_socket,
            log: cb_log,
        };
        let mut err_buf = [0u8; ERR_BUF_LEN];
        let mut err_len = err_buf.len();
        // SAFETY: pointers and lengths are valid for the synchronous FFI call; `user` is an opaque token.
        let id = unsafe {
            (lib.fns.node_open)(
                json.as_ptr().cast::<c_char>(),
                json.len(),
                &cb,
                err_buf.as_mut_ptr().cast::<c_char>(),
                &mut err_len,
            )
        };
        if id <= 0 {
            unregister_host(host_token);
            let msg = std::str::from_utf8(&err_buf[..err_len.min(err_buf.len())])
                .unwrap_or("weft node open failed");
            return Err(io::Error::other(msg));
        }
        Ok(Node {
            lib,
            id,
            host_token,
        })
    }

    pub fn start(&self) {
        // SAFETY: `self.id` is a live handle owned by `self`.
        unsafe { (self.lib.fns.node_start)(self.id) };
    }

    pub fn dial_tcp(
        &self,
        host: &str,
        port: u16,
        timeout: Option<Duration>,
        on_ready: Box<dyn Fn(i32) + Send + Sync>,
    ) -> io::Result<TcpConn> {
        let ready_token = register_ready(on_ready);
        let user = ready_token as *const c_void;
        let timeout_ms = timeout
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let mut err_buf = [0u8; ERR_BUF_LEN];
        let mut err_len = err_buf.len();
        // SAFETY: buffers are valid for the call; `user` is an opaque token looked up in `READIES`.
        let id = unsafe {
            (self.lib.fns.tcp_dial)(
                self.id,
                host.as_ptr().cast::<c_char>(),
                host.len(),
                port,
                timeout_ms,
                cb_ready,
                user,
                err_buf.as_mut_ptr().cast::<c_char>(),
                &mut err_len,
            )
        };
        if id <= 0 {
            unregister_ready(ready_token);
            let msg = std::str::from_utf8(&err_buf[..err_len.min(err_buf.len())])
                .unwrap_or("weft tcp dial failed");
            return Err(io::Error::other(msg));
        }
        Ok(TcpConn {
            lib: self.lib,
            id,
            ready_token,
        })
    }

    pub fn open_udp(&self, on_ready: Box<dyn Fn(i32) + Send + Sync>) -> io::Result<UdpAssoc> {
        let ready_token = register_ready(on_ready);
        let user = ready_token as *const c_void;
        let mut err_buf = [0u8; ERR_BUF_LEN];
        let mut err_len = err_buf.len();
        // SAFETY: buffers are valid for the call; `user` is an opaque token looked up in `READIES`.
        let id = unsafe {
            (self.lib.fns.udp_open)(
                self.id,
                cb_ready,
                user,
                err_buf.as_mut_ptr().cast::<c_char>(),
                &mut err_len,
            )
        };
        if id <= 0 {
            unregister_ready(ready_token);
            let msg = std::str::from_utf8(&err_buf[..err_len.min(err_buf.len())])
                .unwrap_or("weft udp open failed");
            return Err(io::Error::other(msg));
        }
        Ok(UdpAssoc {
            lib: self.lib,
            id,
            ready_token,
        })
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        unregister_host(self.host_token);
        // SAFETY: `self.id` is owned by `self` and closed once here.
        unsafe { (self.lib.fns.node_close)(self.id) };
    }
}

pub struct TcpConn {
    lib: &'static Library,
    id: i64,
    ready_token: usize,
}

impl TcpConn {
    pub fn read(&self, buf: &mut [u8]) -> Io<usize> {
        // SAFETY: `buf` is valid for `buf.len()` bytes; `self.id` is owned by `self`.
        let n = unsafe { (self.lib.fns.tcp_read)(self.id, buf.as_mut_ptr(), buf.len()) };
        decode_io(n)
    }

    pub fn write(&self, data: &[u8]) -> Io<usize> {
        // SAFETY: `data` is valid for `data.len()` bytes; `self.id` is owned by `self`.
        let n = unsafe { (self.lib.fns.tcp_write)(self.id, data.as_ptr(), data.len()) };
        decode_io(n)
    }

    pub fn close_write(&self) -> io::Result<()> {
        // SAFETY: `self.id` is owned by `self`.
        let code = unsafe { (self.lib.fns.tcp_close_write)(self.id) };
        if code == 0 {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "weft stream closed",
            ))
        }
    }
}

impl Drop for TcpConn {
    fn drop(&mut self) {
        unregister_ready(self.ready_token);
        // SAFETY: closes handle once.
        unsafe { (self.lib.fns.tcp_close)(self.id) };
    }
}

pub struct UdpAssoc {
    lib: &'static Library,
    id: i64,
    ready_token: usize,
}

impl UdpAssoc {
    pub fn recv(&self, buf: &mut [u8]) -> Io<(usize, String)> {
        let mut addr_buf = [0u8; UDP_ADDR_BUF_LEN];
        let mut addr_len = 0usize;
        // SAFETY: buffers are valid for the call; `self.id` is owned by `self`.
        let n = unsafe {
            (self.lib.fns.udp_recv)(
                self.id,
                buf.as_mut_ptr(),
                buf.len(),
                addr_buf.as_mut_ptr().cast::<c_char>(),
                addr_buf.len(),
                &mut addr_len,
            )
        };
        match decode_io(n) {
            Io::Done(len) => {
                let addr = std::str::from_utf8(&addr_buf[..addr_len.min(addr_buf.len())])
                    .unwrap_or_default()
                    .to_string();
                Io::Done((len, addr))
            }
            Io::Again => Io::Again,
            Io::Closed => Io::Closed,
            Io::Failed => Io::Failed,
        }
    }

    pub fn send(&self, data: &[u8], addr: &str) -> Io<usize> {
        // SAFETY: slices are valid for the call; `self.id` is owned by `self`.
        let n = unsafe {
            (self.lib.fns.udp_send)(
                self.id,
                data.as_ptr(),
                data.len(),
                addr.as_ptr().cast::<c_char>(),
                addr.len(),
            )
        };
        decode_io(n)
    }

    pub fn close(&self) {
        unregister_ready(self.ready_token);
        // SAFETY: idempotent close in Go (`delete` + `closeOnce`).
        unsafe { (self.lib.fns.udp_close)(self.id) };
    }
}

impl Drop for UdpAssoc {
    fn drop(&mut self) {
        self.close();
    }
}

fn decode_io(n: i64) -> Io<usize> {
    if n >= 0 {
        usize::try_from(n).map_or(Io::Failed, Io::Done)
    } else if n == IO_AGAIN {
        Io::Again
    } else if n == IO_CLOSED {
        Io::Closed
    } else {
        Io::Failed
    }
}

unsafe extern "C" fn cb_resolve(
    user: *const c_void,
    host: *const c_char,
    host_len: usize,
    ip_version: i32,
    out_buf: *mut c_char,
    out_cap: usize,
) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        if user.is_null() || host.is_null() || out_buf.is_null() || out_cap == 0 {
            return -1;
        }
        let Some(host_impl) = lookup_host(user as usize) else {
            return -1;
        };
        // SAFETY: `host` points to `host_len` valid bytes from Go.
        let host_bytes = unsafe { std::slice::from_raw_parts(host.cast::<u8>(), host_len) };
        let Ok(host_str) = std::str::from_utf8(host_bytes) else {
            return -1;
        };
        let Some(addrs) = host_impl.resolve(host_str, code_to_ip_version(ip_version)) else {
            return -1;
        };
        let joined = addrs
            .into_iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let bytes = joined.as_bytes();
        if bytes.len() > out_cap {
            return -1;
        }
        // SAFETY: `out_buf` has `out_cap >= bytes.len()` writable bytes.
        let dst = unsafe { std::slice::from_raw_parts_mut(out_buf.cast::<u8>(), bytes.len()) };
        dst.copy_from_slice(bytes);
        i64::try_from(bytes.len()).unwrap_or(-1)
    }))
    .unwrap_or(-1)
}

unsafe extern "C" fn cb_prepare_socket(
    user: *const c_void,
    fd: i64,
    ipv6: i32,
    dest: *const c_char,
    dest_len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if user.is_null() {
            return 1;
        }
        let Some(host_impl) = lookup_host(user as usize) else {
            return 0;
        };
        let dest_str = if dest.is_null() || dest_len == 0 {
            None
        } else {
            // SAFETY: `dest` points to `dest_len` valid bytes from Go.
            let bytes = unsafe { std::slice::from_raw_parts(dest.cast::<u8>(), dest_len) };
            std::str::from_utf8(bytes).ok()
        };
        i32::from(host_impl.prepare_socket(RawSocket(fd), ipv6 != 0, dest_str))
    }))
    .unwrap_or(0)
}

unsafe extern "C" fn cb_log(user: *const c_void, level: i32, msg: *const c_char, msg_len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if user.is_null() || msg.is_null() || msg_len == 0 {
            return;
        }
        let Some(host_impl) = lookup_host(user as usize) else {
            return;
        };
        // SAFETY: `msg` points to `msg_len` valid bytes from Go.
        let bytes = unsafe { std::slice::from_raw_parts(msg.cast::<u8>(), msg_len) };
        if let Ok(line) = std::str::from_utf8(bytes) {
            let lvl = match level {
                LOG_WARN => LogLevel::Warn,
                LOG_INFO => LogLevel::Info,
                _ => LogLevel::Debug,
            };
            host_impl.log(lvl, line);
        }
    }));
}

unsafe extern "C" fn cb_ready(user: *const c_void, events: i32) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if user.is_null() {
            return;
        }
        let Some(ready) = lookup_ready(user as usize) else {
            return;
        };
        ready(events);
    }));
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Arc;

    use concord_common::{IpVersion, RawSocket};

    use super::*;

    struct TestHost;

    impl Host for TestHost {
        fn resolve(&self, _host: &str, _version: IpVersion) -> Option<Vec<IpAddr>> {
            Some(vec!["127.0.0.1".parse().unwrap()])
        }

        fn prepare_socket(&self, _socket: RawSocket, _ipv6: bool, _dest: Option<&str>) -> bool {
            true
        }

        fn log(&self, _level: LogLevel, _line: &str) {}
    }

    #[test]
    fn loads_go_library_and_opens_node() {
        if option_env!("CONCORD_WEFT_OUT_LIB").is_none()
            && std::env::var_os("CONCORD_WEFT_LIB").is_none()
        {
            return;
        }
        let cfg = NodeConfig {
            name: "test-weft".to_string(),
            user: "alice".to_string(),
            password: "secret-password".to_string(),
            chain_password: String::new(),
            entries: vec!["127.0.0.1:15300".to_string()],
            paths: 2,
            hop: "20m".to_string(),
            always_on: false,
            look: String::new(),
            look_name: String::new(),
            ip_version: ip_version_code(IpVersion::Dual),
            share: "test".to_string(),
        };
        let node = Node::open(&cfg, Arc::new(TestHost)).expect("open weft node");
        drop(node);

        let mut bad = cfg;
        bad.password = "short".to_string();
        let err = Node::open(&bad, Arc::new(TestHost))
            .err()
            .expect("short password must be rejected by weft");
        assert!(!err.to_string().is_empty());
    }

    #[test]
    fn stale_callback_tokens_are_ignored() {
        let ready = register_ready(Box::new(|_| panic!("stale ready callback invoked")));
        unregister_ready(ready);
        // SAFETY: passing an unregistered token exercises the safe lookup miss path.
        unsafe { cb_ready(ready as *const c_void, EVENT_READ | EVENT_CLOSE) };

        let host = register_host(Arc::new(TestHost));
        unregister_host(host);
        let msg = b"late log line";
        // SAFETY: `msg` is valid for `msg.len()` bytes; token is unregistered.
        unsafe {
            cb_log(
                host as *const c_void,
                LOG_INFO,
                msg.as_ptr().cast(),
                msg.len(),
            )
        };
    }
}
