use std::ffi::c_void;

use crate::{
    ABI_VERSION, Functions, Library, NodeCloseFn, NodeOpenFn, NodeStartFn, TcpCloseFn,
    TcpCloseWriteFn, TcpDialFn, TcpReadFn, TcpWriteFn, UdpCloseFn, UdpOpenFn, UdpRecvFn, UdpSendFn,
};

pub const LIBRARY_NAME: &str = concord_tsnet::LIBRARY_NAME;

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("the shared Go runtime library {LIBRARY_NAME} could not be loaded: {cause}")]
    Runtime { cause: String },
    #[error("the shared Go runtime library {LIBRARY_NAME} lacks {symbol}: {cause}")]
    Symbol { symbol: &'static str, cause: String },
    #[error("the weft ABI in {LIBRARY_NAME} is {found}, this Concord needs {ABI_VERSION}")]
    Version { found: i32 },
}

pub(crate) fn load() -> Result<Library, LoadError> {
    let runtime = concord_tsnet::Library::get().map_err(|err| LoadError::Runtime {
        cause: err.to_string(),
    })?;
    let fns = bind(|name| {
        runtime.symbol(name).map_err(|err| LoadError::Symbol {
            symbol: name,
            cause: err.to_string(),
        })
    })?;
    Ok(Library { fns })
}

fn bind(
    get: impl Fn(&'static str) -> Result<*const c_void, LoadError>,
) -> Result<Functions, LoadError> {
    macro_rules! sym {
        ($name:literal, $ty:ty) => {{
            let ptr = get($name)?;
            // SAFETY: symbol signature matches `crates/tsnet/go/weft.go` and `cweft.h`.
            unsafe { std::mem::transmute::<*const c_void, $ty>(ptr) }
        }};
    }
    let abi_version = sym!("cw_abi_version\0", unsafe extern "C" fn() -> i32);
    // SAFETY: pure version query with no preconditions.
    let found = unsafe { abi_version() };
    if found != ABI_VERSION {
        return Err(LoadError::Version { found });
    }
    Ok(Functions {
        node_open: sym!("cw_node_open\0", NodeOpenFn),
        node_start: sym!("cw_node_start\0", NodeStartFn),
        node_close: sym!("cw_node_close\0", NodeCloseFn),
        tcp_dial: sym!("cw_tcp_dial\0", TcpDialFn),
        tcp_read: sym!("cw_tcp_read\0", TcpReadFn),
        tcp_write: sym!("cw_tcp_write\0", TcpWriteFn),
        tcp_close_write: sym!("cw_tcp_close_write\0", TcpCloseWriteFn),
        tcp_close: sym!("cw_tcp_close\0", TcpCloseFn),
        udp_open: sym!("cw_udp_open\0", UdpOpenFn),
        udp_recv: sym!("cw_udp_recv\0", UdpRecvFn),
        udp_send: sym!("cw_udp_send\0", UdpSendFn),
        udp_close: sym!("cw_udp_close\0", UdpCloseFn),
    })
}
