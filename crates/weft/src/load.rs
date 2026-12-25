use std::ffi::c_void;
use std::path::{Path, PathBuf};

use crate::{
    ABI_VERSION, Functions, Library, NodeCloseFn, NodeOpenFn, NodeStartFn, TcpCloseFn,
    TcpCloseWriteFn, TcpDialFn, TcpReadFn, TcpWriteFn, UdpCloseFn, UdpOpenFn, UdpRecvFn, UdpSendFn,
};

pub const LIBRARY_NAME: &str = if cfg!(target_os = "windows") {
    "concord_weft.dll"
} else if cfg!(target_vendor = "apple") {
    "libconcord_weft.dylib"
} else {
    "libconcord_weft.so"
};

const PINNED: Option<&str> = concord_dylib::pin(option_env!("CONCORD_WEFT_SHA256"));
const PATH_VARIABLE: &str = "CONCORD_WEFT_LIB";
const DEV_BUILT_LIB: Option<&str> = option_env!("CONCORD_WEFT_OUT_LIB");

const SPEC: concord_dylib::Spec = concord_dylib::Spec {
    file_name: LIBRARY_NAME,
    stage_prefix: "concord-weft-",
    memfd_name: c"concord-weft",
};

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("the weft library {LIBRARY_NAME} was not found ({cause})")]
    NotFound { cause: String },
    #[error(
        "this Concord was built without a hash for the weft library {LIBRARY_NAME}, so it does not load one"
    )]
    Unpinned,
    #[error("the weft library {LIBRARY_NAME} lacks {symbol}: {cause}")]
    Symbol { symbol: &'static str, cause: String },
    #[error("the weft library speaks ABI {found}, this Concord needs {ABI_VERSION}")]
    Version { found: i32 },
    #[error(
        "the weft library {path} failed verification: {}this Concord was built for {pinned}",
        found.as_ref().map(|f| format!("its SHA-256 is {f}, ")).unwrap_or_default()
    )]
    Mismatch {
        path: String,
        found: Option<String>,
        pinned: &'static str,
    },
    #[error("the checked weft library could not be loaded: {0}")]
    Stage(String),
}

impl From<concord_dylib::Error> for LoadError {
    fn from(err: concord_dylib::Error) -> Self {
        match err {
            concord_dylib::Error::Mismatch {
                path,
                found,
                pinned,
            } => LoadError::Mismatch {
                path,
                found,
                pinned,
            },
            concord_dylib::Error::Stage(why) => LoadError::Stage(why),
        }
    }
}

pub(crate) fn load() -> Result<Library, LoadError> {
    let elevated = concord_platform::is_setuid_elevated();
    let paths = candidates(elevated)?;
    let mut causes = Vec::new();
    for path in paths {
        match open(&path, elevated)? {
            Opened::Loaded(lib) => return Ok(lib),
            Opened::Missing(why) => causes.push(why),
        }
    }
    Err(LoadError::NotFound {
        cause: causes.join("; "),
    })
}

fn candidates(elevated: bool) -> Result<Vec<PathBuf>, LoadError> {
    if cfg!(target_os = "android") {
        return Ok(vec![PathBuf::from(LIBRARY_NAME)]);
    }
    let named = if elevated || !(PINNED.is_some() || cfg!(debug_assertions)) {
        None
    } else {
        std::env::var_os(PATH_VARIABLE).map(PathBuf::from)
    };
    if PINNED.is_none() {
        if !cfg!(debug_assertions) {
            return Err(LoadError::Unpinned);
        }
        let mut out: Vec<PathBuf> = named.into_iter().collect();
        if let Some(dev_lib) = DEV_BUILT_LIB.filter(|p| !p.is_empty()) {
            out.push(PathBuf::from(dev_lib));
        }
        if out.is_empty() {
            return Err(LoadError::NotFound {
                cause: format!("set {PATH_VARIABLE} or build with Go available"),
            });
        }
        return Ok(out);
    }
    let mut out: Vec<PathBuf> = named.into_iter().collect();
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
    {
        out.push(dir.join(LIBRARY_NAME));
        if cfg!(target_vendor = "apple") {
            out.push(dir.join("../Frameworks").join(LIBRARY_NAME));
        }
    }
    if !cfg!(target_os = "windows") && !elevated {
        out.push(PathBuf::from(LIBRARY_NAME));
    }
    Ok(out)
}

enum Opened {
    Loaded(Library),
    Missing(String),
}

fn open(path: &Path, elevated: bool) -> Result<Opened, LoadError> {
    // SAFETY: `path` comes from `candidates` (pinned hash in release, explicit dev build path, or APK native lib).
    let lib = match unsafe { concord_dylib::open(&SPEC, path, PINNED, elevated) }? {
        concord_dylib::Opened::Loaded(lib) => lib,
        concord_dylib::Opened::Missing(why) => return Ok(Opened::Missing(why)),
    };
    let bound = bind(|name| {
        // SAFETY: only resolves symbol addresses; `bind` casts each to its exact C ABI signature.
        unsafe { lib.get::<*const c_void>(name.as_bytes()) }
            .map(|found| *found)
            .map_err(|err| LoadError::Symbol {
                symbol: name,
                cause: err.to_string(),
            })
    });
    match bound {
        Ok(fns) => Ok(Opened::Loaded(Library { fns, _lib: lib })),
        Err(err) => {
            std::mem::forget(lib);
            Err(err)
        }
    }
}

fn bind(
    get: impl Fn(&'static str) -> Result<*const c_void, LoadError>,
) -> Result<Functions, LoadError> {
    macro_rules! sym {
        ($name:literal, $ty:ty) => {{
            let ptr = get($name)?;
            // SAFETY: symbol signature matches `go/main.go` and `go/cweft.h`.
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
