use std::ffi::c_void;

use crate::{LIBRARY_NAME, Library, LoadError};

impl Library {
    pub fn symbol(&self, name: &'static str) -> Result<*const c_void, LoadError> {
        let Some(lib) = self._lib.as_ref() else {
            return Err(LoadError::Symbol {
                name: LIBRARY_NAME.to_string(),
                symbol: name,
                cause: "the Go runtime library is stubbed".to_string(),
            });
        };
        // SAFETY: only resolves a symbol address inside the live library handle without invoking it.
        unsafe { lib.get::<*const c_void>(name.as_bytes()) }
            .map(|found| *found)
            .map_err(|err| LoadError::Symbol {
                name: LIBRARY_NAME.to_string(),
                symbol: name,
                cause: err.to_string(),
            })
    }
}
