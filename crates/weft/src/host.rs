use std::net::IpAddr;

use concord_common::{IpVersion, RawSocket};

pub trait Host: Send + Sync + 'static {
    fn resolve(&self, host: &str, version: IpVersion) -> Option<Vec<IpAddr>>;
    fn prepare_socket(&self, socket: RawSocket, ipv6: bool, dest: Option<&str>) -> bool;
    fn log(&self, level: LogLevel, line: &str);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Io<T> {
    Done(T),
    Again,
    Closed,
    Failed,
}
