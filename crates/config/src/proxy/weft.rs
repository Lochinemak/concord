use std::net::IpAddr;

use crate::error::ConfigError;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WeftOpts {
    pub user: String,
    pub password: String,
    pub chain_password: String,
    pub entries: Vec<String>,
    pub paths: u8,
    pub hop: String,
    pub always_on: bool,
    pub look: String,
    pub look_name: String,
}

impl WeftOpts {
    pub fn first_entry(&self) -> Option<&str> {
        self.entries.first().map(String::as_str)
    }

    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if self.user.trim().is_empty() {
            return Err(ConfigError::new("weft: user is required"));
        }
        if self.password.len() < 8 {
            return Err(ConfigError::new("weft: password must be at least 8 bytes"));
        }
        if self.entries.is_empty() {
            return Err(ConfigError::new("weft: entries is required"));
        }
        if self.entries.len() > 1 && self.chain_password.is_empty() {
            return Err(ConfigError::new(
                "weft: chain-password is required when multiple entries are set",
            ));
        }
        if !self.chain_password.is_empty() && self.chain_password.len() < 8 {
            return Err(ConfigError::new(
                "weft: chain-password must be at least 8 bytes",
            ));
        }
        for (index, entry) in self.entries.iter().enumerate() {
            validate_entry(entry)
                .map_err(|why| ConfigError::new(format!("weft: entries[{index}]: {why}")))?;
        }
        if self.paths > 16 {
            return Err(ConfigError::new("weft: paths must be between 1 and 16"));
        }
        validate_hop(&self.hop)?;
        match self.look.as_str() {
            "" => {
                if !self.look_name.is_empty() {
                    return Err(ConfigError::new("weft: look-name requires look: quic"));
                }
            }
            "quic" => {
                if self.look_name.trim().is_empty() {
                    return Err(ConfigError::new("weft: look: quic requires look-name"));
                }
            }
            other => {
                return Err(ConfigError::new(format!(
                    "weft: unsupported look '{other}', expected 'quic'"
                )));
            }
        }
        Ok(())
    }
}

fn validate_entry(raw: &str) -> Result<(), &'static str> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("entry is empty");
    }
    let (host, ports) = split_host_ports(raw)?;
    if host.is_empty() {
        return Err("host is required");
    }
    if host.contains(':') && host.parse::<IpAddr>().is_err() {
        return Err("IPv6 host must be enclosed in brackets");
    }
    let (first, last) = match ports.split_once('-') {
        Some((a, b)) => (a, b),
        None => (ports, ports),
    };
    let a: u16 = first.parse().map_err(|_| "invalid port")?;
    let b: u16 = last.parse().map_err(|_| "invalid port")?;
    if a == 0 || b < a {
        return Err("invalid port range");
    }
    if usize::from(b - a) >= 64 {
        return Err("port range must not exceed 64 ports");
    }
    Ok(())
}

fn split_host_ports(raw: &str) -> Result<(&str, &str), &'static str> {
    if let Some(rest) = raw.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or("missing closing bracket")?;
        let ports = tail.strip_prefix(':').ok_or("missing port")?;
        return Ok((host, ports));
    }
    raw.rsplit_once(':').ok_or("expected host:port")
}

fn validate_hop(raw: &str) -> Result<(), ConfigError> {
    let raw = raw.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("off") {
        return Ok(());
    }
    let secs = parse_go_duration_secs(raw)
        .ok_or_else(|| ConfigError::new(format!("weft: invalid hop duration '{raw}'")))?;
    if secs < 60 {
        return Err(ConfigError::new("weft: hop must be at least 1m or 'off'"));
    }
    Ok(())
}

fn parse_go_duration_secs(mut s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut total = 0u64;
    while !s.is_empty() {
        let num_end = s.find(|c: char| !c.is_ascii_digit())?;
        if num_end == 0 {
            return None;
        }
        let val: u64 = s[..num_end].parse().ok()?;
        s = &s[num_end..];
        let unit_end = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
        let unit = &s[..unit_end];
        s = &s[unit_end..];
        let mul = match unit {
            "s" => 1u64,
            "m" => 60,
            "h" => 3600,
            _ => return None,
        };
        total = total.checked_add(val.checked_mul(mul)?)?;
    }
    Some(total)
}
