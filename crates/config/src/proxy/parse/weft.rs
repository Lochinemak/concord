use super::super::weft::WeftOpts;
use super::{Fail, R};
use crate::error::ConfigError;
use crate::lenient::Fields;

pub(super) fn parse(f: &mut Fields<'_>, dialer_proxy: &str) -> R<WeftOpts> {
    if !dialer_proxy.is_empty() {
        return Err(hard(
            "weft: dialer-proxy is not supported; use weft relay with chain-password",
        ));
    }
    let paths_raw: i64 = f.loose("paths", 0)?;
    if !(0..=16).contains(&paths_raw) {
        return Err(hard("weft: paths must be between 1 and 16"));
    }
    let out = WeftOpts {
        user: f.string("user")?,
        password: f.string("password")?,
        chain_password: f.string("chain-password")?,
        entries: f.strings("entries")?,
        paths: paths_raw as u8,
        hop: f.string("hop")?,
        always_on: f.boolean("always-on")?,
        look: f.string("look")?,
        look_name: f.string("look-name")?,
    };
    out.validate().map_err(Fail::Hard)?;
    Ok(out)
}

fn hard(why: impl Into<String>) -> Fail {
    Fail::Hard(ConfigError::new(why.into()))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use crate::error::ConfigError;
    use crate::proxy::{Capabilities, ProxyKind, ProxyParse, parse_proxy};

    fn parse_node(node: Value) -> Result<ProxyParse, ConfigError> {
        parse_proxy(node.as_object().unwrap(), &Capabilities::full())
    }

    #[test]
    fn minimal_weft_parses() {
        let Ok(ProxyParse::Ok(def)) = parse_node(json!({
            "name": "tokyo",
            "type": "weft",
            "user": "alice",
            "password": "secret-password",
            "entries": ["tokyo.example.com:15300-15307"],
        })) else {
            panic!("expected weft node to parse");
        };
        assert_eq!(def.kind.type_name(), "weft");
        let ProxyKind::Weft(opts) = def.kind else {
            panic!("expected ProxyKind::Weft");
        };
        assert_eq!(opts.user, "alice");
        assert_eq!(opts.entries, vec!["tokyo.example.com:15300-15307"]);
    }

    #[test]
    fn multi_entry_requires_chain_password() {
        let err = parse_node(json!({
            "name": "osaka",
            "type": "weft",
            "user": "alice",
            "password": "secret-password",
            "entries": ["a.example.com:15300", "b.example.com:15300"],
        }))
        .expect_err("multi-entry without chain-password must fail");
        assert!(err.to_string().contains("chain-password"));
    }

    #[test]
    fn rejects_dialer_proxy_and_bad_look() {
        let err = parse_node(json!({
            "name": "tokyo",
            "type": "weft",
            "user": "alice",
            "password": "secret-password",
            "entries": ["tokyo.example.com:15300"],
            "dialer-proxy": "relay",
        }))
        .expect_err("dialer-proxy must fail");
        assert!(err.to_string().contains("dialer-proxy"));

        let err = parse_node(json!({
            "name": "tokyo",
            "type": "weft",
            "user": "alice",
            "password": "secret-password",
            "entries": ["tokyo.example.com:15300"],
            "look": "quic",
        }))
        .expect_err("look: quic without look-name must fail");
        assert!(err.to_string().contains("look-name"));
    }
}
