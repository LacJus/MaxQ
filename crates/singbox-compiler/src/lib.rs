use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use maxq_core_model::{
    GeneralSettings, HostClassification, HostEntry, Hysteria2Obfs, Ipv6Policy, NodeConfig,
    ProtocolConfig, ProxyMode, RoutingMode, RuleAction, RuleEntry, RuleMatch, RuleSource,
    RuntimePolicy, TlsConfig, TlsVerifyMode, TransportConfig,
};
use rand::RngCore;
use serde_json::{json, Map, Value};
use thiserror::Error;
use url::Url;

const BUILTIN_DEFAULT_RULES_CONF: &str = include_str!("../assets/default_rules.conf");

/// Returns MaxQ's built-in sanitized default split-routing rules (8,500+ CN direct / overseas proxy rules),
/// parsed once and cached for the lifetime of the process.
pub fn builtin_default_rules() -> &'static [RuleEntry] {
    static RULES: OnceLock<Vec<RuleEntry>> = OnceLock::new();
    RULES.get_or_init(|| {
        maxq_parser::shadowrocket_conf::parse_shadowrocket_conf(BUILTIN_DEFAULT_RULES_CONF)
            .map(|b| b.rules)
            .unwrap_or_default()
    })
}

pub fn builtin_default_rules_count() -> usize {
    builtin_default_rules().len()
}

#[derive(Debug, Error)]
pub enum CompileError {
    #[error("Scheme A security policy blocks compiling unverified insecure node '{node_name}'. Run Probe & Pin (TOFU) first or explicitly confirm temporary insecure override.")]
    UnverifiedInsecureNode { node_name: String },
    #[error("Node '{node_name}' has an imported leaf cert SHA-256 pin (pcs/pinSHA256) that must be verified via Probe & Pin before compiling for sing-box v1.14.")]
    PendingPinBootstrap { node_name: String },
    #[error("Node '{node_name}' is marked PinnedSpki but has no TrustRecord.")]
    MissingTrustRecord { node_name: String },
    #[error("Node '{node_name}' has invalid SPKI SHA-256 Base64 pin (must decode to 32 bytes).")]
    InvalidSpkiPin { node_name: String },
    #[error("Node '{node_name}' combines PinnedSpki with Reality, which is unsupported in sing-box.")]
    ConflictingPinAndReality { node_name: String },
    #[error("Node '{node_name}' uses a mandatory-TLS protocol (Trojan/AnyTLS/Hysteria2/TUIC) but tls.enabled is false.")]
    MandatoryTlsDisabled { node_name: String },
    #[error("Node '{node_name}' has an invalid endpoint: {reason}")]
    InvalidNodeEndpoint { node_name: String, reason: String },
    #[error("Invalid local port policy: {reason}")]
    InvalidPortConfig { reason: String },
    #[error("Invalid DNS server for {field} ('{value}'): {reason}")]
    InvalidDnsServer {
        field: &'static str,
        value: String,
        reason: String,
    },
    #[error("Invalid Clash API secret: must be at least 32 characters with no whitespace or control characters.")]
    WeakClashApiSecret,
    #[error("Invalid CORS origins: access_control_allow_origin must contain only strict http(s)://host[:port] origins.")]
    UnsafeCorsOrigins,
    #[error("自定义前置规则第 {line} 行无效：{reason}")]
    InvalidCustomRule { line: usize, reason: String },
}

const MAX_CUSTOM_OVERRIDE_RULES: usize = 500;
const MAX_CUSTOM_RULE_LINE_LEN: usize = 256;

/// Strictly parses and validates user-defined top-priority override rules
/// (supports Clash YAML `- ` prefix, `#`/`//` comments, `IP-CIDR`, `IP-CIDR6`,
/// `PROCESS-NAME`, `DOMAIN`, `DOMAIN-SUFFIX`, and `DOMAIN-KEYWORD` with `DIRECT`/`PROXY`/`REJECT`).
pub fn parse_custom_override_rules(lines: &[String]) -> Result<Vec<RuleEntry>, (usize, String)> {
    if lines.len() > MAX_CUSTOM_OVERRIDE_RULES {
        return Err((
            MAX_CUSTOM_OVERRIDE_RULES + 1,
            format!("自定义规则最多支持 {MAX_CUSTOM_OVERRIDE_RULES} 行"),
        ));
    }

    let mut out = Vec::new();
    for (idx, raw_line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        if raw_line.len() > MAX_CUSTOM_RULE_LINE_LEN {
            return Err((
                line_no,
                format!("单行长度不能超过 {MAX_CUSTOM_RULE_LINE_LEN} 字符"),
            ));
        }
        if raw_line.chars().any(|c| c.is_control() && c != '\t') {
            return Err((line_no, "包含非法控制字符".into()));
        }

        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        // Tolerate Clash YAML list item prefix (`- IP-CIDR,...`) and optional quotes
        if let Some(rest) = line.strip_prefix("- ") {
            line = rest.trim();
        }
        if (line.starts_with('\'') && line.ends_with('\''))
            || (line.starts_with('"') && line.ends_with('"'))
        {
            if line.len() >= 2 {
                line = line[1..line.len() - 1].trim();
            }
        }
        // Strip trailing inline comment (` # ...`) if present
        if let Some((before, _)) = line.split_once(" #") {
            line = before.trim();
        }
        if line.is_empty() {
            continue;
        }

        let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
        if parts.len() < 3 || parts.len() > 4 {
            return Err((
                line_no,
                "格式应为 `类型,匹配值,DIRECT|PROXY|REJECT[,no-resolve]`（例如 `IP-CIDR,203.0.113.10/32,DIRECT,no-resolve`）".into(),
            ));
        }

        let rule_type = parts[0].to_ascii_uppercase();
        let value = parts[1];
        let action_str = parts[2].to_ascii_uppercase();
        let flag = parts.get(3).map(|s| s.to_ascii_lowercase());

        if value.is_empty() {
            return Err((line_no, "匹配值不能为空".into()));
        }

        let action = match action_str.as_str() {
            "DIRECT" => RuleAction::Direct,
            "PROXY" => RuleAction::Proxy,
            "REJECT" => RuleAction::Reject,
            other => {
                return Err((
                    line_no,
                    format!("动作 `{other}` 无效，仅支持 DIRECT / PROXY / REJECT"),
                ));
            }
        };

        let no_resolve = match flag.as_deref() {
            None => false,
            Some("no-resolve") => true,
            Some(other) => {
                return Err((
                    line_no,
                    format!("附加标志 `{other}` 无效，仅支持 `no-resolve`"),
                ));
            }
        };

        let matcher = match rule_type.as_str() {
            "IP-CIDR" => {
                let normalized = normalize_and_validate_cidr(value, false)
                    .map_err(|r| (line_no, r))?;
                RuleMatch::IpCidr(normalized)
            }
            "IP-CIDR6" => {
                let normalized = normalize_and_validate_cidr(value, true)
                    .map_err(|r| (line_no, r))?;
                RuleMatch::IpCidr6(normalized)
            }
            "PROCESS-NAME" => {
                if value.contains('/')
                    || value.contains('\\')
                    || value.contains('*')
                    || value.chars().any(|c| c.is_whitespace())
                {
                    return Err((
                        line_no,
                        "PROCESS-NAME 应为纯进程文件名（例如 `ssh.exe` 或 `scp.exe`），不能包含路径分隔符或空格".into(),
                    ));
                }
                RuleMatch::ProcessName(value.to_string())
            }
            "DOMAIN" => {
                validate_domain_rule_value(value).map_err(|r| (line_no, r))?;
                RuleMatch::Domain(value.to_ascii_lowercase())
            }
            "DOMAIN-SUFFIX" => {
                let clean = value.trim_start_matches('.');
                validate_domain_rule_value(clean).map_err(|r| (line_no, r))?;
                RuleMatch::DomainSuffix(clean.to_ascii_lowercase())
            }
            "DOMAIN-KEYWORD" => {
                if value.chars().any(|c| c.is_whitespace()) {
                    return Err((line_no, "DOMAIN-KEYWORD 不能包含空白字符".into()));
                }
                RuleMatch::DomainKeyword(value.to_ascii_lowercase())
            }
            "FINAL" | "MATCH" => {
                return Err((
                    line_no,
                    "前置自定义规则不支持 FINAL/MATCH，请通过顶部「规则分流 / 全局代理 / 全部直连」切换兜底策略".into(),
                ));
            }
            other => {
                return Err((
                    line_no,
                    format!(
                        "不支持的规则类型 `{other}`，支持 IP-CIDR / IP-CIDR6 / PROCESS-NAME / DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD"
                    ),
                ));
            }
        };

        out.push(RuleEntry {
            matcher,
            action,
            no_resolve,
        });
    }

    Ok(out)
}

fn normalize_and_validate_cidr(raw: &str, expect_v6: bool) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| format!("IP 地址 `{ip_part}` 格式无效"))?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| format!("CIDR 掩码 `/{prefix_part}` 无效"))?;
        match ip {
            IpAddr::V4(_) if !expect_v6 && prefix <= 32 => Ok(format!("{ip}/{prefix}")),
            IpAddr::V6(_) if prefix <= 128 => Ok(format!("{ip}/{prefix}")),
            IpAddr::V4(_) if expect_v6 => Err("IP-CIDR6 需要 IPv6 地址，IPv4 请使用 IP-CIDR".into()),
            _ => Err(format!("CIDR 掩码 `/{prefix}` 超出合法范围")),
        }
    } else {
        let ip: IpAddr = trimmed
            .parse()
            .map_err(|_| format!("IP/CIDR `{trimmed}` 格式无效（例如 `203.0.113.10/32`）"))?;
        match ip {
            IpAddr::V4(_) if !expect_v6 => Ok(format!("{ip}/32")),
            IpAddr::V6(_) => Ok(format!("{ip}/128")),
            IpAddr::V4(_) => Err("IP-CIDR6 需要 IPv6 地址，IPv4 请使用 IP-CIDR".into()),
        }
    }
}

fn validate_domain_rule_value(val: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 253
        || val.starts_with('.')
        || val.ends_with('.')
        || val.contains("..")
        || !val
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err(format!("域名 `{val}` 格式无效"));
    }
    Ok(())
}

/// Validates and normalizes `RuntimePolicy` ports, DNS settings, and custom override rules
/// before persistence or compilation.
pub fn validate_runtime_policy(policy: &RuntimePolicy) -> Result<(), String> {
    if policy.mixed_listen_port < 1024 {
        return Err(format!(
            "Mixed 代理端口 {} 无效，请使用 1024–65535 之间的端口",
            policy.mixed_listen_port
        ));
    }
    if policy.clash_api_port < 1024 {
        return Err(format!(
            "Clash API 端口 {} 无效，请使用 1024–65535 之间的端口",
            policy.clash_api_port
        ));
    }
    if policy.mixed_listen_port == policy.clash_api_port {
        return Err(format!(
            "Mixed 代理端口与 Clash API 端口不能同为 {}",
            policy.mixed_listen_port
        ));
    }
    parse_remote_doh_server(&policy.remote_dns_server)
        .map_err(|r| format!("远端 DoH DNS 无效（{}）：{r}", policy.remote_dns_server))?;
    parse_direct_udp_dns_server(&policy.direct_dns_server)
        .map_err(|r| format!("直连 / Bootstrap DNS 无效（{}）：{r}", policy.direct_dns_server))?;
    parse_custom_override_rules(&policy.custom_rules)
        .map_err(|(line, reason)| format!("自定义前置规则第 {line} 行无效：{reason}"))?;
    Ok(())
}

/// Parses a remote DoH server setting: accepts bare IP (`1.1.1.1`), bare hostname (`dns.google`),
/// or full HTTPS URL (`https://dns.google/dns-query`), returning `(server, optional_port, optional_path)`.
pub fn parse_remote_doh_server(raw: &str) -> Result<(String, Option<u16>, Option<String>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err("不能为空或超过 256 字符".into());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("不能包含空白或控制字符".into());
    }

    let (host, port, path) = if trimmed.contains("://") {
        let url = Url::parse(trimmed).map_err(|e| format!("URL 格式无效: {e}"))?;
        if url.scheme() != "https" {
            return Err("远端 DoH URL 必须使用 https:// 协议".into());
        }
        let h = url
            .host_str()
            .ok_or_else(|| "缺少主机名".to_string())?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let p = url.port();
        let path_opt = match url.path() {
            "" | "/" => None,
            p_str => {
                if !p_str.starts_with('/') || p_str.contains('\\') || p_str.contains("..") {
                    return Err("远端 DoH URL 路径非法".into());
                }
                Some(p_str.to_string())
            }
        };
        (h, p, path_opt)
    } else {
        let stripped = trimmed.trim_matches(|c| c == '[' || c == ']');
        if stripped.parse::<IpAddr>().is_ok() {
            (stripped.to_string(), None, None)
        } else if stripped
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            && !stripped.starts_with('.')
            && !stripped.ends_with('.')
        {
            (stripped.to_string(), None, None)
        } else {
            return Err("应为有效 IP、域名或 https:// DoH 地址".into());
        }
    };

    if let Ok(ip) = host.parse::<IpAddr>() {
        if ip.is_loopback() || ip.is_unspecified() {
            return Err("远端 DoH 不能指向本机回环地址".into());
        }
    }
    Ok((host, port, path))
}

/// Parses a direct/bootstrap UDP DNS server setting (must be an IPv4/IPv6 literal, with optional `udp://` or `:port`).
pub fn parse_direct_udp_dns_server(raw: &str) -> Result<(String, Option<u16>), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("不能为空".into());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("不能包含空白或控制字符".into());
    }
    let body = if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("udp://") {
        &trimmed[6..]
    } else {
        trimmed
    };

    if let Ok(ip) = body.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
        if ip.is_unspecified() {
            return Err("不能为 0.0.0.0 或 ::".into());
        }
        return Ok((ip.to_string(), None));
    }
    if let Ok(sock) = body.parse::<std::net::SocketAddr>() {
        if sock.ip().is_unspecified() || sock.port() == 0 {
            return Err("地址或端口无效".into());
        }
        return Ok((sock.ip().to_string(), Some(sock.port())));
    }
    Err("直连 Bootstrap DNS 必须为纯 IP 地址（例如 223.5.5.5 或 119.29.29.29）".into())
}

#[derive(Debug, Clone)]
pub struct CompileInput<'a> {
    pub active_node: &'a NodeConfig,
    pub rules: &'a [RuleEntry],
    pub general: &'a GeneralSettings,
    pub approved_hosts: &'a [HostEntry],
    pub policy: &'a RuntimePolicy,
}

#[derive(Debug, Clone)]
pub struct CompiledConfig {
    pub json: Value,
    pub clash_api_secret: String,
    pub skipped_rules_count: usize,
    pub coalesced_route_rules_count: usize,
    pub used_builtin_rules: bool,
}

/// Compiles canonical MaxQ IR into a strictly modern `sing-box v1.14+` JSON configuration
/// with zero deprecated fields, Scheme A TLS enforcement, direct-node DNS/IPv6 anti-leak,
/// category-safe order-preserving rule coalescing, and hardened local Clash API settings.
pub fn compile_singbox_v14(input: &CompileInput<'_>) -> Result<CompiledConfig, CompileError> {
    // 0. Validate local listener ports, DNS servers, and custom override rules up front
    if input.policy.mixed_listen_port < 1024 || input.policy.clash_api_port < 1024 {
        return Err(CompileError::InvalidPortConfig {
            reason: "mixed_listen_port and clash_api_port must be >= 1024".into(),
        });
    }
    if input.policy.mixed_listen_port == input.policy.clash_api_port {
        return Err(CompileError::InvalidPortConfig {
            reason: format!(
                "mixed_listen_port and clash_api_port cannot both be {}",
                input.policy.mixed_listen_port
            ),
        });
    }
    let remote_doh = parse_remote_doh_server(&input.policy.remote_dns_server).map_err(|reason| {
        CompileError::InvalidDnsServer {
            field: "remote_dns_server",
            value: input.policy.remote_dns_server.clone(),
            reason,
        }
    })?;
    let direct_udp = parse_direct_udp_dns_server(&input.policy.direct_dns_server).map_err(|reason| {
        CompileError::InvalidDnsServer {
            field: "direct_dns_server",
            value: input.policy.direct_dns_server.clone(),
            reason,
        }
    })?;
    let custom_override_rules = parse_custom_override_rules(&input.policy.custom_rules)
        .map_err(|(line, reason)| CompileError::InvalidCustomRule { line, reason })?;

    // 1. Validate & prepare hardened Clash API secret (>= 32 chars) & strict CORS origins (M-3)
    let clash_api_secret = if input.policy.clash_api_secret.is_empty() {
        generate_random_secret_hex()
    } else if !is_strong_secret(&input.policy.clash_api_secret) {
        return Err(CompileError::WeakClashApiSecret);
    } else {
        input.policy.clash_api_secret.clone()
    };

    if input.policy.clash_api_allowed_origins.is_empty()
        || !input
            .policy
            .clash_api_allowed_origins
            .iter()
            .all(|o| is_valid_cors_origin(o))
    {
        return Err(CompileError::UnsafeCorsOrigins);
    }

    // Resolve effective ruleset according to RoutingMode and RuleSource, keeping user-defined
    // custom override rules strictly ahead of local/anti-leak/built-in rules in Rule & Global modes.
    let (base_rules, used_builtin_rules): (&[RuleEntry], bool) = match input.policy.routing_mode {
        RoutingMode::Rule => match input.policy.rule_source {
            RuleSource::BuiltinDefault => (builtin_default_rules(), true),
            RuleSource::ProfileOrBuiltin => {
                if input.rules.is_empty() {
                    (builtin_default_rules(), true)
                } else {
                    (input.rules, false)
                }
            }
        },
        RoutingMode::Global | RoutingMode::Direct => (&[], false),
    };

    let active_custom_rules: &[RuleEntry] = match input.policy.routing_mode {
        RoutingMode::Direct => &[],
        RoutingMode::Rule | RoutingMode::Global => &custom_override_rules,
    };

    // 2. Compile active proxy outbound (enforces Scheme A TLS gate + mandatory TLS + valid endpoint!)
    let proxy_outbound = compile_node_outbound(input.active_node, "proxy")?;

    // 3. Compile DNS section (v1.14 typed servers, CN IP-DoH anti-race, dns-local LAN/Tailscale/WSL2/Docker,
    //    explicit proxy detour, DoH/DDR canary & HTTPS/SVCB/AAAA leak guards, order-preserving rules)
    let dns_value = build_dns_section(
        input,
        active_custom_rules,
        base_rules,
        &remote_doh,
        &direct_udp,
    );

    // 4. Compile inbounds (strictly 127.0.0.1 in TUN mode or when !allow_lan; dual-stack TUN + LAN/Tailscale/WSL2/Docker exclusions)
    let inbounds = build_inbounds(input);

    // 5. Compile route section (v1.14 rule actions, DNS hijack, DoT/WebRTC-STUN/QUIC/IPv6 anti-leak guards, coalescing)
    let (route_value, skipped_rules_count, coalesced_route_rules_count) =
        build_route_section(input, active_custom_rules, base_rules);

    let config = json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "dns": dns_value,
        "inbounds": inbounds,
        "outbounds": [
            proxy_outbound,
            {
                "type": "direct",
                "tag": "direct"
            }
        ],
        "route": route_value,
        "experimental": {
            "clash_api": {
                "external_controller": format!("127.0.0.1:{}", input.policy.clash_api_port),
                "secret": clash_api_secret,
                "access_control_allow_origin": input.policy.clash_api_allowed_origins,
                "access_control_allow_private_network": false
            }
        }
    });

    Ok(CompiledConfig {
        json: config,
        clash_api_secret,
        skipped_rules_count,
        coalesced_route_rules_count,
        used_builtin_rules,
    })
}

/// Strictly private/local/Tailscale/WSL2/Docker domain suffixes that MUST resolve via OS local
/// DNS (`dns-local`) and route `direct` in both Rule and Global modes without leaking externally.
const LOCAL_INTRANET_DOMAIN_SUFFIXES: &[&str] = &[
    "local",
    "lan",
    "home.arpa",
    "internal",
    "localhost",
    "localdomain",
    "intranet",
    "corp",
    "ts.net",
    "mshome.net",
    "docker.internal",
    "wsl.localhost",
    "in-addr.arpa",
    "ip6.arpa",
];

/// Browser/OS DNS-bypass canary domains rejected in Rule & Global modes:
/// - `use-application-dns.net`: official Mozilla canary disabling Firefox built-in DoH bypass.
/// - `_dns.resolver.arpa`: RFC 9462 DDR canary blocking OS/browser auto-upgrade to ISP DoH/DoT.
const ANTI_BYPASS_DNS_CANARIES: &[&str] = &[
    "use-application-dns.net",
    "_dns.resolver.arpa",
];

/// Mainland China public DNS IPs whose official TLS certificates include IP SANs for DoH
/// (`https://<ip>/dns-query`), defeating ISP transparent UDP/53 hijacking and DNS racing.
fn is_cn_ip_doh_capable(ip: &str) -> bool {
    matches!(ip, "223.5.5.5" | "223.6.6.6" | "1.12.12.12" | "120.53.53.53")
}

fn generate_random_secret_hex() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn is_strong_secret(s: &str) -> bool {
    s.len() >= 32
        && s.chars()
            .all(|c| !c.is_whitespace() && !c.is_control())
}

fn is_valid_cors_origin(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('*') || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let Ok(url) = Url::parse(trimmed) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    if url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    if (url.path() != "/" && !url.path().is_empty()) || url.query().is_some() || url.fragment().is_some() {
        return false;
    }
    true
}

fn build_inbounds(input: &CompileInput<'_>) -> Vec<Value> {
    let enable_tun = input.policy.tun_enabled || input.policy.proxy_mode == ProxyMode::Tun;
    // Privileged TUN service strictly enforces mixed-in on 127.0.0.1 regardless of allow_lan
    let listen_addr = if input.policy.allow_lan && !enable_tun {
        "0.0.0.0"
    } else {
        "127.0.0.1"
    };
    let mut inbounds = vec![json!({
        "type": "mixed",
        "tag": "mixed-in",
        "listen": listen_addr,
        "listen_port": input.policy.mixed_listen_port
    })];

    if enable_tun {
        let mut excluded: Vec<String> = vec![
            "127.0.0.0/8".into(),
            "::1/128".into(),
            "10.0.0.0/8".into(),
            // Covers WSL2 vEthernet & Docker Desktop bridge networks (`172.16.0.0/12`)
            "172.16.0.0/12".into(),
            "192.168.0.0/16".into(),
            "169.254.0.0/16".into(),
            // Covers Tailscale IPv4 & MagicDNS `100.100.100.100` (`100.64.0.0/10`)
            "100.64.0.0/10".into(),
            "224.0.0.0/4".into(),
            "255.255.255.255/32".into(),
            // Covers Tailscale IPv6 ULA (`fd7a:115c:a1e0::/48`) & local IPv6 networks
            "fc00::/7".into(),
            "fe80::/10".into(),
            "ff00::/8".into(),
        ];
        // Defense-in-depth (C-2): ONLY allow strictly private/local CIDRs in route_exclude_address
        for cidr in &input.general.tun_excluded_routes {
            if is_strictly_private_cidr(cidr) && !excluded.contains(cidr) {
                excluded.push(cidr.clone());
            }
        }
        inbounds.push(json!({
            "type": "tun",
            "tag": "tun-in",
            "interface_name": "maxq-tun0",
            "address": [
                "198.18.0.1/30",
                "fdfe:dcba:9876::1/126"
            ],
            "mtu": 1480,
            "auto_route": true,
            "strict_route": true,
            "endpoint_independent_nat": true,
            "route_exclude_address": excluded
        }));
    }

    inbounds
}

#[derive(Default)]
struct DnsDomainBucket {
    action: Option<RuleAction>,
    domains: Vec<String>,
    domain_suffixes: Vec<String>,
    domain_keywords: Vec<String>,
}

impl DnsDomainBucket {
    fn is_empty(&self) -> bool {
        self.domains.is_empty()
            && self.domain_suffixes.is_empty()
            && self.domain_keywords.is_empty()
    }

    fn flush_into(&mut self, out: &mut Vec<Value>) {
        if self.is_empty() {
            return;
        }
        let Some(action) = self.action.take() else {
            return;
        };
        let mut obj = Map::new();
        if !self.domains.is_empty() {
            obj.insert("domain".into(), json!(std::mem::take(&mut self.domains)));
        }
        if !self.domain_suffixes.is_empty() {
            obj.insert(
                "domain_suffix".into(),
                json!(std::mem::take(&mut self.domain_suffixes)),
            );
        }
        if !self.domain_keywords.is_empty() {
            obj.insert(
                "domain_keyword".into(),
                json!(std::mem::take(&mut self.domain_keywords)),
            );
        }
        match action {
            RuleAction::Direct => {
                obj.insert("server".into(), json!("dns-direct"));
            }
            RuleAction::Proxy | RuleAction::Group(_) => {
                obj.insert("server".into(), json!("dns-remote"));
            }
            RuleAction::Reject => {
                obj.insert("action".into(), json!("reject"));
            }
        }
        out.push(Value::Object(obj));
    }
}

fn push_dns_domain_rules(
    rules: &[RuleEntry],
    dns_rules: &mut Vec<Value>,
    skip_local_intranet_direct: bool,
) {
    let mut dns_bucket = DnsDomainBucket::default();
    for rule in rules {
        if matches!(rule.matcher, RuleMatch::Final) {
            break;
        }
        if skip_local_intranet_direct && rule.action == RuleAction::Direct {
            if let RuleMatch::DomainSuffix(s) = &rule.matcher {
                let norm = s.trim().trim_start_matches('.').to_ascii_lowercase();
                if LOCAL_INTRANET_DOMAIN_SUFFIXES.contains(&norm.as_str()) {
                    continue;
                }
            }
        }
        let is_domain_rule = matches!(
            rule.matcher,
            RuleMatch::Domain(_) | RuleMatch::DomainSuffix(_) | RuleMatch::DomainKeyword(_)
        );
        if !is_domain_rule {
            continue;
        }
        let norm_action = match &rule.action {
            RuleAction::Direct => RuleAction::Direct,
            RuleAction::Reject => RuleAction::Reject,
            RuleAction::Proxy | RuleAction::Group(_) => RuleAction::Proxy,
        };
        if dns_bucket.action.as_ref() != Some(&norm_action) {
            dns_bucket.flush_into(dns_rules);
            dns_bucket.action = Some(norm_action);
        }
        match &rule.matcher {
            RuleMatch::Domain(d) => dns_bucket.domains.push(d.clone()),
            RuleMatch::DomainSuffix(s) => dns_bucket.domain_suffixes.push(s.clone()),
            RuleMatch::DomainKeyword(k) => dns_bucket.domain_keywords.push(k.clone()),
            _ => {}
        }
    }
    dns_bucket.flush_into(dns_rules);
}

fn build_dns_section(
    input: &CompileInput<'_>,
    custom_rules: &[RuleEntry],
    base_rules: &[RuleEntry],
    remote_doh: &(String, Option<u16>, Option<String>),
    direct_udp: &(String, Option<u16>),
) -> Value {
    // CRITICAL (sing-box v1.12+): typed DoH defaults to DIRECT unless detour is explicit!
    let mut remote_srv = Map::new();
    remote_srv.insert("type".into(), json!("https"));
    remote_srv.insert("tag".into(), json!("dns-remote"));
    remote_srv.insert("server".into(), json!(remote_doh.0));
    if let Some(port) = remote_doh.1 {
        remote_srv.insert("server_port".into(), json!(port));
    }
    if let Some(ref path) = remote_doh.2 {
        remote_srv.insert("path".into(), json!(path));
    }
    // If remote DoH server is a domain name (e.g. `dns.google`), sing-box v1.14 requires `domain_resolver`
    if remote_doh.0.parse::<IpAddr>().is_err() {
        remote_srv.insert("domain_resolver".into(), json!("dns-direct"));
    }
    remote_srv.insert("detour".into(), json!("proxy"));

    // Upgrade known CN IP-SAN DoH resolvers (`223.5.5.5`, `223.6.6.6`, `1.12.12.12`, `120.53.53.53`)
    // to encrypted direct DoH unless the user explicitly requested `udp://` or a custom port,
    // eliminating Mainland China ISP transparent UDP/53 hijacking & DNS racing while preserving CN GeoDNS.
    let explicit_udp = input
        .policy
        .direct_dns_server
        .trim()
        .to_ascii_lowercase()
        .starts_with("udp://");
    let use_cn_ip_doh = !explicit_udp && direct_udp.1.is_none() && is_cn_ip_doh_capable(&direct_udp.0);
    let mut direct_srv = Map::new();
    if use_cn_ip_doh {
        direct_srv.insert("type".into(), json!("https"));
        direct_srv.insert("tag".into(), json!("dns-direct"));
        direct_srv.insert("server".into(), json!(direct_udp.0));
        direct_srv.insert("path".into(), json!("/dns-query"));
    } else {
        direct_srv.insert("type".into(), json!("udp"));
        direct_srv.insert("tag".into(), json!("dns-direct"));
        direct_srv.insert("server".into(), json!(direct_udp.0));
        if let Some(port) = direct_udp.1 {
            direct_srv.insert("server_port".into(), json!(port));
        }
    }

    // Local OS resolver strictly scoped to LAN / Tailscale / WSL2 / Docker / intranet suffixes
    // (never receives public domains so zero ISP DNS leak or racing).
    let local_srv = json!({
        "type": "local",
        "tag": "dns-local"
    });

    let mut servers = vec![Value::Object(remote_srv), Value::Object(direct_srv), local_srv];

    // Add ONLY explicitly approved non-ProxyEndpointAlias exact-domain IP hosts into global dns-hosts (H-5)
    let mut predefined: BTreeMap<String, Value> = BTreeMap::new();
    for h in input.approved_hosts {
        if h.approved
            && h.is_ip_target
            && h.classification != HostClassification::ProxyEndpointAlias
            && !h.domain.contains('*')
        {
            predefined.insert(h.domain.clone(), Value::String(h.target.clone()));
        }
    }
    let mut dns_rules = Vec::new();
    if !predefined.is_empty() {
        let host_domains: Vec<String> = predefined.keys().cloned().collect();
        servers.push(json!({
            "type": "hosts",
            "tag": "dns-hosts",
            "predefined": predefined
        }));
        dns_rules.push(json!({
            "domain": host_domains,
            "server": "dns-hosts"
        }));
    }

    // Always resolve the active proxy node's own hostname via `dns-direct` ahead of AAAA/SVCB rejects
    // and split rules so dialing a pure-IPv6 or non-CN proxy hostname never loops or self-locks.
    let proxy_host = strip_host_brackets(input.active_node.effective_dial_server());
    if !proxy_host.is_empty() && proxy_host.parse::<IpAddr>().is_err() {
        dns_rules.push(json!({
            "domain": [proxy_host],
            "server": "dns-direct"
        }));
    }

    // In Rule & Global modes, reject Firefox DoH & RFC 9462 DDR bypass canaries so browsers/OS
    // cannot silently bypass MaxQ Split-DNS via ISP DoH/DoT auto-discovery.
    if input.policy.routing_mode != RoutingMode::Direct {
        dns_rules.push(json!({
            "domain": ANTI_BYPASS_DNS_CANARIES,
            "action": "reject"
        }));
    }

    if input.policy.ipv6_mode == Ipv6Policy::BlockToPreventLeak {
        dns_rules.push(json!({
            "query_type": ["AAAA"],
            "action": "reject"
        }));
    }

    // Reject HTTPS (65) / SVCB (64) resource records in Rule & Global modes to stop browsers from
    // acting on IPv6 hints or HTTP/3 QUIC ALPN hints that bypass TCP/IPv4 anti-leak rules.
    if input.policy.routing_mode != RoutingMode::Direct {
        dns_rules.push(json!({
            "query_type": ["HTTPS", "SVCB"],
            "action": "reject"
        }));
    }

    // User-defined custom override domain rules stay ahead of built-in local/split rules.
    push_dns_domain_rules(custom_rules, &mut dns_rules, false);

    // Strictly route LAN / Tailscale (`*.ts.net`) / WSL2 (`*.mshome.net`, `*.wsl.localhost`) /
    // Docker (`*.docker.internal`) suffixes to `dns-local` in ALL modes so internal names never leak.
    dns_rules.push(json!({
        "domain_suffix": LOCAL_INTRANET_DOMAIN_SUFFIXES,
        "server": "dns-local"
    }));

    // Order-preserving DNS domain rules so preceding PROXY/REJECT rules are never leaked to dns-direct (H-2)
    push_dns_domain_rules(base_rules, &mut dns_rules, true);

    let dns_final = match input.policy.routing_mode {
        RoutingMode::Direct => "dns-direct",
        RoutingMode::Rule | RoutingMode::Global => "dns-remote",
    };

    let mut dns_obj = Map::new();
    dns_obj.insert("servers".into(), Value::Array(servers));
    dns_obj.insert("rules".into(), Value::Array(dns_rules));
    dns_obj.insert("final".into(), json!(dns_final));
    dns_obj.insert("reverse_mapping".into(), json!(true));
    match input.policy.ipv6_mode {
        Ipv6Policy::BlockToPreventLeak => {
            dns_obj.insert("strategy".into(), json!("ipv4_only"));
        }
        Ipv6Policy::PreferIpv4 => {
            dns_obj.insert("strategy".into(), json!("prefer_ipv4"));
        }
        Ipv6Policy::DualStack => {}
    }

    Value::Object(dns_obj)
}

/// Matcher categories that can be safely OR-coalesced within a single `sing-box` route rule (C-1).
/// Mixing different categories (e.g. `domain_suffix` + `ip_cidr`) in one rule becomes logical AND in sing-box!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatcherCategory {
    DomainGroup,
    IpCidrGroup,
    ProcessNameGroup,
}

#[derive(Default)]
struct CoalescedRuleBucket {
    action: Option<RuleAction>,
    category: Option<MatcherCategory>,
    no_resolve: bool,
    domains: Vec<String>,
    domain_suffixes: Vec<String>,
    domain_keywords: Vec<String>,
    ip_cidrs: Vec<String>,
    process_names: Vec<String>,
}

impl CoalescedRuleBucket {
    fn is_empty(&self) -> bool {
        self.domains.is_empty()
            && self.domain_suffixes.is_empty()
            && self.domain_keywords.is_empty()
            && self.ip_cidrs.is_empty()
            && self.process_names.is_empty()
    }

    fn flush_into(
        &mut self,
        out: &mut Vec<Value>,
        emitted_resolve_action: &mut bool,
        routing_mode: RoutingMode,
    ) {
        let cat = self.category.take();
        let no_resolve = self.no_resolve;
        self.no_resolve = false;
        if self.is_empty() {
            self.action = None;
            return;
        }
        let Some(action) = self.action.take() else {
            return;
        };

        // In sing-box v1.14, ip_cidr rules do NOT implicitly resolve domain targets from mixed-in
        // unless preceded by an explicit `resolve` action. Emit one `resolve` via `dns-remote`
        // right before the first non-`no-resolve` IP-CIDR group in Rule/Global modes (zero ISP DNS leak!).
        if cat == Some(MatcherCategory::IpCidrGroup)
            && !no_resolve
            && !*emitted_resolve_action
            && matches!(routing_mode, RoutingMode::Rule | RoutingMode::Global)
        {
            out.push(json!({
                "action": "resolve",
                "server": "dns-remote"
            }));
            *emitted_resolve_action = true;
        }

        let mut obj = Map::new();
        if !self.domains.is_empty() {
            obj.insert("domain".into(), json!(std::mem::take(&mut self.domains)));
        }
        if !self.domain_suffixes.is_empty() {
            obj.insert(
                "domain_suffix".into(),
                json!(std::mem::take(&mut self.domain_suffixes)),
            );
        }
        if !self.domain_keywords.is_empty() {
            obj.insert(
                "domain_keyword".into(),
                json!(std::mem::take(&mut self.domain_keywords)),
            );
        }
        if !self.ip_cidrs.is_empty() {
            obj.insert("ip_cidr".into(), json!(std::mem::take(&mut self.ip_cidrs)));
        }
        if !self.process_names.is_empty() {
            obj.insert(
                "process_name".into(),
                json!(std::mem::take(&mut self.process_names)),
            );
        }
        apply_route_action(&mut obj, &action);
        out.push(Value::Object(obj));
    }
}

fn apply_route_action(obj: &mut Map<String, Value>, action: &RuleAction) {
    match action {
        RuleAction::Direct => {
            obj.insert("outbound".into(), json!("direct"));
        }
        RuleAction::Proxy | RuleAction::Group(_) => {
            obj.insert("outbound".into(), json!("proxy"));
        }
        RuleAction::Reject => {
            obj.insert("action".into(), json!("reject"));
        }
    }
}

fn append_coalesced_route_rules(
    rules: &[RuleEntry],
    route_rules: &mut Vec<Value>,
    emitted_resolve_action: &mut bool,
    routing_mode: RoutingMode,
    skipped_rules: &mut usize,
    final_outbound: &mut &'static str,
    final_is_reject: &mut bool,
) {
    let mut bucket = CoalescedRuleBucket::default();

    for rule in rules {
        if matches!(rule.matcher, RuleMatch::Final) {
            match rule.action {
                RuleAction::Direct => *final_outbound = "direct",
                RuleAction::Reject => *final_is_reject = true,
                RuleAction::Proxy | RuleAction::Group(_) => *final_outbound = "proxy",
            }
            // Stop processing any trailing rules after FINAL (M-4)
            break;
        }

        let category = match &rule.matcher {
            RuleMatch::Domain(_) | RuleMatch::DomainSuffix(_) | RuleMatch::DomainKeyword(_) => {
                Some(MatcherCategory::DomainGroup)
            }
            RuleMatch::IpCidr(_) | RuleMatch::IpCidr6(_) => Some(MatcherCategory::IpCidrGroup),
            RuleMatch::ProcessName(_) => Some(MatcherCategory::ProcessNameGroup),
            _ => None,
        };

        if let Some(cat) = category {
            let rule_no_resolve = if cat == MatcherCategory::IpCidrGroup {
                rule.no_resolve
            } else {
                false
            };
            // Flush whenever action, matcher category, or IP-CIDR `no-resolve` changes so sing-box
            // NEVER ANDs incompatible matchers (C-1) and keeps `no-resolve` rules ahead of `resolve`.
            if bucket.action.as_ref() != Some(&rule.action)
                || bucket.category != Some(cat)
                || bucket.no_resolve != rule_no_resolve
            {
                bucket.flush_into(route_rules, emitted_resolve_action, routing_mode);
                bucket.action = Some(rule.action.clone());
                bucket.category = Some(cat);
                bucket.no_resolve = rule_no_resolve;
            }
            match &rule.matcher {
                RuleMatch::Domain(d) => bucket.domains.push(d.clone()),
                RuleMatch::DomainSuffix(s) => bucket.domain_suffixes.push(s.clone()),
                RuleMatch::DomainKeyword(k) => bucket.domain_keywords.push(k.clone()),
                RuleMatch::IpCidr(c) | RuleMatch::IpCidr6(c) => {
                    if is_valid_cidr_like(c) {
                        bucket.ip_cidrs.push(c.clone());
                    } else {
                        *skipped_rules += 1;
                    }
                }
                RuleMatch::ProcessName(p) => bucket.process_names.push(p.clone()),
                _ => {}
            }
            continue;
        }

        match &rule.matcher {
            RuleMatch::LogicalOr(subs) => {
                let compiled_subs: Vec<Value> =
                    subs.iter().filter_map(compile_simple_matcher).collect();
                if compiled_subs.is_empty() {
                    *skipped_rules += 1;
                } else {
                    bucket.flush_into(route_rules, emitted_resolve_action, routing_mode);
                    let mut obj = Map::new();
                    obj.insert("type".into(), json!("logical"));
                    obj.insert("mode".into(), json!("or"));
                    obj.insert("rules".into(), Value::Array(compiled_subs));
                    apply_route_action(&mut obj, &rule.action);
                    route_rules.push(Value::Object(obj));
                }
            }
            RuleMatch::GeoIp(_) | RuleMatch::RuleSet(_) | RuleMatch::Unsupported { .. } => {
                *skipped_rules += 1;
            }
            _ => {}
        }
    }

    bucket.flush_into(route_rules, emitted_resolve_action, routing_mode);
}

fn build_route_section(
    input: &CompileInput<'_>,
    custom_rules: &[RuleEntry],
    base_rules: &[RuleEntry],
) -> (Value, usize, usize) {
    let mut route_rules = vec![
        // 1. Sniff TLS SNI, HTTP Host, DNS, QUIC, and STUN headers for leak-proof routing
        json!({ "action": "sniff", "timeout": "300ms" }),
        // 2. Capture BOTH sniffed DNS and raw TCP/UDP port 53 into MaxQ Split-DNS (anti DNS race)
        json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "protocol": "dns" },
                { "port": 53 }
            ],
            "action": "hijack-dns"
        }),
        // 3. Always direct private/LAN/Tailscale/WSL2/Docker/local-IPv6 traffic
        json!({ "ip_is_private": true, "outbound": "direct" }),
    ];

    // 4. Under BlockToPreventLeak, block all remaining public IPv6 traffic so IPv6 cannot bypass
    //    IPv4-only proxy nodes or leak real ISP IPv6 addresses.
    if input.policy.ipv6_mode == Ipv6Policy::BlockToPreventLeak {
        route_rules.push(json!({
            "ip_version": 6,
            "action": "reject"
        }));
    }

    let mut final_outbound = match input.policy.routing_mode {
        RoutingMode::Direct => "direct",
        RoutingMode::Rule | RoutingMode::Global => "proxy",
    };
    let mut final_is_reject = false;
    let mut skipped_rules = 0usize;
    let mut emitted_resolve_action = false;

    // 5. User top-priority custom override rules (always take precedence over anti-leak & built-in rules)
    if !custom_rules.is_empty() {
        append_coalesced_route_rules(
            custom_rules,
            &mut route_rules,
            &mut emitted_resolve_action,
            input.policy.routing_mode,
            &mut skipped_rules,
            &mut final_outbound,
            &mut final_is_reject,
        );
    }

    // 6. In Rule & Global modes:
    //    (a) Keep LAN / Tailscale / WSL2 / Docker hostnames strictly direct (even in Global mode!)
    //    (b) Reject DoT (port 853), WebRTC STUN (`protocol: stun` & UDP 3478/5349/19302),
    //        and QUIC (`protocol: quic` & UDP 443) to eliminate DNS-bypass, WebRTC real-IP leaks,
    //        and QUIC-over-proxy stalls while forcing clean TCP/HTTP2 fallback.
    if input.policy.routing_mode != RoutingMode::Direct {
        route_rules.push(json!({
            "domain_suffix": LOCAL_INTRANET_DOMAIN_SUFFIXES,
            "outbound": "direct"
        }));
        route_rules.push(json!({
            "type": "logical",
            "mode": "or",
            "rules": [
                { "port": 853 },
                { "protocol": ["stun", "quic"] },
                { "network": "udp", "port": [443, 3478, 5349, 19302] }
            ],
            "action": "reject"
        }));
    }

    // 7. Built-in or profile split-routing rules (category-safe order-preserving coalescing)
    if !base_rules.is_empty() {
        append_coalesced_route_rules(
            base_rules,
            &mut route_rules,
            &mut emitted_resolve_action,
            input.policy.routing_mode,
            &mut skipped_rules,
            &mut final_outbound,
            &mut final_is_reject,
        );
    }

    // Handle `FINAL,REJECT` cleanly via catch-all reject rule (M-4)
    if final_is_reject {
        route_rules.push(json!({
            "network": ["tcp", "udp"],
            "action": "reject"
        }));
    }

    let coalesced_count = route_rules.len();

    // Under BlockToPreventLeak, set prefer_ipv4 on default_domain_resolver so dialing a pure-IPv6
    // proxy node hostname succeeds while user traffic remains strictly IPv4-only.
    let default_domain_resolver = if input.policy.ipv6_mode == Ipv6Policy::BlockToPreventLeak {
        json!({
            "server": "dns-direct",
            "strategy": "prefer_ipv4"
        })
    } else {
        json!("dns-direct")
    };

    let route_obj = json!({
        "auto_detect_interface": true,
        "default_domain_resolver": default_domain_resolver,
        "rules": route_rules,
        "final": final_outbound
    });

    (route_obj, skipped_rules, coalesced_count)
}

fn compile_simple_matcher(m: &RuleMatch) -> Option<Value> {
    match m {
        RuleMatch::Domain(d) => Some(json!({ "domain": [d] })),
        RuleMatch::DomainSuffix(s) => Some(json!({ "domain_suffix": [s] })),
        RuleMatch::DomainKeyword(k) => Some(json!({ "domain_keyword": [k] })),
        RuleMatch::IpCidr(c) | RuleMatch::IpCidr6(c) if is_valid_cidr_like(c) => {
            Some(json!({ "ip_cidr": [c] }))
        }
        RuleMatch::ProcessName(p) => Some(json!({ "process_name": [p] })),
        _ => None,
    }
}

fn is_valid_cidr_like(s: &str) -> bool {
    let Some((ip_part, prefix_part)) = s.trim().split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_part.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_part.parse::<u8>() else {
        return false;
    };
    match ip {
        IpAddr::V4(_) => prefix <= 32,
        IpAddr::V6(_) => prefix <= 128,
    }
}

fn is_strictly_private_cidr(cidr: &str) -> bool {
    let Some((ip_part, prefix_part)) = cidr.trim().split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_part.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_part.parse::<u8>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return false;
            }
            let o = v4.octets();
            (o[0] == 10 && prefix >= 8)
                || (o[0] == 127 && prefix >= 8)
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64 && prefix >= 10)
                || (o[0] == 169 && o[1] == 254 && prefix >= 16)
                || (o[0] == 172 && (16..=31).contains(&o[1]) && prefix >= 12)
                || (o[0] == 192 && o[1] == 168 && prefix >= 16)
                || (o[0] >= 224 && prefix >= 4)
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return false;
            }
            let s = v6.segments();
            (v6.is_loopback() && prefix == 128)
                || ((s[0] & 0xfe00) == 0xfc00 && prefix >= 7)
                || ((s[0] & 0xffc0) == 0xfe80 && prefix >= 10)
                || ((s[0] & 0xff00) == 0xff00 && prefix >= 8)
        }
    }
}

fn strip_host_brackets(raw: &str) -> &str {
    raw.trim().trim_start_matches('[').trim_end_matches(']').trim()
}

fn normalize_vmess_security(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "" => "auto".to_string(),
        "chacha20-ietf-poly1305" => "chacha20-poly1305".to_string(),
        _ => lower,
    }
}

fn normalize_duration_seconds(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        Some(format!("{s}s"))
    } else {
        Some(s.to_string())
    }
}

fn is_mandatory_tls(protocol: &ProtocolConfig) -> bool {
    matches!(
        protocol,
        ProtocolConfig::Trojan { .. }
            | ProtocolConfig::AnyTls { .. }
            | ProtocolConfig::Hysteria2 { .. }
            | ProtocolConfig::Tuic { .. }
    )
}

fn compile_node_outbound(node: &NodeConfig, tag: &str) -> Result<Value, CompileError> {
    if is_mandatory_tls(&node.protocol) && !node.tls.enabled {
        return Err(CompileError::MandatoryTlsDisabled {
            node_name: node.name.clone(),
        });
    }
    let dial_server = strip_host_brackets(node.effective_dial_server());
    if dial_server.is_empty()
        || dial_server
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(CompileError::InvalidNodeEndpoint {
            node_name: node.name.clone(),
            reason: "server host is empty or contains whitespace/control characters".into(),
        });
    }
    if node.server_port == 0 {
        return Err(CompileError::InvalidNodeEndpoint {
            node_name: node.name.clone(),
            reason: "server_port cannot be 0".into(),
        });
    }

    let mut obj = Map::new();
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(dial_server));
    obj.insert("server_port".into(), json!(node.server_port));

    match &node.protocol {
        ProtocolConfig::Trojan { password } => {
            obj.insert("type".into(), json!("trojan"));
            obj.insert("password".into(), json!(password));
        }
        ProtocolConfig::Vless {
            uuid,
            flow,
            packet_encoding,
        } => {
            obj.insert("type".into(), json!("vless"));
            obj.insert("uuid".into(), json!(uuid));
            if let Some(f) = flow {
                obj.insert("flow".into(), json!(f));
            }
            if let Some(pe) = packet_encoding {
                obj.insert("packet_encoding".into(), json!(pe));
            }
        }
        ProtocolConfig::Vmess {
            uuid,
            alter_id,
            security,
        } => {
            obj.insert("type".into(), json!("vmess"));
            obj.insert("uuid".into(), json!(uuid));
            obj.insert("alter_id".into(), json!(alter_id));
            obj.insert("security".into(), json!(normalize_vmess_security(security)));
        }
        ProtocolConfig::AnyTls {
            password,
            idle_session_check_interval,
            idle_session_timeout,
            min_idle_session,
        } => {
            obj.insert("type".into(), json!("anytls"));
            obj.insert("password".into(), json!(password));
            if let Some(v) = idle_session_check_interval
                .as_deref()
                .and_then(normalize_duration_seconds)
            {
                obj.insert("idle_session_check_interval".into(), json!(v));
            }
            if let Some(v) = idle_session_timeout
                .as_deref()
                .and_then(normalize_duration_seconds)
            {
                obj.insert("idle_session_timeout".into(), json!(v));
            }
            if let Some(v) = min_idle_session {
                obj.insert("min_idle_session".into(), json!(v));
            }
        }
        ProtocolConfig::Hysteria2 {
            password,
            server_ports,
            hop_interval,
            up_mbps,
            down_mbps,
            obfs,
        } => {
            obj.insert("type".into(), json!("hysteria2"));
            obj.insert("password".into(), json!(password));
            if !server_ports.is_empty() {
                obj.insert("server_ports".into(), json!(server_ports));
            }
            if let Some(hi) = hop_interval.as_deref().and_then(normalize_duration_seconds) {
                obj.insert("hop_interval".into(), json!(hi));
            }
            if let Some(up) = up_mbps {
                obj.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) = down_mbps {
                obj.insert("down_mbps".into(), json!(down));
            }
            if let Some(Hysteria2Obfs::Salamander { password: obfs_pw }) = obfs {
                obj.insert(
                    "obfs".into(),
                    json!({
                        "type": "salamander",
                        "password": obfs_pw
                    }),
                );
            }
        }
        ProtocolConfig::Tuic {
            uuid,
            password,
            congestion_control,
            udp_relay_mode,
            zero_rtt_handshake,
            heartbeat,
        } => {
            obj.insert("type".into(), json!("tuic"));
            obj.insert("uuid".into(), json!(uuid));
            if let Some(pw) = password {
                obj.insert("password".into(), json!(pw));
            }
            if let Some(cc) = congestion_control
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
            {
                obj.insert("congestion_control".into(), json!(cc));
            }
            if let Some(mode) = udp_relay_mode
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
            {
                obj.insert("udp_relay_mode".into(), json!(mode));
            }
            if *zero_rtt_handshake {
                obj.insert("zero_rtt_handshake".into(), json!(true));
            }
            if let Some(hb) = heartbeat.as_deref().and_then(normalize_duration_seconds) {
                obj.insert("heartbeat".into(), json!(hb));
            }
        }
        ProtocolConfig::Shadowsocks {
            method,
            password,
            plugin,
            plugin_opts,
        } => {
            obj.insert("type".into(), json!("shadowsocks"));
            obj.insert("method".into(), json!(method));
            obj.insert("password".into(), json!(password));
            // Allowlist sing-box supported built-in Shadowsocks plugins only (L-3)
            if let Some(p) = plugin {
                let p_trimmed = p.trim();
                if matches!(p_trimmed, "obfs-local" | "v2ray-plugin") {
                    obj.insert("plugin".into(), json!(p_trimmed));
                    if let Some(opts) = plugin_opts {
                        obj.insert("plugin_opts".into(), json!(opts));
                    }
                }
            }
        }
    }

    if let Some(tls_val) = compile_tls(node, &node.tls)? {
        obj.insert("tls".into(), tls_val);
    }

    if let Some(transport_val) = compile_transport(&node.transport) {
        obj.insert("transport".into(), transport_val);
    }

    if node.dial.tcp_fast_open {
        obj.insert("tcp_fast_open".into(), json!(true));
    }

    Ok(Value::Object(obj))
}

fn compile_tls(node: &NodeConfig, tls: &TlsConfig) -> Result<Option<Value>, CompileError> {
    if !tls.enabled {
        return Ok(None);
    }

    let mut obj = Map::new();
    obj.insert("enabled".into(), json!(true));
    if tls.disable_sni {
        obj.insert("disable_sni".into(), json!(true));
    }
    if let Some(sni) = &tls.server_name {
        let clean_sni = strip_host_brackets(sni);
        // RFC 6066 forbids IP literals in TLS SNI; omit server_name when it is an IP address
        // (sing-box still verifies IP SAN / SPKI pin against outbound `server`).
        if !clean_sni.is_empty() && clean_sni.parse::<IpAddr>().is_err() {
            obj.insert("server_name".into(), json!(clean_sni));
        }
    }
    if !tls.alpn.is_empty() {
        obj.insert("alpn".into(), json!(tls.alpn));
    }

    match &tls.verify_mode {
        TlsVerifyMode::SystemCa => {
            obj.insert("insecure".into(), json!(false));
        }
        TlsVerifyMode::PinnedSpki => {
            if tls.reality.is_some() {
                return Err(CompileError::ConflictingPinAndReality {
                    node_name: node.name.clone(),
                });
            }
            let record = tls.trust_record.as_ref().ok_or_else(|| {
                CompileError::MissingTrustRecord {
                    node_name: node.name.clone(),
                }
            })?;
            // Validate SPKI Base64 decodes to exact 32-byte SHA-256 digest (M-7)
            let decoded = STANDARD.decode(&record.spki_sha256_b64).map_err(|_| {
                CompileError::InvalidSpkiPin {
                    node_name: node.name.clone(),
                }
            })?;
            if decoded.len() != 32 {
                return Err(CompileError::InvalidSpkiPin {
                    node_name: node.name.clone(),
                });
            }
            obj.insert("insecure".into(), json!(false));
            obj.insert(
                "certificate_public_key_sha256".into(),
                json!([record.spki_sha256_b64]),
            );
        }
        TlsVerifyMode::PendingPinBootstrap => {
            return Err(CompileError::PendingPinBootstrap {
                node_name: node.name.clone(),
            });
        }
        TlsVerifyMode::InsecureLegacy {
            user_confirmed_override,
        } => {
            if !*user_confirmed_override {
                return Err(CompileError::UnverifiedInsecureNode {
                    node_name: node.name.clone(),
                });
            }
            obj.insert("insecure".into(), json!(true));
        }
    }

    // Never emit uTLS on QUIC protocols (Hysteria2, TUIC) — sing-box QUIC TLS rejects uTLS (P0-6).
    if !node.is_quic_protocol() {
        if let Some(fp) = &tls.utls_fingerprint {
            let fp_norm = fp.trim().to_ascii_lowercase();
            if !fp_norm.is_empty() {
                obj.insert(
                    "utls".into(),
                    json!({
                        "enabled": true,
                        "fingerprint": fp_norm
                    }),
                );
            }
        }
    }

    if let Some(reality) = &tls.reality {
        if !node.is_quic_protocol() && !obj.contains_key("utls") {
            obj.insert(
                "utls".into(),
                json!({
                    "enabled": true,
                    "fingerprint": "chrome"
                }),
            );
        }
        obj.insert(
            "reality".into(),
            json!({
                "enabled": true,
                "public_key": reality.public_key,
                "short_id": reality.short_id
            }),
        );
    }

    Ok(Some(Value::Object(obj)))
}

fn compile_transport(transport: &TransportConfig) -> Option<Value> {
    match transport {
        TransportConfig::Tcp => None,
        TransportConfig::Ws {
            path,
            headers,
            max_early_data,
            early_data_header_name,
        } => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("ws"));
            obj.insert("path".into(), json!(path));
            if !headers.is_empty() {
                obj.insert("headers".into(), json!(headers));
            }
            if let Some(ed) = max_early_data {
                obj.insert("max_early_data".into(), json!(ed));
            }
            if let Some(hdr) = early_data_header_name {
                obj.insert("early_data_header_name".into(), json!(hdr));
            }
            Some(Value::Object(obj))
        }
        TransportConfig::Grpc { service_name } => Some(json!({
            "type": "grpc",
            "service_name": service_name
        })),
        TransportConfig::HttpUpgrade { path, host } => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("httpupgrade"));
            obj.insert("path".into(), json!(path));
            if let Some(h) = host {
                obj.insert("host".into(), json!(h));
            }
            Some(Value::Object(obj))
        }
        TransportConfig::Http { path, host, method } => {
            let mut obj = Map::new();
            obj.insert("type".into(), json!("http"));
            if let Some(p) = path {
                obj.insert("path".into(), json!(p));
            }
            if !host.is_empty() {
                obj.insert("host".into(), json!(host));
            }
            if let Some(m) = method {
                obj.insert("method".into(), json!(m));
            }
            Some(Value::Object(obj))
        }
    }
}
