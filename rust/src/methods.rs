use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::core::{AppState, NodeDelay};
use crate::importers::{parse_import_content, unique_node_name};
use crate::models::{
    AppConfig, ImportedNode, RoutingRule, SshServerProfile, SubscriptionSource,
};
use crate::paths::core_log_path;
use crate::server::Shared;

fn text(args: &[Value], index: usize) -> String {
    args.get(index)
        .and_then(|value| value.as_str())
        .unwrap_or("")
        .to_string()
}

/// 把设置界面的 camelCase 键名翻成 AppConfig 的 snake_case 字段名。
///
/// 两边命名不一致，而 `serde_json::from_value` 会把不匹配 Snake 约定的键当成未知
/// 字段忽略掉 —— 于是出现「接口返回 200、什么都没保存」。这里做一层显式转换，而不是
/// 去给 AppConfig 加 `rename_all`：那样会连带改变 settings.json 的写法，已经落盘的
/// 用户配置就读不回来了。
fn setting_key(key: &str) -> String {
    const MAPPED: &[(&str, &str)] = &[
        ("mixedPort", "mixed_port"),
        ("controllerPort", "controller_port"),
        ("dnsPort", "dns_port"),
        ("serverProxyPort", "server_proxy_port"),
        ("strictRoute", "strict_route"),
        ("dnsMode", "dns_mode"),
        ("startOnLaunch", "start_on_launch"),
        ("closeToTray", "close_to_tray"),
        ("startWithWindows", "start_with_windows"),
    ];
    MAPPED
        .iter()
        .find(|(camel, _)| *camel == key)
        .map(|(_, snake)| (*snake).to_string())
        .unwrap_or_else(|| key.to_string())
}

fn number(args: &[Value], index: usize) -> i64 {
    args.get(index).and_then(|value| value.as_i64()).unwrap_or(0)
}

#[allow(dead_code)]
fn flag(args: &[Value], index: usize) -> bool {
    args.get(index)
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
}

fn payload(args: &[Value], index: usize) -> Result<Value, String> {
    let value = args.get(index).cloned().unwrap_or(Value::Null);
    match value {
        Value::String(raw) => serde_json::from_str(&raw).map_err(|_| "参数不是合法 JSON".into()),
        other => Ok(other),
    }
}

fn node_endpoint(node: &ImportedNode) -> (String, u16) {
    let host = node
        .config
        .get("server")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = node
        .config
        .get("port")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    (host, port.clamp(0, 65535) as u16)
}

/// 一次检测的结果：出口 IP，以及能查到的归属地（查不到就为空，不编造）。
struct ExitIdentity {
    ip: String,
    location: String,
}

/// 用于提示语：「1.2.3.4（美国 芝加哥）」，没有归属地就只显示 IP。
fn describe(identity: &ExitIdentity) -> String {
    if identity.location.is_empty() {
        identity.ip.clone()
    } else {
        format!("{}（{}）", identity.ip, identity.location)
    }
}

/// 出口检测端点及其响应格式。全部并发发起。
///
/// 前三个国内**不走代理也能访问**：应用自身进程被内核规则
/// `PROCESS-NAME,NetworkManager.exe,DIRECT` 强制直连，只用 ipify /
/// Cloudflare 这类境外端点的话，国内网络下会被直接重置
/// （`tls handshake eof`），直连出口就永远测不出来。
/// ipip.net 会连归属地一起给（中文），但偶尔返 521，所以 http/https 两个都放上。
const IP_CHECKS: &[(&str, &str)] = &[
    ("http://myip.ipip.net", "ipip"),
    ("https://myip.ipip.net", "ipip"),
    ("http://ip.3322.net", "plain"),
    ("http://ip-api.com/json/", "ip-api"),
    ("https://ipapi.co/json/", "ipapi"),
    ("https://1.1.1.1/cdn-cgi/trace", "trace"),
    ("https://api.ipify.org?format=json", "json"),
    ("http://api.ipify.org?format=json", "json"),
];

/// 直连检测本机出口 IP（明确禁用环境变量代理，避免被系统代理干扰）。
async fn exit_ip_direct() -> Result<ExitIdentity, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .no_proxy()
        .build()
        .map_err(|err| format!("创建 HTTP 客户端失败：{err}"))?;
    fetch_exit_identity(&client, false).await
}

/// 通过本地混合代理端口检测出口 IP —— 测的是「经过代理后的出口」。
async fn exit_ip_through_proxy(proxy_url: &str) -> Result<ExitIdentity, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .proxy(reqwest::Proxy::all(proxy_url).map_err(|err| format!("代理地址无效：{err}"))?)
        .build()
        .map_err(|err| format!("创建 HTTP 客户端失败：{err}"))?;
    fetch_exit_identity(&client, true).await
}

/// 代理出口检测该连哪个端口，以及是否连上了「检测专用入站」。
///
/// 不能直接用混合端口：内核规则第一条 `PROCESS-NAME,NetworkManager.exe,DIRECT`
/// 会把本程序发出的请求强制直连，于是"代理出口"永远等于"直连出口"。
/// 内核为此单开了一个检测入站（`IN-PORT` 规则指向内置节点组），这里优先连它。
/// 内核还在跑旧配置（没有该入站）时退回混合端口，调用方需要提示用户重启接管。
async fn proxy_probe_endpoint(config: &AppConfig) -> (String, bool) {
    let probe = crate::mihomo::probe_port(config);
    let reachable = tokio::time::timeout(
        Duration::from_millis(500),
        TcpStream::connect(("127.0.0.1", probe as u16)),
    )
    .await
    .map(|result| result.is_ok())
    .unwrap_or(false);
    if reachable {
        (format!("http://127.0.0.1:{probe}"), true)
    } else {
        (format!("http://127.0.0.1:{}", config.mixed_port), false)
    }
}

/// 所有端点同时发起。先拿到「带归属地」的结果就直接返回；
/// 只拿到裸 IP 时，再宽限 3 秒等一个带归属地的响应，实在没有就用裸 IP。
///
/// `via_proxy` 决定失败时怎么措辞：走代理时 502/503 是**内核连不上上游节点**，
/// 跟检测站点无关。以前一律报「所有出口检测端点均失败：ip-api 502」，把人引去
/// 折腾检测站点，而真正坏的是节点。
async fn fetch_exit_identity(
    client: &reqwest::Client,
    via_proxy: bool,
) -> Result<ExitIdentity, String> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(IP_CHECKS.len());
    for (endpoint, kind) in IP_CHECKS {
        let tx = tx.clone();
        let client = client.clone();
        tokio::spawn(async move {
            let outcome = probe_exit_endpoint(&client, endpoint, kind).await;
            let _ = tx.send((endpoint, outcome)).await;
        });
    }
    drop(tx);

    let mut fallback: Option<ExitIdentity> = None;
    let mut failures: Vec<String> = Vec::new();
    let mut deadline: Option<tokio::time::Instant> = None;
    loop {
        let next = match deadline {
            Some(until) => tokio::time::timeout_at(until, rx.recv()).await.ok().flatten(),
            None => rx.recv().await,
        };
        match next {
            Some((_, Ok(identity))) => {
                if identity.location.is_empty() {
                    // 先兜底记着，同时开始计时等更好的结果
                    if fallback.is_none() {
                        fallback = Some(identity);
                        deadline = Some(tokio::time::Instant::now() + Duration::from_secs(3));
                    }
                } else {
                    return Ok(identity);
                }
            }
            Some((endpoint, Err(err))) => failures.push(format!("{endpoint}: {err}")),
            None => break,
        }
    }
    fallback.ok_or_else(|| {
        if via_proxy {
            if failures.iter().any(|item| {
                item.contains("502") || item.contains("503") || item.contains("504")
            }) {
                return "内核连不上当前节点（返回 502），换一个节点再试".to_string();
            }
            if !failures.is_empty()
                && failures.iter().all(|item| {
                    item.contains("10061")
                        || item.to_lowercase().contains("connection refused")
                        || item.contains("拒绝")
                })
            {
                return "本地代理端口没有监听，接管可能已经停止".to_string();
            }
        }
        let detail = failures
            .last()
            .cloned()
            .unwrap_or_else(|| "检测端点没有返回 IP".into());
        format!("所有出口检测端点均失败：{detail}")
    })
}

async fn probe_exit_endpoint(
    client: &reqwest::Client,
    endpoint: &str,
    kind: &str,
) -> Result<ExitIdentity, String> {
    let response = client.get(endpoint).send().await.map_err(|err| {
        // reqwest 的错误外壳不带细节，展开整个 source 链才能看到
        // 是 DNS、连接超时还是 TLS 问题。
        let mut chain = vec![err.to_string()];
        let mut source = std::error::Error::source(&err);
        while let Some(cause) = source {
            chain.push(cause.to_string());
            source = cause.source();
        }
        chain.join(" ← ")
    })?;
    let status = response.status();
    if !status.is_success() {
        // 走本地代理时，502/503/504 是内核「拨不通上游节点」的统一回包，不是检测站
        // 点的错；把 reqwest 那一长串「for url (...)」压成一句，别误导排查方向。
        let hint = match status.as_u16() {
            502 | 503 | 504 => "（内核没连上节点）",
            _ => "",
        };
        return Err(format!("HTTP {}{hint}", status.as_u16()));
    }
    let text = response.text().await.map_err(|err| err.to_string())?;
    parse_exit_identity(&text, kind).ok_or_else(|| "响应中没有 IP".to_string())
}

/// 按端点各自的响应格式解析出 IP 与归属地。
fn parse_exit_identity(text: &str, kind: &str) -> Option<ExitIdentity> {
    let ip = match kind {
        "ip-api" => json_str(text, &["query"]),
        "ipapi" => json_str(text, &["ip"]),
        "json" | "ipip" | "plain" => first_ipv4(text),
        _ => trace_value(text, "ip").or_else(|| first_ipv4(text)),
    }?;
    if !is_public_ip(&ip) {
        return None;
    }
    let location = match kind {
        // 「当前 IP：1.2.3.4  来自于：美国 伊利诺伊州 芝加哥  colocrossing.com」
        "ipip" => ipip_location(text),
        "ip-api" => geo_location(
            country_name(&json_str(text, &["countryCode"]).unwrap_or_default()),
            &[json_str(text, &["city"]), json_str(text, &["regionName"])],
        ),
        "ipapi" => geo_location(
            country_name(&json_str(text, &["country_code"]).unwrap_or_default()),
            &[json_str(text, &["city"]), json_str(text, &["region"])],
        ),
        // Cloudflare trace 只给国家码 + 机房三字码，机房码要翻成城市才看得懂
        "trace" => geo_location(
            country_name(&trace_value(text, "loc").unwrap_or_default()),
            &[trace_value(text, "colo").map(|colo| colo_name(&colo))],
        ),
        _ => String::new(),
    };
    Some(ExitIdentity { ip, location })
}

/// ipip.net 的归属地直接是中文，形如「中国 浙江 杭州 电信」。
/// 末尾的运营商域名（纯 ASCII，如 colocrossing.com）丢掉，只留中文地名。
fn ipip_location(text: &str) -> String {
    let tail = match text.split_once("来自于：") {
        Some((_, tail)) => tail,
        None => return String::new(),
    };
    tail.split_whitespace()
        .take_while(|token| token.chars().any(|ch| !ch.is_ascii()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// 国家用中文名，城市/机房保留原始写法，拼成「美国 芝加哥」这样的短串。
fn geo_location(country: String, parts: &[Option<String>]) -> String {
    let mut location = country.clone();
    for part in parts.iter().flatten() {
        let part = part.trim();
        if part.is_empty() || part == country {
            continue;
        }
        location.push(' ');
        location.push_str(part);
        break;
    }
    location
}

/// Cloudflare trace 里的机房三字码转城市名（常见的那些），查不到就原样返回。
fn colo_name(code: &str) -> String {
    match code.to_ascii_uppercase().as_str() {
        "LAX" => "洛杉矶",
        "SJC" => "圣何塞",
        "SFO" => "旧金山",
        "SEA" => "西雅图",
        "ORD" => "芝加哥",
        "DFW" => "达拉斯",
        "IAD" => "华盛顿",
        "EWR" => "纽瓦克",
        "ATL" => "亚特兰大",
        "MIA" => "迈阿密",
        "DEN" => "丹佛",
        "PHX" => "凤凰城",
        "YYZ" => "多伦多",
        "YVR" => "温哥华",
        "LHR" => "伦敦",
        "CDG" => "巴黎",
        "AMS" => "阿姆斯特丹",
        "FRA" => "法兰克福",
        "MAD" => "马德里",
        "FCO" => "罗马",
        "ZRH" => "苏黎世",
        "ARN" => "斯德哥尔摩",
        "DUB" => "都柏林",
        "IST" => "伊斯坦布尔",
        "MOW" => "莫斯科",
        "DXB" => "迪拜",
        "DOH" => "多哈",
        "TLV" => "特拉维夫",
        "NRT" => "东京",
        "KIX" => "大阪",
        "ICN" => "首尔",
        "HKG" => "中国香港",
        "TPE" => "中国台湾",
        "SIN" => "新加坡",
        "KUL" => "吉隆坡",
        "BKK" => "曼谷",
        "CGK" => "雅加达",
        "MNL" => "马尼拉",
        "SGN" => "胡志明市",
        "DEL" => "德里",
        "BOM" => "孟买",
        "SYD" => "悉尼",
        "MEL" => "墨尔本",
        "AKL" => "奥克兰",
        "JNB" => "约翰内斯堡",
        "LOS" => "拉各斯",
        "GRU" => "圣保罗",
        "SCL" => "圣地亚哥",
        other => return other.to_string(),
    }
    .to_string()
}

/// Cloudflare trace 是一行行的 `key=value`。
fn trace_value(text: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    text.lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .map(|value| value.trim().to_string())
}

fn json_str(text: &str, keys: &[&str]) -> Option<String> {
    let value: Value = serde_json::from_str(text).ok()?;
    keys.iter()
        .find_map(|key| value.get(*key)?.as_str())
        .map(|value| value.trim().to_string())
}

/// 常见的 ISO 国家码转中文名。只在端点只给国家码时用，查不到就原样返回。
fn country_name(code: &str) -> String {
    let upper = code.to_ascii_uppercase();
    match upper.as_str() {
        "CN" => "中国",
        "HK" => "中国香港",
        "MO" => "中国澳门",
        "TW" => "中国台湾",
        "US" => "美国",
        "JP" => "日本",
        "KR" => "韩国",
        "SG" => "新加坡",
        "MY" => "马来西亚",
        "TH" => "泰国",
        "VN" => "越南",
        "IN" => "印度",
        "ID" => "印度尼西亚",
        "PH" => "菲律宾",
        "AU" => "澳大利亚",
        "NZ" => "新西兰",
        "GB" | "UK" => "英国",
        "DE" => "德国",
        "FR" => "法国",
        "NL" => "荷兰",
        "CH" => "瑞士",
        "SE" => "瑞典",
        "NO" => "挪威",
        "FI" => "芬兰",
        "DK" => "丹麦",
        "PL" => "波兰",
        "ES" => "西班牙",
        "IT" => "意大利",
        "RU" => "俄罗斯",
        "TR" => "土耳其",
        "CA" => "加拿大",
        "MX" => "墨西哥",
        "BR" => "巴西",
        "AR" => "阿根廷",
        "CL" => "智利",
        "ZA" => "南非",
        "EG" => "埃及",
        "AE" => "阿联酋",
        "SA" => "沙特阿拉伯",
        "IL" => "以色列",
        "UA" => "乌克兰",
        "CZ" => "捷克",
        "AT" => "奥地利",
        "BE" => "比利时",
        "IE" => "爱尔兰",
        "PT" => "葡萄牙",
        "GR" => "希腊",
        "RO" => "罗马尼亚",
        "HU" => "匈牙利",
        other => return other.to_string(),
    }
    .to_string()
}

/// 在文本里找第一个公网 IPv4 地址。
fn first_ipv4(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    for start in 0..bytes.len() {
        if let Some((ip, _)) = parse_ipv4_at(bytes, start) {
            if is_public_ip(&ip) {
                return Some(ip);
            }
        }
    }
    None
}

/// 排除不可能代表出口身份的地址：
/// 私有网段、回环、链路本地、CGNAT，以及文档保留段。
/// 198.18/15 是 mihomo 的 fake-ip 段，尤其不能当成出口 IP 显示出来。
fn is_public_ip(ip: &str) -> bool {
    let octets: Vec<u8> = ip
        .split('.')
        .map(|part| part.parse::<u8>().ok())
        .collect::<Option<Vec<u8>>>()
        .unwrap_or_default();
    if octets.len() != 4 {
        return false;
    }
    let [a, b, _, _] = [octets[0], octets[1], octets[2], octets[3]];
    !matches!(
        (a, b),
        (0, _)
            | (10, _)
            | (127, _)
            | (169, 254)
            | (172, 16..=31)
            | (192, 168)
            | (100, 64..=127)
            | (198, 18..=19)
            | (192, 0)
            | (198, 51)
            | (203, 0)
            | (224..=255, _)
    )
}

/// 从 `start` 起尝试解析一个 IPv4；不符合就返回 None。
/// 前后若还是数字或点则不认，避免把更长数字串的片段当成地址。
fn parse_ipv4_at(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if start > 0 && (bytes[start - 1].is_ascii_digit() || bytes[start - 1] == b'.') {
        return None;
    }
    let mut pos = start;
    let mut octets = [0u16; 4];
    for index in 0..4 {
        let digit_start = pos;
        let mut value: u16 = 0;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() && value <= 255 {
            value = value * 10 + (bytes[pos] - b'0') as u16;
            pos += 1;
        }
        let digits = pos - digit_start;
        if digits == 0 || digits > 3 || value > 255 {
            return None;
        }
        octets[index] = value;
        if index < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    if pos < bytes.len() && (bytes[pos].is_ascii_digit() || bytes[pos] == b'.') {
        return None;
    }
    Some((
        format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3]),
        pos,
    ))
}

/// 节点的「可用性/延迟」用一次 TCP 握手衡量：够轻，且不依赖内核是否在跑。
async fn measure_delay(host: &str, port: u16) -> Result<i64, String> {
    let start = Instant::now();
    let stream = connect_timeout(host, port).await?;
    drop(stream);
    Ok(start.elapsed().as_millis() as i64)
}

/// 一个待测节点：地址 + 协议 + 账号。
///
/// 带上协议和账号是因为不同协议能验到的层次不一样：http/socks 在本机就能完成
/// 真实握手，必须验到「能代理」；vless/vmess/trojan/ss 是端到端加密的，本机
/// 没有密钥，只能确认端口可达。
#[derive(Clone)]
struct TestTarget {
    name: String,
    host: String,
    port: u16,
    protocol: String,
    username: String,
    password: String,
}

fn test_target(node: &ImportedNode) -> TestTarget {
    let (host, port) = node_endpoint(node);
    let pick = |key: &str| {
        node.config
            .get(key)
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string()
    };
    TestTarget {
        name: node.name(),
        host,
        port,
        protocol: node.protocol(),
        username: pick("username"),
        password: pick("password"),
    }
}

/// 验证「代理能不能真的把连接递出去」时连的目标。
///
/// 用 IP 而不是域名：本机 DNS 未必能解析外网域名，解析失败会污染代理本身的结论。
/// 只要对端能建立隧道就算通过，不关心它返回什么。
const PROBE_TARGET: &str = "1.1.1.1:443";
/// 单次探测的超时。握手 + 读响应两段各自计时，最坏 6 秒。
const PROBE_TIMEOUT: Duration = Duration::from_millis(3000);

/// 对 HTTP 代理做一次真实的 CONNECT 握手。
///
/// 只做 TCP 握手会得出误导性的结论：代理商批发出来的住宅代理端口一律开着，
/// 握手毫秒级成功，可一旦发 CONNECT 就被对端 reset 掉。用户看到的就是
/// 「批量测速全是通的，实际一个都上不了网」。所以 http 类型必须走到 CONNECT
/// 这一层才算数——握手成功才代表这个节点真的能代理。
async fn probe_http_connect(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
) -> Result<i64, String> {
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let start = Instant::now();
    let mut stream = connect_timeout(host, port).await?;

    let mut request = format!("CONNECT {PROBE_TARGET} HTTP/1.1\r\nHost: {PROBE_TARGET}\r\n");
    if !username.is_empty() {
        let token = base64::engine::general_purpose::STANDARD
            .encode(format!("{username}:{password}"));
        request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    request.push_str("\r\n");

    if let Err(err) = stream.write_all(request.as_bytes()).await {
        return Err(format!("代理握手失败：{err}"));
    }
    let mut buffer = [0u8; 256];
    let read = match tokio::time::timeout(PROBE_TIMEOUT, stream.read(&mut buffer)).await {
        Ok(Ok(0)) | Err(_) => return Err("代理握手后无响应".into()),
        Ok(Ok(size)) => size,
        Ok(Err(err)) => return Err(format!("代理直接关闭了连接：{err}")),
    };
    let head = String::from_utf8_lossy(&buffer[..read]);
    // 200/2xx 都算隧道建起来了；407 是认证被拒，其余按原始状态报出来。
    let status = head.split_whitespace().nth(1).unwrap_or("").to_string();
    if status.starts_with('2') {
        Ok(start.elapsed().as_millis() as i64)
    } else if status == "407" {
        Err("代理拒绝了账号（HTTP 407）".into())
    } else if status.is_empty() {
        Err("代理返回了无法识别的响应".into())
    } else {
        Err(format!("代理拒绝握手（HTTP {status}）"))
    }
}

/// 对 SOCKS5 代理做一次握手，确认它不是「端口开着但不干活」。
async fn probe_socks5(host: &str, port: u16) -> Result<i64, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let start = Instant::now();
    let mut stream = connect_timeout(host, port).await?;
    // 只声明「无认证」一种方法：能协商出方法就说明 socks 服务真的在。
    if let Err(err) = stream.write_all(&[0x05, 0x01, 0x00]).await {
        return Err(format!("SOCKS5 握手失败：{err}"));
    }
    let mut buffer = [0u8; 2];
    let read = match tokio::time::timeout(PROBE_TIMEOUT, stream.read(&mut buffer)).await {
        Ok(Ok(0)) | Err(_) => return Err("SOCKS5 握手无响应".into()),
        Ok(Ok(size)) => size,
        Ok(Err(err)) => return Err(format!("SOCKS5 连接被关闭：{err}")),
    };
    if read < 2 || buffer[0] != 0x05 {
        return Err("返回的不是 SOCKS5 响应".into());
    }
    if buffer[1] == 0xFF {
        return Err("SOCKS5 不接受匿名连接".into());
    }
    Ok(start.elapsed().as_millis() as i64)
}

/// 带超时的 TCP 连接，测速里的几种探测都从这里起步。
async fn connect_timeout(host: &str, port: u16) -> Result<TcpStream, String> {
    if host.is_empty() || port == 0 {
        return Err("节点缺少地址或端口".into());
    }
    tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(format!("{host}:{port}")))
        .await
        .map_err(|_| "连接超时".to_string())?
        .map_err(|err| format!("连接失败：{err}"))
}

/// 解析这次要测速的节点下标。
///
/// 前端传的是节点**名字**，而这里原来直接按数字下标解析 —— 名字解析不出来就退化成
/// 0，于是「点某个节点测速」永远在测第一个节点，被点的那张卡片自然毫无动静。
/// 现在两种写法都认：字符串按名字找，其余按下标。
fn test_indices(state: &AppState, method: &str, args: &[Value]) -> Vec<usize> {
    if method == "testAllNodes" {
        return (0..state.config.imported_nodes.len()).collect();
    }
    if method == "testSource" {
        let index = number(args, 0) as usize;
        let source_id = state
            .config
            .subscriptions
            .get(index)
            .map(|source| source.source_id.clone())
            .unwrap_or_default();
        return state
            .config
            .imported_nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| node.source_id == source_id)
            .map(|(index, _)| index)
            .collect();
    }
    match args.first() {
        Some(Value::String(name)) => state
            .config
            .imported_nodes
            .iter()
            .position(|node| &node.name() == name)
            .into_iter()
            .collect(),
        _ => vec![number(args, 0) as usize],
    }
}

/// 把选中的节点标成「测试中」，界面据此显示进度并禁用按钮。
fn mark_nodes_testing(state: &mut AppState, indices: &[usize]) {
    let names: Vec<String> = indices
        .iter()
        .filter_map(|index| state.config.imported_nodes.get(*index).map(|node| node.name()))
        .collect();
    for name in names {
        state.node_delays.insert(
            name,
            NodeDelay {
                status: "testing".into(),
                delay: None,
                message: String::new(),
            },
        );
    }
}

/// 后台测速并回写结果。
///
/// 一个节点只是一次 TCP 握手，但串行跑时 N 个连不上的节点会把总耗时拖到 N×3 秒
/// （几十个节点接近两分钟，界面看着像卡死，用户感受就是「批量测速特别慢」）。
/// 改成有界并发：同时最多 `MAX_PARALLEL` 个握手在飞，既快又不会把本机连接数打爆。
/// 每测完一个立刻回写并放锁，界面照常轮询，能看到结果一条条刷出来。
pub async fn run_node_tests(shared: Shared, indices: Vec<usize>) {
    const MAX_PARALLEL: usize = 16;

    // 内核在跑的话，测速交给内核：它的延迟测试走完整链路，本机只能握到握手。
    let core: Option<Arc<CoreProbe>> = {
        let state = shared.lock().await;
        if state.core.is_running() {
            Some(Arc::new(CoreProbe {
                port: state.config.controller_port as u16,
                secret: state.config.controller_secret.clone(),
            }))
        } else {
            None
        }
    };

    // 先把目标快照出来，避免整个测速期间反复持有状态锁。
    let targets: Vec<TestTarget> = {
        let state = shared.lock().await;
        indices
            .iter()
            .filter_map(|index| {
                state
                    .config
                    .imported_nodes
                    .get(*index)
                    .map(test_target)
            })
            .collect()
    };

    let mut queue = targets.into_iter();
    let mut tasks: tokio::task::JoinSet<(String, NodeDelay)> = tokio::task::JoinSet::new();
    for _ in 0..MAX_PARALLEL {
        match queue.next() {
            Some(target) => {
                tasks.spawn(measure_node(target, core.clone()));
            }
            None => break,
        }
    }
    while let Some(joined) = tasks.join_next().await {
        if let Ok((name, delay)) = joined {
            let mut state = shared.lock().await;
            state.node_delays.insert(name, delay);
        }
        if let Some(target) = queue.next() {
            tasks.spawn(measure_node(target, core.clone()));
        }
    }
}

/// 内核在跑时改问内核要延迟数字。
///
/// 内核自带的延迟测试是真的发一个 HTTP 请求走完整链路：建隧道 → 认证 →
/// 取回响应。本机无论怎么测都只能做到握手那一层，中间差着「认证被拒」「对端
/// reset」「节点根本不转发」这一整段——用户看到的「测速全通还很快，一用就废」
/// 就是这段差出来的。内核在跑就交给它，这才是最权威的判据。
struct CoreProbe {
    port: u16,
    secret: String,
}

impl CoreProbe {
    async fn delay(&self, name: &str) -> Result<Option<i64>, String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(12))
            .no_proxy()
            .build()
            .map_err(|err| format!("创建 HTTP 客户端失败：{err}"))?;
        let url = format!(
            "http://127.0.0.1:{}/proxies/{}/delay?url={}&timeout=5000",
            self.port,
            percent_encode(name),
            percent_encode("http://www.gstatic.com/generate_204"),
        );
        let response = client
            .get(&url)
            .header("Authorization", format!("Bearer {}", self.secret))
            .send()
            .await
            .map_err(|err| format!("连不上内核控制接口：{err}"))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .unwrap_or_default();
        let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if let Some(delay) = parsed.get("delay").and_then(|value| value.as_i64()) {
            return Ok(Some(delay));
        }
        // 拿不到 delay 但拿到了结构化结果 = 内核确实测了，就是这个节点不行。
        if parsed.get("message").is_some() {
            return Err(if status.is_success() {
                "内核实测不可用".into()
            } else {
                format!("内核实测不可用（HTTP {status}）")
            });
        }
        // 连结构化结果都没有：多半是接口本身没通，交给调用方回退本机探测。
        Err(format!("内核延迟接口无响应（HTTP {status}）"))
    }
}

/// 最小 percent-encoding：节点名里有中文和 emoji，不编码拼进 URL 会 400。
fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for byte in input.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// 本机侧的分层探测：能在本机握手验到「能代理」的协议就验到那一层。
async fn probe_locally(target: &TestTarget) -> Result<i64, String> {
    match target.protocol.to_lowercase().as_str() {
        "http" | "https" => {
            probe_http_connect(&target.host, target.port, &target.username, &target.password).await
        }
        "socks5" | "socks" => probe_socks5(&target.host, target.port).await,
        _ => measure_delay(&target.host, target.port).await,
    }
}

/// 单个节点的测速任务，独立成函数是为了能丢进 `JoinSet` 并发跑。
async fn measure_node(target: TestTarget, core: Option<Arc<CoreProbe>>) -> (String, NodeDelay) {
    let outcome = match core.as_ref() {
        Some(probe) => match probe.delay(&target.name).await {
            // 内核测过了，以它为准。
            Ok(Some(delay)) => Ok(delay),
            Ok(None) => probe_locally(&target).await,
            // 接口本身没连通才回退；「内核实测不可用」是真实结论，不能拿本机
            // 的握手成功去覆盖它，否则又变回「测速全通、一用就废」。
            Err(err) if err.contains("无响应") || err.contains("连不上") => {
                probe_locally(&target).await
            }
            Err(err) => Err(err),
        },
        None => probe_locally(&target).await,
    };
    let delay = match outcome {
        Ok(delay) => NodeDelay {
            status: "ok".into(),
            delay: Some(delay),
            message: String::new(),
        },
        Err(error) => NodeDelay {
            status: "error".into(),
            delay: None,
            message: error,
        },
    };
    (target.name, delay)
}

/// 内置规则组的 id 白名单：目前是国内直连组和海外代理组。
fn is_builtin_group(group_id: &str) -> bool {
    matches!(
        group_id,
        crate::models::COMMON_CHINA_GROUP | crate::models::COMMON_OVERSEAS_GROUP
    )
}

/// 某个内置规则组在 `rules` 中的下标。
fn common_rule_indexes(state: &AppState, group_id: &str) -> Vec<usize> {
    let members: fn(&crate::models::RoutingRule) -> bool = match group_id {
        crate::models::COMMON_CHINA_GROUP => crate::portable::is_common_china_rule,
        _ => crate::portable::is_common_overseas_rule,
    };
    state
        .config
        .rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| members(rule))
        .map(|(index, _)| index)
        .collect()
}

/// 把界面的规则表单转成若干条 `RoutingRule`。
///
/// 前端提交的是 `{index, ruleType, values: [...], target, note, enabled}`，而后端结构体
/// 是单值字段 `value` 且带 `#[serde(default)]`。键名对不上时 serde **不报错**，直接补
/// 默认值 —— 于是「添加规则」得到的是一条 `rule_type=DOMAIN-SUFFIX, value=""` 的空规则，
/// 渲染进内核配置就是 `DOMAIN-SUFFIX,,X`，mihomo 立刻 fatal 退出：接管反复失败，界面每
/// 15 秒弹一次「核心异常退出，已自动恢复」。
///
/// 所以这里按表单结构显式解析，一行一条展开成多条规则，而不是靠 serde 猜。
fn rules_from_patch(patch: &Value) -> Result<Vec<RoutingRule>, String> {
    let text_field = |keys: &[&str], fallback: &str| -> String {
        keys.iter()
            .find_map(|key| patch.get(*key).and_then(|value| value.as_str()))
            .map(str::trim)
            .unwrap_or(fallback)
            .to_string()
    };
    let rule_type = text_field(&["ruleType", "rule_type"], "DOMAIN-SUFFIX");
    if rule_type.is_empty() {
        return Err("规则的匹配类型不能为空".into());
    }
    let target = text_field(&["target"], "DIRECT").to_uppercase();
    if !crate::mihomo::TARGET_NAMES
        .iter()
        .any(|(key, _)| *key == target.as_str())
    {
        return Err(format!("不支持的流量去向：{target}"));
    }
    let note = text_field(&["note"], "");
    let group = text_field(&["group"], "");
    let enabled = patch
        .get("enabled")
        .and_then(|value| value.as_bool())
        .unwrap_or(true);

    let mut values: Vec<String> = Vec::new();
    if let Some(array) = patch.get("values").and_then(|value| value.as_array()) {
        for item in array {
            if let Some(text) = item.as_str() {
                let trimmed = text.trim();
                if !trimmed.is_empty() && !values.iter().any(|item| item == trimmed) {
                    values.push(trimmed.to_string());
                }
            }
        }
    } else if let Some(text) = patch.get("value").and_then(|value| value.as_str()) {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            values.push(trimmed.to_string());
        }
    }
    if values.is_empty() {
        return Err("请至少填写一条匹配内容".into());
    }

    // `IP-CIDR` 规则要求带掩码（如 1.2.3.0/24）；缺掩码的裸 IP 存进去后，
    // mihomo 渲染时 `IP-CIDR,198.12.77.187,...` 直接 `payloadRule error`，
    // 整份配置被拒、内核退出。这里在落盘前就挡掉，别等到开内核才崩。
    if rule_type == "IP-CIDR" {
        for value in &values {
            if crate::portable::parse_cidr(value).is_none() {
                return Err(format!(
                    "IP/CIDR 规则需要带掩码，例如 1.2.3.0/24（当前：{value}）"
                ));
            }
        }
    }

    Ok(values
        .into_iter()
        .map(|value| RoutingRule {
            rule_type: rule_type.clone(),
            value,
            target: target.clone(),
            enabled,
            note: note.clone(),
            group: group.clone(),
        })
        .collect())
}

/// 当前选中节点被删掉后，回落到第一个可用节点。
pub fn repair_selected_node(state: &mut AppState, removed: &[String]) {
    if removed
        .iter()
        .any(|name| *name == state.config.selected_node)
    {
        state.config.selected_node = state
            .config
            .imported_nodes
            .first()
            .map(|node| node.name())
            .unwrap_or_default();
    }
}

fn subscription_from_url(name: &str, url: &str, group: &str) -> SubscriptionSource {
    let trimmed_name = name.trim();
    SubscriptionSource {
        source_id: crate::models::random_hex(16),
        name: if trimmed_name.is_empty() {
            "订阅".to_string()
        } else {
            trimmed_name.to_string()
        },
        url: url.trim().to_string(),
        last_updated: String::new(),
        group: group.to_string(),
    }
}

/// 下载订阅并把它带来的节点合并进配置。
///
/// 刷新时会保留同名节点原先的分组与中转设置，避免用户手动调整被覆盖。
async fn download_subscription(
    state: &mut AppState,
    source: &mut SubscriptionSource,
    existing: Option<&SubscriptionSource>,
) -> Result<usize, String> {
    if let Some(previous) = existing {
        source.source_id = previous.source_id.clone();
    }
    let response = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|err| format!("创建 HTTP 客户端失败：{err}"))?
        .get(&source.url)
        .header("User-Agent", "NetworkManager/0.6.3")
        .send()
        .await
        .map_err(|err| format!("订阅下载失败：{err}"))?
        .text()
        .await
        .map_err(|err| format!("订阅读取失败：{err}"))?;
    let (nodes, _errors) = parse_import_content(&response)?;

    let mut previous_groups: Vec<(String, String)> = Vec::new();
    let mut previous_names: Vec<String> = Vec::new();
    for node in state
        .config
        .imported_nodes
        .iter()
        .filter(|node| node.source_id == source.source_id)
    {
        previous_names.push(node.name());
        if !node.group.is_empty() {
            previous_groups.push((node.name(), node.group.clone()));
        }
    }
    let remaining: Vec<ImportedNode> = state
        .config
        .imported_nodes
        .iter()
        .filter(|node| node.source_id != source.source_id)
        .cloned()
        .collect();
    state.config.imported_nodes = remaining;
    let count = add_nodes(state, nodes, &source.name, &source.source_id);
    let fresh: Vec<String> = state
        .config
        .imported_nodes
        .iter()
        .rev()
        .take(count)
        .map(|node| node.name())
        .collect();
    for node in state.config.imported_nodes.iter_mut().rev().take(count) {
        let name = node.name();
        if let Some(group) = previous_groups
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, group)| group.clone())
        {
            node.group = group;
        } else {
            node.group = source.group.clone();
        }
    }
    // 节点是按新的解析规则重建的，同名也不代表还是同一个东西（端口、reality 公钥、
    // 自签证书都可能刚被补上）。旧名字上留着的测速结果必须一起清掉，否则界面会把
    // 「刷新前那次全红」原样贴回新节点上 —— 表现就是内核里六成节点明明是通的，
    // 列表却整片显示异常，用户以为全废了。
    for name in &previous_names {
        state.node_delays.remove(name);
    }
    let gone: Vec<String> = previous_names
        .into_iter()
        .filter(|name| !fresh.contains(name))
        .collect();
    repair_selected_node(state, &gone);
    if state.config.selected_node.is_empty() {
        state.config.selected_node = state
            .config
            .imported_nodes
            .first()
            .map(|node| node.name())
            .unwrap_or_default();
    }
    source.last_updated = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    Ok(count)
}

fn add_nodes(state: &mut AppState, nodes: Vec<Value>, source: &str, source_id: &str) -> usize {
    let mut existing: Vec<String> = state
        .config
        .imported_nodes
        .iter()
        .map(|node| node.name())
        .collect();
    let mut added = 0;
    for mut config in nodes {
        let base = config
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("未命名节点")
            .to_string();
        let name = unique_node_name(&base, &existing);
        existing.push(name.clone());
        if let Value::Object(map) = &mut config {
            map.insert("name".into(), Value::String(name));
        }
        state.config.imported_nodes.push(ImportedNode {
            node_id: crate::models::random_hex(16),
            source: source.to_string(),
            config,
            source_id: source_id.to_string(),
            group: String::new(),
        });
        added += 1;
    }
    added
}

fn apply(state: &mut AppState) -> Result<Value, String> {
    state.apply_config()?;
    Ok(json!(true))
}

pub async fn dispatch(
    shared: &Shared,
    state: &mut AppState,
    method: &str,
    args: Vec<Value>,
) -> Result<Value, String> {
    match method {
        "getState" => Ok(crate::state::build(state)),
        "getLogs" => {
            // 只读尾部 512 KB，再做宽松 UTF-8 解码：既避免每次读取几 MB 文件，
            // 也保证日志里出现个别坏字节时不会整段变成空白/乱码。
            let path = core_log_path();
            Ok(Value::String(crate::core::read_log_tail(
                &path,
                512 * 1024,
                300,
            )))
        }
        "clearLogs" => {
            let _ = std::fs::write(core_log_path(), "");
            Ok(json!(true))
        }
        "openLogs" => {
            let path = core_log_path();
            #[cfg(windows)]
            {
                let _ = std::process::Command::new("explorer")
                    .arg(path.parent().unwrap_or(std::path::Path::new(".")))
                    .spawn();
            }
            Ok(json!(true))
        }
        // 接管开关在 server.rs 走锁外通道：这里同步执行会把 state 锁占满整个
        // 内核启动过程，/api/state 全排队，界面上的「处理中」还永远等不到
        // busy 由 true 变 false（前端旧状态机就卡在这里）。
        "toggleCore" => Err("接管开关须走锁外通道".into()),
        "setMode" => {
            let mode = text(&args, 0).to_uppercase();
            if !crate::state::MODE_LABELS
                .iter()
                .any(|(key, _)| *key == mode.as_str())
            {
                state.notify("error", "运行模式无效");
                return Ok(json!(null));
            }
            if matches!(mode.as_str(), "GLOBAL_BUILTIN" | "SMART")
                && state.config.imported_nodes.is_empty()
            {
                state.notify("error", "请先导入至少一个节点");
                return Ok(json!(null));
            }
            state.config.mode = mode;
            apply(state)
        }
        "setDefaultTarget" => {
            let target = text(&args, 0).to_uppercase();
            if !["CLASH", "V2RAY", "SSH", "BUILTIN", "DIRECT"].contains(&target.as_str()) {
                state.notify("error", "默认目标无效");
                return Ok(json!(null));
            }
            state.config.default_target = target;
            apply(state)
        }
        "setRelay" => {
            // 中转是全局一个：开/关 + 选哪个节点。只改这两个字段，其它一概不动。
            let patch = payload(&args, 0).unwrap_or(json!({}));
            let enabled = patch
                .get("enabled")
                .map(|value| matches!(value, Value::Bool(flag) if *flag))
                .unwrap_or(state.config.relay_enabled);
            let node = patch
                .get("node")
                .and_then(|value| value.as_str())
                .map(|value| value.trim().to_string())
                .unwrap_or_else(|| state.config.relay_node.clone());
            if !node.is_empty() && !state.config.imported_nodes.iter().any(|n| n.name() == node) {
                state.notify("error", format!("中转节点「{node}」已不在节点列表里"));
                return Ok(json!(null));
            }
            if enabled && node.is_empty() {
                state.notify("error", "启用中转前先选一个中转节点");
                return Ok(json!(null));
            }
            state.config.relay_enabled = enabled;
            state.config.relay_node = node;
            apply(state)
        }
        "selectNode" => {
            let name = text(&args, 0);
            if !state
                .config
                .imported_nodes
                .iter()
                .any(|node| node.name() == name)
            {
                return Ok(json!(null));
            }
            state.config.selected_node = name;
            apply(state)
        }
        "saveSettings" => {
            let patch = payload(&args, 0)?;
            let mut merged = serde_json::to_value(&state.config).unwrap_or(json!({}));
            if let (Value::Object(target), Value::Object(source)) = (&mut merged, &patch) {
                for (key, value) in source {
                    // 设置界面提交 camelCase，AppConfig 的字段名是 snake_case。
                    // 不转换的话这些键会被当成未知字段忽略：接口照常返回 200，
                    // 什么都没保存 —— 用户改了开关刷新后又变回去。
                    let normalized = setting_key(&key);
                    target.insert(normalized, value.clone());
                }
            }
            if let Ok(config) = serde_json::from_value::<AppConfig>(merged) {
                let startup = config.start_with_windows;
                let changed = startup != state.config.start_with_windows;
                state.config = config;
                if changed {
                    if let Err(err) = crate::startup::set_enabled(startup) {
                        state.notify("error", format!("开机自启设置失败：{err}"));
                    }
                }
            }
            apply(state)
        }
        "saveLocalDns" => {
            // 收编辑器里的多行文本：解析 → 校验 → 落盘。有非法行就整条拒绝并回错误，
            // 不存半截配置（否则用户以为存上了，实际少了几条映射）。
            let entries = match crate::models::local_dns_entries_from_text(&text(&args, 0)) {
                Ok(entries) => entries,
                Err(reason) => {
                    state.notify("error", reason);
                    return Ok(json!(null));
                }
            };
            let count = entries.len();
            let running = state.core.is_running();
            state.config.local_dns = entries;
            apply(state)?;

            // 映射一改，叶证书该覆盖的名字就变了，顺手同步到位 —— 否则新加的域名一访问
            // 就报「名字对不上」。清空映射时**不动**已有证书：那多半只是编辑中途，
            // 而且用户可能正用着这套证书跑本地服务，文件不该凭空消失。
            let cert_note = if count > 0 {
                match crate::localca::ensure(&state.config) {
                    Ok(ensured) => {
                        let covered = ensured
                            .status
                            .get("names")
                            .and_then(Value::as_array)
                            .map(|names| names.len())
                            .unwrap_or(0);
                        if ensured.ca_created {
                            format!(
                                "已新建本地 CA，{covered} 个名字写进了证书，要浏览器不报红还得把 CA 装进系统信任库"
                            )
                        } else if ensured.leaf_generated {
                            format!("证书已更新，覆盖 {covered} 个名字")
                        } else {
                            format!("证书无需更新，覆盖 {covered} 个名字")
                        }
                    }
                    Err(err) => {
                        state.notify("error", format!("本地 DNS 已保存，但证书更新失败：{err}"));
                        String::new()
                    }
                }
            } else {
                String::new()
            };

            // 内核不热重载：运行中改映射要重新接管才生效，这里必须说清楚，
            // 不然用户会以为保存没起作用。
            let dns_note = if count == 0 {
                "已清空本地 DNS 映射".to_string()
            } else if running {
                format!("已保存 {count} 条本地 DNS 映射，重新接管后生效")
            } else {
                format!("已保存 {count} 条本地 DNS 映射")
            };
            state.notify(
                "success",
                if cert_note.is_empty() {
                    dns_note
                } else {
                    format!("{dns_note}；{cert_note}")
                },
            );
            Ok(json!({
                "count": count,
                "text": crate::models::local_dns_entries_to_text(&state.config.local_dns),
                "localCert": crate::localca::status(&state.config),
            }))
        }
        "localCertStatus" => Ok(crate::localca::status(&state.config)),
        "generateLocalCerts" => {
            // 手动触发：本地 DNS 为空时也允许生成（有用户就是先备好证书再写映射），
            // 所以这里不做「有没有映射」的前置判断。
            let ensured = crate::localca::ensure(&state.config)?;
            let covered = ensured
                .status
                .get("names")
                .and_then(Value::as_array)
                .map(|names| names.len())
                .unwrap_or(0);
            state.notify(
                "success",
                if ensured.ca_created {
                    format!("已生成根证书与叶证书，叶证书覆盖 {covered} 个名字，有效期 {days} 天", days = crate::localca::LEAF_VALIDITY_DAYS)
                } else if ensured.leaf_generated {
                    format!("已更新叶证书，覆盖 {covered} 个名字")
                } else {
                    format!("证书已是最新，覆盖 {covered} 个名字")
                },
            );
            Ok(ensured.status)
        }
        "installLocalCa" => {
            let detail = crate::localca::install_ca()?;
            state.notify("success", detail.clone());
            Ok(json!({ "detail": detail, "localCert": crate::localca::status(&state.config) }))
        }
        "uninstallLocalCa" => {
            let detail = crate::localca::uninstall_ca()?;
            state.notify("success", detail.clone());
            Ok(json!({ "detail": detail, "localCert": crate::localca::status(&state.config) }))
        }
        "openLocalCertDir" => {
            crate::localca::open_dir()?;
            Ok(json!(true))
        }
        // 下面这些「只读」查询要么起十几个子进程、要么联网，全部由 server.rs
        // 路由到 run_env_read_action（spawn_blocking、不持 state 锁）。
        // dispatch 是持锁调用的，留在这里实测会让 /api/state 堵到 2.2 秒，
        // 左下角流量曲线直接停摆。保留明确报错，免得以后有人从别的路径调进来。
        "scanEnv"
        | "nvmStatus"
        | "nvmAvailableVersions"
        | "envAvailableVersions"
        | "envUninstallPreview"
        | "nvmUseVersion"
        | "nvmUninstallVersion" => Err("环境查询须走锁外通道".into()),
        // 批量任务开始前报一次总数；逐项动作由 run_env_long_action 自己推进。
        // 这三个都是纯内存赋值，留在锁内没问题。
        "envTaskBegin" => {
            let label = text(&args, 0);
            let items: Vec<String> = args
                .get(1)
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(|value| value.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            crate::envtask::begin(&label, items);
            Ok(json!(true))
        }
        "envTaskFinish" => {
            crate::envtask::finish();
            Ok(json!(true))
        }
        "envTaskClear" => {
            crate::envtask::clear();
            Ok(json!(true))
        }
        // install / reinstall / update 会同步跑 winget 几十秒到几分钟，
        // 必须走 server.rs 的锁外通道（run_env_long_action）。dispatch 是持锁调用的，
        // 留在这里会把状态轮询一起卡死。保留明确报错，免得以后有人从别的路径调进来。
        "installEnv" | "reinstallEnv" | "updateEnv" | "uninstallEnv" | "repairWinget" => {
            Err("环境安装 / 卸载 / winget 修复须走锁外通道".into())
        }
        // 最新版本查询会联网，已在 server.rs 的锁外分支处理；留个明确报错，
        // 免得以后有人从别的路径调进来，还以为是「未知方法」。
        "envLatestVersions" => Err("最新版本查询须走锁外通道".into()),
        // nvm install 要下载整个 Node 包，同样走锁外通道。
        "nvmInstallVersion" => Err("Node 版本安装须走锁外通道".into()),
        "openEnvDownload" => {
            let id = text(&args, 0).to_string();
            crate::envmgr::open_download(&id)?;
            Ok(json!(true))
        }

        // ---- Windows 服务器远程管理（通过 SSH 执行 PowerShell）----
        // 与 Linux 侧共用同一套 SSH 客户端与凭据存储：Windows Server 2019+
        // 内置 OpenSSH 服务端，讲标准协议，客户端不用改。
        // ---- 远程截图（Windows 与 Linux 通用）----
        "serverScreenshot" => {
            let profile = win_srv_profile(state, &text(&args, 0))?;
            let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
            let capture = if profile.kind == "windows" {
                crate::shot::capture_windows(&profile, &credential).await?
            } else {
                crate::shot::capture_linux(&profile, &credential).await?
            };
            Ok(crate::shot::capture_to_json(&capture))
        }

        // ---- RDP 断开后保持开机 ----
        "keepAliveList" => {
            let kind = text(&args, 0);
            let items = if kind == "windows" {
                crate::keepalive::windows_keep_alive()
            } else {
                crate::keepalive::linux_keep_alive()
            };
            Ok(json!({
                "items": crate::keepalive::keep_alive_to_json(&items),
                // 硬件层：软件管不了，给指引
                "hardware": crate::keepalive::hardware_layer_notes(),
            }))
        }
        "keepAliveStatus" => {
            let profile = win_srv_profile(state, &text(&args, 0))?;
            let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
            if profile.kind == "windows" {
                Ok(crate::keepalive::check_windows_keep_alive(&profile, &credential).await?)
            } else {
                Ok(crate::keepalive::check_linux_keep_alive(&profile, &credential).await?)
            }
        }
        "keepAliveApply" => {
            let profile = win_srv_profile(state, &text(&args, 0))?;
            let item_id = text(&args, 1).to_string();
            let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
            let kind = profile.kind.clone();
            let items = if kind == "windows" {
                crate::keepalive::windows_keep_alive()
            } else {
                crate::keepalive::linux_keep_alive()
            };
            let Some(item) = items.into_iter().find(|i| i.id == item_id) else {
                return Err(format!("未知的保活项：{item_id}"));
            };
            let detail = if kind == "windows" {
                crate::winsrv::run_powershell(&profile, &credential, item.script).await?
            } else {
                crate::winsrv::run_shell(&profile, &credential, item.script).await?
            };
            state.notify("success", format!("{} 已执行", item.title));
            Ok(json!({ "detail": detail }))
        }
        // 探活 + 确认远端确实是 Windows
        "winSrvProbeOs" => {
            let profile = win_srv_profile(state, &text(&args, 0))?;
            let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
            let (caption, version) =
                crate::winsrv::probe_os(&profile, &credential).await?;
            Ok(json!({ "os": caption, "version": version }))
        }
        "winSrvMetrics" => {
            let profile = win_srv_profile(state, &text(&args, 0))?;
            let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
            let metrics = crate::winsrv::collect_metrics(&profile, &credential).await?;
            Ok(metrics)
        }
        "winSrvPowerSettings" => {
            let profile = win_srv_profile(state, &text(&args, 0))?;
            let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
            Ok(crate::winsrv::collect_power_settings(&profile, &credential).await?)
        }
        "winSrvRunFix" => {
            let profile = win_srv_profile(state, &text(&args, 0))?;
            let fix_id = text(&args, 1).to_string();
            let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
            let detail = crate::winsrv::apply_remote_fix(&profile, &credential, &fix_id).await?;
            state.notify("success", detail.lines().next().unwrap_or("已执行").to_string());
            Ok(json!({ "detail": detail }))
        }
        "winSrvUsers" => {
            let profile = win_srv_profile(state, &text(&args, 0))?;
            let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
            Ok(crate::winsrv::list_remote_users(&profile, &credential).await?)
        }
        "winSrvCreateUser" => {
            let profile = win_srv_profile(state, &text(&args, 0))?;
            let name = text(&args, 1).to_string();
            let password = text(&args, 2).to_string();
            let admin = matches!(args.get(3), Some(Value::Bool(true)));
            let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
            let detail =
                crate::winsrv::create_remote_user(&profile, &credential, &name, &password, admin).await?;
            state.notify("success", format!("远程用户 {name} 已处理"));
            Ok(json!({ "detail": detail }))
        }
        // 远程修复项的静态清单
        "winSrvFixes" => Ok(json!(
            crate::winsrv::remote_fixes()
                .iter()
                .map(|fix| {
                    json!({
                        "id": fix.id,
                        "title": fix.title,
                        "reason": fix.reason,
                        "script": fix.script,
                        "needAdmin": fix.need_admin,
                    })
                })
                .collect::<Vec<Value>>()
        )),
        // 建用户只生成命令不直接执行：动账户系统不可轻易撤销，交给用户决定何时跑
        // 打开远程桌面并预填服务器地址。用 mstsc 而不是自己实现 RDP 协议 ——
        // 客户端已经处理了凭据缓存、NLA、剪贴板这些细节，重造没有意义。
        "winServerOpenRdp" => {
            let host = text(&args, 0).trim().to_string();
            if host.is_empty() {
                return Err("请先填写服务器地址".into());
            }
            // 只放行 IPv4 / 主机名形态。mstsc 接受 IP 或域名，
            // 但这里拦住明显的垃圾输入，免得生成一个打不开的 .rdp
            let looks_valid = host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':');
            if !looks_valid || host.len() > 255 {
                return Err(format!("「{host}」不像是 IP 或域名"));
            }
            crate::winsrv::open_rdp(&host)?;
            Ok(json!(true))
        }

        // ---- 文件快传与同步 ----
        // 走的是那条已有的 SSH exec 通道（逐文件 + 分块 base64），不是 SFTP ——
        // 手写的 SSH 客户端只实现了 exec，再实现一套 SSH_FXP 协议的收益远小于成本。
        // 详见 rust/src/filetransfer.rs 顶部的说明。
        "fileTransferPickLocal" => {
            let want_directory = matches!(args.first(), Some(Value::Bool(true)));
            let picked = tokio::task::spawn_blocking(move || {
                crate::gui::pick_local_path_blocking(want_directory)
            })
            .await
            .unwrap_or(None);
            Ok(picked.map(Value::String).unwrap_or(Value::Null))
        }
        "fileTransferBrowse" => {
            let profile = srv_profile(state, &text(&args, 0))?;
            let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
            Ok(crate::filetransfer::browse_remote(
                &profile,
                &credential,
                &text(&args, 1),
            )
            .await?)
        }
        "fileTransferUpload" => {
            let profile = srv_profile(state, &text(&args, 0))?;
            let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
            let local = PathBuf::from(text(&args, 1).trim());
            let remote = text(&args, 2).trim().to_string();
            let incremental = matches!(args.get(3), Some(Value::Bool(true)));
            let mirror = matches!(args.get(4), Some(Value::Bool(true)));
            let stats = crate::filetransfer::upload(&profile, &credential, &local, &remote, incremental, mirror)
                .await?;
            state.notify("success", filetransfer_summary("已上传到远端", &stats));
            Ok(stats.to_json())
        }
        "fileTransferDownload" => {
            let profile = srv_profile(state, &text(&args, 0))?;
            let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
            let remote = text(&args, 1).trim().to_string();
            let local = PathBuf::from(text(&args, 2).trim());
            let incremental = matches!(args.get(3), Some(Value::Bool(true)));
            let mirror = matches!(args.get(4), Some(Value::Bool(true)));
            let stats = crate::filetransfer::download(
                &profile,
                &credential,
                &remote,
                &local,
                incremental,
                mirror,
            )
            .await?;
            state.notify("success", filetransfer_summary("已下载到本机", &stats));
            Ok(stats.to_json())
        }
        // 服务器之间互传：源 → 本机暂存 → 目标。
        // 不让两台机器直连 —— 那要求源机能主动连上目标机，现实里大多不成立。
        "fileTransferMove" => {
            let source = srv_profile(state, &text(&args, 0))?;
            let target = srv_profile(state, &text(&args, 1))?;
            if source.profile_id == target.profile_id {
                return Err("源服务器与目标服务器是同一台".into());
            }
            let source_credential = crate::credentials::get(&source.profile_id).unwrap_or_default();
            let target_credential = crate::credentials::get(&target.profile_id).unwrap_or_default();
            let remote = text(&args, 2).trim().to_string();
            let mirror = matches!(args.get(3), Some(Value::Bool(true)));
            let stats = crate::filetransfer::move_between(
                &source,
                &source_credential,
                &target,
                &target_credential,
                &remote,
                mirror,
            )
            .await?;
            state.notify("success", filetransfer_summary("已在两台服务器间同步", &stats));
            Ok(stats.to_json())
        }
        // 批量推到多台：一次开太多条 SSH 连接会打满本机 fd，也容易被远端 sshd 的
        // MaxSessions 挡掉，所以后端按 4 台一批排队（filetransfer::push_to_many 内部处理）。
        "fileTransferPushMany" => {
            let ids = args
                .first()
                .and_then(|value| value.as_array())
                .cloned()
                .unwrap_or_default();
            let local = PathBuf::from(text(&args, 1).trim());
            let remote = text(&args, 2).trim().to_string();
            let incremental = matches!(args.get(3), Some(Value::Bool(true)));
            let mirror = matches!(args.get(4), Some(Value::Bool(true)));
            if ids.is_empty() {
                return Err("先选至少一台服务器".into());
            }
            let mut targets = Vec::new();
            for id in ids {
                let Some(id) = id.as_str() else { continue };
                let profile = srv_profile(state, id)?;
                let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
                targets.push((profile, credential));
            }
            let result =
                crate::filetransfer::push_to_many(&targets, &local, &remote, incremental, mirror)
                    .await?;
            let succeeded = result.get("succeeded").and_then(|v| v.as_u64()).unwrap_or(0);
            let failed = result.get("failed").and_then(|v| v.as_u64()).unwrap_or(0);
            if failed == 0 {
                state.notify("success", format!("{succeeded} 台服务器已同步完毕"));
            } else {
                state.notify("error", format!("{succeeded} 台成功，{failed} 台失败"));
            }
            Ok(result)
        }

        "saveSources" => {
            let patch = payload(&args, 0)?;
            for (key, slot) in [("clash", "Clash 7897"), ("v2ray", "v2ray 10808")] {
                let Some(item) = patch.get(key) else {
                    return Err("代理源设置无效".into());
                };
                let port = item
                    .get("port")
                    .and_then(|v| v.as_i64())
                    .ok_or("代理源设置无效")? as i32;
                let protocol = item
                    .get("protocol")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if (protocol != "socks5" && protocol != "http") || !(1..=65535).contains(&port) {
                    state.notify("error", "代理源协议或端口无效");
                    return Ok(json!(null));
                }
                let upstream = crate::models::Upstream {
                    name: slot.to_string(),
                    host: item
                        .get("host")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string(),
                    port,
                    protocol,
                    enabled: item.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true),
                };
                if key == "clash" {
                    state.config.clash = upstream;
                } else {
                    state.config.v2ray = upstream;
                }
            }
            state.notify("success", "本地代理源已保存");
            apply(state)
        }
        "saveRule" => {
            let patch = payload(&args, 0)?;
            let rules = rules_from_patch(&patch)?;
            // 前端把 index 放在表单里（添加时是 -1），两处都认：负数或缺失表示新增。
            // 以前只读 args[1]，而前端根本只传了一个参数，于是「编辑」永远写到第 0 条，
            // 「添加」也覆盖第 0 条 —— 用户第一条规则就是这么没的。
            let index = patch
                .get("index")
                .and_then(|value| value.as_i64())
                .or_else(|| args.get(1).and_then(|value| value.as_i64()))
                .filter(|value| *value >= 0)
                .map(|value| value as usize);
            match index {
                // 「一行一条匹配内容」会展开成多条，插回原来的位置。
                Some(index) if index < state.config.rules.len() => {
                    let _replaced: Vec<RoutingRule> = state
                        .config
                        .rules
                        .splice(index..index + 1, rules)
                        .collect();
                }
                _ => state.config.rules.extend(rules),
            }
            apply(state)
        }
        "ruleAction" => {
            // 前端调用顺序是 (index, action)，而后端此前按 (action, index) 读，
            // 结果是 action 读成空串、index 读成 0：切换/删除规则一律报「不支持的规则操作」。
            // 这里按类型判断，两种顺序都认。
            let (index, action) = match (args.first(), args.get(1)) {
                // 现在的顺序：(index, action)
                (Some(index), Some(Value::String(action))) => (
                    index.as_i64().unwrap_or(-1).max(0) as usize,
                    action.clone(),
                ),
                // 兼容旧的 (action, index)
                (Some(Value::String(action)), Some(index)) => (
                    index.as_i64().unwrap_or(-1).max(0) as usize,
                    action.clone(),
                ),
                _ => (number(&args, 1) as usize, text(&args, 0)),
            };
            let rule = state
                .config
                .rules
                .get_mut(index)
                .ok_or("规则不存在".to_string())?;
            match action.as_str() {
                "toggle" => rule.enabled = !rule.enabled,
                "delete" => {
                    state.config.rules.remove(index);
                }
                _ => return Err(format!("不支持的规则操作：{action}")),
            }
            apply(state)
        }
        "saveRuleGroup" => {
            let payload_value = payload(&args, 0)?;
            let group_id = payload_value
                .get("groupId")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if !is_builtin_group(&group_id) {
                state.notify("error", "规则组无效");
                return Ok(json!(null));
            }
            let group_name = crate::portable::builtin_group_name(&group_id);
            let target = payload_value
                .get("target")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if !["CLASH", "V2RAY", "SSH", "BUILTIN", "DIRECT"].contains(&target.as_str()) {
                state.notify("error", "规则组去向无效");
                return Ok(json!(null));
            }
            let members: Vec<usize> = common_rule_indexes(state, &group_id);
            if members.is_empty() {
                state.notify("error", "规则组已经不存在");
                return Ok(json!(null));
            }
            let values = payload_value.get("values").cloned();
            match values {
                None => {
                    for index in members {
                        state.config.rules[index].target = target.clone();
                    }
                    state.notify("success", format!("{group_name}去向已更新"));
                }
                Some(Value::Null) => {
                    for index in members {
                        state.config.rules[index].target = target.clone();
                    }
                    state.notify("success", format!("{group_name}去向已更新"));
                }
                Some(values) => {
                    let list = values.as_array().cloned().unwrap_or_default();
                    let rebuilt = match crate::portable::builtin_group_rules(
                        &group_id,
                        &json!(list),
                        &target,
                        true,
                    ) {
                        Ok(rules) => rules,
                        Err(err) => {
                            state.notify("error", err);
                            return Ok(json!(null));
                        }
                    };
                    let kept: Vec<(usize, RoutingRule)> = state
                        .config
                        .rules
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| !members.contains(index))
                        .map(|(index, rule)| (index, rule.clone()))
                        .collect();
                    // 重建后放回原来的位置，别把整组甩到列表末尾 ——
                    // 组内顺序是「国内直连 → 海外代理」，挪到后面会跟着变。
                    let anchor = members.first().copied().unwrap_or(usize::MAX);
                    let insert_at = kept.iter().take_while(|(index, _)| *index < anchor).count();
                    let mut rules: Vec<RoutingRule> =
                        kept.into_iter().map(|(_, rule)| rule).collect();
                    let tail = rules.split_off(insert_at);
                    state.config.rules = [rules, rebuilt, tail].concat();
                    state.notify("success", format!("{group_name}已更新"));
                }
            }
            apply(state)
        }
        "ruleGroupAction" => {
            let group_id = text(&args, 0);
            let action = text(&args, 1);
            if !is_builtin_group(&group_id) {
                return Ok(json!(null));
            }
            let group_name = crate::portable::builtin_group_name(&group_id);
            let members = common_rule_indexes(state, &group_id);
            if members.is_empty() {
                return Ok(json!(null));
            }
            match action.as_str() {
                "toggle" => {
                    let enabled = !members
                        .iter()
                        .all(|index| state.config.rules[*index].enabled);
                    for index in members {
                        state.config.rules[index].enabled = enabled;
                    }
                    state.notify("success", format!("{group_name}规则组状态已更新"));
                }
                "delete" => {
                    state.config.rules = state
                        .config
                        .rules
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| !members.contains(index))
                        .map(|(_, rule)| rule.clone())
                        .collect();
                    state.notify("success", format!("{group_name}规则组已删除"));
                }
                _ => return Ok(json!(null)),
            }
            apply(state)
        }
        "createNodeGroup" => {
            let name = text(&args, 0);
            if !name.is_empty() && !state.config.node_groups.contains(&name) {
                state.config.node_groups.push(name);
            }
            apply(state)
        }
        "deleteNodeGroup" => {
            let name = text(&args, 0);
            state.config.node_groups.retain(|group| group != &name);
            apply(state)
        }
        "assignNodeGroup" => {
            let index = number(&args, 0) as usize;
            let group = text(&args, 1);
            if let Some(node) = state.config.imported_nodes.get_mut(index) {
                node.group = group;
            }
            apply(state)
        }
        "setNodeDialerProxy" => {
            let index = number(&args, 0) as usize;
            let proxy = text(&args, 1);
            if let Some(node) = state.config.imported_nodes.get_mut(index) {
                if let Value::Object(map) = &mut node.config {
                    if proxy.is_empty() {
                        map.remove(crate::models::NODE_DIALER_PROXY_KEY);
                    } else {
                        map.insert(
                            crate::models::NODE_DIALER_PROXY_KEY.into(),
                            Value::String(proxy),
                        );
                    }
                }
            }
            apply(state)
        }
        "saveProxyRelayRules" => {
            let patch = payload(&args, 0)?;
            if let Some(entries) = patch.get("relays").and_then(|v| v.as_array()) {
                for entry in entries {
                    let index = entry.get("index").and_then(|v| v.as_i64()).unwrap_or(-1);
                    let relay = entry
                        .get("relay")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if let Some(node) = state.config.imported_nodes.get_mut(index as usize) {
                        if let Value::Object(map) = &mut node.config {
                            if relay.is_empty() {
                                map.remove(crate::models::NODE_DIALER_PROXY_KEY);
                            } else {
                                map.insert(
                                    crate::models::NODE_DIALER_PROXY_KEY.into(),
                                    Value::String(relay),
                                );
                            }
                        }
                    }
                }
            }
            apply(state)
        }
        // importPaste/importFileText 的签名是 (name, content, group_name)。
        "importPaste" | "importFileText" => {
            let name = text(&args, 0);
            let content = text(&args, 1);
            let group_name = text(&args, 2);
            let (nodes, errors) = match parse_import_content(&content) {
                Ok(parsed) => parsed,
                Err(err) => {
                    state.notify("error", format!("配置导入失败：{err}"));
                    return Ok(json!(null));
                }
            };
            let group = crate::models::normalize_group(&group_name);
            if !group.is_empty() && !state.config.node_groups.contains(&group) {
                state.notify("error", "导入分组不存在");
                return Ok(json!(null));
            }
            let source = if name.trim().is_empty() {
                "文件导入".to_string()
            } else {
                name.trim().to_string()
            };
            let mut count = add_nodes(state, nodes, &source, "");
            if !group.is_empty() {
                for node in state.config.imported_nodes.iter_mut().rev().take(count) {
                    node.group = group.clone();
                }
            }
            if count > 0 && state.config.selected_node.is_empty() {
                state.config.selected_node = state
                    .config
                    .imported_nodes
                    .last()
                    .map(|node| node.name())
                    .unwrap_or_default();
            }
            apply(state)?;
            let kind = if count > 0 { "success" } else { "info" };
            state.notify(kind, format!("已导入 {count} 个节点"));
            if !errors.is_empty() {
                state.notify("info", format!("另有 {} 个链接未识别", errors.len()));
            }
            count = count.max(0);
            Ok(json!(count))
        }
        "exportPortableConfigText" => {
            let payload = crate::portable::export_portable_config(&state.config);
            Ok(json!(serde_json::to_string_pretty(&payload).unwrap_or_default()))
        }
        "importPortableConfigText" => {
            let content = text(&args, 0);
            if state.core.is_running() {
                state.notify("error", "请先停止接管，再导入跨设备配置");
                return Ok(json!(null));
            }
            let result = (|| -> Result<AppConfig, String> {
                if content.len() > 10 * 1024 * 1024 {
                    return Err("配置文件不能超过 10 MB".into());
                }
                let payload: Value = serde_json::from_str(&content)
                    .map_err(|err| format!("配置导入失败：{err}"))?;
                crate::portable::import_portable_config(&state.config, &payload)
            })();
            match result {
                Ok(config) => {
                    state.config = config;
                    crate::store::save(&state.config);
                    match state.core.write_config(&state.config) {
                        Ok(()) => state.notify("success", "跨设备配置已导入，本机端口保持不变"),
                        Err(err) => {
                            state.notify("error", format!("跨设备配置导入后写盘失败：{err}"))
                        }
                    }
                }
                Err(err) => state.notify("error", format!("配置导入失败：{err}")),
            }
            Ok(json!(null))
        }
        "deleteNode" => {
            let index = number(&args, 0) as usize;
            if index < state.config.imported_nodes.len() {
                state.config.imported_nodes.remove(index);
            }
            apply(state)
        }
        "deleteErrorNodes" => {
            let failed: Vec<String> = state
                .node_delays
                .iter()
                .filter(|(_, delay)| delay.status == "error")
                .map(|(name, _)| name.clone())
                .collect();
            state
                .config
                .imported_nodes
                .retain(|node| !failed.contains(&node.name()));
            apply(state)
        }
        "testNode" | "testAllNodes" | "testSource" => {
            // 先把要测的节点标成 testing 并立即返回，真正的连接放到后台任务里做。
            // 以前是在这里同步 await 测完才返回：单节点还好，批量测速（几十个节点
            // × 最多 3 秒超时）不但让这个请求挂很久，还因为整个 dispatch 持有
            // state 锁，让界面的状态轮询一起卡住 —— 表现就是「点了没反应」。
            let indices = test_indices(state, method, &args);
            mark_nodes_testing(state, &indices);
            let worker = shared.clone();
            tokio::spawn(async move {
                run_node_tests(worker, indices).await;
            });
            Ok(json!(true))
        }
        "addSubscription" => {
            let name = text(&args, 0);
            let url = text(&args, 1);
            let group_name = text(&args, 2);
            let lower = url.trim().to_lowercase();
            if !lower.starts_with("http://") && !lower.starts_with("https://") {
                state.notify("error", "订阅地址必须以 http:// 或 https:// 开头");
                return Ok(json!(null));
            }
            let group = crate::models::normalize_group(&group_name);
            if !group.is_empty() && !state.config.node_groups.contains(&group) {
                state.notify("error", "订阅分组不存在");
                return Ok(json!(null));
            }
            let mut source = subscription_from_url(&name, &url, &group);
            match download_subscription(state, &mut source, None).await {
                Ok(count) => {
                    state.config.subscriptions.push(source.clone());
                    apply(state)?;
                    state.notify("success", format!("订阅已添加，导入 {count} 个节点"));
                    Ok(json!(true))
                }
                Err(err) => {
                    state.notify("error", format!("订阅添加失败：{err}"));
                    Ok(json!(null))
                }
            }
        }
        "refreshSubscription" | "refreshAllSubscriptions" => {
            let targets: Vec<usize> = if method == "refreshAllSubscriptions" {
                if state.config.subscriptions.is_empty() {
                    state.notify("info", "没有可刷新的订阅");
                    return Ok(json!(0));
                }
                (0..state.config.subscriptions.len()).collect()
            } else {
                vec![number(&args, 0) as usize]
            };
            let mut total = 0usize;
            let mut failures = 0usize;
            for index in targets {
                let Some(existing) = state.config.subscriptions.get(index).cloned() else {
                    continue;
                };
                if existing.url.is_empty() {
                    continue;
                }
                let mut source = existing.clone();
                source.group = existing.group.clone();
                match download_subscription(state, &mut source, Some(&existing)).await {
                    Ok(count) => {
                        if let Some(entry) = state.config.subscriptions.get_mut(index) {
                            *entry = source;
                        }
                        total += count;
                    }
                    Err(err) => {
                        failures += 1;
                        state.notify("error", format!("刷新 {} 失败：{err}", existing.name));
                    }
                }
            }
            apply(state)?;
            if failures > 0 {
                state.notify("error", format!("订阅刷新完成，{failures} 个失败"));
            } else {
                state.notify("success", "全部订阅已刷新");
            }
            Ok(json!(total))
        }
        "deleteSubscription" => {
            let index = number(&args, 0) as usize;
            if let Some(source) = state.config.subscriptions.get(index).cloned() {
                let removed: Vec<String> = state
                    .config
                    .imported_nodes
                    .iter()
                    .filter(|node| node.source_id == source.source_id)
                    .map(|node| node.name())
                    .collect();
                state
                    .config
                    .imported_nodes
                    .retain(|node| node.source_id != source.source_id);
                state.config.subscriptions.remove(index);
                repair_selected_node(state, &removed);
            }
            apply(state)
        }
        "saveSshServer" => {
            let patch = payload(&args, 0)?;
            let password = text(&args, 1);
            let mut profile: SshServerProfile = serde_json::from_value(patch)
                .map_err(|_| "服务器配置无效".to_string())?;
            if profile.profile_id.is_empty() {
                profile.profile_id = format!("{:x}", rand::random::<u64>());
            }
            let remember = profile.remember_password;
            let profile_id = profile.profile_id.clone();
            if let Some(existing) = state
                .config
                .ssh_servers
                .iter_mut()
                .find(|item| item.profile_id == profile_id)
            {
                *existing = profile;
            } else {
                state.config.ssh_servers.push(profile);
            }
            if remember && !password.is_empty() {
                crate::credentials::set(&profile_id, &password)?;
            } else if !remember {
                crate::credentials::delete(&profile_id);
            }
            apply(state)
        }
        "deleteSshServer" => {
            let profile_id = text(&args, 0);
            crate::credentials::delete(&profile_id);
            state
                .config
                .ssh_servers
                .retain(|profile| profile.profile_id != profile_id);
            apply(state)
        }
        "forgetSshCredential" => {
            let profile_id = text(&args, 0);
            crate::credentials::delete(&profile_id);
            apply(state)
        }
        "pickSshKey" => {
            let picked = tokio::task::spawn_blocking(crate::gui::pick_ssh_key_blocking)
                .await
                .unwrap_or(None);
            Ok(picked.map(Value::String).unwrap_or(Value::Null))
        }
        "restartAsAdmin" => {
            // TUN 接管需要管理员令牌，前端提示条里的「以管理员身份重启」走这里。
            if crate::platform::is_admin() {
                return Err("已经是管理员权限".to_string());
            }
            match crate::platform::restart_as_admin() {
                Ok(true) => {
                    crate::gui::send(crate::gui::AppEvent::Quit);
                    Ok(json!(true))
                }
                // 用户在 UAC 上点了「否」：不该把当前实例退掉，否则界面直接没了。
                Ok(false) => Err("提权重启已取消".to_string()),
                Err(err) => Err(err),
            }
        }
        "windowAction" => {
            match text(&args, 0).as_str() {
                "minimize" => crate::gui::send(crate::gui::AppEvent::Minimize),
                "maximize" => crate::gui::send(crate::gui::AppEvent::Maximize),
                "hide" => crate::gui::send(crate::gui::AppEvent::Hide),
                "close" => crate::gui::send(crate::gui::AppEvent::Close),
                "quit" => crate::gui::send(crate::gui::AppEvent::Quit),
                "open" | "show" => crate::gui::send(crate::gui::AppEvent::Show),
                _ => {}
            }
            Ok(json!(true))
        }
        // 第二次启动程序时，由新进程把「已经在运行」塞进已有实例的 toast 队列；
        // 前端下一次状态轮询就会弹出来。文案固定在后端，不接受请求里的任意
        // 文本，避免这个内部接口变成往界面里塞内容的通道。
        "instanceNotice" => {
            state.notify("success", "程序已经在运行，已为你切换到现有窗口");
            Ok(json!(true))
        }
        "deploySshServer" => Err("部署任务已转入后台执行".into()),
        "copyServerNode" => {
            let profile_id = text(&args, 0);
            let node = state
                .config
                .imported_nodes
                .iter()
                .find(|node| node.source_id == format!("server-deployment:{profile_id}"))
                .map(|node| node.config.clone())
                .ok_or("该服务器还没有可复制的节点".to_string())?;
            Ok(node)
        }
        "testExit" => {
            // 一次测两个出口：直连（本机真实 IP）与代理（经过内置节点的出口）。
            // 代理检测必须先启动内核；并且要走「检测专用入站」，否则会被进程名直连规则吃掉。
            let core_running = state.core.is_running();
            let (proxy, precise) = if core_running {
                proxy_probe_endpoint(&state.config).await
            } else {
                (format!("http://127.0.0.1:{}", state.config.mixed_port), false)
            };
            // 先花最多 3 秒确认「当前选中的节点」能不能握手。节点整条不通时，8 个检测
            // 端点会各自等到 12 秒超时，最后只回一句「所有出口检测端点均失败」——
            // 看着像检测站点的问题，其实跟它们一点关系都没有。先试一次，不通就直说。
            let node_error: Option<String> = if core_running {
                let target = state
                    .config
                    .imported_nodes
                    .iter()
                    .find(|node| node.name() == state.config.selected_node)
                    .map(|node| {
                        let (server, port) = node_endpoint(node);
                        (node.name(), server, port)
                    });
                match target {
                    Some((name, server, port)) => match measure_delay(&server, port).await {
                        Ok(_) => None,
                        Err(err) => Some(format!(
                            "所选节点「{name}」连不上（{err}），换一个节点再试"
                        )),
                    },
                    None => None,
                }
            } else {
                None
            };
            let (local, proxy_result) = tokio::join!(
                exit_ip_direct(),
                async {
                    if !core_running {
                        return Err("内核未运行".to_string());
                    }
                    if let Some(err) = node_error.clone() {
                        return Err(err);
                    }
                    exit_ip_through_proxy(&proxy).await
                }
            );
            let (local_ip, local_error) = match local {
                Ok(identity) => (identity, None),
                Err(err) => {
                    // 直连失败也要可见，不能静默吞掉，否则卡片一直停在「尚未检测」。
                    state.notify("warning", format!("直连出口检测失败：{err}"));
                    (
                        ExitIdentity { ip: "检测失败".to_string(), location: String::new() },
                        Some(err),
                    )
                }
            };
            state.local_ip = local_ip.ip.clone();
            state.local_ip_location = local_ip.location.clone();
            match proxy_result {
                Ok(identity) => {
                    state.exit_ip = identity.ip.clone();
                    state.exit_ip_location = identity.location.clone();
                    if local_error.is_some() {
                        state.notify("warning", format!("代理出口：{}", describe(&identity)));
                    } else {
                        state.notify(
                            "success",
                            format!("直连 {} · 代理出口 {}", describe(&local_ip), describe(&identity)),
                        );
                        if !precise {
                            // 走的是混合端口，内核的进程名直连规则会把请求变成直连 ——
                            // 结果必然等于直连，不能当成"节点没生效"来误导用户。
                            state.notify(
                                "warning",
                                "代理出口检测走的是普通端口（内核配置较旧），结果会等于直连；重启一次接管后即可精确检测"
                                    .to_string(),
                            );
                        } else if local_ip.ip == identity.ip {
                            state.notify(
                                "warning",
                                format!(
                                    "代理出口与直连相同（{}）：所选节点可能没有生效，请检查节点是否可用",
                                    identity.ip
                                ),
                            );
                        }
                    }
                }
                Err(err) => {
                    // 内核没跑就别留着上一次的代理出口，避免误以为代理还生效。
                    state.exit_ip = if core_running {
                        "检测失败".to_string()
                    } else {
                        "内核未运行".to_string()
                    };
                    state.exit_ip_location.clear();
                    let detail = if core_running { err } else { "请先启动接管核心".to_string() };
                    state.notify("error", format!("代理出口检测失败：{detail}"));
                }
            }
            apply(state)
        }
        // Windows 上 browserFiles=false，前端会调这三个不带 Text 后缀的名字。
        // 它们要弹原生文件对话框，必须在 server.rs 的锁外通道处理；落到这里
        // 说明接线漏了，宁可报错也不要在持锁状态下卡死整个界面。
        "exportPortableConfig" | "importPortableConfig" | "importFile" => {
            Err("文件对话框操作须走锁外通道".into())
        }
        other => Err(format!("不支持的操作：{other}")),
    }
}

/// 启动 / 停止接管：全程不占 `shared` 锁。
///
/// `CoreProcess` 现在是可共享的，写配置、清残留内核、spawn 子进程、回收 TUN
/// 这些动作只握它自己的锁。首尾各短暂取一次 `shared` 锁改 `busy` 与意图，
/// 中间 `/api/state` 照常返回，因此：
/// 1. 前端能真的看到 `busy=true → false`，按钮不会永远停在「处理中」；
/// 2. 左下角流量曲线不会在接管过程中停摆；
/// 3. 动作卡住时用户还能操作界面、看到后台状态。
pub async fn run_core_toggle_action(shared: &Shared) -> Result<Value, String> {
    let (core, config, start) = {
        let mut state = shared.lock().await;
        if state.busy {
            return Err("接管动作正在进行，请稍候".into());
        }
        state.busy = true;
        let start = !state.core.is_running();
        (state.core.clone(), state.config.clone(), start)
    };

    let outcome = tokio::task::spawn_blocking(move || -> Result<bool, String> {
        core_action_test_delay();
        if start {
            core.start(&config)?;
        } else {
            core.stop()?;
        }
        Ok(start)
    })
    .await
    .unwrap_or_else(|error| Err(format!("接管动作线程异常：{error}")));

    {
        let mut state = shared.lock().await;
        state.busy = false;
        match &outcome {
            Ok(started) => {
                state.core_desired_running = *started;
                state.notify(
                    "success",
                    if *started {
                        "接管已开启".to_string()
                    } else {
                        "接管已停止".to_string()
                    },
                );
            }
            Err(error) => {
                // 配置被内核拒绝是确定性失败，留着「想开着」的意图只会让守护
                // 每 15s→120s 重试一次，界面在「接管中 / 已停止」之间反复跳。
                // 其它临时故障（端口占用、内核被回收）仍交给守护兜底。
                if error.contains("内核拒绝配置并退出") {
                    state.core_desired_running = false;
                }
                state.notify(
                    "error",
                    format!(
                        "接管操作失败：{}",
                        error.lines().next().unwrap_or("未知错误")
                    ),
                );
            }
        }
    }
    outcome.map(|started| json!(started))
}

/// 消费 `pending_core_apply`：切模式 / 改规则 / 换节点之后，把热重载或重启
/// 内核搬到 state 锁外。
///
/// 实测旧实现里一次 setMode 要占锁 1853ms，期间第一个 `/api/state` 等了
/// 2079ms —— 用户看到的「总是卡一下」多数来自这里。现在配置写盘仍在锁内
/// （毫秒级），慢动作只在 `CoreProcess` 自己的锁上跑。
pub async fn run_core_apply_action(shared: &Shared) -> Result<Value, String> {
    let (core, config) = {
        let mut state = shared.lock().await;
        if !state.pending_core_apply {
            return Ok(json!(false));
        }
        state.pending_core_apply = false;
        // 用户刚把接管关了：配置已经写盘，等下次启动自然生效，别把内核拉回来。
        if !state.core_desired_running {
            return Ok(json!(false));
        }
        state.busy = true;
        (state.core.clone(), state.config.clone())
    };

    let outcome = tokio::task::spawn_blocking(move || {
        crate::core::apply_core_changes(&core, &config)
    })
    .await
    .unwrap_or_else(|error| Err(format!("套用配置线程异常：{error}")));

    {
        let mut state = shared.lock().await;
        state.busy = false;
        if let Err(error) = &outcome {
            state.notify(
                "error",
                format!(
                    "配置已保存，但套用到内核失败：{}",
                    error.lines().next().unwrap_or("未知错误")
                ),
            );
        }
    }
    outcome.map(|_| json!(true))
}

/// 自证钩子：模拟内核启动慢（TUN 重建、清残留进程），用来验证动作期间
/// `/api/state` 仍能正常返回、`busy` 也能被界面看到。名字带 TEST，
/// 正常用户环境不会命中；UAC 提权重启不继承环境变量，脚本要配 `--no-elevate`。
fn core_action_test_delay() {
    let Ok(value) = std::env::var("NETWORK_MANAGER_CORE_ACTION_DELAY_MS") else {
        return;
    };
    let ms = value.parse::<u64>().unwrap_or(0).min(10_000);
    if ms > 0 {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}

/// Windows 端原生文件对话框动作。
///
/// Rust 侧只实现了 `importFileText` / `*PortableConfigText`（浏览器把文件内容
/// 发回来），但 `capabilities.browserFiles` 在 Windows 上是 false —— WebView2 没有
/// 默认的 `<a download>` 处理，前端因此走 `exportPortableConfig` / `importFile`
/// 这些名字，结果全部落到「不支持的操作」。这里补上缺失的那一半。
///
/// 模态对话框会一直等到用户选完文件，绝不能在 `dispatch` 里持 `shared` 锁：
/// 那会连 `/api/state` 一起堵住，左下角流量曲线停摆。所以内容生成与最终写回
/// 只在首尾短暂取锁，选文件 / 读写盘全在 `spawn_blocking` 里。
pub async fn run_file_dialog_action(shared: &Shared, method: &str) -> Result<Value, String> {
    // 导出内容只需要短暂取锁，生成完立刻释放。
    let export_content = if method == "exportPortableConfig" {
        let state = shared.lock().await;
        Some(
            serde_json::to_string_pretty(&crate::portable::export_portable_config(&state.config))
                .unwrap_or_default(),
        )
    } else {
        None
    };

    let action = method.to_string();
    let outcome = tokio::task::spawn_blocking(move || -> Result<Value, String> {
        dialog_test_delay();
        match action.as_str() {
            "exportPortableConfig" => {
                let content = export_content.unwrap_or_default();
                let path = if let Some(path) = dialog_test_path() {
                    std::fs::write(&path, content.as_bytes())
                        .map_err(|error| format!("写入 {path} 失败：{error}"))?;
                    path
                } else {
                    match crate::gui::save_text_file_blocking("network-manager-config.json", &content)?
                    {
                        Some(path) => path,
                        None => return Ok(Value::Null),
                    }
                };
                Ok(json!({ "path": path }))
            }
            "importPortableConfig" | "importFile" => {
                let path = match dialog_test_path() {
                    Some(path) => path,
                    None => match crate::gui::pick_local_path_blocking(false) {
                        Some(path) => path,
                        None => return Ok(Value::Null),
                    },
                };
                let bytes = std::fs::read(&path)
                    .map_err(|error| format!("读取 {path} 失败：{error}"))?;
                if bytes.len() > 10 * 1024 * 1024 {
                    return Err("配置文件不能超过 10 MB".into());
                }
                let decoded = String::from_utf8_lossy(&bytes);
                let content = decoded
                    .strip_prefix('\u{feff}')
                    .unwrap_or(&decoded)
                    .to_string();
                let name = std::path::Path::new(&path)
                    .file_name()
                    .map(|part| part.to_string_lossy().to_string())
                    .unwrap_or_else(|| "import.txt".into());
                Ok(json!({ "name": name, "content": content }))
            }
            other => Err(format!("不支持的文件对话框操作：{other}")),
        }
    })
    .await
    .map_err(|error| format!("文件对话框任务异常：{error}"))??;

    if outcome.is_null() {
        return Ok(Value::Null);
    }
    if method == "exportPortableConfig" {
        // 成功提示交给前端（invoke 已经会刷新状态），后端不重复弹 toast。
        return Ok(outcome);
    }

    // 拿到文件内容后复用现有的 Text 分支，避免两套导入逻辑各写一遍。
    let content = outcome
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let name = outcome
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let (inner, args) = if method == "importPortableConfig" {
        ("importPortableConfigText", vec![json!(content)])
    } else {
        ("importFileText", vec![json!(name), json!(content)])
    };
    let mut state = shared.lock().await;
    dispatch(shared, &mut state, inner, args).await
}

/// 内部自证钩子：显式设置时跳过模态对话框，直接读写这个路径，便于端到端验证。
/// 名字带 TEST，正常用户环境不会命中；UAC 提权重启不继承环境变量，
/// 所以自动化脚本要配 `--no-elevate` 使用。
fn dialog_test_path() -> Option<String> {
    std::env::var("NETWORK_MANAGER_FILE_DIALOG_TEST_PATH")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// 自证用：模拟「用户把文件对话框开着不动」，验证这段时间 /api/state 不被堵。
/// 上限 10 秒，避免误设后真的把测试拖很久。
fn dialog_test_delay() {
    if let Ok(value) = std::env::var("NETWORK_MANAGER_FILE_DIALOG_TEST_DELAY_MS") {
        if let Ok(ms) = value.parse::<u64>() {
            if (1..=10_000).contains(&ms) {
                std::thread::sleep(std::time::Duration::from_millis(ms));
            }
        }
    }
}

/// 自证钩子：模拟一次慢 SSH 往返（真实终端 / 文件树可能几秒），用来验证
/// 动作期间 `/api/state` 仍然可用。用异步 sleep 而不是 sleep 阻塞线程，
/// 行为与等网络 I/O 一致；上限 10 秒，名字带 TEST，正常环境不会命中。
async fn remote_action_test_delay() {
    let Ok(value) = std::env::var("NETWORK_MANAGER_REMOTE_ACTION_DELAY_MS") else {
        return;
    };
    let ms = value.parse::<u64>().unwrap_or(0).min(10_000);
    if ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
}

/// 远程界面的三个动作统一走这里：只在锁内快照服务器配置与凭据，
/// SSH 往返全程不持锁，避免 `/api/state` 被堵住（实测一套 SSH 命令几秒）。
///
/// 与 `deploy::run` 同构，但只读、不改配置、不写部署状态，所以不需要
/// 首尾改 busy 的任务卡 —— 前端自己用按钮的 loading 态表示「正在执行」。
pub async fn run_remote_action(
    shared: &Shared,
    method: &str,
    args: Vec<Value>,
) -> Result<Value, String> {
    let profile_id = text(&args, 0);
    if profile_id.is_empty() {
        return Err("请先选择一台服务器".into());
    }
    let (profile, credential) = {
        let state = shared.lock().await;
        let profile = srv_profile(&state, &profile_id)?;
        let credential = crate::credentials::get(&profile.profile_id).unwrap_or_default();
        (profile, credential)
    };
    remote_action_test_delay().await;
    match method {
        "remoteShellRun" => {
            crate::remote::run_shell(&profile, &credential, &text(&args, 1)).await
        }
        "remoteBrowse" => {
            crate::remote::browse(&profile, &credential, &text(&args, 1)).await
        }
        "remoteMetrics" => crate::remote::metrics(&profile, &credential).await,
        _ => Err(format!("不支持的操作：{method}")),
    }
}

/// 找出任意一个服务器档案（Linux、Windows 都要）—— 文件快传两侧都得用。
///
/// 与 `win_srv_profile` 分开：那个只认 Windows，是因为它后面执行的是 PowerShell。
fn srv_profile(state: &AppState, profile_id: &str) -> Result<crate::models::SshServerProfile, String> {
    state
        .config
        .ssh_servers
        .iter()
        .find(|profile| profile.profile_id == profile_id)
        .cloned()
        .ok_or_else(|| "找不到这台服务器".to_string())
}

/// 弹给用户的传输结果摘要。
///
/// 只写一句概览 —— 逐文件的明细已经在 `notes` 里，界面上自己铺开，
/// 再塞进 toast 会让通知框比正文还长。
fn filetransfer_summary(prefix: &str, stats: &crate::filetransfer::TransferStats) -> String {
    let mut summary = format!(
        "{}：{} 个文件，{}",
        prefix,
        stats.files,
        crate::filetransfer::human_bytes(stats.bytes)
    );
    if stats.skipped > 0 {
        summary.push_str(&format!("，跳过 {}", stats.skipped));
    }
    if stats.removed > 0 {
        summary.push_str(&format!("，删除 {}", stats.removed));
    }
    summary
}

/// 找出一个 Windows 服务器档案并校验它是 Windows 类型。
fn win_srv_profile(
    state: &AppState,
    profile_id: &str,
) -> Result<crate::models::SshServerProfile, String> {
    let profile = state
        .config
        .ssh_servers
        .iter()
        .find(|profile| profile.profile_id == profile_id)
        .cloned()
        .ok_or_else(|| "找不到这台服务器".to_string())?;
    if profile.kind != "windows" {
        return Err("这台服务器不是 Windows 类型".into());
    }
    Ok(profile)
}

/// 安装 / 重装环境条目的公共处理：置 busy、跑命令、立刻重扫、把首行结果弹成 toast。
///
/// 参数是函数指针而不是再传一个 bool —— 安装与重装的区别留在 envmgr 内部，
/// 这里不该知道 winget 到底会 upgrade 还是会 force install。
/// 耗时的环境动作（winget / nvm 安装与更新）在 state 锁外执行。
///
/// dispatch 是持 `shared.lock()` 调用的；winget 下载并安装一个 MSI 要几十秒到
/// 几分钟，放在里面会让 `/api/state`、静态资源一起排队，界面就是「点了没反应」。
/// 这里只在首尾短暂取锁改 busy 和发通知，中间用 spawn_blocking 跑同步动作，
/// 既不占锁也不阻塞 tokio 的 worker。
pub async fn run_env_long_action(
    shared: &Shared,
    method: &str,
    args: Vec<Value>,
) -> Result<Value, String> {
    let owned_method = method.to_string();
    run_env_long_action_with(
        shared,
        move || env_long_action_body(&owned_method, &args),
        mark_app_state,
    )
    .await
}

/// busy 与通知的落地方式。抽成回调是为了让锁外流程可以用一个极简状态做单测，
/// 不必在测试里构造会读写用户配置的 AppState::new()。
fn mark_app_state(state: &mut AppState, busy: bool, note: Option<(&str, String)>) {
    state.busy = busy;
    if let Some((kind, message)) = note {
        state.notify(kind, message);
    }
}

/// 只做「首尾短暂取锁 + 中间 spawn_blocking」这一件事。
/// `T` 泛型让单测能注入一个慢动作，验证执行期间 try_lock 确实拿得到锁。
async fn run_env_long_action_with<T, F, Mark>(
    shared: &Arc<Mutex<T>>,
    action: F,
    mark: Mark,
) -> Result<Value, String>
where
    F: FnOnce() -> Result<Value, String> + Send + 'static,
    Mark: Fn(&mut T, bool, Option<(&str, String)>),
{
    {
        let mut state = shared.lock().await;
        mark(&mut state, true, None);
    }
    let outcome = tokio::task::spawn_blocking(action)
        .await
        .unwrap_or_else(|error| Err(format!("环境操作线程异常：{error}")));
    let note = match &outcome {
        Ok(_) => Some(("success", "环境操作完成".to_string())),
        Err(error) => Some((
            "error",
            error
                .lines()
                .next()
                .unwrap_or("环境操作失败")
                .to_string(),
        )),
    };
    {
        let mut state = shared.lock().await;
        mark(&mut state, false, note);
    }
    outcome
}

/// 真正干活的部分，全程不碰 state。返回值里带上重扫后的 env / nvm 快照，
/// 前端据此当场重画卡片，不用再发一次请求。
///
/// 外面包一层任务进度：动作真的开始了才 begin_item，真的结束了才 end_item，
/// 界面上的「第 N/M 项」因此是后端执行到第几项的真实计数，不是估算或动画。
/// 环境页「只读但慢」的动作统一走这里：spawn_blocking，全程不碰 AppState。
///
/// 与 run_env_long_action 的区别：不设 busy、不写任务进度。这些是查询，前端自己
/// 管转圈；设了 busy 反而会把卡片按钮全灰掉。核心目的是别再持住 state 锁——
/// 体检 1.5 秒、nvm 联网 2.66 秒，串行起来足够让左下角流量曲线停 4 秒。
pub async fn run_env_read_action(method: &str, args: Vec<Value>) -> Result<Value, String> {
    let owned = method.to_string();
    tokio::task::spawn_blocking(move || env_read_action_body(&owned, &args))
        .await
        .unwrap_or_else(|error| Err(format!("环境查询线程异常：{error}")))
}

fn env_read_action_body(method: &str, args: &[Value]) -> Result<Value, String> {
    match method {
        "scanEnv" => Ok(if flag(args, 0) {
            crate::envmgr::scan_fresh()
        } else {
            crate::envmgr::scan()
        }),
        // 首屏只读本地：已装哪些 Node、当前用哪个。可安装版本要联网，
        // 由用户点「查看可安装版本」时单独拉，不绑在进页面这条路径上。
        "nvmStatus" => Ok(crate::nvm::status_local()),
        "nvmAvailableVersions" => Ok(crate::nvm::available_versions()),
        "envAvailableVersions" => crate::envmgr::available_versions(&text(args, 0)),
        "envUninstallPreview" => Ok(crate::envmgr::uninstall_preview(&text(args, 0))),
        // 切版本 / 卸版本要动软链接，还会顺带重扫环境，同样不能在锁里跑。
        "nvmUseVersion" | "nvmUninstallVersion" => {
            let version = text(args, 0);
            if version.is_empty() {
                return Err("缺少 Node 版本号".into());
            }
            let detail = if method == "nvmUseVersion" {
                crate::nvm::use_version(&version)?
            } else {
                crate::nvm::uninstall_version(&version)?
            };
            let nvm = crate::nvm::status_local();
            let env = crate::envmgr::scan_fresh();
            Ok(json!({ "detail": detail, "nvm": nvm, "env": env }))
        }
        _ => Err(format!("未知的环境查询：{method}")),
    }
}

fn env_long_action_body(method: &str, args: &[Value]) -> Result<Value, String> {
    let label = match method {
        "installEnv" => "部署",
        "reinstallEnv" => "重装",
        "updateEnv" => "更新",
        "uninstallEnv" => "卸载并清理",
        "repairWinget" => "修复 winget",
        "nvmInstallVersion" => "安装 Node 版本",
        _ => "环境操作",
    };
    // repairWinget 没有 id 参数，给个稳定的任务项名，进度卡才有阶段文字可显示。
    let id = if method == "repairWinget" {
        "winget".to_string()
    } else {
        text(args, 0)
    };
    if !id.is_empty() {
        crate::envtask::ensure_item(label, &id);
        crate::envtask::begin_item(&id);
        // winget 一次下载+安装实测要 1~4 分钟，期间没有中间输出可报。
        // 先把「慢是正常的」写在阶段里，别让用户对着静止的进度条以为死机。
        let phase = match method {
            "installEnv" | "reinstallEnv" => "正在通过 winget 下载并安装，可能需要几分钟",
            "updateEnv" => "正在通过官方包管理器更新，可能需要几分钟",
            "uninstallEnv" => "正在卸载并清理，可能需要几分钟",
            "repairWinget" => "正在下载并注册 App Installer（约 315 MB），可能需要几分钟",
            "nvmInstallVersion" => "正在通过 nvm 下载 Node，可能需要几分钟",
            _ => "正在处理",
        };
        crate::envtask::set_phase(phase);
    }
    let outcome = env_long_action_run(method, args);
    if !id.is_empty() {
        match &outcome {
            Ok(value) => {
                let detail = value
                    .get("detail")
                    .and_then(Value::as_str)
                    .unwrap_or("完成");
                crate::envtask::end_item(&id, true, detail);
            }
            Err(error) => crate::envtask::end_item(&id, false, error),
        }
    }
    outcome
}

/// 把「命令报告完成」和「体检是否真的检测到」对齐，再一起回给前端。
///
/// 修的是 PHP 8.5 那类真实故障：winget 输出「已成功安装」并提示「重启 shell」，
/// 卡片却还是「未检测到」。以前输出面板只摊原始日志，用户根本分不清成没成。
/// 现在第一行就写结论，并带 outcome 让前端决定标题、提示和颜色。
fn install_result(id: &str, detail: &str, env: &Value) -> Value {
    let item = env
        .get("items")
        .and_then(Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
        });
    let name = item
        .and_then(|i| i.get("name"))
        .and_then(Value::as_str)
        .unwrap_or(id);
    let version = item
        .and_then(|i| i.get("version"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let path = item
        .and_then(|i| i.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let ready = item
        .and_then(|i| i.get("ready"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let head = detail.lines().next().unwrap_or("").trim();
    let (outcome, summary) = if ready {
        let version_text = if version.is_empty() {
            String::new()
        } else {
            format!(" {version}")
        };
        let path_text = if path.is_empty() {
            String::new()
        } else {
            format!("（{path}）")
        };
        (
            "ok",
            format!("[结果] 安装成功：重新体检已检测到 {name}{version_text}{path_text}。"),
        )
    } else {
        (
            "check",
            format!(
                "[需确认] 命令已执行，但重新体检仍未检测到 {name}，目前无法确认安装生效。\n\
                 命令返回：{head}\n\
                 已按最新注册表 PATH 与 winget 便携包目录复查。安装器常把 PATH 写进注册表、\n\
                 需要新进程才生效（winget 自己也会提示「重启 shell」）。\n\
                 请先点「重新体检」；仍缺失就退出并重启本程序。命令行里要用它，请新开终端。\n\n\
                 以下是命令原始输出："
            ),
        )
    };
    json!({
        "outcome": outcome,
        "detectedVersion": version,
        "detectedPath": path,
        "detail": format!("{summary}\n\n{detail}"),
        "env": env.clone(),
    })
}

fn env_long_action_run(method: &str, args: &[Value]) -> Result<Value, String> {
    match method {
        "installEnv" | "reinstallEnv" | "updateEnv" => {
            let id = text(args, 0);
            if id.is_empty() {
                return Err("缺少环境条目 id".into());
            }
            let version = text(args, 1);
            let action: fn(&str, &str) -> Result<String, String> = match method {
                "installEnv" => crate::envmgr::install,
                "reinstallEnv" => crate::envmgr::reinstall,
                _ => crate::envmgr::update,
            };
            let detail = action(&id, &version)?;
            let env = crate::envmgr::scan_fresh();
            Ok(install_result(&id, &detail, &env))
        }
        "uninstallEnv" => {
            let id = text(args, 0);
            if id.is_empty() {
                return Err("缺少环境条目 id".into());
            }
            // 第二个参数是「连用户数据目录一起删」，默认 false。
            let deep = flag(args, 1);
            let detail = crate::envmgr::uninstall(&id, deep)?;
            let env = crate::envmgr::scan_fresh();
            Ok(json!({ "detail": detail, "env": env }))
        }
        "repairWinget" => {
            let detail = crate::wingetboot::repair()?;
            let env = crate::envmgr::scan_fresh();
            Ok(json!({ "detail": detail, "env": env }))
        }
        "nvmInstallVersion" => {
            let version = text(args, 0);
            let detail = crate::nvm::install_version(&version)?;
            // 装完只要回本地状态：可安装版本要联网，留给用户点开下拉时再查。
            let nvm = crate::nvm::status_local();
            let env = crate::envmgr::scan_fresh();
            Ok(json!({ "detail": detail, "nvm": nvm, "env": env }))
        }
        _ => Err(format!("未知的环境动作：{method}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn 安装结果把体检结论写在第一行() {
        let detected = json!({"items": [{"id": "php", "name": "PHP", "ready": true,
            "version": "8.5.12", "path": "C:\\WinGet\\php.exe"}]});
        let ok = install_result("php", "PHP.PHP.8.5 安装完成。\n已成功安装", &detected);
        assert_eq!(ok["outcome"], "ok");
        assert_eq!(ok["detectedVersion"], "8.5.12");
        assert_eq!(ok["env"], detected);
        assert!(ok["detail"]
            .as_str()
            .unwrap()
            .starts_with("[结果] 安装成功"));
        assert!(ok["detail"].as_str().unwrap().contains("8.5.12"));

        let missing = json!({"items": [{"id": "php", "name": "PHP", "ready": false,
            "version": "", "path": ""}]});
        let check = install_result("php", "PHP.PHP.8.5 安装完成。", &missing);
        assert_eq!(check["outcome"], "check");
        let text = check["detail"].as_str().unwrap();
        assert!(text.starts_with("[需确认]"), "{text}");
        assert!(text.contains("重新体检"));
        assert!(text.contains("以下是命令原始输出"));
        // 命令原始输出必须完整保留，不能只给结论
        assert!(text.ends_with("PHP.PHP.8.5 安装完成。"));
    }

    #[test]
    fn rule_patch_uses_the_values_array_from_the_form() {
        // 界面提交的是 ruleType + values[]，不是后端的 rule_type/value。以前直接交给
        // serde 反序列化，键名对不上就静默补默认值，于是存下一条 value 为空的规则，
        // 渲染进内核配置就是 `DOMAIN-SUFFIX,,X`，mihomo 直接 fatal 退出。
        let patch = json!({
            "index": -1,
            "ruleType": "DOMAIN-SUFFIX",
            "values": ["a.com", "b.com", "a.com", "  "],
            "target": "builtin",
            "note": "备注",
            "enabled": true
        });
        let rules = rules_from_patch(&patch).expect("应当解析成功");
        assert_eq!(rules.len(), 2, "空值与重复项要去掉");
        assert_eq!(rules[0].value, "a.com");
        assert_eq!(rules[1].value, "b.com");
        assert_eq!(rules[0].rule_type, "DOMAIN-SUFFIX");
        assert_eq!(rules[0].target, "BUILTIN", "去向要归一化成大写");
        assert_eq!(rules[0].note, "备注");
        assert!(rules.iter().all(RoutingRule::is_complete));
    }

    #[test]
    fn rule_patch_rejects_empty_values_and_bad_target() {
        assert!(rules_from_patch(&json!({
            "ruleType": "DOMAIN", "values": [], "target": "DIRECT"
        }))
        .is_err());
        assert!(rules_from_patch(&json!({
            "ruleType": "DOMAIN", "values": ["a.com"], "target": "NOWHERE"
        }))
        .is_err());
        assert!(rules_from_patch(&json!({
            "ruleType": "DOMAIN", "values": ["a.com"], "target": "DIRECT"
        }))
        .is_ok());
    }

    #[test]
    fn rule_patch_accepts_the_single_value_shape() {
        let rules = rules_from_patch(&json!({
            "rule_type": "IP-CIDR", "value": "1.2.3.0/24", "target": "CLASH"
        }))
        .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].rule_type, "IP-CIDR");
        assert_eq!(rules[0].value, "1.2.3.0/24");
    }

    #[test]
    fn rule_patch_rejects_ip_cidr_without_mask() {
        // 缺掩码的裸 IP 存进去后渲染成 `IP-CIDR,198.12.77.187,...`，
        // mihomo 直接 `payloadRule error` 整份配置被拒 —— 必须在添加时拒绝。
        for bad in ["198.12.77.187", "1.2.3.4", "10.0.0.1", "1.2.3.999/24", "1.2.3.0/33"] {
            let patch = json!({ "ruleType": "IP-CIDR", "value": bad, "target": "CLASH" });
            let err = rules_from_patch(&patch).unwrap_err();
            assert!(err.contains("掩码"), "裸 IP/非法 CIDR 应报错并提示带掩码：{err}");
        }
        // 合法 CIDR 不受影响
        assert!(rules_from_patch(&json!({
            "ruleType": "IP-CIDR", "value": "198.12.77.187/32", "target": "CLASH"
        }))
        .is_ok());
    }

    #[test]
    fn incomplete_rules_are_dropped_by_is_complete() {
        assert!(!RoutingRule::default().is_complete(), "默认规则没有匹配内容");
        assert!(RoutingRule {
            rule_type: "DOMAIN".into(),
            value: "a.com".into(),
            ..Default::default()
        }
        .is_complete());
    }

    /// 对照修复前的行为：installEnv 走 dispatch 是持锁跑 winget 的，
    /// 实测 67.6 秒里 /api/state 连续两次 30 秒超时。这里注入一个「卡住」的动作，
    /// 断言执行期间 try_lock 仍拿得到锁，锁外通道才算真的生效。
    #[tokio::test]
    async fn 环境长动作执行期间状态锁仍可用() {
        let shared: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let marker = |flag: &mut bool, busy: bool, _: Option<(&str, String)>| *flag = busy;

        let task_shared = shared.clone();
        let handle = tokio::spawn(async move {
            run_env_long_action_with(
                &task_shared,
                move || {
                    started_tx.send(()).ok();
                    release_rx.blocking_recv().ok();
                    Ok(json!({ "ok": true }))
                },
                marker,
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(5), started_rx)
            .await
            .expect("动作没能启动")
            .expect("启动信号丢失");
        tokio::task::yield_now().await;
        assert!(
            shared.try_lock().is_ok(),
            "winget 执行期间不应持有 state 锁，否则 /api/state 会全部排队超时"
        );
        release_tx.send(()).ok();
        handle.await.expect("任务异常").expect("动作应成功");
        assert!(!*shared.lock().await, "结束后 busy 必须复位");
    }
}
