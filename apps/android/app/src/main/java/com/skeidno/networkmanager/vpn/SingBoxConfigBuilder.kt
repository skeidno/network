package com.skeidno.networkmanager.vpn

import android.util.Log
import com.skeidno.networkmanager.data.AppState
import com.skeidno.networkmanager.data.FallbackTarget
import com.skeidno.networkmanager.data.LOCAL_DNS_WILDCARD_PREFIX
import com.skeidno.networkmanager.data.PortableRule
import com.skeidno.networkmanager.data.ProxyNode
import com.skeidno.networkmanager.data.RoutingMode
import org.json.JSONArray
import org.json.JSONObject

object SingBoxConfigBuilder {
    private const val nodeDialerProxyKey = "_network-manager-dialer-proxy"

    /**
     * 出口检测专用入站的 tag。App 通过这个入站请求检测端点，规则把它强制指向节点出站，
     * 于是「代理出口」测到的是节点出口；直连出口另走普通请求，不受此影响。
     */
    const val probeInboundTag = "probe-in"

    /**
     * 对外开放的本地代理入站。type = mixed 表示同一个端口同时接受 HTTP 和 SOCKS5，
     * 不分两个端口，和桌面端的 mixed-port 行为一致。
     *
     * 这个入站不加任何强制规则，流量照常走下面的分流规则（受当前代理模式影响），
     * 这样手动填了代理的应用和走 VPN 接管的应用看到的分流结果是一致的。
     */
    const val localInboundTag = "local-in"

    /**
     * 本地 DNS 映射用的 hosts 服务器 tag（sing-box 1.12+ 的 `type: "hosts"`）。
     * 工具箱的规则预判要按同一份定义判定，所以这里是 internal。
     */
    internal const val localDnsServerTag = "local-dns"

    /**
     * 内核控制接口（experimental.clash_api）的口令。
     *
     * 这个接口只用来让 App 问内核要节点真实延迟，只听 127.0.0.1，外部访问不到。
     * 但既然开了，就别裸奔 —— 请求带 Bearer，别的应用拿到端口也问不出东西。
     */
    const val CLASH_API_SECRET = "network-manager-local"

    // 工具箱的「规则命中预判」要按同一份局域网定义来判定，所以这里是 internal
    // 而不是 private —— 两处各写一份迟早会走偏。
    internal val lanDomainSuffixes = listOf("lan", "local", "home.arpa")
    internal val lanCidrs = listOf(
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )

    fun build(
        state: AppState,
        probePort: Int = 0,
        localProxyPort: Int = 0,
        clashApiPort: Int = 0,
    ): String {
        val selected = state.nodes.firstOrNull { it.id == state.selectedNodeId }
            ?: state.nodes.firstOrNull()
        val orderedNodes = state.nodes.sortedByDescending { it.id == selected?.id }
        val nodeIdsByName = state.nodes.associate { it.name to it.id }
        // 统一中转真正生效要同时满足：开关开着、选了节点、且那个节点还在列表里。
        // 少任何一条都当没开 —— 把 detour 指向一个不存在的出站，整个配置起不来。
        val relayId = state.relayNodeId
            .takeIf { state.relayEnabled && it.isNotBlank() }
            ?.takeIf { id -> state.nodes.any { it.id == id } }
            .orEmpty()
        val outbounds = JSONArray()
        orderedNodes.forEach { node ->
            val outbound = toOutbound(node, nodeIdsByName, relayId)
            // 内核只会报一句 `initialize outbound[6]: ...`，不给节点名。
            // 有了这条索引日志，才能在带几十个节点的订阅里定位到底是哪一个。
            Log.d(
                "SingBoxConfig",
                "outbound[${outbounds.length()}] type=${outbound.optString("type")} " +
                    "flow=${outbound.optString("flow")} node=${node.name}",
            )
            outbounds.put(outbound)
        }
        if (orderedNodes.isNotEmpty()) {
            outbounds.put(
                JSONObject()
                    .put("type", "selector")
                    .put("tag", "proxy")
                    .put("outbounds", JSONArray(orderedNodes.map { it.id }))
                    .put("default", selected?.id ?: orderedNodes.first().id),
            )
            if (state.mode == RoutingMode.Smart) {
                outbounds.put(
                    JSONObject()
                        .put("type", "urltest")
                        .put("tag", "smart")
                        .put("outbounds", JSONArray(orderedNodes.map { it.id }))
                        .put("url", "https://www.gstatic.com/generate_204")
                        .put("interval", "1m")
                        .put("tolerance", 120)
                        .put("interrupt_exist_connections", false),
                )
            }
        }
        outbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))

        val probeEnabled = orderedNodes.isNotEmpty() && probePort > 0
        val rules = JSONArray()
        // 必须排在所有规则之前：检测流量要压过下面的分流规则，一定从节点出去。
        if (probeEnabled) {
            rules.put(
                JSONObject()
                    .put("inbound", JSONArray().put(probeInboundTag))
                    .put("outbound", "proxy"),
            )
        }
        rules.put(JSONObject().put("action", "sniff"))
            .put(JSONObject().put("protocol", "dns").put("action", "hijack-dns"))
            .put(
                JSONObject()
                    .put("domain_suffix", JSONArray(lanDomainSuffixes))
                    .put("outbound", "direct"),
            )
            .put(
                JSONObject()
                    .put("ip_cidr", JSONArray(lanCidrs))
                    .put("outbound", "direct"),
            )
        orderedNodes.mapNotNull { proxyEndpointRelayRule(it, nodeIdsByName, relayId) }
            .forEach(rules::put)
        val enabledPortableRules = state.portableRules.filter { it.enabled }
        enabledPortableRules.filter { it.type == "package_name" }
            .mapNotNull { rule -> toRouteRule(rule, orderedNodes.isNotEmpty()) }
            .forEach(rules::put)
        if (state.ruleGroup.enabled) {
            val commonOutbound = if (
                state.commonRuleTarget == FallbackTarget.Proxy && orderedNodes.isNotEmpty()
            ) "proxy" else "direct"
            rules.put(
                JSONObject()
                    .put("domain_suffix", JSONArray(state.ruleGroup.domains))
                    .put("outbound", commonOutbound),
            )
        }
        enabledPortableRules.filterNot { it.type == "package_name" }
            .mapNotNull { rule -> toRouteRule(rule, orderedNodes.isNotEmpty()) }
            .forEach(rules::put)
        val finalOutbound = when (state.mode) {
            RoutingMode.Global -> if (orderedNodes.isEmpty()) "direct" else "proxy"
            RoutingMode.Smart -> if (orderedNodes.isEmpty()) "direct" else "smart"
            RoutingMode.Direct -> "direct"
            RoutingMode.Rule -> if (
                state.fallbackTarget == FallbackTarget.Proxy && orderedNodes.isNotEmpty()
            ) "proxy" else "direct"
        }
        // 本地 DNS 映射（自定义域名 → 固定 IP）。精确域名用 sing-box 自带的 hosts 服务器：
        // 它是查表返回，不会真的往外发查询，所以局域网里的自建服务能被稳定命中，
        // 也不会因为上游 DNS 的缓存或劫持而时好时坏。
        val localDnsEntries = state.localDnsEntries
            .filter { it.domain.isNotBlank() && it.address.isNotBlank() }
        val exactDnsEntries = localDnsEntries.filterNot { it.isWildcard }
        val wildcardDnsEntries = localDnsEntries.filter { it.isWildcard }
        val dnsServers = JSONArray()
        if (exactDnsEntries.isNotEmpty()) {
            dnsServers.put(
                JSONObject()
                    .put("type", "hosts")
                    .put("tag", localDnsServerTag)
                    .put(
                        "predefined",
                        JSONObject().apply {
                            exactDnsEntries.forEach { entry -> put(entry.domain, entry.address) }
                        },
                    ),
            )
        }
        dnsServers.put(JSONObject().put("type", "local").put("tag", "local"))
        if (orderedNodes.isNotEmpty()) {
            dnsServers.put(remoteDnsServer("remote-proxy", "proxy"))
            if (state.mode == RoutingMode.Smart) {
                dnsServers.put(remoteDnsServer("remote-smart", "smart"))
            }
        }
        val dnsRules = JSONArray()
        if (exactDnsEntries.isNotEmpty()) {
            // 必须排在最前面：内置的局域网规则里有 .lan / .local 这类后缀，
            // 配成 nas.lan 也会命中它，先命中先算，映射得排在前面才不会被抢走。
            dnsRules.put(
                JSONObject()
                    .put("domain", JSONArray(exactDnsEntries.map { it.domain }))
                    .put("action", "route")
                    .put("server", localDnsServerTag),
            )
        }
        // 通配条目：hosts 服务器只认精确域名，所以走 DNS 规则的 `predefined` 动作。
        // 记录名写成 `*.baidu.com` 时 sing-box 会把它换成实际查询的域名（rewriteRecords），
        // 响应里的名字和查询名一致，系统解析器／浏览器才肯收下。
        // `domain_suffix` 是含顶级域自身的，所以要配两条：精确的管 baidu.com，
        // 带 `*.` 的管子域 —— 少了精确那条，访问 `https://baidu.com` 会漏出去。
        wildcardDnsEntries.forEach { entry ->
            val suffix = entry.wildcardSuffix ?: return@forEach
            val recordType = if (':' in entry.address) "AAAA" else "A"
            dnsRules.put(
                JSONObject()
                    .put("domain", JSONArray().put(suffix))
                    .put("action", "predefined")
                    .put("answer", JSONArray().put("$suffix. IN $recordType ${entry.address}")),
            )
            dnsRules.put(
                JSONObject()
                    .put("domain_suffix", JSONArray().put(suffix))
                    .put("action", "predefined")
                    .put(
                        "answer",
                        JSONArray().put("$LOCAL_DNS_WILDCARD_PREFIX$suffix. IN $recordType ${entry.address}"),
                    ),
            )
        }
        dnsRules.put(
            JSONObject()
                .put("domain_suffix", JSONArray(lanDomainSuffixes))
                .put("action", "route")
                .put("server", "local"),
        )
        enabledPortableRules.filter { it.type == "package_name" }
            .mapNotNull { rule -> toDnsRule(rule, orderedNodes.isNotEmpty()) }
            .forEach(dnsRules::put)
        if (state.ruleGroup.enabled) {
            val commonServer = if (
                state.commonRuleTarget == FallbackTarget.Proxy && orderedNodes.isNotEmpty()
            ) "remote-proxy" else "local"
            dnsRules.put(
                JSONObject()
                    .put("domain_suffix", JSONArray(state.ruleGroup.domains))
                    .put("action", "route")
                    .put("server", commonServer),
            )
        }
        enabledPortableRules.filterNot { it.type == "package_name" }
            .mapNotNull { rule -> toDnsRule(rule, orderedNodes.isNotEmpty()) }
            .forEach(dnsRules::put)
        val finalDnsServer = when (state.mode) {
            RoutingMode.Global -> if (orderedNodes.isEmpty()) "local" else "remote-proxy"
            RoutingMode.Smart -> if (orderedNodes.isEmpty()) "local" else "remote-smart"
            RoutingMode.Direct -> "local"
            RoutingMode.Rule -> if (
                state.fallbackTarget == FallbackTarget.Proxy && orderedNodes.isNotEmpty()
            ) "remote-proxy" else "local"
        }

        // 档案限定「只接管这几个 App」时下发白名单：libbox 会把它落到
        // VpnService.Builder.addAllowedApplication，名单外的 App 完全不进 TUN。
        // 空名单**不下发**这个字段 —— 那就是原来的全局接管。
        val tunInbound = JSONObject()
            .put("type", "tun")
            .put("tag", "tun-in")
            .put("address", JSONArray().put("172.19.0.1/30"))
            .put("mtu", 9000)
            .put("auto_route", true)
            .put("route_exclude_address", JSONArray(lanCidrs))
            .put("strict_route", false)
            .put("stack", "mixed")
        if (state.tunPackages.isNotEmpty()) {
            tunInbound.put("include_package", JSONArray(state.tunPackages))
        }

        val inbounds = JSONArray().put(tunInbound)
        if (probeEnabled) {
            inbounds.put(
                JSONObject()
                    .put("type", "mixed")
                    .put("tag", probeInboundTag)
                    .put("listen", "127.0.0.1")
                    .put("listen_port", probePort),
            )
        }
        if (localProxyPort > 0) {
            inbounds.put(
                JSONObject()
                    .put("type", "mixed")
                    .put("tag", localInboundTag)
                    .put("listen", "127.0.0.1")
                    .put("listen_port", localProxyPort),
            )
        }

        // 节点测速要问内核：本机只能握到 TCP 握手那一层，中间差着「认证被拒」
        // 「对端 reset」「节点根本不转发」这一整段，测出来全通一用就废。
        // 开了这个接口才能用 /proxies/{节点}/delay 让内核真的发一次请求。
        val root = JSONObject()
            .put("log", JSONObject().put("level", "info").put("timestamp", true))
            .put(
                "dns",
                JSONObject()
                    .put("servers", dnsServers)
                    .put("rules", dnsRules)
                    .put("final", finalDnsServer)
                    .put("strategy", "prefer_ipv4"),
            )
            .put("inbounds", inbounds)
            .put("outbounds", outbounds)
            .put(
                "route",
                JSONObject()
                    .put("rules", rules)
                    .put("final", finalOutbound)
                    .put("default_domain_resolver", "local")
                    .put("auto_detect_interface", true),
            )
        // 只听回环，外部访问不到；测速用完即走，不对外提供任何入口。
        if (clashApiPort > 0) {
            root.put(
                "experimental",
                JSONObject().put(
                    "clash_api",
                    JSONObject()
                        .put("external_controller", "127.0.0.1:$clashApiPort")
                        .put("secret", CLASH_API_SECRET),
                ),
            )
        }
        return root.toString(2)
    }

    private fun toRouteRule(rule: PortableRule, hasProxy: Boolean): JSONObject? {
        val field = when (rule.type) {
            "package_name" -> "package_name"
            "domain" -> "domain"
            "domain_suffix" -> "domain_suffix"
            "domain_keyword" -> "domain_keyword"
            "ip_cidr" -> "ip_cidr"
            else -> return null
        }
        val target = if (rule.target == FallbackTarget.Proxy && hasProxy) "proxy" else "direct"
        return JSONObject()
            .put(field, JSONArray().put(rule.value))
            .put("outbound", target)
    }

    private fun toDnsRule(rule: PortableRule, hasProxy: Boolean): JSONObject? {
        val field = when (rule.type) {
            "package_name" -> "package_name"
            "domain" -> "domain"
            "domain_suffix" -> "domain_suffix"
            "domain_keyword" -> "domain_keyword"
            else -> return null
        }
        val server = if (rule.target == FallbackTarget.Proxy && hasProxy) {
            "remote-proxy"
        } else {
            "local"
        }
        return JSONObject()
            .put(field, JSONArray().put(rule.value))
            .put("action", "route")
            .put("server", server)
    }

    private fun remoteDnsServer(tag: String, detour: String): JSONObject = JSONObject()
        .put("type", "https")
        .put("tag", tag)
        .put("server", "1.1.1.1")
        .put("server_port", 443)
        .put("path", "/dns-query")
        .put(
            "tls",
            JSONObject()
                .put("enabled", true)
                .put("server_name", "cloudflare-dns.com"),
        )
        .put("detour", detour)

    internal fun toOutbound(
        node: ProxyNode,
        nodeIdsByName: Map<String, String> = emptyMap(),
        relayId: String = "",
    ): JSONObject {
        val raw = node.raw
        val type = raw.optString("type").lowercase()
        val outbound = JSONObject()
            .put("tag", node.id)
            .put("type", if (type == "ss") "shadowsocks" else type)
            .put("server", raw.getString("server"))
            .put("server_port", raw.getInt("port"))
        when (type) {
            "ss" -> outbound
                .put("method", raw.getString("cipher"))
                .put("password", raw.getString("password"))
            "vmess" -> outbound
                .put("uuid", raw.getString("uuid"))
                .put("security", raw.optString("cipher", "auto"))
                .put("alter_id", raw.optInt("alterId", 0))
            "vless" -> outbound
                .put("uuid", raw.getString("uuid"))
                .apply {
                    // 只认 sing-box 支持的那一个值。注意 optString 遇到 JSON 的 null
                    // 会返回字符串 "null"，原样塞进去内核会判 `unsupported flow: null`
                    // 并拒掉整份配置 —— 一个节点字段脏，全部节点一起废。
                    val flow = raw.optString("flow").trim()
                    if (flow.equals("xtls-rprx-vision", ignoreCase = true)) put("flow", flow)
                }
            "trojan", "hysteria2" -> outbound.put("password", raw.getString("password"))
            "socks", "http" -> {
                raw.optString("username").takeIf(String::isNotBlank)?.let { outbound.put("username", it) }
                raw.optString("password").takeIf(String::isNotBlank)?.let { outbound.put("password", it) }
            }
            else -> error("Android 暂不支持节点协议：${node.protocol}")
        }
        addTls(outbound, raw, type)
        addTransport(outbound, raw)
        if (type == "hysteria2") {
            // 混淆必须「类型 + 密码」成对出现：sing-box 见到只有 type 的 obfs 会
            // `obfs: password is required` 直接拒绝整份配置，连其它节点一起废掉。
            // 订阅里字段残缺很常见，缺密码就整对丢掉，少一层混淆仍能连。
            val obfsType = raw.optString("obfs")
            val obfsPassword = raw.optString("obfs-password")
            if (obfsType.isNotBlank() && !obfsType.equals("none", true) && obfsPassword.isNotBlank()) {
                outbound.put(
                    "obfs",
                    JSONObject()
                        .put("type", obfsType)
                        .put("password", obfsPassword),
                )
            }
        }
        // 统一中转开着就一律挂在它下面，节点自带的前置这时不算数：两套混着用会出现
        // 「同一个列表里有的走统一中转、有的走自己的前置」，是最难排查的一类故障。
        // 中转自己不能挂自己（会无限找拨号器），落在本机回环的节点也不能挂 ——
        // 中转在远端，它连的是自己那台机器的 127.0.0.1，永远到不了我们本机这个端口。
        if (relayId.isNotBlank()) {
            if (node.id != relayId && !isLoopbackServer(raw.optString("server"))) {
                outbound.put("detour", relayId)
            }
        } else {
            raw.optString(nodeDialerProxyKey)
                .takeIf { it.isNotBlank() && it != node.name }
                ?.let(nodeIdsByName::get)
                ?.let { outbound.put("detour", it) }
        }
        return outbound
    }

    /** 中转在远端，指向本机回环的节点挂上它必然连不通。 */
    private fun isLoopbackServer(server: String): Boolean {
        val host = server.trim().removePrefix("[").removeSuffix("]").lowercase()
        return host == "localhost" || host == "::1" || host.startsWith("127.") ||
            host.startsWith("0:0:0:0")
    }

    private fun proxyEndpointRelayRule(
        node: ProxyNode,
        nodeIdsByName: Map<String, String>,
        relayId: String,
    ): JSONObject? {
        // 统一中转开着时，节点自带的前置已被覆盖掉，这条配套规则也就没了意义。
        if (relayId.isNotBlank()) return null
        val raw = node.raw
        val relayId = raw.optString(nodeDialerProxyKey)
            .takeIf { it.isNotBlank() && it != node.name }
            ?.let(nodeIdsByName::get)
            ?: return null
        val host = raw.optString("server").trim().removePrefix("[").removeSuffix("]")
        if (host.isBlank()) return null
        val rule = JSONObject().put("outbound", relayId)
        return when {
            host.split('.').size == 4 && host.split('.').all {
                it.toIntOrNull()?.let { value -> value in 0..255 } == true
            } -> rule.put("ip_cidr", JSONArray().put("$host/32"))
            ':' in host && host.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' || it == ':' } ->
                rule.put("ip_cidr", JSONArray().put("$host/128"))
            else -> rule.put("domain", JSONArray().put(host.lowercase()))
        }
    }

    /**
     * optString 会把 JSON 的 null 读成字面量 "null"，这种脏值直接进配置就是
     * `server_name: "null"` / `unsupported flow: null` 这类整份拒绝的祸根。
     * 统一当成空值处理，调用方再决定兜底。
     */
    private fun JSONObject.optClean(name: String, fallback: String = ""): String {
        val value = optString(name).trim()
        return if (value.isEmpty() || value.equals("null", ignoreCase = true)) fallback else value
    }

    private fun addTls(outbound: JSONObject, raw: JSONObject, type: String) {
        // 节点本身已经是 sing-box 原生格式（tls 是个对象而不是开关）就直接透传。
        // 不这么接住的话，下面按 Clash 键名重建时会因为找不到 `tls: true` 而整段跳过，
        // 节点变成明文连接 —— 不报错、起得来，只是永远连不上，最难查的那类故障。
        raw.optJSONObject("tls")?.let { nested ->
            outbound.put("tls", nested)
            return
        }
        val enabled = type in setOf("trojan", "hysteria2") || raw.optBoolean("tls") || raw.has("reality-opts")
        if (!enabled) return
        val tls = JSONObject()
            .put("enabled", true)
            .put(
                "server_name",
                raw.optClean("sni").ifBlank {
                    raw.optClean("servername").ifBlank { raw.optClean("server") }
                },
            )
            .put("insecure", raw.optBoolean("skip-cert-verify"))
        raw.optJSONObject("reality-opts")?.let { reality ->
            tls.put(
                "reality",
                JSONObject()
                    .put("enabled", true)
                    .put("public_key", reality.optClean("public-key"))
                    .put("short_id", reality.optClean("short-id")),
            )
            tls.put(
                "utls",
                JSONObject()
                    .put("enabled", true)
                    .put("fingerprint", raw.optClean("client-fingerprint", "chrome")),
            )
        }
        outbound.put("tls", tls)
    }

    private fun addTransport(outbound: JSONObject, raw: JSONObject) {
        when (raw.optClean("network")) {
            "ws" -> {
                val options = raw.optJSONObject("ws-opts") ?: JSONObject()
                val transport = JSONObject()
                    .put("type", "ws")
                    .put("path", options.optClean("path", "/"))
                options.optJSONObject("headers")?.let { transport.put("headers", it) }
                outbound.put("transport", transport)
            }
            "grpc" -> outbound.put(
                "transport",
                JSONObject()
                    .put("type", "grpc")
                    .put("service_name", raw.optClean("grpc-service-name")),
            )
        }
    }
}
