package com.klever.vpn

import android.net.Uri
import android.util.Base64
import org.json.JSONObject
import java.net.Inet4Address
import java.net.InetAddress

/** Превращает ключ (vless / vmess / trojan / ss) в JSON-конфиг Xray с TUN-входом. */
object ConfigBuilder {

    class KeyException(message: String) : Exception(message)

    /** домен -> IP для случаев, когда домен нужно оставить в адресе сервера */
    private val hosts = mutableMapOf<String, String>()

    fun build(rawKey: String): String {
        hosts.clear()
        val key = rawKey.trim()
        val proxy = when {
            key.startsWith("vless://") -> vless(key)
            key.startsWith("vmess://") -> vmess(key)
            key.startsWith("trojan://") -> trojan(key)
            key.startsWith("ss://") -> shadowsocks(key)
            else -> throw KeyException("Этот протокол не поддерживается ядром Xray (нужны vless, vmess, trojan или ss)")
        }
        val config = mapOf(
            "log" to mapOf("loglevel" to "warning"),
            "dns" to mapOf(
                "hosts" to hosts.toMap(),
                "servers" to listOf("1.1.1.1", "8.8.8.8"),
                "queryStrategy" to "UseIPv4"
            ),
            "inbounds" to listOf(
                mapOf(
                    "tag" to "tun-in",
                    "port" to 0,
                    "protocol" to "tun",
                    "settings" to mapOf("name" to "xray0", "MTU" to 1500, "userLevel" to 8),
                    "sniffing" to mapOf("enabled" to true, "destOverride" to listOf("http", "tls", "quic"))
                )
            ),
            "outbounds" to listOf(
                proxy, // первый outbound = по умолчанию
                mapOf("tag" to "direct", "protocol" to "freedom"),
                mapOf("tag" to "block", "protocol" to "blackhole"),
                mapOf("tag" to "dns-out", "protocol" to "dns")
            ),
            "routing" to mapOf(
                "domainStrategy" to "AsIs",
                "rules" to listOf(
                    mapOf("type" to "field", "inboundTag" to listOf("tun-in"), "port" to "53", "outboundTag" to "dns-out"),
                    mapOf(
                        "type" to "field",
                        "ip" to listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"),
                        "outboundTag" to "direct"
                    )
                )
            )
        )
        return JSONObject(config).toString()
    }

    // ---------- протоколы ----------

    private fun vless(key: String): Map<String, Any> {
        val u = Uri.parse(key)
        val (host, port) = server(u)
        val id = u.userInfo?.takeIf { it.isNotBlank() } ?: throw KeyException("В ключе нет UUID")
        val p = params(u)
        val user = mutableMapOf<String, Any>("id" to id, "encryption" to (p["encryption"] ?: "none"), "level" to 8)
        p["flow"]?.let { user["flow"] = it }
        val plain = (p["security"] ?: "none").lowercase() == "none" && !isIp(host)
        val address = if (plain) keepDomain(host) else resolve(host)
        val settings = mapOf(
            "vnext" to listOf(mapOf("address" to address, "port" to port, "users" to listOf(user)))
        )
        val st = stream(p, host).toMutableMap()
        if (plain) st["sockopt"] = mapOf("domainStrategy" to "UseIPv4")
        return outbound("vless", settings, st)
    }

    private fun vmess(key: String): Map<String, Any> {
        val body = key.removePrefix("vmess://").substringBefore('#')
        val j = try { JSONObject(decodeB64(body)) } catch (e: Exception) { throw KeyException("Не удалось разобрать vmess-ключ") }
        fun s(k: String): String? = j.optString(k, "").takeIf { it.isNotBlank() && it != "null" }
        val host = s("add") ?: throw KeyException("В vmess-ключе нет адреса")
        val port = s("port")?.toIntOrNull() ?: 443
        val net = (s("net") ?: "tcp").lowercase()
        val p = mutableMapOf<String, String>("type" to net)
        s("type")?.let { p["headertype"] = it }
        s("host")?.let { p["host"] = it }
        s("path")?.let { p["path"] = it }
        if (net == "grpc") {
            s("path")?.let { p["servicename"] = it }
            if (s("type") == "multi") p["mode"] = "multi"
        }
        if (s("tls") == "tls") p["security"] = "tls"
        s("sni")?.let { p["sni"] = it }
        s("alpn")?.let { p["alpn"] = it }
        s("fp")?.let { p["fp"] = it }
        val user = mapOf(
            "id" to (s("id") ?: throw KeyException("В vmess-ключе нет id")),
            "alterId" to (s("aid")?.toIntOrNull() ?: 0),
            "security" to (s("scy") ?: "auto"),
            "level" to 8
        )
        val settings = mapOf(
            "vnext" to listOf(mapOf("address" to resolve(host), "port" to port, "users" to listOf(user)))
        )
        return outbound("vmess", settings, stream(p, host))
    }

    private fun trojan(key: String): Map<String, Any> {
        val u = Uri.parse(key)
        val (host, port) = server(u)
        val pass = u.userInfo?.takeIf { it.isNotBlank() } ?: throw KeyException("В trojan-ключе нет пароля")
        val p = params(u).toMutableMap()
        p.putIfAbsent("security", "tls")
        val settings = mapOf(
            "servers" to listOf(mapOf("address" to resolve(host), "port" to port, "password" to pass, "level" to 8))
        )
        return outbound("trojan", settings, stream(p, host))
    }

    private fun shadowsocks(key: String): Map<String, Any> {
        val body = key.removePrefix("ss://").substringBefore('#')
        val main = body.substringBefore('?')
        if (body.contains("plugin=")) throw KeyException("Shadowsocks с plugin не поддерживается")
        val cred: String
        val hostPart: String
        if (main.contains('@')) {
            val user = main.substringBeforeLast('@')
            hostPart = main.substringAfterLast('@')
            cred = if (user.contains(':')) Uri.decode(user) else decodeB64(user)
        } else {
            val dec = decodeB64(main)
            cred = dec.substringBeforeLast('@')
            hostPart = dec.substringAfterLast('@')
        }
        val method = cred.substringBefore(':')
        val password = cred.substringAfter(':')
        val hp = hostPart.trimEnd('/')
        val host: String
        val port: Int
        if (hp.startsWith("[")) {
            host = hp.substringBefore("]").drop(1)
            port = hp.substringAfter("]:", "443").toIntOrNull() ?: 443
        } else {
            host = hp.substringBeforeLast(':')
            port = hp.substringAfterLast(':').toIntOrNull() ?: 443
        }
        if (method.isBlank() || host.isBlank()) throw KeyException("Не удалось разобрать ss-ключ")
        val settings = mapOf(
            "servers" to listOf(
                mapOf("address" to resolve(host), "port" to port, "method" to method, "password" to password, "level" to 8)
            )
        )
        return outbound("shadowsocks", settings, null)
    }

    // ---------- транспорт и безопасность ----------

    private fun stream(p: Map<String, String>, origHost: String): Map<String, Any> {
        val network = when (val n = (p["type"] ?: "tcp").lowercase()) {
            "raw" -> "tcp"
            "splithttp" -> "xhttp"
            "tcp", "ws", "grpc", "httpupgrade", "xhttp" -> n
            else -> throw KeyException("Транспорт «$n» не поддерживается")
        }
        val security = (p["security"] ?: "none").lowercase()
        // адрес сервера мы заменяем на IP, поэтому имя хоста передаём явно
        val hostHdr = p["host"] ?: origHost.takeIf { !isIp(it) }
        val sni = p["sni"] ?: p["peer"] ?: hostHdr

        val s = mutableMapOf<String, Any>("network" to network, "security" to security)
        when (network) {
            "tcp" -> if (p["headertype"] == "http") {
                val req = mutableMapOf<String, Any>("path" to (p["path"] ?: "/").split(","))
                p["host"]?.let { req["headers"] = mapOf("Host" to it.split(",")) }
                s["tcpSettings"] = mapOf("header" to mapOf("type" to "http", "request" to req))
            }
            "ws" -> {
                val w = mutableMapOf<String, Any>("path" to (p["path"] ?: "/"))
                hostHdr?.let { w["headers"] = mapOf("Host" to it) }
                s["wsSettings"] = w
            }
            "grpc" -> {
                val g = mutableMapOf<String, Any>(
                    "serviceName" to (p["servicename"] ?: ""),
                    "multiMode" to (p["mode"] == "multi")
                )
                (p["authority"] ?: hostHdr)?.let { g["authority"] = it }
                s["grpcSettings"] = g
            }
            "httpupgrade" -> {
                val h = mutableMapOf<String, Any>("path" to (p["path"] ?: "/"))
                hostHdr?.let { h["host"] = it }
                s["httpupgradeSettings"] = h
            }
            "xhttp" -> {
                val x = mutableMapOf<String, Any>("path" to (p["path"] ?: "/"))
                hostHdr?.let { x["host"] = it }
                p["mode"]?.let { x["mode"] = it }
                p["extra"]?.let { try { x["extra"] = JSONObject(it) } catch (_: Exception) { } }
                s["xhttpSettings"] = x
            }
        }
        when (security) {
            "tls" -> {
                val t = mutableMapOf<String, Any>("fingerprint" to (p["fp"] ?: "chrome"))
                sni?.let { t["serverName"] = it }
                p["alpn"]?.let { t["alpn"] = it.split(",") }
                s["tlsSettings"] = t
            }
            "reality" -> s["realitySettings"] = mapOf(
                "serverName" to (sni ?: ""),
                "fingerprint" to (p["fp"] ?: "chrome"),
                "publicKey" to (p["pbk"] ?: throw KeyException("В Reality-ключе нет publicKey (pbk)")),
                "shortId" to (p["sid"] ?: ""),
                "spiderX" to (p["spx"] ?: "")
            )
            "none" -> {}
            else -> throw KeyException("Тип security «$security» не поддерживается")
        }
        return s
    }

    // ---------- вспомогательное ----------

    private fun outbound(protocol: String, settings: Map<String, Any>, stream: Map<String, Any>?): Map<String, Any> {
        val o = mutableMapOf<String, Any>("tag" to "proxy", "protocol" to protocol, "settings" to settings)
        if (stream != null) o["streamSettings"] = stream
        return o
    }

    private fun server(u: Uri): Pair<String, Int> {
        val host = u.host?.removeSurrounding("[", "]")?.takeIf { it.isNotBlank() }
            ?: throw KeyException("В ключе не найден адрес сервера")
        return host to (if (u.port > 0) u.port else 443)
    }

    private fun params(u: Uri): Map<String, String> =
        u.queryParameterNames.mapNotNull { n ->
            u.getQueryParameter(n)?.takeIf { it.isNotBlank() }?.let { n.lowercase() to it }
        }.toMap()

    private fun isIp(h: String) = h.contains(':') || Regex("""^\d{1,3}(\.\d{1,3}){3}$""").matches(h)

    /** Приложение вне VPN, поэтому системный DNS тут работает напрямую. */
    private fun resolve(host: String): String {
        if (isIp(host)) return host
        return try {
            val all = InetAddress.getAllByName(host)
            (all.firstOrNull { it is Inet4Address } ?: all.first()).hostAddress ?: host
        } catch (e: Exception) {
            host
        }
    }

    /** Оставляет домен в адресе и подсказывает ядру его IP через dns.hosts. */
    private fun keepDomain(host: String): String {
        val ip = resolve(host)
        if (ip != host) hosts[host] = ip
        return host
    }

    private fun decodeB64(input: String): String {
        var t = input.trim().replace('-', '+').replace('_', '/')
        while (t.length % 4 != 0) t += "="
        return String(Base64.decode(t, Base64.DEFAULT), Charsets.UTF_8)
    }
}
