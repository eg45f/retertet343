package com.klever.vpn

import android.net.Uri
import android.util.Base64
import android.webkit.JavascriptInterface
import java.net.HttpURLConnection
import java.net.URL

/** Методы, которые страница уже вызывает: connect, disconnect, httpGet, lastTitle, openUrl, openExternal. */
class NativeBridge(private val activity: MainActivity) {

    @Volatile private var lastTitle = ""

    @JavascriptInterface
    fun connect(key: String) {
        activity.runOnUiThread { activity.requestConnect(key) }
    }

    @JavascriptInterface
    fun disconnect() {
        activity.runOnUiThread { activity.stopVpn() }
    }

    /** Загрузка подписки без CORS. Вызывается из JS-потока, UI не блокирует. */
    @JavascriptInterface
    fun httpGet(url: String): String {
        lastTitle = ""
        if (!url.startsWith("http://") && !url.startsWith("https://")) return ""
        return try {
            val c = URL(url).openConnection() as HttpURLConnection
            c.connectTimeout = 10_000
            c.readTimeout = 15_000
            c.setRequestProperty("User-Agent", "v2rayNG/1.10.0")
            c.setRequestProperty("Accept", "*/*")
            try {
                if (c.responseCode !in 200..299) return ""
                c.getHeaderField("profile-title")?.let { lastTitle = decodeTitle(it) }
                c.inputStream.bufferedReader().use { it.readText().take(5_000_000) }
            } finally {
                c.disconnect()
            }
        } catch (e: Exception) {
            ""
        }
    }

    @JavascriptInterface
    fun lastTitle(): String = lastTitle

    @JavascriptInterface
    fun openUrl(url: String) { activity.runOnUiThread { activity.openExternal(url) } }

    @JavascriptInterface
    fun openExternal(url: String) = openUrl(url)

    private fun decodeTitle(raw: String): String = try {
        if (raw.startsWith("base64:")) String(Base64.decode(raw.removePrefix("base64:"), Base64.DEFAULT), Charsets.UTF_8)
        else Uri.decode(raw)
    } catch (e: Exception) { raw }
}
