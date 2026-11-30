package com.klever.vpn

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.webkit.WebViewAssetLoader
import org.json.JSONObject

/** Экран = ваш сайт (assets/index.html) в WebView + мост window.Android. */
class MainActivity : ComponentActivity() {

    private lateinit var web: WebView
    private var pendingKey: String? = null
    private var pendingImport: String? = null
    private var pageLoaded = false

    private val vpnPermission =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val key = pendingKey
            pendingKey = null
            if (result.resultCode == RESULT_OK && key != null) launchVpn(key)
            else sendState("error", "Нет разрешения на создание VPN")
        }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        web = WebView(this).apply { setBackgroundColor(0xFF08130F.toInt()) }
        setContentView(web)

        val loader = WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()

        web.settings.apply {
            javaScriptEnabled = true
            domStorageEnabled = true      // localStorage: тут хранятся ключи
            allowFileAccess = false
            allowContentAccess = false
        }
        web.webChromeClient = WebChromeClient()
        web.webViewClient = object : WebViewClient() {
            override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse? =
                loader.shouldInterceptRequest(request.url)

            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                if (request.url.host == "appassets.androidplatform.net") return false
                openExternal(request.url.toString())
                return true
            }

            override fun onPageFinished(view: WebView, url: String) {
                pageLoaded = true
                deliverImport()
            }
        }
        web.addJavascriptInterface(NativeBridge(this), "Android")

        KleverVpnService.listener = { state, msg -> sendState(state, msg) }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() { moveTaskToBack(true) }
        })

        handleIntent(intent)
        web.loadUrl("https://appassets.androidplatform.net/assets/index.html")
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    override fun onDestroy() {
        KleverVpnService.listener = null
        web.destroy()
        super.onDestroy()
    }

    // ---- VPN ----
    fun requestConnect(key: String) {
        val prepare = VpnService.prepare(this)
        if (prepare == null) launchVpn(key)
        else {
            pendingKey = key
            vpnPermission.launch(prepare)
        }
    }

    private fun launchVpn(key: String) {
        startService(
            Intent(this, KleverVpnService::class.java)
                .setAction(KleverVpnService.ACTION_START)
                .putExtra(KleverVpnService.EXTRA_KEY, key)
        )
    }

    fun stopVpn() {
        startService(Intent(this, KleverVpnService::class.java).setAction(KleverVpnService.ACTION_STOP))
    }

    // ---- утилиты ----
    fun openExternal(url: String) {
        val u = Uri.parse(url)
        if (u.scheme !in listOf("http", "https", "tg")) return
        try {
            startActivity(Intent(Intent.ACTION_VIEW, u).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        } catch (_: Exception) { }
    }

    /** Вызывает window.onVpnState(state, msg) на странице. */
    private fun sendState(state: String, msg: String?) {
        val js = "window.onVpnState&&window.onVpnState(${JSONObject.quote(state)},${JSONObject.quote(msg ?: "")})"
        web.evaluateJavascript(js, null)
    }

    private fun handleIntent(i: Intent?) {
        val data = i?.dataString ?: return
        pendingImport = data
        if (pageLoaded) deliverImport()
    }

    /** Ключ из ссылки vless://... подставляется в поле и добавляется кнопкой «+». */
    private fun deliverImport() {
        val k = pendingImport ?: return
        pendingImport = null
        web.evaluateJavascript(
            "(function(){var i=document.getElementById('keyInput');if(i){i.value=${JSONObject.quote(k)};" +
                "document.getElementById('addKeyBtn').click();}})()", null
        )
    }
}
