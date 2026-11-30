package com.klever.vpn

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Base64
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import java.security.SecureRandom
import java.util.concurrent.Executors

/**
 * Поднимает TUN через VpnService и отдаёт его файловый дескриптор ядру Xray.
 * Само приложение исключено из VPN, поэтому сокеты Xray не зацикливаются в туннель.
 */
class KleverVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.klever.vpn.START"
        const val ACTION_STOP = "com.klever.vpn.STOP"
        const val EXTRA_KEY = "key"

        private val main = Handler(Looper.getMainLooper())
        @Volatile var listener: ((String, String?) -> Unit)? = null
        @Volatile var running = false

        fun emit(state: String, msg: String? = null) {
            main.post { listener?.invoke(state, msg) }
        }
    }

    private val executor = Executors.newSingleThreadExecutor()
    private val lock = Any()
    private var tun: ParcelFileDescriptor? = null
    private var core: CoreController? = null

    private val callbacks = object : CoreCallbackHandler {
        override fun startup(): Long = 0
        override fun shutdown(): Long = 0
        override fun onEmitStatus(code: Long, text: String?): Long = 0
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> executor.execute { stopCore(); stopSelf() }
            ACTION_START -> {
                val key = intent.getStringExtra(EXTRA_KEY).orEmpty()
                executor.execute { startCore(key) }
            }
        }
        return START_NOT_STICKY
    }

    private fun startCore(key: String) {
        synchronized(lock) {
            stopCoreLocked()
            try {
                val config = ConfigBuilder.build(key)

                val prefs = getSharedPreferences("klever", MODE_PRIVATE)
                var xudp = prefs.getString("xudp", null)
                if (xudp == null) {
                    xudp = Base64.encodeToString(
                        ByteArray(32).also { SecureRandom().nextBytes(it) },
                        Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP
                    )
                    prefs.edit().putString("xudp", xudp).apply()
                }
                Libv2ray.initCoreEnv(filesDir.absolutePath, xudp)

                val builder = Builder()
                    .setSession("KleverVPN")
                    .setMtu(1500)
                    .addAddress("172.19.0.1", 30)
                    .addAddress("fdfe:dcba:9876::1", 126)
                    .addRoute("0.0.0.0", 0)
                    .addRoute("::", 0)
                    .addDnsServer("1.1.1.1")
                    .addDnsServer("8.8.8.8")
                try { builder.addDisallowedApplication(packageName) } catch (_: Exception) { }
                if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)

                val pfd = builder.establish() ?: throw IllegalStateException("Не удалось создать VPN-интерфейс")
                tun = pfd
                // ядро получает свою копию дескриптора и закроет её само
                val fd = ParcelFileDescriptor.dup(pfd.fileDescriptor).detachFd()

                val ctl = Libv2ray.newCoreController(callbacks)
                ctl.startLoop(config, fd)
                core = ctl
                running = true
                emit("connected")
            } catch (t: Throwable) {
                stopCoreLocked()
                emit("error", t.message ?: "Не удалось запустить VPN")
                stopSelf()
            }
        }
    }

    private fun stopCore() {
        synchronized(lock) { stopCoreLocked() }
    }

    private fun stopCoreLocked() {
        try { core?.stopLoop() } catch (_: Throwable) { }
        core = null
        try { tun?.close() } catch (_: Exception) { }
        tun = null
        running = false
    }

    override fun onRevoke() {
        executor.execute {
            stopCore()
            emit("disconnected", "VPN отключён системой")
        }
        super.onRevoke()
    }

    override fun onDestroy() {
        stopCore()
        executor.shutdown()
        super.onDestroy()
    }
}
