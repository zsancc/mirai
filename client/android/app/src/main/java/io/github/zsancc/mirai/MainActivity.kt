package io.github.zsancc.mirai

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.view.WindowCompat
import io.github.zsancc.mirai.ui.MiraiAppRoot
import java.io.File

class MainActivity : ComponentActivity() {
    private var pendingAutoConnect = false

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            MiraiRuntime.startVpnConnect(this)
        } else {
            MiraiRuntime.showToast("未授予系统 VPN 权限，无法开启 TUN 隧道")
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { _ ->
        // 通知权限仅用于常驻状态栏显示，拒绝不影响 VPN 建立
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        MiraiRuntime.init(this)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        pendingAutoConnect = intent?.getBooleanExtra("auto_connect_request", false) == true

        setContent {
            MiraiAppRoot(
                onRequestConnect = { requestVpnConnect() },
                onRequestDisconnect = { MiraiRuntime.startVpnDisconnect(this) },
                onRequestVpnRestart = { MiraiRuntime.startVpnRestart(this) },
                onInstallApk = { apkPath -> launchApkInstaller(apkPath) },
                onPaletteChanged = { pal ->
                    val controller = WindowCompat.getInsetsController(window, window.decorView)
                    controller.isAppearanceLightStatusBars = !pal.isDark
                    controller.isAppearanceLightNavigationBars = !pal.isDark
                },
            )
        }

        if (pendingAutoConnect) {
            pendingAutoConnect = false
            requestVpnConnect()
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.getBooleanExtra("auto_connect_request", false)) {
            requestVpnConnect()
        }
    }

    override fun onStart() {
        super.onStart()
        MiraiRuntime.setUiVisible(true)
        MiraiRuntime.refreshNow(this)
    }

    override fun onStop() {
        MiraiRuntime.setUiVisible(false)
        super.onStop()
    }

    private fun requestVpnConnect() {
        val prep = VpnService.prepare(this)
        if (prep != null) {
            vpnPermissionLauncher.launch(prep)
        } else {
            MiraiRuntime.startVpnConnect(this)
        }
    }

    private fun launchApkInstaller(apkPath: String) {
        val apkFile = File(apkPath)
        if (!apkFile.isFile || apkFile.length() < 4096) {
            MiraiRuntime.showToast("更新安装包文件不存在或已损坏，请重新检查更新")
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && !packageManager.canRequestPackageInstalls()) {
            MiraiRuntime.showToast("请先开启「允许安装未知来源应用」权限，返回后再次点击安装")
            val permIntent = Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES).apply {
                data = Uri.parse("package:$packageName")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            runCatching { startActivity(permIntent) }
            return
        }
        val contentUri = FileProvider.getUriForFile(this, "$packageName.fileprovider", apkFile)
        val installIntent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(contentUri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching { startActivity(installIntent) }
            .onFailure { MiraiRuntime.showToast("拉起系统安装器失败: ${it.message}") }
    }
}
