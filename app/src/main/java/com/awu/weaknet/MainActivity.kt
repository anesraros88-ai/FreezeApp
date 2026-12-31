/**
 * @author awu
 * @date 2026-05-26
 * @desc النشاط الرئيسي: إدارة أذونات VPN والإشعارات والنافذة العائمة والتنقل
 */
package com.raros

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.*
import androidx.core.content.ContextCompat
import com.raros.data.model.NetworkCondition
import com.raros.data.model.NetworkProfile
import com.raros.service.VpnStateHolder
import com.raros.ui.navigation.AppNavigation
import com.raros.ui.theme.WeakNetTheme
import com.raros.vpn.WeakNetVpnService

class MainActivity : ComponentActivity() {

    private val permissionState = mutableStateOf<PermissionUiState>(PermissionUiState.Idle)
    private val composePermissionState: State<PermissionUiState> get() = permissionState

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            startVpnService()
        } else {
            Toast.makeText(this, "مطلوب إذن VPN للعمل", Toast.LENGTH_SHORT).show()
        }
    }

    private val runtimePermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { grants ->
        val allGranted = grants.all { it.value }
        if (allGranted) {
            permissionState.value = PermissionUiState.Granted
        } else {
            val denied = grants.filter { !it.value }.keys.toList()
            permissionState.value = PermissionUiState.Denied(denied)
        }
    }

    private var vpnStartPending = false

    private val overlayPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        if (Settings.canDrawOverlays(this)) {
            checkAndStartVpn()
        } else {
            Toast.makeText(this, "مطلوب إذن النافذة العائمة", Toast.LENGTH_SHORT).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        vpnStartPending = savedInstanceState?.getBoolean(KEY_VPN_PENDING) ?: false

        setContent {
            WeakNetTheme {
                AppNavigation(
                    onRequestVpn = { checkAndStartVpn() },
                    permissionState = composePermissionState,
                    onRequestOverlay = { requestOverlayPermission() },
                )
            }
        }

        requestNeededPermissions()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean(KEY_VPN_PENDING, vpnStartPending)
    }

    override fun onResume() {
        super.onResume()
        if (vpnStartPending && permissionState.value == PermissionUiState.Granted) {
            vpnStartPending = false
            checkOverlayAndStartVpn()
        }
    }

    private fun requestNeededPermissions() {
        val needed = mutableListOf<String>()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                needed.add(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        if (needed.isNotEmpty()) {
            permissionState.value = PermissionUiState.Requesting(needed.toList())
            runtimePermissionLauncher.launch(needed.toTypedArray())
        } else {
            permissionState.value = PermissionUiState.Granted
        }
    }

    private fun checkAndStartVpn() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                vpnStartPending = true
                runtimePermissionLauncher.launch(arrayOf(Manifest.permission.POST_NOTIFICATIONS))
                return
            }
        }
        checkOverlayAndStartVpn()
    }

    private fun checkOverlayAndStartVpn() {
        if (!Settings.canDrawOverlays(this)) {
            requestOverlayPermission()
            return
        }
        requestVpnPermission()
    }

    private fun requestOverlayPermission() {
        val intent = Intent(
            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
            Uri.parse("package:$packageName")
        )
        overlayPermissionLauncher.launch(intent)
    }

    private fun requestVpnPermission() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnPermissionLauncher.launch(intent)
        } else {
            startVpnService()
        }
    }

    private fun startVpnService() {
        // نعطي بروفايل افتراضي إذا ما كانش
        if (VpnStateHolder.activeProfile.value == null) {
            VpnStateHolder.setActiveProfile(
                NetworkProfile(
                    name = "Default",
                    condition = NetworkCondition(
                        delayMs = 0,
                        jitterMs = 0,
                        packetLossPercent = 0,
                    ),
                    description = "افتراضي"
                )
            )
        }

        val intent = Intent(this, WeakNetVpnService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    companion object {
        private const val KEY_VPN_PENDING = "vpn_start_pending"
    }
}

sealed class PermissionUiState {
    data object Idle : PermissionUiState()
    data class Requesting(val permissions: List<String>) : PermissionUiState()
    data object Granted : PermissionUiState()
    data class Denied(val permissions: List<String>) : PermissionUiState()
}
