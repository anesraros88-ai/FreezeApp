/**
 * خدمة النافذة العائمة: 3 أزرار (Freeze / Ghost / Speed) كيما NEXA
 */
package com.awu.weaknet.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.graphics.PixelFormat
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.provider.Settings
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.FrameLayout
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.setViewTreeLifecycleOwner
import androidx.savedstate.SavedStateRegistry
import androidx.savedstate.SavedStateRegistryController
import androidx.savedstate.SavedStateRegistryOwner
import androidx.savedstate.setViewTreeSavedStateRegistryOwner
import com.awu.weaknet.MainActivity
import com.awu.weaknet.R
import com.awu.weaknet.ui.theme.WeakNetTheme
import com.awu.weaknet.vpn.WeakNetVpnService
import kotlinx.coroutines.flow.collect

class DragFrameLayout(context: android.content.Context) : FrameLayout(context) {
    var layoutParamsProvider: (() -> WindowManager.LayoutParams?)? = null
    var windowManagerProvider: (() -> WindowManager?)? = null
    private var initialX = 0
    private var initialY = 0
    private var initialTouchX = 0f
    private var initialTouchY = 0f
    private var isDragging = false

    override fun onInterceptTouchEvent(ev: MotionEvent): Boolean {
        when (ev.action) {
            MotionEvent.ACTION_DOWN -> {
                initialX = layoutParamsProvider?.invoke()?.x ?: 0
                initialY = layoutParamsProvider?.invoke()?.y ?: 0
                initialTouchX = ev.rawX
                initialTouchY = ev.rawY
                isDragging = false
            }
            MotionEvent.ACTION_MOVE -> {
                val dx = ev.rawX - initialTouchX
                val dy = ev.rawY - initialTouchY
                if (dx * dx + dy * dy > 25) {
                    isDragging = true
                    return true
                }
            }
            MotionEvent.ACTION_UP -> isDragging = false
        }
        return false
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        val p = layoutParamsProvider?.invoke() ?: return false
        when (event.action) {
            MotionEvent.ACTION_MOVE -> {
                p.x = initialX + (event.rawX - initialTouchX).toInt()
                p.y = initialY + (event.rawY - initialTouchY).toInt()
                try { windowManagerProvider?.invoke()?.updateViewLayout(this, p) } catch (_: Exception) {}
            }
            MotionEvent.ACTION_UP -> {
                if (!isDragging) performClick()
                isDragging = false
            }
        }
        return true
    }

    override fun performClick(): Boolean { super.performClick(); return true }
}

class FloatingWindowService : Service(), LifecycleOwner, SavedStateRegistryOwner {
    private val lifecycleRegistry = LifecycleRegistry(this)
    private val savedStateRegistryController = SavedStateRegistryController.create(this)
    override val lifecycle: Lifecycle get() = lifecycleRegistry
    override val savedStateRegistry: SavedStateRegistry get() = savedStateRegistryController.savedStateRegistry

    private var windowManager: WindowManager? = null
    private var floatingView: View? = null
    private var params: WindowManager.LayoutParams? = null

    override fun onCreate() {
        super.onCreate()
        savedStateRegistryController.performRestore(null)
        lifecycleRegistry.currentState = Lifecycle.State.CREATED
        createNotificationChannel()
        startForeground(NOTIFICATION_ID, buildNotification())
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (lifecycleRegistry.currentState == Lifecycle.State.DESTROYED) return START_NOT_STICKY
        if (floatingView != null) return START_NOT_STICKY
        if (!Settings.canDrawOverlays(this)) { stopSelf(); return START_NOT_STICKY }
        lifecycleRegistry.currentState = Lifecycle.State.STARTED
        lifecycleRegistry.currentState = Lifecycle.State.RESUMED
        showFloatingWindow()
        return START_NOT_STICKY
    }

    private fun showFloatingWindow() {
        if (floatingView != null) return
        windowManager = getSystemService(WINDOW_SERVICE) as WindowManager

        val container = DragFrameLayout(this).apply {
            setViewTreeLifecycleOwner(this@FloatingWindowService)
            setViewTreeSavedStateRegistryOwner(this@FloatingWindowService)
        }
        val composeView = ComposeView(this).apply {
            layoutParams = FrameLayout.LayoutParams(FrameLayout.LayoutParams.WRAP_CONTENT, FrameLayout.LayoutParams.WRAP_CONTENT)
        }
        container.addView(composeView)
        floatingView = container

        composeView.setContent {
            WeakNetTheme {
                FloatingWindowContent(
                    onFreeze = { LagState.freezeActive.value = true },
                    onGhost = { LagState.ghostActive.value = !LagState.ghostActive.value },
                    onStop = {
                        val stopIntent = Intent(this, WeakNetVpnService::class.java).apply { action = WeakNetVpnService.ACTION_STOP }
                        startService(stopIntent)
                        stopSelf()
                    }
                )
            }
        }

        val screenWidth = resources.displayMetrics.widthPixels
        params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.START
            x = screenWidth - (80 * resources.displayMetrics.density).toInt()
            y = 200
        }
        container.layoutParamsProvider = { params }
        container.windowManagerProvider = { windowManager }
        try { windowManager?.addView(floatingView, params) } catch (e: Exception) { }
    }

    override fun onDestroy() {
        floatingView?.let { container ->
            if (container is android.view.ViewGroup) {
                for (i in 0 until container.childCount) {
                    val child = container.getChildAt(i)
                    if (child is ComposeView) child.disposeComposition()
                }
            }
            try { windowManager?.removeView(container) } catch (_: Exception) {}
        }
        floatingView = null
        lifecycleRegistry.currentState = Lifecycle.State.DESTROYED
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun createNotificationChannel() {
        val channel = NotificationChannel(CHANNEL_ID, "النافذة العائمة", NotificationManager.IMPORTANCE_LOW)
        getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        val intent = Intent(this, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("FreezeApp يعمل")
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "weaknet_floating"
        private const val NOTIFICATION_ID = 2
    }
}

@Composable
fun FloatingWindowContent(onFreeze: () -> Unit, onGhost: () -> Unit, onStop: () -> Unit) {
    val freeze by LagState.freezeActive.collectAsState()
    val ghost by LagState.ghostActive.collectAsState()
    val chrono by LagState.chronoMs.collectAsState()

    Column(
        modifier = Modifier.padding(8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        // زر Freeze
        Box(
            modifier = Modifier
                .size(60.dp)
                .background(if (freeze) Color(0xFF00FF00).copy(alpha = 0.7f) else Color(0xCC1A1A2E), RoundedCornerShape(16.dp))
                .clickable {
                    onFreeze()
                    Handler(Looper.getMainLooper()).postDelayed({ LagState.freezeActive.value = false }, chrono)
                },
            contentAlignment = Alignment.Center,
        ) { Text("❄️", fontSize = 28.sp) }

        // زر Ghost
        Box(
            modifier = Modifier
                .size(60.dp)
                .background(if (ghost) Color(0xFF00FF00).copy(alpha = 0.7f) else Color(0xCC1A1A2E), RoundedCornerShape(16.dp))
                .clickable { onGhost() },
            contentAlignment = Alignment.Center,
        ) { Text("👻", fontSize = 28.sp) }

        // زر Speed (غير عرض)
        Box(
            modifier = Modifier
                .size(60.dp)
                .background(Color(0xCC1A1A2E), RoundedCornerShape(16.dp))
                .clickable { onStop() },
            contentAlignment = Alignment.Center,
        ) { Text("🏃", fontSize = 28.sp) }
    }
}
