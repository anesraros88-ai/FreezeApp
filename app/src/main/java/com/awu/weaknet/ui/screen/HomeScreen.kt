package com.raros.ui.screen

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.raros.service.LagState
import com.raros.service.VpnStateHolder
import com.raros.vpn.WeakNetVpnService

@Composable
fun HomeScreen(
    onRequestVpn: () -> Unit,
) {
    val context = LocalContext.current
    val isRunning by VpnStateHolder.isRunning.collectAsState()
    val chrono by LagState.chronoMs.collectAsState()
    val delay by LagState.delayMs.collectAsState()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text("RAROS", fontSize = 32.sp, fontWeight = FontWeight.Bold)
        Text("Freeze / Lag Switch", fontSize = 14.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)

        Spacer(modifier = Modifier.height(32.dp))

        // Chrono (مدة التجميد)
        Text("مدة التجميد (Chrono): ${chrono.toInt()} ms", fontSize = 14.sp)
        Slider(
            value = chrono.toFloat(),
            onValueChange = { LagState.chronoMs.value = it.toLong() },
            valueRange = 200f..3000f,
            modifier = Modifier.fillMaxWidth(),
        )

        // Delay (تأخير عادي)
        Text("التأخير (Delay): ${delay.toInt()} ms", fontSize = 14.sp)
        Slider(
            value = delay.toFloat(),
            onValueChange = { LagState.delayMs.value = it.toLong() },
            valueRange = 0f..1000f,
            modifier = Modifier.fillMaxWidth(),
        )

        Spacer(modifier = Modifier.height(32.dp))

        // زر Start/Stop VPN
        Button(
            onClick = {
                if (isRunning) {
                    context.startService(
                        android.content.Intent(context, WeakNetVpnService::class.java).apply {
                            action = WeakNetVpnService.ACTION_STOP
                        }
                    )
                } else {
                    onRequestVpn()
                }
            },
            modifier = Modifier
                .fillMaxWidth()
                .height(60.dp),
            shape = RoundedCornerShape(16.dp),
        ) {
            Text(
                if (isRunning) "إيقاف VPN" else "تشغيل VPN",
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold,
            )
        }

        Spacer(modifier = Modifier.height(16.dp))

        // ملاحظة
        Text(
            "بعد التشغيل، استعمل الأزرار العائمة (❄️ Freeze / 👻 Ghost / 🏃 Speed)",
            fontSize = 12.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
