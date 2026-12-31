package com.raros.ui.navigation

import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import androidx.compose.runtime.mutableStateOf
import com.raros.PermissionUiState
import com.raros.ui.screen.HomeScreen
import com.raros.ui.theme.WeakNetTheme

@Composable
fun AppNavigation(
    onRequestVpn: () -> Unit,
    permissionState: State<PermissionUiState> = mutableStateOf(PermissionUiState.Granted),
    onRequestOverlay: () -> Unit = {},
) {
    WeakNetTheme {
        HomeScreen(onRequestVpn = onRequestVpn)
    }
}
