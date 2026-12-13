// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.displayCutoutPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import dev.nonbiri.pockd.LinuxApplication
import dev.nonbiri.pockd.service.LinuxContainerService

class MainActivity : ComponentActivity() {
    private val viewModel: LinuxViewModel by viewModels {
        LinuxViewModel.Factory((application as LinuxApplication).repository)
    }

    private val notificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
        )
        window.attributes = window.attributes.apply {
            layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS
        }
        requestNotificationPermission()
        if (savedInstanceState == null) {
            handleOpenSessionIntent(intent)
        }
        val initialFullscreen = viewModel.state.value.fullscreen
        val initialTheme = viewModel.state.value.terminalTheme
        setContent {
            val fullscreen by remember(viewModel) {
                viewModel.state.map { it.fullscreen }.distinctUntilChanged()
            }.collectAsStateWithLifecycle(initialValue = initialFullscreen)
            val appTheme by remember(viewModel) {
                viewModel.state.map { it.terminalTheme }.distinctUntilChanged()
            }.collectAsStateWithLifecycle(initialValue = initialTheme)
            PockdTheme(theme = appTheme, fullscreen = fullscreen) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                    contentColor = MaterialTheme.colorScheme.onBackground,
                ) {
                    val rootModifier = if (fullscreen) {
                        Modifier.fillMaxSize().displayCutoutPadding().imePadding()
                    } else {
                        Modifier.fillMaxSize().safeDrawingPadding()
                    }
                    Box(modifier = rootModifier) {
                        LinuxScreen(viewModel)
                    }
                }
            }
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            val current = viewModel.state.value
            applySystemBars(window, window.decorView, current.fullscreen, current.terminalTheme.isLight)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleOpenSessionIntent(intent)
    }

    private fun handleOpenSessionIntent(intent: Intent?) {
        val session = intent?.getStringExtra(LinuxContainerService.EXTRA_OPEN_SESSION)
        if (!session.isNullOrEmpty()) {
            intent.removeExtra(LinuxContainerService.EXTRA_OPEN_SESSION)
            viewModel.requestOpenSession(session)
        }
    }

    override fun onStart() {
        super.onStart()
        viewModel.refresh(syncService = true)
    }

    override fun onResume() {
        super.onResume()
        viewModel.setForeground(true)
    }

    override fun onPause() {
        viewModel.setForeground(false)
        super.onPause()
    }

    override fun onStop() {
        window.decorView.windowToken?.let { token ->
            getSystemService(InputMethodManager::class.java)?.hideSoftInputFromWindow(token, 0)
        }
        super.onStop()
    }

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return
        }
        val granted = ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        if (!granted) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }
}
