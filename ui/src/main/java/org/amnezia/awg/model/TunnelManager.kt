/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package org.amnezia.awg.model

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.util.Log
import android.widget.Toast
import androidx.databinding.BaseObservable
import androidx.databinding.Bindable
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.amnezia.awg.Application.Companion.get
import org.amnezia.awg.Application.Companion.getBackend
import org.amnezia.awg.Application.Companion.getTunnelManager
import org.amnezia.awg.BR
import org.amnezia.awg.R
import org.amnezia.awg.backend.Backend
import org.amnezia.awg.backend.GoBackend
import org.amnezia.awg.backend.Statistics
import org.amnezia.awg.backend.StatusCallback
import org.amnezia.awg.backend.Tunnel
import org.amnezia.awg.config.Config
import org.amnezia.awg.configStore.ConfigStore
import org.amnezia.awg.databinding.ObservableSortedKeyedArrayList
import org.amnezia.awg.util.ErrorMessages
import org.amnezia.awg.util.UserKnobs
import org.amnezia.awg.util.applicationScope

/** The edited object was removed, regardless of whether its name has been reused. */
internal class StaleTunnelException : IllegalStateException()

/**
 * Maintains and mediates changes to the set of available AmneziaWG tunnels,
 */
class TunnelManager internal constructor(
    private val configStore: ConfigStore,
    private val backendProvider: suspend () -> Backend,
    private val mainDispatcher: CoroutineDispatcher,
    private val scope: CoroutineScope,
    saveRunningTunnels: suspend (Set<String>) -> Unit,
    private val saveLastUsedTunnel: suspend (String?) -> Unit,
    private val emitLog: (() -> Unit) -> Unit = { write -> write() },
) : BaseObservable() {
    constructor(configStore: ConfigStore) : this(
        configStore, { getBackend() }, Dispatchers.Main.immediate, get().applicationScope,
        UserKnobs::setRunningTunnels, UserKnobs::setLastUsedTunnel,
    )

    private val operations = TunnelOperations()
    private val tunnels = CompletableDeferred<ObservableSortedKeyedArrayList<String, ObservableTunnel>>()
    private val context: Context get() = get()
    private val tunnelMap: ObservableSortedKeyedArrayList<String, ObservableTunnel> = ObservableSortedKeyedArrayList(TunnelComparator)
    private var haveLoaded = false
    /** Maintained by the manager under the gate so routing uses the live Go config even if saving it to disk failed. */
    private var appliedGoConfig: Pair<ObservableTunnel, Config>? = null
    private val lifecycle = TunnelLifecycle(operations, tunnelMap, { it.state },
        { tunnel, state -> tunnel.onStateChanged(state) }, saveRunningTunnels, ::recordAppliedConfig)

    private suspend fun <T> serializeOnMain(action: suspend () -> T): T =
        withContext(mainDispatcher) { operations.serialize(action) }

    internal fun writeLog(write: () -> Unit) = emitLog(write)

    private fun addToList(name: String, config: Config?, state: Tunnel.State): ObservableTunnel {
        val tunnel = ObservableTunnel(this, name, config, state)
        tunnelMap.add(tunnel)
        return tunnel
    }

    suspend fun getTunnels(): ObservableSortedKeyedArrayList<String, ObservableTunnel> = tunnels.await()

    suspend fun create(name: String, config: Config?): ObservableTunnel = serializeOnMain {
        if (Tunnel.isNameInvalid(name))
            throw IllegalArgumentException(context.getString(R.string.tunnel_error_invalid_name))
        if (tunnelMap.containsKey(name))
            throw IllegalArgumentException(context.getString(R.string.tunnel_error_already_exists, name))
        withContext(NonCancellable) {
            addToList(name, withContext(Dispatchers.IO) { configStore.create(name, config!!) }, Tunnel.State.DOWN)
        }
    }

    suspend fun delete(tunnel: ObservableTunnel): Unit = serializeOnMain {
        if (!lifecycle.containsLocked(tunnel))
            return@serializeOnMain
        val backend = backendProvider()
        val originalState = withContext(Dispatchers.IO) { backend.getState(tunnel) }
        val originalConfig = if (originalState == Tunnel.State.UP) selectConfigLocked(tunnel) else null
        val wasLastUsed = tunnel == lastUsedTunnel
        withContext(NonCancellable) {
            if (wasLastUsed)
                setLastUsedTunnelLocked(null)
            lifecycle.changeMembershipLocked(tunnel, keepMember = false, onRestoreMembership = {
                if (wasLastUsed)
                    setLastUsedTunnelLocked(tunnel)
            }) {
                if (originalConfig != null)
                    lifecycle.transitionLocked(backend, tunnel, Tunnel.State.DOWN, originalConfig)
                try {
                    withContext(Dispatchers.IO) { configStore.delete(tunnel.name) }
                } catch (e: Exception) {
                    try {
                        if (originalConfig != null)
                            lifecycle.transitionLocked(backend, tunnel, Tunnel.State.UP, originalConfig)
                    } catch (rollback: Exception) {
                        e.addSuppressed(rollback)
                    }
                    throw e
                }
            }
        }
    }

    @get:Bindable
    var lastUsedTunnel: ObservableTunnel? = null
        private set(value) {
            if (value == field) return
            field = value
            notifyPropertyChanged(BR.lastUsedTunnel)
        }

    private suspend fun setLastUsedTunnelLocked(tunnel: ObservableTunnel?) {
        if (tunnel == lastUsedTunnel) return
        saveLastUsedTunnel(tunnel?.name)
        lastUsedTunnel = tunnel
    }

    suspend fun getTunnelConfig(tunnel: ObservableTunnel): Config = serializeOnMain {
        getTunnelConfigLocked(tunnel)
    }

    private suspend fun getTunnelConfigLocked(tunnel: ObservableTunnel): Config =
        tunnel.cachedConfig ?: tunnel.onConfigChanged(withContext(Dispatchers.IO) { configStore.load(tunnel.name) })!!

    private suspend fun selectConfigLocked(tunnel: ObservableTunnel): Config =
        appliedGoConfig?.takeIf { it.first === tunnel }?.second ?: getTunnelConfigLocked(tunnel)

    fun onCreate() {
        scope.launch {
            try {
                serializeOnMain {
                    val backend = backendProvider()
                    val present = withContext(Dispatchers.IO) { configStore.enumerate() }
                    val running = operations.runningTunnelNamesLocked(backend)
                    for (name in present)
                        addToList(name, null, Tunnel.State.of(running.contains(name)))
                    lastUsedTunnel = UserKnobs.lastUsedTunnel.first()?.let { tunnelMap[it] }
                    setupStatusCallbacksLocked(backend)
                    // Initial restore must not await the list it is responsible for completing.
                    restoreStateLocked(backend)
                    haveLoaded = true
                    tunnels.complete(tunnelMap)
                }
            } catch (e: CancellationException) {
                tunnels.cancel(e)
                throw e
            } catch (e: Exception) {
                tunnels.completeExceptionally(e)
                Log.e(TAG, Log.getStackTraceString(e))
            }
        }
    }

    private fun setupStatusCallbacksLocked(backend: Backend) {
        try {
            backend.setStatusCallback(object : StatusCallback {
                override fun onStatusChanged(tunnel: Tunnel, connected: Boolean) {
                    if (tunnel !is ObservableTunnel)
                        return
                    val newStatus = if (connected) {
                        ObservableTunnel.ConnectionStatus.CONNECTED
                    } else {
                        ObservableTunnel.ConnectionStatus.CONNECTING
                    }
                    tunnel.onConnectionStatusChanged(newStatus)
                }
            })
        } catch (e: Exception) {
            Log.e(TAG, "Failed to setup status callbacks", e)
        }
    }

    private suspend fun refreshTunnelStates() = serializeOnMain<Unit> {
        try {
            if (haveLoaded) {
                val running = operations.runningTunnelNamesLocked(backendProvider())
                for (tunnel in tunnelMap)
                    tunnel.onStateChanged(Tunnel.State.of(running.contains(tunnel.name)))
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.e(TAG, Log.getStackTraceString(e))
        }
    }

    suspend fun restoreState(force: Boolean): Unit = serializeOnMain {
        if (haveLoaded && (force || UserKnobs.restoreOnBoot.first()))
            restoreStateLocked(backendProvider())
    }

    private suspend fun restoreStateLocked(backend: Backend) {
        val previouslyRunning = UserKnobs.runningTunnels.first()
        val toRestore = tunnelMap.filter { it.name in previouslyRunning }
        for (tunnel in toRestore) {
            try {
                setTunnelStateLocked(backend, tunnel, Tunnel.State.UP)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Failed to restore tunnel ${tunnel.name}", e)
            }
        }
    }

    suspend fun saveState(): Unit = serializeOnMain { lifecycle.persistLocked() }

    suspend fun setTunnelConfig(tunnel: ObservableTunnel, config: Config): Config = serializeOnMain {
        if (!lifecycle.containsLocked(tunnel))
            throw StaleTunnelException()
        val current = appliedGoConfig
        val cached = tunnel.cachedConfig
        if (cached != null && cached == config &&
            (current == null || current.first !== tunnel || current.second == config))
            return@serializeOnMain cached
        val backend = backendProvider()
        withContext(NonCancellable) {
            val saved = operations.saveLocked(backend, tunnel, config) { applied ->
                if (backend is Backend.LiveConfig)
                    recordAppliedConfig(backend, tunnel, applied, backend.getState(tunnel))
                else if (current?.first === tunnel)
                    appliedGoConfig = tunnel to applied
                withContext(Dispatchers.IO) { configStore.save(tunnel.name, applied) }
            }
            tunnel.onConfigChanged(saved)!!
        }
    }

    suspend fun setTunnelName(tunnel: ObservableTunnel, name: String): String = serializeOnMain {
        if (!lifecycle.containsLocked(tunnel))
            throw StaleTunnelException()
        if (name == tunnel.name) return@serializeOnMain tunnel.name
        if (Tunnel.isNameInvalid(name))
            throw IllegalArgumentException(context.getString(R.string.tunnel_error_invalid_name))
        if (tunnelMap.containsKey(name)) {
            throw IllegalArgumentException(context.getString(R.string.tunnel_error_already_exists, name))
        }
        val backend = backendProvider()
        val originalState = withContext(Dispatchers.IO) { backend.getState(tunnel) }
        val originalConfig = if (originalState == Tunnel.State.UP) selectConfigLocked(tunnel) else null
        val wasLastUsed = tunnel == lastUsedTunnel
        withContext(NonCancellable) {
            if (wasLastUsed)
                setLastUsedTunnelLocked(null)
            lifecycle.changeMembershipLocked(tunnel, keepMember = true, onRestoreMembership = {
                if (wasLastUsed)
                    setLastUsedTunnelLocked(tunnel)
            }) {
                try {
                    if (originalConfig != null)
                        lifecycle.transitionLocked(backend, tunnel, Tunnel.State.DOWN, originalConfig)
                    withContext(Dispatchers.IO) { configStore.rename(tunnel.name, name) }
                    tunnel.onNameChanged(name)
                    if (originalConfig != null)
                        lifecycle.transitionLocked(backend, tunnel, Tunnel.State.UP, originalConfig)
                    name
                } catch (e: Exception) {
                    lifecycle.refreshAfterFailureLocked(backend, tunnel, e)
                    throw e
                }
            }
        }
    }

    suspend fun setTunnelState(tunnel: ObservableTunnel, state: Tunnel.State): Tunnel.State = serializeOnMain {
        setTunnelStateLocked(backendProvider(), tunnel, state)
    }

    private suspend fun setTunnelStateLocked(
        backend: Backend, tunnel: ObservableTunnel, state: Tunnel.State, config: Config? = null,
    ): Tunnel.State {
        // Finish publishing a backend mutation even if its UI caller stops waiting.
        return withContext(NonCancellable) {
            lifecycle.setStateLocked(backend, tunnel, state, { config ?: getTunnelConfigLocked(tunnel) }) {
                setLastUsedTunnelLocked(tunnel)
            }
        }
    }

    private fun recordAppliedConfig(backend: Backend, tunnel: ObservableTunnel, config: Config, actualState: Tunnel.State) {
        if (backend is Backend.InMemoryState) {
            if (actualState == Tunnel.State.UP)
                appliedGoConfig = tunnel to config
            else if (appliedGoConfig?.first === tunnel)
                appliedGoConfig = null
        }
    }

    /** Backend callbacks arrive outside the gate; cleanup persistence queues behind active intents. */
    internal fun onBackendStateChange(tunnel: ObservableTunnel, state: Tunnel.State) {
        scope.launch {
            try {
                lifecycle.backendStateChanged(tunnel, state)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Failed to persist backend state change for ${tunnel.name}", e)
            }
        }
    }

    /** Routes network hints against the state and config at the time this intent reaches the gate. */
    suspend fun onNetworkChange(networkLost: Boolean): Unit = serializeOnMain {
        val backend = backendProvider()
        for (tunnel in tunnelMap.toList()) {
            var action = "skip"
            try {
                operations.networkChangedLocked(
                    backend,
                    networkLost,
                    tunnel,
                    selectConfig = { selectConfigLocked(tunnel) },
                    reset = {
                        // A stale rotation reset is not permission to restart the tunnel.
                        if (backend is GoBackend) {
                            action = "reset"
                            withContext(Dispatchers.IO) { backend.resetEndpointRotation(tunnel) }
                        }
                    },
                    restart = { _, config ->
                        action = "restart"
                        setTunnelStateLocked(backend, tunnel, Tunnel.State.DOWN, config)
                        delay(500)
                        setTunnelStateLocked(backend, tunnel, Tunnel.State.UP, config)
                    },
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Failed to handle network change for tunnel ${tunnel.name}", e)
            } finally {
                writeLog { Log.i(TAG, "Network change for tunnel ${tunnel.name}: $action") }
            }
        }
    }

    class IntentReceiver : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent?) {
            applicationScope.launch {
                val manager = getTunnelManager()
                if (intent == null) return@launch
                val action = intent.action ?: return@launch
                if ("org.amnezia.awg.action.REFRESH_TUNNEL_STATES" == action) {
                    manager.refreshTunnelStates()
                    return@launch
                }
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M || !UserKnobs.allowRemoteControlIntents.first())
                    return@launch
                val state: Tunnel.State
                state = when (action) {
                    "org.amnezia.awg.action.SET_TUNNEL_UP" -> Tunnel.State.UP
                    "org.amnezia.awg.action.SET_TUNNEL_DOWN" -> Tunnel.State.DOWN
                    else -> return@launch
                }
                val tunnelName = intent.getStringExtra("tunnel") ?: return@launch
                try {
                    manager.getTunnels()
                    manager.serializeOnMain<Unit> {
                        val tunnel = manager.tunnelMap[tunnelName]
                        if (tunnel != null)
                            manager.setTunnelStateLocked(manager.backendProvider(), tunnel, state)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    Toast.makeText(context, ErrorMessages[e], Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    suspend fun getTunnelState(tunnel: ObservableTunnel): Tunnel.State = serializeOnMain {
        tunnel.onStateChanged(operations.readStateLocked(backendProvider(), tunnel))
    }

    suspend fun getTunnelStatistics(tunnel: ObservableTunnel): Statistics = withContext(mainDispatcher) {
        val statistics = withContext(Dispatchers.IO) { backendProvider().getStatistics(tunnel) }
        check(statistics.isCurrent) { "Statistics source session is no longer current" }
        tunnel.onStatisticsChanged(statistics)!!
    }

    companion object {
        private const val TAG = "AmneziaWG/TunnelManager"
    }
}
