/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package org.amnezia.awg.model

import android.util.Log
import androidx.databinding.BaseObservable
import androidx.databinding.Bindable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.amnezia.awg.BR
import org.amnezia.awg.backend.Statistics
import org.amnezia.awg.backend.Tunnel
import org.amnezia.awg.config.Config
import org.amnezia.awg.databinding.Keyed
import org.amnezia.awg.util.applicationScope

/**
 * Encapsulates the volatile and nonvolatile state of an AmneziaWG tunnel.
 */
class ObservableTunnel internal constructor(
    private val owner: Owner,
    private var name: String,
    config: Config?,
    state: Tunnel.State
) : BaseObservable(), Keyed<String>, Tunnel {
    /** Owner of configuration, state requests, and backend-originated state notifications. */
    interface Owner {
        suspend fun setTunnelName(tunnel: ObservableTunnel, name: String): String
        suspend fun setTunnelState(tunnel: ObservableTunnel, state: Tunnel.State): Tunnel.State
        suspend fun getTunnelConfig(tunnel: ObservableTunnel): Config
        suspend fun setTunnelConfig(tunnel: ObservableTunnel, config: Config): Config
        suspend fun getTunnelStatistics(tunnel: ObservableTunnel): Statistics
        suspend fun delete(tunnel: ObservableTunnel)
        fun onBackendStateChange(tunnel: ObservableTunnel, state: Tunnel.State)
    }

    override val key
        get() = name

    @Bindable
    override fun getName() = name

    suspend fun setNameAsync(name: String): String = owner.setTunnelName(this, name)

    fun onNameChanged(name: String): String {
        this.name = name
        notifyPropertyChanged(BR.name)
        return name
    }


    @get:Bindable
    var state = state
        private set

    @get:Bindable
    var connectionStatus: ConnectionStatus = ConnectionStatus.DISCONNECTED
        private set

    override fun onStateChange(newState: Tunnel.State) {
        owner.onBackendStateChange(this, newState)
    }

    fun onStateChanged(state: Tunnel.State): Tunnel.State {
        if (state != Tunnel.State.UP) {
            onStatisticsChanged(null)
            onConnectionStatusChanged(ConnectionStatus.DISCONNECTED)
        } else if (connectionStatus == ConnectionStatus.DISCONNECTED) {
            // When state changes to UP, set to CONNECTING until handshake confirms
            onConnectionStatusChanged(ConnectionStatus.CONNECTING)
        }
        this.state = state
        notifyPropertyChanged(BR.state)
        return state
    }

    fun onConnectionStatusChanged(status: ConnectionStatus): ConnectionStatus {
        if (status != this.connectionStatus) {
            this.connectionStatus = status
            notifyPropertyChanged(BR.connectionStatus)
        }
        return status
    }

    enum class ConnectionStatus {
        DISCONNECTED,
        CONNECTING,
        CONNECTED
    }

    suspend fun setStateAsync(state: Tunnel.State): Tunnel.State = owner.setTunnelState(this, state)

    internal var cachedConfig = config
        private set

    @get:Bindable
    val config: Config?
        get() {
            // Let data binding request a load without making the manager's cached reads reentrant.
            if (cachedConfig == null)
                applicationScope.launch {
                    try {
                        owner.getTunnelConfig(this@ObservableTunnel)
                    } catch (e: Throwable) {
                        Log.e(TAG, Log.getStackTraceString(e))
                    }
                }
            return cachedConfig
        }

    suspend fun getConfigAsync(): Config = withContext(Dispatchers.Main.immediate) {
        cachedConfig ?: owner.getTunnelConfig(this@ObservableTunnel)
    }

    suspend fun setConfigAsync(config: Config): Config = owner.setTunnelConfig(this, config)

    fun onConfigChanged(config: Config?): Config? {
        cachedConfig = config
        notifyPropertyChanged(BR.config)
        return config
    }


    @get:Bindable
    var statistics: Statistics? = null
        get() {
            val current = field?.takeIf { it.isCurrent }
            if (state == Tunnel.State.UP && current?.isStale != false)
            // Opportunistically fetch this if we don't have a cached one, and rely on data bindings to update it eventually
                applicationScope.launch {
                    try {
                        owner.getTunnelStatistics(this@ObservableTunnel)
                    } catch (e: Throwable) {
                        Log.e(TAG, Log.getStackTraceString(e))
                    }
                }
            return current
        }
        private set

    suspend fun getStatisticsAsync(): Statistics = withContext(Dispatchers.Main.immediate) {
        statistics.let {
            if (it == null || it.isStale)
                owner.getTunnelStatistics(this@ObservableTunnel)
            else
                it
        }
    }

    fun onStatisticsChanged(statistics: Statistics?): Statistics? {
        this.statistics = statistics
        notifyPropertyChanged(BR.statistics)
        return statistics
    }


    suspend fun deleteAsync() = owner.delete(this)


    companion object {
        private const val TAG = "AmneziaWG/ObservableTunnel"
    }
}
