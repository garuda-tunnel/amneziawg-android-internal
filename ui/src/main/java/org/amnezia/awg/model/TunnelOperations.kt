/*
 * SPDX-License-Identifier: Apache-2.0
 */
package org.amnezia.awg.model

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.amnezia.awg.backend.Backend
import org.amnezia.awg.backend.Tunnel
import org.amnezia.awg.config.Config

/**
 * Serializes manager intents across backend calls, observable updates, and persistence.
 * Enter through [serialize] once per intent. The `Locked` operations require that same critical
 * section and never reacquire it. Adapter callbacks run in the caller's context and must not
 * enter [serialize]; blocking backend calls run on [backendDispatcher]. A commit-time state
 * supplier must be nonblocking and share the callback delivery context.
 */
internal class TunnelOperations(private val backendDispatcher: CoroutineDispatcher = Dispatchers.IO) {
    private val mutex = Mutex()

    suspend fun <T> serialize(action: suspend () -> T): T = mutex.withLock { action() }

    suspend fun setStateLocked(
        backend: Backend,
        tunnel: Tunnel,
        state: Tunnel.State,
        selectConfig: suspend () -> Config?,
        currentState: (() -> Tunnel.State)? = null,
        commitState: (Tunnel.State) -> Unit,
    ): Tunnel.State {
        val config = selectConfig()
        val result = withContext(backendDispatcher) { backend.setState(tunnel, state, config) }
        val actualState = currentState?.invoke() ?: result
        commitState(actualState)
        return actualState
    }

    suspend fun saveLocked(
        backend: Backend,
        tunnel: Tunnel,
        config: Config,
        persist: suspend (Config) -> Config,
    ): Config {
        withContext(backendDispatcher) {
            if (backend.getState(tunnel) == Tunnel.State.UP)
                backend.setState(tunnel, Tunnel.State.UP, config)
        }
        return persist(config)
    }

    suspend fun networkChangedLocked(
        backend: Backend,
        networkLost: Boolean,
        tunnel: Tunnel,
        selectConfig: suspend (Tunnel) -> Config,
        reset: suspend (Tunnel) -> Unit,
        restart: suspend (Tunnel, Config) -> Unit,
    ) {
        if (withContext(backendDispatcher) { backend.getState(tunnel) } != Tunnel.State.UP)
            return
        val config = selectConfig(tunnel)
        // Only the Go backend can run a configuration with a probe.
        if (config.hasEndpointRotationProbe())
            reset(tunnel)
        else if (!networkLost)
            restart(tunnel, config)
    }
}
