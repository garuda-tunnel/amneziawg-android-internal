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
 * enter [serialize]. In-memory state snapshots and their commits stay in the callback delivery
 * context; blocking backend calls run on [backendDispatcher].
 */
internal class TunnelOperations(private val backendDispatcher: CoroutineDispatcher = Dispatchers.IO) {
    private val mutex = Mutex()

    suspend fun <T> serialize(action: suspend () -> T): T = mutex.withLock { action() }

    suspend fun runningTunnelNamesLocked(backend: Backend): Set<String> =
        readSnapshot(backend) { backend.runningTunnelNames }

    suspend fun readStateLocked(backend: Backend, tunnel: Tunnel): Tunnel.State =
        readSnapshot(backend) { backend.getState(tunnel) }

    private suspend fun <T> readSnapshot(backend: Backend, read: () -> T): T =
        if (backend is Backend.InMemoryState) read() else withContext(backendDispatcher) { read() }

    suspend fun refreshAfterFailureLocked(
        backend: Backend, tunnel: Tunnel, failure: Exception, commitState: (Tunnel.State) -> Unit,
    ) {
        try {
            commitState(readStateLocked(backend, tunnel))
        } catch (refresh: Exception) {
            failure.addSuppressed(refresh)
        }
    }

    suspend fun setStateLocked(
        backend: Backend,
        tunnel: Tunnel,
        state: Tunnel.State,
        selectConfig: suspend () -> Config?,
        commitState: (Tunnel.State) -> Unit,
    ): Tunnel.State {
        val config = selectConfig()
        val result = withContext(backendDispatcher) { backend.setState(tunnel, state, config) }
        val actualState = if (backend is Backend.InMemoryState) backend.getState(tunnel) else result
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
            when {
                backend is Backend.LiveConfig -> backend.updateConfigIfUp(tunnel, config)
                backend.getState(tunnel) == Tunnel.State.UP -> backend.setState(tunnel, Tunnel.State.UP, config)
                else -> Unit
            }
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
