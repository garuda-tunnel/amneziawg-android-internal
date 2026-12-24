/* SPDX-License-Identifier: Apache-2.0 */
package org.amnezia.awg.model

import org.amnezia.awg.backend.Backend
import org.amnezia.awg.backend.Tunnel
import org.amnezia.awg.config.Config

/**
 * Publishes the manager's tunnel state and persists the running names under its operation gate.
 * The caller owns the Main context, Android observables, and storage adapters.
 */
internal class TunnelLifecycle<T : Tunnel>(
    private val operations: TunnelOperations,
    private val tunnels: MutableCollection<T>,
    private val stateOf: (T) -> Tunnel.State,
    private val publishState: (T, Tunnel.State) -> Unit,
    private val persist: suspend (Set<String>) -> Unit,
    private val onApplied: (Backend, T, Config, Tunnel.State) -> Unit = { _, _, _, _ -> },
) {
    /** Membership is by object identity, not a name that another profile can reuse. */
    fun containsLocked(tunnel: T): Boolean = tunnels.any { it === tunnel }

    suspend fun persistLocked() {
        persist(tunnels.filter { stateOf(it) == Tunnel.State.UP }.mapTo(mutableSetOf()) { it.name })
    }

    suspend fun setStateLocked(
        backend: Backend, tunnel: T, state: Tunnel.State, config: suspend () -> Config,
        onUp: suspend () -> Unit = {},
    ): Tunnel.State {
        // An object captured before entering the gate may have been deleted or replaced.
        if (!containsLocked(tunnel))
            return Tunnel.State.DOWN
        return persistResultLocked {
            val actual = try {
                transitionLocked(backend, tunnel, state, config())
            } catch (failure: Exception) {
                refreshAfterFailureLocked(backend, tunnel, failure)
                throw failure
            }
            if (actual == Tunnel.State.UP)
                onUp()
            actual
        }
    }

    suspend fun transitionLocked(backend: Backend, tunnel: T, state: Tunnel.State, config: Config): Tunnel.State =
        operations.setStateLocked(backend, tunnel, state, { config }) { actual ->
            onApplied(backend, tunnel, config, actual)
            publishState(tunnel, actual)
        }

    suspend fun refreshAfterFailureLocked(backend: Backend, tunnel: T, failure: Exception) {
        operations.refreshAfterFailureLocked(backend, tunnel, failure) { publishState(tunnel, it) }
    }

    suspend fun backendStateChanged(tunnel: T, state: Tunnel.State) {
        publishState(tunnel, state)
        // A write that already captured UP must finish before this DOWN is persisted.
        if (state == Tunnel.State.DOWN)
            operations.serialize { persistLocked() }
    }

    /** Removes membership while mutating; a rename or a failed delete restores the object. */
    suspend fun <R> changeMembershipLocked(
        tunnel: T, keepMember: Boolean, onRestoreMembership: suspend () -> Unit = {}, change: suspend () -> R,
    ): R = persistResultLocked {
        tunnels.remove(tunnel)
        var succeeded = false
        try {
            val result = change()
            succeeded = true
            result
        } finally {
            if (keepMember || !succeeded) {
                tunnels.add(tunnel)
                onRestoreMembership()
            }
        }
    }

    private suspend fun <R> persistResultLocked(change: suspend () -> R): R {
        val result = try {
            change()
        } catch (failure: Exception) {
            try {
                persistLocked()
            } catch (persistence: Exception) {
                failure.addSuppressed(persistence)
            }
            throw failure
        }
        persistLocked()
        return result
    }
}
