/* SPDX-License-Identifier: Apache-2.0 */
package org.amnezia.awg.model

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import org.amnezia.awg.backend.Backend
import org.amnezia.awg.backend.Statistics
import org.amnezia.awg.backend.StatusCallback
import org.amnezia.awg.backend.Tunnel
import org.amnezia.awg.backend.Tunnel.State
import org.amnezia.awg.backend.Tunnel.State.DOWN
import org.amnezia.awg.backend.Tunnel.State.UP
import org.amnezia.awg.backend.testStatistics
import org.amnezia.awg.config.Config
import org.amnezia.awg.configStore.ConfigStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.coroutines.ContinuationInterceptor

/**
 * Exercises the real manager and observable: the operation gate, callbacks, persistence, and
 * network restart with fake backend, files, and preferences. Does not exercise Android lifecycle,
 * broadcasts, JNI, or the actual preference store.
 */
class TunnelManagerTest {
    private val config = Config.parse(("[Interface]\n" +
        "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n").reader().buffered())
    private val replacementConfig = Config.parse(("[Interface]\n" +
        "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nListenPort = 51821\n").reader().buffered())

    /** Backend DOWN must enqueue a correction even if a state command has already captured UP. */
    @Test
    fun observableDownCallbackPersistsBehindSuspendedManagerWrite() = runBlocking {
        val snapshots = mutableListOf<Set<String>>()
        val firstWrite = CompletableDeferred<Set<String>>()
        val release = CompletableDeferred<Unit>()
        withTimeout(WAIT_MILLIS) {
            coroutineScope {
                val fixture = Fixture(this) { names ->
                    if (firstWrite.complete(names))
                        release.await()
                    snapshots.add(names)
                }
                val tunnel = fixture.manager.create("vpn", config)
                launch { fixture.manager.setTunnelState(tunnel, UP) }
                try {
                    assertEquals(setOf("vpn"), firstWrite.await())
                    fixture.backend.state = DOWN
                    tunnel.onStateChange(DOWN)
                    yield()
                    assertEquals(DOWN, tunnel.state)
                    assertTrue(snapshots.isEmpty())
                } finally {
                    release.complete(Unit)
                }
            }
        }
        assertEquals(listOf(setOf("vpn"), emptySet<String>()), snapshots)
    }

    /** A renamed UP tunnel stays registered and is restored under its new name. */
    @Test
    fun managerRenameKeepsTheUpTunnelAndPersistsItsNewName() = runBlocking {
        val fixture = Fixture(this)
        val tunnel = fixture.manager.create("vpn", config)
        assertEquals(UP, fixture.manager.setTunnelState(tunnel, UP))
        assertEquals(setOf("vpn"), fixture.saved)

        assertEquals("renamed", fixture.manager.setTunnelName(tunnel, "renamed"))

        assertEquals(UP, tunnel.state)
        assertEquals(setOf("renamed"), fixture.saved)
        assertEquals(setOf("renamed"), fixture.store.enumerate())
        assertEquals(DOWN, fixture.manager.setTunnelState(tunnel, DOWN))
        assertEquals(DOWN, fixture.backend.state)
    }

    /** The production delete path must remove the identity as well as the saved name. */
    @Test
    fun managerDeleteRemovesTheRunningNameAndPreventsPowerRequests() = runBlocking {
        val fixture = Fixture(this)
        val tunnel = fixture.manager.create("vpn", config)
        fixture.manager.setTunnelState(tunnel, UP)

        fixture.manager.delete(tunnel)
        assertEquals(DOWN, fixture.manager.setTunnelState(tunnel, UP))

        assertTrue(fixture.saved.isEmpty())
        assertEquals(DOWN, fixture.backend.state)
        assertTrue(fixture.store.enumerate().isEmpty())
    }

    /** A failed file write does not roll back the config already applied to the live backend. */
    @Test
    fun managerReusesAppliedConfigWhenRenamingAfterFailedSave() = runBlocking {
        val fixture = Fixture(this)
        val tunnel = fixture.manager.create("vpn", config)
        fixture.manager.setTunnelState(tunnel, UP)
        fixture.store.failSave = true

        val failure = runCatching { fixture.manager.setTunnelConfig(tunnel, replacementConfig) }
        assertTrue(failure.exceptionOrNull() is ConfigWriteFailed)
        assertSame(config, fixture.store.load("vpn"))
        fixture.manager.setTunnelName(tunnel, "renamed")

        assertSame(replacementConfig, fixture.backend.appliedConfig)
    }

    /** Committing UP persists the profile as last used; an earlier DOWN must not do so. */
    @Test
    fun managerSavesLastUsedTunnelAfterUp() = runBlocking {
        val fixture = Fixture(this)
        val tunnel = fixture.manager.create("vpn", config)
        fixture.manager.setTunnelState(tunnel, DOWN)
        assertTrue(fixture.lastUsedWrites.isEmpty())

        assertEquals(UP, fixture.manager.setTunnelState(tunnel, UP))

        assertEquals(listOf("vpn"), fixture.lastUsedWrites)
        assertSame(tunnel, fixture.manager.lastUsedTunnel)
    }

    /** Restart after a failed file save uses the live config selected before going DOWN. */
    @Test
    fun networkRestartUsesLiveConfigAfterFailedSave() = runBlocking {
        val fixture = Fixture(this)
        val tunnel = fixture.manager.create("vpn", config)
        fixture.manager.setTunnelState(tunnel, UP)
        fixture.store.failSave = true
        val failure = runCatching { fixture.manager.setTunnelConfig(tunnel, replacementConfig) }
        assertTrue(failure.exceptionOrNull() is ConfigWriteFailed)
        assertSame(config, fixture.store.load("vpn"))
        fixture.backend.commands.clear()

        fixture.manager.onNetworkChange(networkLost = false)

        assertEquals(listOf(DOWN, UP), fixture.backend.commands)
        assertSame(replacementConfig, fixture.backend.appliedConfig)
        assertEquals(UP, tunnel.state)
    }

    /** A deleted object cannot overwrite the config of a different profile with the same name. */
    @Test
    fun deletedObjectCannotSaveANameReusingProfile() = runBlocking {
        assertStaleRequestIgnored(this, rejectsEdit = true) { _, deleted ->
            deleted.setConfigAsync(replacementConfig)
        }
    }

    /** A deleted object cannot rename a different profile with the same name. */
    @Test
    fun deletedObjectCannotRenameANameReusingProfile() = runBlocking {
        assertStaleRequestIgnored(this, rejectsEdit = true) { _, deleted -> deleted.setNameAsync("ghost") }
    }

    /** The editor's second save must fail if the just-renamed object was removed. */
    @Test
    fun deletedRenamedObjectCannotSaveANameReusingProfile() = runBlocking {
        assertStaleRequestIgnored(this, rejectsEdit = true, renameFirst = true) { _, deleted ->
            deleted.setConfigAsync(replacementConfig)
        }
    }

    /** A save while UP applies through the conditional capability, not an explicit UP. */
    @Test
    fun managerSavesThroughConditionalLiveConfig() = runBlocking {
        val fixture = Fixture(this)
        val tunnel = fixture.manager.create("vpn", config)
        fixture.manager.setTunnelState(tunnel, UP)
        fixture.backend.commands.clear()

        assertSame(replacementConfig, fixture.manager.setTunnelConfig(tunnel, replacementConfig))

        assertTrue(fixture.backend.commands.isEmpty())
        assertEquals(listOf(replacementConfig), fixture.backend.conditionalUpdates)
        assertSame(replacementConfig, fixture.backend.appliedConfig)
        assertSame(replacementConfig, fixture.store.load("vpn"))
    }

    /**
     * A passive read never starts a fetch, and one refresh reads the backend exactly once.
     * "Never fetches" is observed through the host stub of `applicationScope`, which throws when
     * a getter reaches it; the fixture cannot observe a launched coroutine directly.
     */
    @Test
    fun statisticsRefreshFetchesOnceAndPassiveReadsNever() = runBlocking {
        val fixture = Fixture(this)
        val tunnel = fixture.manager.create("vpn", config)
        fixture.manager.setTunnelState(tunnel, UP)

        assertNull(tunnel.statistics)
        assertEquals(0, fixture.backend.statisticsReads)
        val first = tunnel.getStatisticsAsync()
        assertEquals(1, fixture.backend.statisticsReads)
        assertSame(first, tunnel.statistics)
        assertSame(first, tunnel.getStatisticsAsync())
        assertEquals(1, fixture.backend.statisticsReads)

        fixture.backend.elapsedMillis += STALE_AFTER_MILLIS
        assertEquals(1, fixture.backend.statisticsReads)
        assertNotSame(first, tunnel.getStatisticsAsync())
        assertEquals(2, fixture.backend.statisticsReads)
    }

    /** Statistics from a retired session are rejected and never painted, cached or not. */
    @Test
    fun retiredSessionStatisticsNeverReachTheView() = runBlocking {
        val fixture = Fixture(this)
        val tunnel = fixture.manager.create("vpn", config)
        fixture.manager.setTunnelState(tunnel, UP)
        fixture.backend.statisticsCurrent = false

        assertTrue(runCatching { tunnel.getStatisticsAsync() }.exceptionOrNull() is IllegalStateException)
        assertNull(tunnel.statistics)

        fixture.backend.statisticsCurrent = true
        tunnel.getStatisticsAsync()
        fixture.backend.statisticsCurrent = false
        assertNull(tunnel.statistics)
    }

    /** Rename keeps the last-used identity under the new name, a failed delete restores it, and delete clears it. */
    @Test
    fun renameAndDeleteAgreeOnLastUsedTunnel() = runBlocking {
        val fixture = Fixture(this)
        val tunnel = fixture.manager.create("vpn", config)
        fixture.manager.setTunnelState(tunnel, UP)

        fixture.manager.setTunnelName(tunnel, "renamed")
        assertSame(tunnel, fixture.manager.lastUsedTunnel)
        assertEquals(listOf("vpn", null, "renamed"), fixture.lastUsedWrites)

        fixture.store.failDelete = true
        assertTrue(runCatching { fixture.manager.delete(tunnel) }.exceptionOrNull() is ConfigWriteFailed)
        assertSame(tunnel, fixture.manager.lastUsedTunnel)
        assertEquals(UP, tunnel.state)

        fixture.store.failDelete = false
        fixture.manager.delete(tunnel)
        assertNull(fixture.manager.lastUsedTunnel)
        assertEquals(listOf("vpn", null, "renamed", null, "renamed", null), fixture.lastUsedWrites)
    }

    /**
     * A store failure while renaming an UP tunnel must publish the backend state read back after
     * the failure, not a forced UP: the tunnel was taken DOWN before the rename and the failure
     * path does not restart it, so a forced UP would show a tunnel as running that is not.
     */
    @Test
    fun managerFailedRenameKeepsTheNameAndPublishesTheBackendState() = runBlocking {
        val fixture = Fixture(this)
        val tunnel = fixture.manager.create("vpn", config)
        fixture.manager.setTunnelState(tunnel, UP)
        fixture.store.failRename = true

        assertTrue(runCatching { fixture.manager.setTunnelName(tunnel, "renamed") }.exceptionOrNull() is ConfigWriteFailed)

        assertEquals("vpn", tunnel.name)
        assertEquals(DOWN, fixture.backend.state)
        assertEquals(DOWN, tunnel.state)
        assertEquals(emptySet<String>(), fixture.saved)
        assertEquals(setOf("vpn"), fixture.store.enumerate())
    }

    /** A deleted object cannot remove the file of a different profile with the same name. */
    @Test
    fun deletedObjectCannotDeleteANameReusingProfile() = runBlocking {
        assertStaleRequestIgnored(this) { manager, deleted -> manager.delete(deleted) }
    }

    /** Old object requests must leave a new profile using the same file name untouched. */
    private suspend fun assertStaleRequestIgnored(
        scope: CoroutineScope, rejectsEdit: Boolean = false, renameFirst: Boolean = false,
        request: suspend (TunnelManager, ObservableTunnel) -> Unit,
    ) {
        val fixture = Fixture(scope)
        val deleted = fixture.manager.create("vpn", config)
        val name = if (renameFirst) deleted.setNameAsync("renamed") else deleted.name
        fixture.manager.delete(deleted)
        val current = fixture.manager.create(name, replacementConfig)

        val failure = runCatching { request(fixture.manager, deleted) }.exceptionOrNull()
        if (rejectsEdit)
            assertTrue(failure is StaleTunnelException)
        else
            assertEquals(null, failure)

        assertFalse(fixture.store.saves)
        assertEquals(name, deleted.name)
        assertEquals(setOf(name), fixture.store.enumerate())
        assertSame(replacementConfig, fixture.store.load(name))
        assertEquals(UP, fixture.manager.setTunnelState(current, UP))
        assertEquals(setOf(name), fixture.saved)
    }

    private class Fixture(scope: CoroutineScope, onSave: suspend (Set<String>) -> Unit = {}) {
        val backend = FakeBackend()
        val store = MemoryStore()
        var saved = emptySet<String>()
            private set
        val lastUsedWrites = mutableListOf<String?>()
        val manager = TunnelManager(store, { backend },
            scope.coroutineContext[ContinuationInterceptor] as CoroutineDispatcher, scope,
            { names -> onSave(names); saved = names }, { lastUsedWrites.add(it) })
    }

    private class FakeBackend : Backend.LiveConfig {
        @Volatile
        var state = DOWN
        var appliedConfig: Config? = null
            private set
        val commands = mutableListOf<State>()
        val conditionalUpdates = mutableListOf<Config>()
        override fun updateConfigIfUp(tunnel: Tunnel, config: Config): State {
            conditionalUpdates.add(config)
            if (state == UP)
                appliedConfig = config
            return state
        }
        override fun getActiveConfig(tunnel: Tunnel): Config? = appliedConfig.takeIf { state == UP }
        override fun getState(tunnel: Tunnel) = state
        override fun setState(tunnel: Tunnel, state: State, config: Config?): State {
            commands.add(state)
            this.state = state
            appliedConfig = if (state == UP) config else null
            return state
        }
        override fun getRunningTunnelNames(): Set<String> = error("Unexpected running-name read")
        override fun getLastHandshake(tunnel: Tunnel): Long = error("Unexpected handshake read")
        var elapsedMillis = 0L
        var statisticsCurrent = true
        var statisticsReads = 0
            private set
        override fun getStatistics(tunnel: Tunnel): Statistics {
            statisticsReads++
            return testStatistics({ elapsedMillis }, { statisticsCurrent })
        }
        override fun getVersion(): String = error("Unexpected version read")
        override fun setStatusCallback(callback: StatusCallback?): Unit = error("Unexpected status registration")
    }

    private class MemoryStore : ConfigStore {
        private val files = mutableMapOf<String, Config>()
        var saves = false
            private set
        var failSave = false
        var failDelete = false
        var failRename = false
        override fun create(name: String, config: Config): Config {
            check(files.putIfAbsent(name, config) == null)
            return config
        }
        override fun delete(name: String) {
            if (failDelete)
                throw ConfigWriteFailed()
            checkNotNull(files.remove(name))
        }
        override fun enumerate(): Set<String> = files.keys.toSet()
        override fun load(name: String): Config = files.getValue(name)
        override fun rename(name: String, replacement: String) {
            if (failRename)
                throw ConfigWriteFailed()
            create(replacement, files.getValue(name)); delete(name)
        }
        override fun save(name: String, config: Config): Config {
            saves = true
            if (failSave)
                throw ConfigWriteFailed()
            checkNotNull(files.replace(name, config))
            return config
        }
    }

    private class ConfigWriteFailed : IllegalStateException()

    private companion object {
        const val WAIT_MILLIS = 10_000L
        // Statistics.isStale: a snapshot older than 900 ms needs a new read.
        const val STALE_AFTER_MILLIS = 901L
    }
}
