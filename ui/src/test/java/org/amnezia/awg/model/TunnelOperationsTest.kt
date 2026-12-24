/*
 * SPDX-License-Identifier: Apache-2.0
 */
package org.amnezia.awg.model

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.amnezia.awg.backend.Backend
import org.amnezia.awg.backend.GoBackend
import org.amnezia.awg.backend.Statistics
import org.amnezia.awg.backend.StatusCallback
import org.amnezia.awg.backend.Tunnel
import org.amnezia.awg.backend.Tunnel.State
import org.amnezia.awg.backend.Tunnel.State.DOWN
import org.amnezia.awg.backend.Tunnel.State.UP
import org.amnezia.awg.config.Config
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.coroutines.CoroutineContext

/**
 * Exercises the real operation gate and routing with a synchronous fake backend, no Android
 * dispatcher or native calls. Run with `./gradlew :ui:testDebugUnitTest`.
 */
class TunnelOperationsTest {
    private val operations = TunnelOperations()
    private val tunnel = FakeTunnel()
    private val originalConfig = config("ListenPort = 51820")
    private val editedConfig = config("ListenPort = 51821")

    /** A DOWN callback between the IO result and Main commit must not be overwritten or saved as UP. */
    @Test
    fun serviceDestroyedAfterUpReturnsCommitsAndPersistsDown() = runBlocking {
        // The real backend must enter the same branch exercised by the fake below.
        assertTrue(Backend.InMemoryState::class.java.isAssignableFrom(GoBackend::class.java))
        val tunnel = FakeTunnel()
        val backend = InMemoryBackend()
        val persisted = mutableListOf<Set<String>>()
        lateinit var ioCommand: Runnable
        val operations = TunnelOperations(object : CoroutineDispatcher() {
            override fun dispatch(context: CoroutineContext, block: Runnable) {
                ioCommand = block
            }
        })
        val lifecycle = lifecycleFor(operations, mutableListOf(tunnel), persisted::add)
        var committed: State? = null
        val up = launch(start = CoroutineStart.UNDISPATCHED) {
            operations.serialize {
                committed = lifecycle.setStateLocked(backend, tunnel, UP, { originalConfig })
            }
        }

        runIoCommand(ioCommand)
        assertEquals(UP, backend.getState(tunnel))
        assertEquals(null, committed)
        backend.closeService()
        launch(start = CoroutineStart.UNDISPATCHED) { lifecycle.backendStateChanged(tunnel, DOWN) }.let { down ->
            withTimeout(WAIT_MILLIS) { up.join(); down.join() }
        }

        assertEquals(listOf(DOWN, DOWN), tunnel.published)
        assertEquals(DOWN, committed)
        assertTrue(persisted.isNotEmpty())
        assertTrue(persisted.all { it.isEmpty() })
    }

    /** A failed replacement that rolled back to UP must re-read on Main before publishing or saving. */
    @Test
    fun serviceDestroyedAfterFailedReplacementCommitsAndPersistsDown() = runBlocking {
        val main = Thread.currentThread()
        val persisted = mutableListOf<Set<String>>()
        val tunnel = FakeTunnel()
        lateinit var lifecycle: TunnelLifecycle<FakeTunnel>
        lateinit var deliverDown: () -> Unit
        val backend = object : InMemoryBackend(UP, ReplacementFailed()) {
            override fun getState(tunnel: Tunnel): State {
                // When the read stays on Main, deliver the queued DOWN just before the snapshot.
                if (Thread.currentThread() === main)
                    deliverDown()
                return super.getState(tunnel)
            }
        }
        val down = CompletableDeferred<Unit>()
        deliverDown = {
            backend.closeService()
            launch(start = CoroutineStart.UNDISPATCHED) {
                lifecycle.backendStateChanged(tunnel, DOWN)
                down.complete(Unit)
            }
        }
        var ioCommand: Runnable? = null
        val operations = TunnelOperations(object : CoroutineDispatcher() {
            override fun dispatch(context: CoroutineContext, block: Runnable) {
                if (ioCommand == null) {
                    ioCommand = block
                } else {
                    // With the old second IO hop, DOWN arrives after the snapshot but before commit.
                    runIoCommand(block)
                    deliverDown()
                }
            }
        })
        lifecycle = lifecycleFor(operations, mutableListOf(tunnel), persisted::add) { _, _, _, _ ->
            error("A failed replacement must not commit the requested config")
        }
        val up = launch(start = CoroutineStart.UNDISPATCHED) {
            operations.serialize {
                try {
                    lifecycle.setStateLocked(backend, tunnel, UP, { editedConfig })
                    error("Expected the replacement failure")
                } catch (_: ReplacementFailed) {
                    // Only the original replacement failure is expected.
                }
            }
        }
        runIoCommand(checkNotNull(ioCommand))
        assertEquals(originalConfig, backend.restoredConfig)
        assertEquals(UP, backend.state)
        withTimeout(WAIT_MILLIS) { up.join(); down.await() }

        assertEquals(listOf(DOWN, DOWN), tunnel.published)
        assertTrue(persisted.isNotEmpty())
        assertTrue(persisted.all { it.isEmpty() })
        assertEquals(listOf(main), backend.stateReadThreads)
    }

    /** A DOWN delivered during the first save needs a later gated write before the next restore. */
    @Test
    fun revocationDuringSuspendedPersistenceCorrectsSavedRunningNames() = runBlocking {
        val tunnel = FakeTunnel()
        val backend = InMemoryBackend()
        val writes = mutableListOf<Set<String>>()
        val saving = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val lifecycle = lifecycleFor(operations, mutableListOf(tunnel), { names ->
            if (!saving.isCompleted) {
                saving.complete(Unit)
                release.await()
            }
            writes.add(names)
        })
        val up = launch { operations.serialize { lifecycle.setStateLocked(backend, tunnel, UP, { originalConfig }) } }
        withTimeout(WAIT_MILLIS) { saving.await() }
        backend.closeService()
        val down = launch(start = CoroutineStart.UNDISPATCHED) { lifecycle.backendStateChanged(tunnel, DOWN) }
        assertEquals(DOWN, tunnel.state)
        release.complete(Unit)
        withTimeout(WAIT_MILLIS) { up.join(); down.join() }

        assertEquals(listOf(setOf(tunnel.name), emptySet()), writes)
    }

    /** The same UP object must be restored from its new name, never the retired name. */
    @Test
    fun renamingUpTunnelPersistsNewRunningName() = runBlocking {
        val tunnel = FakeTunnel()
        tunnel.onStateChange(UP)
        var saved = setOf(tunnel.name)
        val lifecycle = lifecycleFor(operations, mutableListOf(tunnel), { saved = it })

        operations.serialize {
            lifecycle.changeMembershipLocked(tunnel, keepMember = true) { tunnel.rename("renamed") }
        }

        assertEquals(setOf("renamed"), saved)
    }

    /** Deletion must remove a running name even when the next restore has not happened yet. */
    @Test
    fun deletingUpTunnelRemovesItsPersistedName() = runBlocking {
        val tunnel = FakeTunnel()
        tunnel.onStateChange(UP)
        var saved = setOf(tunnel.name)
        val lifecycle = lifecycleFor(operations, mutableListOf(tunnel), { saved = it })

        operations.serialize { lifecycle.changeMembershipLocked(tunnel, keepMember = false) {} }

        assertTrue(saved.isEmpty())
    }

    /** A queued object request cannot start a deleted tunnel or target a name-reusing replacement. */
    @Test
    fun queuedToggleDoesNotStartDeletedTunnelEvenIfNameIsReused() = runBlocking {
        val old = FakeTunnel()
        val replacement = FakeTunnel()
        val members = mutableListOf(old)
        val backend = InMemoryBackend()
        val lifecycle = lifecycleFor(operations, members, {})
        var result: State? = null
        lateinit var toggle: Job

        operations.serialize {
            lifecycle.changeMembershipLocked(old, keepMember = false) {
                toggle = launch(start = CoroutineStart.UNDISPATCHED) {
                    operations.serialize {
                        result = lifecycle.setStateLocked(backend, old, State.TOGGLE, { originalConfig })
                    }
                }
                members.add(replacement)
            }
        }
        withTimeout(WAIT_MILLIS) { toggle.join() }

        assertEquals(listOf(replacement), members)
        assertEquals(DOWN, result)
        assertTrue(backend.commands.isEmpty())
    }

    /** Keep Go's bulk state read on Main without moving root-shell queries there. */
    @Test
    fun runningNamesAreReadOnMainOnlyForInMemoryBackends() = runBlocking {
        val main = Thread.currentThread()
        val inMemory = InMemoryBackend(UP)
        val blocking = FakeBackend(UP)
        operations.serialize {
            for (backend in listOf(inMemory, blocking))
                assertEquals(setOf("test-tunnel"), operations.runningTunnelNamesLocked(backend))
        }
        assertEquals(listOf(main), inMemory.stateReadThreads)
        assertFalse(blocking.stateReadThreads.single() === main)
    }

    /** A save must neither use the old DOWN state nor overtake the UP command. */
    @Test
    fun saveDuringSlowUpReadsActualStateAndAppliesNewConfig() = runBlocking {
        val slowUp = BlockedCommand(UP)
        val backend = FakeBackend(blockedCommand = slowUp)
        var persistedConfig: Config? = null
        var saveEntered = false

        launch(start = CoroutineStart.UNDISPATCHED) {
            operations.serialize { operations.setStateLocked(backend, tunnel, UP, { originalConfig }) {} }
        }
        val save = try {
            withTimeout(WAIT_MILLIS) { slowUp.entered.await() }
            launch(start = CoroutineStart.UNDISPATCHED) {
                operations.serialize {
                    saveEntered = true
                    operations.saveLocked(backend, tunnel, editedConfig) {
                        persistedConfig = it
                        it
                    }
                }
            }.also {
                assertFalse(saveEntered)
                assertEquals(listOf(UP to originalConfig), backend.commands)
                assertEquals(null, persistedConfig)
            }
        } finally {
            slowUp.release.countDown()
        }
        withTimeout(WAIT_MILLIS) { save.join() }

        assertEquals(listOf(UP to originalConfig, UP to editedConfig), backend.commands)
        assertEquals(UP, backend.state)
        assertEquals(editedConfig, persistedConfig)
    }

    /** Saving a stopped tunnel persists its config without issuing a backend state command. */
    @Test
    fun saveWhileDownPersistsWithoutAStateCommand() = runBlocking {
        val backend = FakeBackend()
        var persistedConfig: Config? = null

        operations.serialize {
            operations.saveLocked(backend, tunnel, editedConfig) {
                persistedConfig = it
                it
            }
        }

        assertEquals(emptyList<Any>(), backend.commands)
        assertEquals(editedConfig, persistedConfig)
    }

    /** The operation gate queues DOWN until the in-flight UP finishes. */
    @Test
    fun gateQueuesDownBehindInFlightUp() = runBlocking {
        val slowUp = BlockedCommand(UP)
        val backend = FakeBackend(blockedCommand = slowUp)
        var publishedState = DOWN
        var downEntered = false

        launch(start = CoroutineStart.UNDISPATCHED) {
            operations.serialize {
                operations.setStateLocked(backend, tunnel, UP, { originalConfig }) { publishedState = it }
            }
        }
        val down = try {
            withTimeout(WAIT_MILLIS) { slowUp.entered.await() }
            assertEquals(DOWN, publishedState)
            launch(start = CoroutineStart.UNDISPATCHED) {
                operations.serialize {
                    downEntered = true
                    operations.setStateLocked(backend, tunnel, DOWN, { null }) { publishedState = it }
                }
            }.also {
                assertFalse(downEntered)
                assertEquals(listOf(UP), backend.commands.map { it.first })
            }
        } finally {
            slowUp.release.countDown()
        }
        withTimeout(WAIT_MILLIS) { down.join() }

        assertEquals(listOf(UP, DOWN), backend.commands.map { it.first })
        assertEquals(DOWN, backend.state)
        assertEquals(DOWN, publishedState)
    }

    /** An in-place rotating session gets a reset on either kind of event, never a restart. */
    @Test
    fun rotatingNetworkChangeOnlyResetsIncludingNetworkLost() = runBlocking {
        val rotating = tunnel
        val rotatingConfig = config("""
            [Peer]
            PublicKey = vBN7qyUTb5lJtWYJ8LhbPio1Z4RcyBPGnqFBGn6O6Qg=
            AllowedIPs = 192.0.2.0/24
            Endpoint = 198.51.100.1:51820
            EndpointRotationProbe = 192.0.2.9
        """.trimIndent())
        val backend = FakeBackend(UP)
        val resetCalls = mutableListOf<Tunnel>()
        val restartCalls = mutableListOf<Tunnel>()

        for (networkLost in listOf(false, true)) {
            operations.serialize {
                operations.networkChangedLocked(
                    backend, networkLost, rotating, { rotatingConfig },
                    { resetCalls.add(it) }, { restarted, _ -> restartCalls.add(restarted) },
                )
            }
        }

        assertEquals(listOf(rotating, rotating), resetCalls)
        assertTrue(restartCalls.isEmpty())
    }

    /** An ordinary tunnel reconnects only when there is a new network to use. */
    @Test
    fun ordinaryNetworkChangeRestartsOnlyOnAvailableNetwork() = runBlocking {
        val ordinary = tunnel
        val backend = FakeBackend(UP)
        val resetCalls = mutableListOf<Tunnel>()
        val restartCalls = mutableListOf<Pair<Tunnel, Config>>()

        for (networkLost in listOf(true, false)) {
            operations.serialize {
                operations.networkChangedLocked(
                    backend, networkLost, ordinary, { originalConfig },
                    { resetCalls.add(it) }, { restarted, selected -> restartCalls.add(restarted to selected) },
                )
            }
            if (networkLost)
                assertTrue(restartCalls.isEmpty())
        }

        assertEquals(listOf(ordinary to originalConfig), restartCalls)
        assertTrue(resetCalls.isEmpty())
    }

    /** A queued reconnect must inspect backend state after an in-flight DOWN finishes. */
    @Test
    fun networkEventQueuedBehindDownDoesNotResurrectTunnel() = runBlocking {
        val slowDown = BlockedCommand(DOWN)
        val backend = FakeBackend(UP, slowDown)
        val resetCalls = mutableListOf<Tunnel>()
        val restartCalls = mutableListOf<Tunnel>()
        var networkEntered = false

        launch(start = CoroutineStart.UNDISPATCHED) {
            operations.serialize { operations.setStateLocked(backend, tunnel, DOWN, { null }) {} }
        }
        val network = try {
            withTimeout(WAIT_MILLIS) { slowDown.entered.await() }
            launch(start = CoroutineStart.UNDISPATCHED) {
                operations.serialize {
                    networkEntered = true
                    operations.networkChangedLocked(
                        backend, false, tunnel, { originalConfig },
                        { resetCalls.add(it) }, { restarted, _ -> restartCalls.add(restarted) },
                    )
                }
            }.also {
                assertFalse(networkEntered)
                assertTrue(restartCalls.isEmpty())
                assertTrue(resetCalls.isEmpty())
            }
        } finally {
            slowDown.release.countDown()
        }
        withTimeout(WAIT_MILLIS) { network.join() }

        assertEquals(DOWN, backend.state)
        assertTrue(restartCalls.isEmpty())
        assertTrue(resetCalls.isEmpty())
    }

    // Synthetic fixture key and documentation-range IPs; no DNS or native networking.
    private fun config(lines: String): Config = Config.parse(("""
        [Interface]
        PrivateKey = TFlmmEUC7V7VtiDYLKsbP5rySTKLIZq1yn8lMqK83wo=
        Address = 192.0.2.2/32
    """.trimIndent() + "\n" + lines).reader().buffered())

    private class BlockedCommand(val state: State) {
        val entered = CompletableDeferred<Unit>()
        val release = CountDownLatch(1)
    }

    private class ReplacementFailed : IllegalStateException()

    private open class FakeBackend(initialState: State = DOWN, private val blockedCommand: BlockedCommand? = null) : Backend {
        @Volatile
        var state = initialState
            private set
        val commands = CopyOnWriteArrayList<Pair<State, Config?>>()
        val stateReadThreads = CopyOnWriteArrayList<Thread>()

        override fun getState(tunnel: Tunnel): State {
            stateReadThreads.add(Thread.currentThread())
            return state
        }

        fun closeService() {
            state = DOWN
        }

        override fun setState(tunnel: Tunnel, state: State, config: Config?): State {
            commands.add(state to config)
            if (blockedCommand?.state == state) {
                blockedCommand.entered.complete(Unit)
                check(blockedCommand.release.await(WAIT_MILLIS, TimeUnit.MILLISECONDS)) { "State command was not released" }
            }
            this.state = state
            return state
        }

        override fun getRunningTunnelNames(): Set<String> {
            stateReadThreads.add(Thread.currentThread())
            return if (state == UP) setOf("test-tunnel") else emptySet()
        }
        override fun getLastHandshake(tunnel: Tunnel): Long = error("Unexpected handshake read")
        override fun getStatistics(tunnel: Tunnel): Statistics = error("Unexpected statistics read")
        override fun getVersion(): String = error("Unexpected backend version read")
        override fun setStatusCallback(callback: StatusCallback?): Unit = error("Unexpected status subscription")
    }

    private open inner class InMemoryBackend(initialState: State = DOWN, private val replacementFailure: Exception? = null) :
        FakeBackend(initialState), Backend.InMemoryState {
        var restoredConfig: Config? = null
            private set

        override fun setState(tunnel: Tunnel, state: State, config: Config?): State {
            val failure = replacementFailure ?: return super.setState(tunnel, state, config)
            super.setState(tunnel, DOWN, null)
            super.setState(tunnel, UP, originalConfig)
            restoredConfig = originalConfig
            throw failure
        }
    }

    private class FakeTunnel : Tunnel {
        private var label = "test-tunnel"
        var state = DOWN
            private set
        val published = mutableListOf<State>()
        override fun getName(): String = label
        fun rename(name: String) { label = name }
        override fun onStateChange(newState: State) {
            state = newState
            published.add(newState)
        }
    }

    private fun lifecycleFor(
        operations: TunnelOperations, members: MutableCollection<FakeTunnel>, save: suspend (Set<String>) -> Unit,
        applied: (Backend, FakeTunnel, Config, State) -> Unit = { _, _, _, _ -> },
    ): TunnelLifecycle<FakeTunnel> {
        return TunnelLifecycle(operations, members, { it.state }, { tunnel, state -> tunnel.onStateChange(state) },
            save, applied)
    }

    private companion object {
        const val WAIT_MILLIS = 10_000L

        fun runIoCommand(command: Runnable) {
            val io = Thread(command)
            io.start()
            io.join(WAIT_MILLIS)
            assertFalse(io.isAlive)
        }
    }
}
