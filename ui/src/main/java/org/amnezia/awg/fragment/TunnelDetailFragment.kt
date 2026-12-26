/*
 * Copyright © 2017-2023 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package org.amnezia.awg.fragment

import android.os.Bundle
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.core.view.MenuProvider
import androidx.databinding.DataBindingUtil
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import org.amnezia.awg.R
import org.amnezia.awg.backend.Statistics
import org.amnezia.awg.backend.Tunnel
import org.amnezia.awg.databinding.TunnelDetailFragmentBinding
import org.amnezia.awg.databinding.TunnelDetailPeerBinding
import org.amnezia.awg.model.ObservableTunnel
import org.amnezia.awg.util.QuantityFormatter
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Fragment that shows details about a specific tunnel.
 */
class TunnelDetailFragment : BaseFragment(), MenuProvider {
    private var binding: TunnelDetailFragmentBinding? = null
    private var lastState = Tunnel.State.TOGGLE

    override fun onMenuItemSelected(menuItem: MenuItem): Boolean {
        return false
    }

    override fun onCreateMenu(menu: Menu, menuInflater: MenuInflater) {
        menuInflater.inflate(R.menu.tunnel_detail, menu)
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View? {
        super.onCreateView(inflater, container, savedInstanceState)
        binding = TunnelDetailFragmentBinding.inflate(inflater, container, false)
        binding?.executePendingBindings()
        return binding?.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        requireActivity().addMenuProvider(this, viewLifecycleOwner, Lifecycle.State.RESUMED)
        // Scoped to the view: the loop and any in-flight statistics read are cancelled with it, so
        // a late answer can never paint into a destroyed or replaced binding.
        viewLifecycleOwner.lifecycleScope.launch {
            viewLifecycleOwner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                while (true) {
                    updateStats()
                    delay(1000)
                }
            }
        }
    }

    override fun onDestroyView() {
        binding = null
        super.onDestroyView()
    }

    override fun onSelectedTunnelChanged(oldTunnel: ObservableTunnel?, newTunnel: ObservableTunnel?) {
        val binding = binding ?: return
        binding.tunnel = newTunnel
        if (newTunnel == null) {
            binding.config = null
        } else {
            viewLifecycleOwner.lifecycleScope.launch {
                val config = try {
                    newTunnel.getConfigAsync()
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Throwable) {
                    null
                }
                // The selection may have changed while the config was loading.
                if (binding.tunnel === newTunnel) binding.config = config
            }
        }
        lastState = Tunnel.State.TOGGLE
        viewLifecycleOwner.lifecycleScope.launch { updateStats() }
    }

    override fun onViewStateRestored(savedInstanceState: Bundle?) {
        binding ?: return
        binding!!.fragment = this
        onSelectedTunnelChanged(null, selectedTunnel)
        super.onViewStateRestored(savedInstanceState)
    }

    private suspend fun updateStats() {
        val binding = binding ?: return
        val tunnel = binding.tunnel ?: return
        if (!isResumed) return
        val state = tunnel.state
        if (state != Tunnel.State.UP && lastState == state) return
        lastState = state
        // DOWN, a failed read, or statistics from a session that is no longer current: paint nothing.
        val snapshot = try {
            if (state != Tunnel.State.UP) null else tunnel.getStatisticsAsync()
        } catch (e: CancellationException) {
            throw e
        } catch (_: Throwable) {
            null
        }
        val statistics: Statistics? = snapshot?.takeIf { it.isCurrent }
        // Re-checked after the suspension: a replaced view, selection or state must not get old numbers.
        if (this.binding !== binding || binding.tunnel !== tunnel || tunnel.state != state) return
        for (i in 0 until binding.peersLayout.childCount) {
            val peer: TunnelDetailPeerBinding = DataBindingUtil.getBinding(binding.peersLayout.getChildAt(i))
                ?: continue
            val item = peer.item ?: continue
            val peerStats = statistics?.peer(item.publicKey)
            showRow(peer.transferLabel, peer.transferText,
                peerStats?.takeIf { it.rxBytes != 0L || it.txBytes != 0L }?.let {
                    getString(R.string.transfer_rx_tx,
                        QuantityFormatter.formatBytes(it.rxBytes), QuantityFormatter.formatBytes(it.txBytes))
                })
            showRow(peer.latestHandshakeLabel, peer.latestHandshakeText,
                peerStats?.latestHandshakeEpochMillis?.takeIf { it != 0L }?.let(QuantityFormatter::formatEpochAgo))
            // Active endpoint for every peer while UP, with a placeholder until one is applied.
            showRow(peer.activeEndpointLabel, peer.activeEndpointText,
                peerStats?.let { it.appliedEndpoint ?: getString(R.string.not_available) })
            showRow(peer.endpointCandidatesLabel, peer.endpointCandidatesText, endpointCandidatesText(peerStats) { state ->
                when (state) {
                    Statistics.CandidateState.ACTIVE -> getString(R.string.endpoint_candidate_active)
                    Statistics.CandidateState.TRYING -> getString(R.string.endpoint_candidate_trying)
                    Statistics.CandidateState.DEAD -> getString(R.string.endpoint_candidate_dead)
                    Statistics.CandidateState.UNTRIED -> null
                }
            })
        }
    }

    /** One visibility decision per row: a null [text] hides the label together with its value. */
    private fun showRow(label: TextView, value: TextView, text: CharSequence?) {
        if (text != null)
            value.text = text
        val visibility = if (text == null) View.GONE else View.VISIBLE
        label.visibility = visibility
        value.visibility = visibility
    }
}
