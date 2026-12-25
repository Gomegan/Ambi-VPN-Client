package com.ambi.vpn.service

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import java.net.NetworkInterface

data class PhysicalNetworkSnapshot(
    val network: Network?,
    val ifName: String,
    val ifIndex: Int,
    val cidrsCsv: String,
    val mergedDnsCsv: String,
    val metered: Boolean,
)

/**
 * Tracks the best non-VPN physical network (`NET_CAPABILITY_INTERNET` + `NET_CAPABILITY_NOT_VPN`)
 * across Wi-Fi, Ethernet, and Dual-SIM cellular links, computing both interface metadata and a
 * deduplicated DNS server list `[carrier DNS..., fallbackDns, 8.8.8.8, 1.1.1.1]`.
 */
class PhysicalNetworkTracker(
    context: Context,
    fallbackDns: String,
    private val onChanged: (PhysicalNetworkSnapshot) -> Unit,
) {
    private val cm = context.getSystemService(ConnectivityManager::class.java)
    private val fallbackList: List<String> = parseFallbackDns(fallbackDns)
    private val nonVpnNetworks = LinkedHashMap<Long, Pair<Network, NetworkCapabilities>>()
    private val capabilityScoreKeys = HashMap<Long, Int>()
    private val ifaceIndexCache = HashMap<Pair<Long, String>, Int>()

    @Volatile
    private var lastActiveNonVpnHandle: Long? = null
    private val emitLock = Any()
    private var lastEmittedSignature: String? = null

    @Volatile
    private var callback: ConnectivityManager.NetworkCallback? = null

    fun start(): PhysicalNetworkSnapshot {
        stop()
        seedCurrentNetworks()
        val snap = computeSnapshot()
        synchronized(emitLock) {
            lastEmittedSignature = snapshotSignature(snap)
        }
        onChanged(snap)

        val cmRef = cm ?: return snap
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val caps = cmRef.getNetworkCapabilities(network) ?: return
                val scoreKey = capsScoreKey(caps)
                synchronized(nonVpnNetworks) {
                    nonVpnNetworks[network.networkHandle] = network to caps
                    capabilityScoreKeys[network.networkHandle] = scoreKey
                }
                updateActiveHandleHint(cmRef)
                emitIfChanged()
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val handle = network.networkHandle
                val scoreKey = capsScoreKey(caps)
                val changed = synchronized(nonVpnNetworks) {
                    val prevKey = capabilityScoreKeys[handle]
                    nonVpnNetworks[handle] = network to caps
                    capabilityScoreKeys[handle] = scoreKey
                    prevKey != scoreKey
                }
                if (!changed) {
                    return
                }
                updateActiveHandleHint(cmRef)
                emitIfChanged()
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: android.net.LinkProperties) {
                updateActiveHandleHint(cmRef)
                emitIfChanged()
            }

            override fun onLost(network: Network) {
                val handle = network.networkHandle
                synchronized(nonVpnNetworks) {
                    nonVpnNetworks.remove(handle)
                    capabilityScoreKeys.remove(handle)
                    ifaceIndexCache.keys.removeAll { it.first == handle }
                }
                updateActiveHandleHint(cmRef)
                emitIfChanged()
            }
        }

        callback = cb
        runCatching { cmRef.registerNetworkCallback(request, cb) }
        return snap
    }

    private fun capsScoreKey(caps: NetworkCapabilities): Int {
        var key = 0
        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) key = key or 1
        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) key = key or 2
        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)) key = key or 4
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) key = key or 8
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) key = key or 16
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) key = key or 32
        return key
    }

    private fun snapshotSignature(snap: PhysicalNetworkSnapshot): String {
        val netHandle = snap.network?.networkHandle ?: 0L
        return "$netHandle|${snap.ifName}|${snap.ifIndex}|${snap.cidrsCsv}|${snap.mergedDnsCsv}|${snap.metered}"
    }

    private fun emitIfChanged() {
        val snap = computeSnapshot()
        val sig = snapshotSignature(snap)
        val shouldEmit = synchronized(emitLock) {
            if (sig != lastEmittedSignature) {
                lastEmittedSignature = sig
                true
            } else {
                false
            }
        }
        if (shouldEmit) {
            onChanged(snap)
        }
    }

    fun currentSnapshot(): PhysicalNetworkSnapshot {
        val cmRef = cm
        if (cmRef != null) {
            updateActiveHandleHint(cmRef)
        }
        return computeSnapshot()
    }

    fun stop() {
        val cb = callback
        callback = null
        if (cb != null) {
            runCatching { cm?.unregisterNetworkCallback(cb) }
        }
        synchronized(nonVpnNetworks) {
            nonVpnNetworks.clear()
            capabilityScoreKeys.clear()
            ifaceIndexCache.clear()
        }
        synchronized(emitLock) {
            lastEmittedSignature = null
        }
    }

    @Suppress("DEPRECATION")
    private fun seedCurrentNetworks() {
        val cmRef = cm ?: return
        updateActiveHandleHint(cmRef)
        synchronized(nonVpnNetworks) {
            nonVpnNetworks.clear()
            capabilityScoreKeys.clear()
            for (net in cmRef.allNetworks) {
                val caps = cmRef.getNetworkCapabilities(net) ?: continue
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                ) {
                    nonVpnNetworks[net.networkHandle] = net to caps
                    capabilityScoreKeys[net.networkHandle] = capsScoreKey(caps)
                }
            }
        }
    }

    private fun updateActiveHandleHint(cmRef: ConnectivityManager) {
        val active = cmRef.activeNetwork ?: return
        val caps = cmRef.getNetworkCapabilities(active) ?: return
        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        ) {
            lastActiveNonVpnHandle = active.networkHandle
        }
    }

    private fun computeSnapshot(): PhysicalNetworkSnapshot {
        val cmRef = cm
        val activeHint = lastActiveNonVpnHandle
        val snapshotEntries = synchronized(nonVpnNetworks) {
            nonVpnNetworks.values.toList()
        }
        val chosen = snapshotEntries.maxByOrNull { (net, caps) ->
            var score = 0
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 100
            val lp = cmRef?.getLinkProperties(net)
            val hasDefaultRoute = runCatching { lp?.routes?.any { it.isDefaultRoute } == true }
                .getOrDefault(false)
            if (hasDefaultRoute) score += 50
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)) score += 25
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) score += 40
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) score += 30
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) score += 10
            if (activeHint != null && net.networkHandle == activeHint) score += 12
            score
        }

        if (chosen == null || cmRef == null) {
            return PhysicalNetworkSnapshot(
                network = null,
                ifName = "wlan0",
                ifIndex = 1,
                cidrsCsv = "192.168.1.2/24",
                mergedDnsCsv = mergeDnsServers(emptyList()),
                metered = false,
            )
        }

        val (network, caps) = chosen
        val lp = cmRef.getLinkProperties(network)
        val ifName = lp?.interfaceName?.trim().orEmpty().ifEmpty { "wlan0" }
        val cacheKey = network.networkHandle to ifName
        val ifIndex = synchronized(nonVpnNetworks) { ifaceIndexCache[cacheKey] }
            ?: runCatching { NetworkInterface.getByName(ifName)?.index ?: 1 }
                .getOrDefault(1)
                .also { idx -> synchronized(nonVpnNetworks) { ifaceIndexCache[cacheKey] = idx } }
        val cidrsCsv = lp?.linkAddresses?.mapNotNull { la ->
            val host = la.address?.hostAddress?.substringBefore('%')?.takeIf { it.isNotBlank() }
                ?: return@mapNotNull null
            "$host/${la.prefixLength}"
        }?.joinToString(",").orEmpty().ifEmpty { "192.168.1.2/24" }

        val carrierDns = lp?.dnsServers?.mapNotNull { addr ->
            addr.hostAddress?.substringBefore('%')?.trim()?.takeIf { it.isNotBlank() }
        }.orEmpty()
        val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)

        return PhysicalNetworkSnapshot(
            network = network,
            ifName = ifName,
            ifIndex = ifIndex,
            cidrsCsv = cidrsCsv,
            mergedDnsCsv = mergeDnsServers(carrierDns),
            metered = metered,
        )
    }

    private fun mergeDnsServers(carrierDns: List<String>): String {
        val merged = LinkedHashSet<String>()
        for (ip in carrierDns) {
            val clean = ip.trim()
            if (clean.isNotEmpty() && !clean.startsWith("127.") && clean != "::1") {
                merged.add(clean)
            }
        }
        for (fb in fallbackList) {
            merged.add(fb)
        }
        merged.add("8.8.8.8")
        merged.add("1.1.1.1")
        return merged.joinToString(",")
    }

    private fun parseFallbackDns(raw: String): List<String> {
        val list = raw.split(",")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        return if (list.isEmpty()) listOf("77.88.8.8") else list
    }
}
