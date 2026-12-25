package com.ambi.vpn.core

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@OptIn(ExperimentalSerializationApi::class)
val AmbiJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    explicitNulls = false
}

@Serializable
data class ApiEnvelope<T>(
    val ok: Boolean,
    val data: T? = null,
    val error: String? = null,
)

object AppModes {
    const val TUN = "tun"
    const val PROXY = "proxy"
}

object TunStacks {
    const val GVISOR = "gvisor"
    const val MIXED = "mixed"
}

object RoutePolicies {
    const val VARIANT_A = "variant_a"
    const val VARIANT_B = "variant_b"
}

object TrafficScenarios {
    const val NORMAL = "normal"
    const val BYPASS = "bypass"
}

object SubscriptionPriorities {
    const val PRIMARY = "primary"
    const val RESERVE = "reserve"
}

object NodeRoles {
    const val EU = "eu"
    const val AI_US = "aius"
    const val BYPASS = "bypass"
    const val VOICE = "voice"
    const val OTHER = "other"
    const val DIRECT = "direct"
}

object RoleOverrides {
    const val AUTO = "auto"
    const val EU = "eu"
    const val AI_US = "aius"
    const val BYPASS = "bypass"
    const val VOICE = "voice"
    const val DIRECT = "direct"
}

@Serializable
data class SubscriptionQuota(
    @SerialName("upload_bytes") val uploadBytes: Long = 0L,
    @SerialName("download_bytes") val downloadBytes: Long = 0L,
    @SerialName("total_bytes") val totalBytes: Long = 0L,
    @SerialName("expire_at") val expireAt: Long? = null,
    @SerialName("fetched_at") val fetchedAt: Long = 0L,
) {
    val usedBytes: Long
        get() = uploadBytes + downloadBytes
}

@Serializable
data class SubscriptionPublicView(
    val id: String,
    val name: String,
    val hasUrl: Boolean = false,
    val nodeCount: Int = 0,
    val updatedAt: Long? = null,
    val lastVia: String = "",
    val lastError: String? = null,
    val uaProfile: String = "happ",
    val customUa: String = "",
    val priority: String = SubscriptionPriorities.PRIMARY,
    val priorityManual: Boolean = false,
    val userinfo: SubscriptionQuota? = null,
    val updateIntervalHours: Int? = null,
)

@Serializable
data class NodePublicView(
    val id: String,
    val key: String,
    val tag: String,
    val rawName: String,
    val displayName: String,
    val countryCode: String = "",
    val countryNameRu: String = "",
    val subscriptionId: String = "",
    val subscriptionName: String = "",
    val isReserve: Boolean = false,
    val server: String = "",
    val port: Int = 0,
    val autoRole: String = NodeRoles.OTHER,
    val role: String = NodeRoles.OTHER,
    val overrideRole: String = RoleOverrides.AUTO,
    val protocol: String = "",
    val needsXrayBridge: Boolean = false,
    val bridgeReason: String? = null,
    val insecureTls: Boolean = false,
)

@Serializable
data class DomainRulesView(
    val direct: List<String> = emptyList(),
    val eu: List<String> = emptyList(),
    val us: List<String> = emptyList(),
    val block: List<String> = emptyList(),
)

@Serializable
data class NodeScanMetrics(
    val tag: String,
    val key: String = "",
    val name: String = "",
    @SerialName("status_text") val statusText: String = "",
    @SerialName("ttfb_ms") val ttfbMs: Long? = null,
    @SerialName("probe_bytes") val probeBytes: Long = 0L,
    @SerialName("anti_tspu_ok") val antiTspuOk: Boolean? = null,
    @SerialName("exit_ip") val exitIp: String? = null,
    val country: String? = null,
    @SerialName("gemini_status") val geminiStatus: String? = null,
    @SerialName("openai_status") val openaiStatus: String? = null,
    @SerialName("phase2_mbps") val phase2Mbps: Double? = null,
    @SerialName("measured_via_bridge") val measuredViaBridge: Boolean? = null,
    @SerialName("udp_ok") val udpOk: Boolean? = null,
    @SerialName("udp_rtt_ms") val udpRttMs: Long? = null,
    @SerialName("udp_jitter_ms") val udpJitterMs: Long? = null,
    @SerialName("udp_loss_pct") val udpLossPct: Int? = null,
    @SerialName("needs_fragment") val needsFragment: Boolean? = null,
)

@Serializable
data class ScanSnapshot(
    val running: Boolean = false,
    val phase: String = "idle",
    val message: String = "",
    val completed: Int = 0,
    val total: Int = 0,
    val results: Map<String, NodeScanMetrics> = emptyMap(),
)

@Serializable
data class AppSnapshot(
    val mode: String = AppModes.TUN,
    val stack: String = TunStacks.GVISOR,
    val routePolicy: String = RoutePolicies.VARIANT_B,
    val activeScenario: String = TrafficScenarios.NORMAL,
    val directDns: String = "77.88.8.8",
    val deviceHwid: String = "",
    val localProxyUser: String = "",
    val localProxyPassword: String = "",
    val localProxyDirty: Boolean = false,
    val autoConnectOnLaunch: Boolean = false,
    val autoUpdateSubscriptions: Boolean = true,
    val subUpdateIntervalHours: Int = 24,
    val allowInsecureTls: Boolean = false,
    val forceTlsFragment: Boolean = false,
    val tunMtu: Int? = null,
    val hasInsecureNodes: Boolean = false,
    val selectedMainTag: String? = null,
    val selectedBypassTag: String? = null,
    val selectedAiTag: String? = null,
    val resolvedEuNow: String? = null,
    val resolvedAiNow: String? = null,
    val resolvedUdpNow: String? = null,
    val aiDelayMs: Long? = null,
    val autoAiTag: String? = null,
    val androidSelectedPackages: List<String> = emptyList(),
    val androidExcludedPackages: List<String> = emptyList(),
    val subscriptions: List<SubscriptionPublicView> = emptyList(),
    val nodes: List<NodePublicView> = emptyList(),
    val domainRules: DomainRulesView = DomainRulesView(),
    val geoUpdatedAt: Long? = null,
    val tunnelRunning: Boolean = false,
    val scanOnly: Boolean = false,
    val clashPort: Int? = null,
    val mixedPort: Int? = null,
    val scan: ScanSnapshot = ScanSnapshot(),
    val appliedPlan: AppliedSelectorPlan? = null,
)

@Serializable
data class AppliedSelectorPlan(
    val activeScenario: String = TrafficScenarios.NORMAL,
    val resolvedEuTarget: String = "auto-eu",
    val resolvedAiTarget: String = "auto-ai",
    val resolvedVoiceTarget: String = "proxy-udp",
    val resolvedUdpTarget: String = "auto-udp",
    val autoModeActive: Boolean = false,
    val autoAiModeActive: Boolean = false,
)

@Serializable
data class PreparedTunnelPlan(
    val singboxConfigPath: String,
    val xrayConfigPath: String? = null,
    val controlFilePath: String,
    val hasXrayBridge: Boolean = false,
    val clashPort: Int,
    val clashSecret: String,
    val mixedPort: Int,
    val testSocksPort: Int,
    val testSocksPassword: String = "",
    val telemetrySocksPort: Int = 0,
    val telemetrySocksUser: String = "",
    val telemetrySocksPassword: String = "",
    val xrayBridgePort: Int,
    val mode: String,
    val routePolicy: String,
    val activeScenario: String,
    val resolvedEuTarget: String,
    val resolvedAiTarget: String,
    val resolvedVoiceTarget: String,
    val resolvedUdpTarget: String = "auto-udp",
    val autoModeActive: Boolean = false,
    val autoAiModeActive: Boolean = false,
    val tunMtu: Int = 1280,
    val androidSelectedPackages: List<String> = emptyList(),
    val androidExcludedPackages: List<String> = emptyList(),
    val normalEuTags: List<String> = emptyList(),
)

@Serializable
data class TunnelStoppedResult(
    val stopped: Boolean = true,
)

@Serializable
data class GeoUpdateSummary(
    val geoipBytes: Long = 0L,
    val geositeBytes: Long = 0L,
    val via: String = "",
    val updatedAt: Long = 0L,
)

@Serializable
data class BackupExportResult(
    val backupJson: String,
)

@Serializable
data class BackupImportResult(
    val appsCount: Int = 0,
    val domainsCount: Int = 0,
    val overridesCount: Int = 0,
    val subscriptionsImported: Int = 0,
)

@Serializable
data class UpdaterResolveResult(
    val finalUrl: String,
)

@Serializable
data class UpdaterFetchTextResult(
    val text: String,
)

@Serializable
data class UpdaterDownloadResult(
    val sha256: String,
)

@Serializable
data class CoreUpdateInfoDto(
    val currentVersion: String = "",
    val latestVersion: String = "",
    val releaseUrl: String = "",
    val notes: String = "",
    val assetName: String = "",
    val downloadUrl: String = "",
    val assetSize: Long = 0L,
    val expectedSha256: String? = null,
)

@Serializable
data class CheckForUpdateResult(
    val update: CoreUpdateInfoDto? = null,
)

@Serializable
data class DiagnosticsReport(
    val tunnelRunning: Boolean = false,
    val mode: String = AppModes.TUN,
    val stack: String = TunStacks.GVISOR,
    val routePolicy: String = RoutePolicies.VARIANT_B,
    val activeScenario: String = TrafficScenarios.NORMAL,
    val directDns: String = "77.88.8.8",
    val singboxLog: String = "",
    val xrayLog: String = "",
    val runnerLog: String = "",
    val reportText: String = "",
)

data class InstalledAppInfo(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
)

enum class TunnelPhase {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    SCAN_ONLY,
    STOPPING,
    ERROR,
}

data class TunnelRuntimeState(
    val phase: TunnelPhase = TunnelPhase.DISCONNECTED,
    val downBps: Long = 0L,
    val upBps: Long = 0L,
    val activeScenario: String = TrafficScenarios.NORMAL,
    val hasXrayBridge: Boolean = false,
    val bypassReason: String? = null,
    val lastError: String? = null,
)
