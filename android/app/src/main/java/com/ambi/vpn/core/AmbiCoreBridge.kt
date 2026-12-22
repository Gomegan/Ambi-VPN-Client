package com.ambi.vpn.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonElement

class AmbiCoreException(message: String) : IllegalStateException(message)

@Serializable
private data class CmdGetSnapshot(
    val cmd: String = "get_snapshot",
    val refresh_live: Boolean = false,
)

@Serializable
private data class CmdPrepareTunnel(
    val cmd: String = "prepare_tunnel",
    val mode: String? = null,
    val scan_only: Boolean = false,
)

@Serializable
private data class CmdSimple(
    val cmd: String,
)

@Serializable
private data class CmdSetScenario(
    val cmd: String = "set_scenario",
    val scenario: String,
)

@Serializable
private data class CmdSelectMainNode(
    val cmd: String = "select_main_node",
    val tag: String? = null,
    val scenario_override: String? = null,
)

@Serializable
private data class CmdSelectAiNode(
    val cmd: String = "select_ai_node",
    val tag: String? = null,
)

@Serializable
private data class CmdSetNodeRole(
    val cmd: String = "set_node_role",
    val key: String,
    val role: String,
)

@Serializable
private data class CmdAddSubscription(
    val cmd: String = "add_subscription",
    val name: String,
    val source_type: String,
    val url_or_raw: String,
    val ua_profile: String = "happ",
    val custom_ua: String = "",
    val force_reserve: Boolean? = null,
    val allow_http: Boolean = false,
)

@Serializable
private data class CmdUpdateSubscriptionMeta(
    val cmd: String = "update_subscription_meta",
    val id: String,
    val name: String,
    val ua_profile: String,
    val custom_ua: String = "",
    val priority_mode: String,
)

@Serializable
private data class CmdById(
    val cmd: String,
    val id: String,
)

@Serializable
private data class CmdImportDeeplink(
    val cmd: String = "import_deeplink",
    val input: String,
    val allow_http: Boolean = false,
)

@Serializable
private data class CmdSetRoutePolicy(
    val cmd: String = "set_route_policy",
    val policy: String,
)

@Serializable
private data class CmdSetAndroidPackages(
    val cmd: String = "set_android_packages",
    val selected_packages: List<String>,
    val excluded_packages: List<String>,
)

@Serializable
private data class CmdDomainRule(
    val cmd: String,
    val list_name: String,
    val domain: String,
)

@Serializable
private data class CmdUpdateSettings(
    val cmd: String = "update_settings",
    val direct_dns: String,
    val stack: String? = null,
    val device_hwid: String? = null,
    val auto_connect_on_launch: Boolean? = null,
    val auto_update_subscriptions: Boolean? = null,
    val sub_update_interval_hours: Int? = null,
    val allow_insecure_tls: Boolean? = null,
    val force_tls_fragment: Boolean? = null,
    val tun_mtu: Int? = null,
)

@Serializable
private data class CmdStartScan(
    val cmd: String = "start_scan",
    val kind: String? = null,
    val node_tag: String? = null,
)

@Serializable
private data class CmdExportBackup(
    val cmd: String = "export_backup",
    val include_subscriptions: Boolean = false,
)

@Serializable
private data class CmdImportBackup(
    val cmd: String = "import_backup",
    val raw_json: String,
)

@Serializable
private data class CmdReadDiagnostics(
    val cmd: String = "read_diagnostics",
    val max_lines: Int = 120,
)

@Serializable
private data class CmdCheckForUpdate(
    val cmd: String = "check_for_update",
    val current_version: String,
    val use_active_proxy: Boolean = false,
)

@Serializable
private data class CmdUpdaterResolveLatestUrl(
    val cmd: String = "updater_resolve_latest_url",
    val url: String,
    val current_version: String,
    val use_active_proxy: Boolean = false,
)

@Serializable
private data class CmdUpdaterFetchText(
    val cmd: String = "updater_fetch_text",
    val url: String,
    val current_version: String,
    val accept: String? = null,
    val use_active_proxy: Boolean = false,
)

@Serializable
private data class CmdUpdaterDownloadFile(
    val cmd: String = "updater_download_file",
    val url: String,
    val current_version: String,
    val dest_path: String,
    val use_active_proxy: Boolean = false,
)

/**
 * JNI bridge to the Rust `libambi_core.so` (`crates/ambi-android-ffi`) library.
 * Must only be used in the main application process so `:vpn` and `:xray` remain lightweight.
 */
object AmbiCoreBridge {
    init {
        System.loadLibrary("ambi_core")
    }

    @JvmStatic
    external fun nativeInit(dataRoot: String): String

    @JvmStatic
    external fun nativeInvoke(reqJson: String): String

    private inline fun <reified T> decodeEnvelope(raw: String): T {
        val env = try {
            AmbiJson.decodeFromString<ApiEnvelope<T>>(raw)
        } catch (t: Throwable) {
            val fallbackError = runCatching {
                AmbiJson.decodeFromString<ApiEnvelope<JsonElement>>(raw).error
            }.getOrNull()
            throw AmbiCoreException(fallbackError ?: "Ошибка разбора ответа ядра: ${t.message}")
        }
        if (!env.ok || env.data == null) {
            throw AmbiCoreException(env.error ?: "Неизвестная ошибка AmbiCore")
        }
        return env.data
    }

    private suspend inline fun <reified R, reified T> invokeTyped(request: R): T {
        val payload = AmbiJson.encodeToString(request)
        return withContext(Dispatchers.IO) {
            val raw = nativeInvoke(payload)
            decodeEnvelope(raw)
        }
    }

    suspend fun init(dataRoot: String): AppSnapshot = withContext(Dispatchers.IO) {
        decodeEnvelope(nativeInit(dataRoot))
    }

    suspend fun getSnapshot(refreshLive: Boolean = false): AppSnapshot =
        invokeTyped(CmdGetSnapshot(refresh_live = refreshLive))

    suspend fun prepareTunnel(mode: String? = null, scanOnly: Boolean = false): PreparedTunnelPlan =
        invokeTyped(CmdPrepareTunnel(mode = mode, scan_only = scanOnly))

    suspend fun notifyTunnelStopped(): TunnelStoppedResult =
        invokeTyped(CmdSimple("notify_tunnel_stopped"))

    suspend fun setScenario(scenario: String): AppSnapshot =
        invokeTyped(CmdSetScenario(scenario = scenario))

    suspend fun selectMainNode(tag: String?, scenarioOverride: String? = null): AppSnapshot =
        invokeTyped(CmdSelectMainNode(tag = tag, scenario_override = scenarioOverride))

    suspend fun selectAiNode(tag: String?): AppSnapshot =
        invokeTyped(CmdSelectAiNode(tag = tag))

    suspend fun setNodeRole(key: String, role: String): AppSnapshot =
        invokeTyped(CmdSetNodeRole(key = key, role = role))

    suspend fun addSubscription(
        name: String,
        sourceType: String,
        urlOrRaw: String,
        uaProfile: String = "happ",
        customUa: String = "",
        forceReserve: Boolean? = null,
        allowHttp: Boolean = false,
    ): AppSnapshot = invokeTyped(
        CmdAddSubscription(
            name = name,
            source_type = sourceType,
            url_or_raw = urlOrRaw,
            ua_profile = uaProfile,
            custom_ua = customUa,
            force_reserve = forceReserve,
            allow_http = allowHttp,
        ),
    )

    suspend fun updateSubscriptionMeta(
        id: String,
        name: String,
        uaProfile: String,
        customUa: String,
        priorityMode: String,
    ): AppSnapshot = invokeTyped(
        CmdUpdateSubscriptionMeta(
            id = id,
            name = name,
            ua_profile = uaProfile,
            custom_ua = customUa,
            priority_mode = priorityMode,
        ),
    )

    suspend fun refreshSubscription(id: String): AppSnapshot =
        invokeTyped(CmdById(cmd = "refresh_subscription", id = id))

    suspend fun refreshAllSubscriptions(): AppSnapshot =
        invokeTyped(CmdSimple("refresh_all_subscriptions"))

    suspend fun deleteSubscription(id: String): AppSnapshot =
        invokeTyped(CmdById(cmd = "delete_subscription", id = id))

    suspend fun importDeeplink(input: String, allowHttp: Boolean = false): AppSnapshot =
        invokeTyped(CmdImportDeeplink(input = input, allow_http = allowHttp))

    suspend fun setRoutePolicy(policy: String): AppSnapshot =
        invokeTyped(CmdSetRoutePolicy(policy = policy))

    suspend fun setAndroidPackages(
        selectedPackages: List<String>,
        excludedPackages: List<String>,
    ): AppSnapshot = invokeTyped(
        CmdSetAndroidPackages(
            selected_packages = selectedPackages,
            excluded_packages = excludedPackages,
        ),
    )

    suspend fun addDomainRule(listName: String, domain: String): AppSnapshot =
        invokeTyped(CmdDomainRule(cmd = "add_domain_rule", list_name = listName, domain = domain))

    suspend fun removeDomainRule(listName: String, domain: String): AppSnapshot =
        invokeTyped(CmdDomainRule(cmd = "remove_domain_rule", list_name = listName, domain = domain))

    suspend fun resetDomainRules(): AppSnapshot =
        invokeTyped(CmdSimple("reset_domain_rules"))

    suspend fun updateSettings(
        directDns: String,
        stack: String? = null,
        deviceHwid: String? = null,
        autoConnectOnLaunch: Boolean? = null,
        autoUpdateSubscriptions: Boolean? = null,
        subUpdateIntervalHours: Int? = null,
        allowInsecureTls: Boolean? = null,
        forceTlsFragment: Boolean? = null,
        tunMtu: Int? = null,
    ): AppSnapshot = invokeTyped(
        CmdUpdateSettings(
            direct_dns = directDns,
            stack = stack,
            device_hwid = deviceHwid,
            auto_connect_on_launch = autoConnectOnLaunch,
            auto_update_subscriptions = autoUpdateSubscriptions,
            sub_update_interval_hours = subUpdateIntervalHours,
            allow_insecure_tls = allowInsecureTls,
            force_tls_fragment = forceTlsFragment,
            tun_mtu = tunMtu,
        ),
    )

    suspend fun updateGeoRules(): GeoUpdateSummary =
        invokeTyped(CmdSimple("update_geo_rules"))

    suspend fun startScan(kind: String? = null, nodeTag: String? = null): ScanSnapshot =
        invokeTyped(CmdStartScan(kind = kind, node_tag = nodeTag))

    suspend fun stopScan(): ScanSnapshot =
        invokeTyped(CmdSimple("stop_scan"))

    suspend fun getScanSnapshot(): ScanSnapshot =
        invokeTyped(CmdSimple("get_scan_snapshot"))

    suspend fun exportBackup(includeSubscriptions: Boolean = false): BackupExportResult =
        invokeTyped(CmdExportBackup(include_subscriptions = includeSubscriptions))

    suspend fun importBackup(rawJson: String): BackupImportResult =
        invokeTyped(CmdImportBackup(raw_json = rawJson))

    suspend fun regenLocalProxy(): AppSnapshot =
        invokeTyped(CmdSimple("regen_local_proxy"))

    suspend fun checkForUpdate(
        currentVersion: String,
        useActiveProxy: Boolean,
    ): CoreUpdateInfoDto? = invokeTyped<CmdCheckForUpdate, CheckForUpdateResult>(
        CmdCheckForUpdate(
            current_version = currentVersion,
            use_active_proxy = useActiveProxy,
        ),
    ).update

    suspend fun updaterResolveLatestUrl(
        url: String,
        currentVersion: String,
        useActiveProxy: Boolean,
    ): String = invokeTyped<CmdUpdaterResolveLatestUrl, UpdaterResolveResult>(
        CmdUpdaterResolveLatestUrl(
            url = url,
            current_version = currentVersion,
            use_active_proxy = useActiveProxy,
        ),
    ).finalUrl

    suspend fun updaterFetchText(
        url: String,
        currentVersion: String,
        accept: String?,
        useActiveProxy: Boolean,
    ): String = invokeTyped<CmdUpdaterFetchText, UpdaterFetchTextResult>(
        CmdUpdaterFetchText(
            url = url,
            current_version = currentVersion,
            accept = accept,
            use_active_proxy = useActiveProxy,
        ),
    ).text

    suspend fun updaterDownloadFile(
        url: String,
        currentVersion: String,
        destPath: String,
        useActiveProxy: Boolean,
    ): String = invokeTyped<CmdUpdaterDownloadFile, UpdaterDownloadResult>(
        CmdUpdaterDownloadFile(
            url = url,
            current_version = currentVersion,
            dest_path = destPath,
            use_active_proxy = useActiveProxy,
        ),
    ).sha256

    suspend fun readDiagnostics(maxLines: Int = 120): DiagnosticsReport =
        invokeTyped(CmdReadDiagnostics(max_lines = maxLines))
}
