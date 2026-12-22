package com.ambi.vpn.service

object ServiceIpcContract {
    const val PERMISSION_INTERNAL_IPC = "com.ambi.vpn.permission.INTERNAL_IPC"

    const val ACTION_START_VPN = "com.ambi.vpn.action.START_VPN"
    const val ACTION_START_SCAN_CORE = "com.ambi.vpn.action.START_SCAN_CORE"
    const val ACTION_STOP = "com.ambi.vpn.action.STOP"
    const val ACTION_REQUEST_STOP = "com.ambi.vpn.action.REQUEST_STOP"
    const val ACTION_UI_VISIBILITY = "com.ambi.vpn.action.UI_VISIBILITY"
    const val ACTION_SELECTOR_PLAN_UPDATED = "com.ambi.vpn.action.SELECTOR_PLAN_UPDATED"

    const val EXTRA_PLAN_JSON = "extra_plan_json"
    const val EXTRA_DIRECT_DNS = "extra_direct_dns"
    const val EXTRA_UI_VISIBLE = "extra_ui_visible"
    const val EXTRA_ACTIVE_SCENARIO = "extra_active_scenario"
    const val EXTRA_EU_TARGET = "extra_eu_target"
    const val EXTRA_AI_TARGET = "extra_ai_target"
    const val EXTRA_VOICE_TARGET = "extra_voice_target"
    const val EXTRA_UDP_TARGET = "extra_udp_target"
    const val EXTRA_AUTO_MODE_ACTIVE = "extra_auto_mode_active"
    const val EXTRA_AUTO_AI_MODE_ACTIVE = "extra_auto_ai_mode_active"

    const val ACTION_TUNNEL_STATUS = "com.ambi.vpn.action.TUNNEL_STATUS"
    const val EXTRA_PHASE = "extra_phase"
    const val EXTRA_DOWN_BPS = "extra_down_bps"
    const val EXTRA_UP_BPS = "extra_up_bps"
    const val EXTRA_SCENARIO = "extra_scenario"
    const val EXTRA_HAS_XRAY_BRIDGE = "extra_has_xray_bridge"
    const val EXTRA_BYPASS_REASON = "extra_bypass_reason"
    const val EXTRA_ERROR = "extra_error"

    const val NOTIF_CHANNEL_TUNNEL = "ambi_tunnel_channel"
    const val NOTIF_ID_VPN = 1001
    const val NOTIF_ID_XRAY = 1002

    const val MSG_START_XRAY = 1
    const val MSG_XRAY_RESULT = 2
    const val MSG_STOP_XRAY = 3
    const val MSG_PING_XRAY = 4
    const val MSG_PONG_XRAY = 5

    const val BUNDLE_CONFIG_PATH = "config_path"
    const val BUNDLE_LOG_PATH = "log_path"
    const val BUNDLE_FALLBACK_DNS = "fallback_dns"
    const val BUNDLE_BRIDGE_PORT = "bridge_port"
    const val BUNDLE_OK = "ok"
    const val BUNDLE_ERROR = "error"
    const val BUNDLE_PING_SEQ = "ping_seq"
    const val BUNDLE_DOH_SUMMARY = "doh_summary"
}
