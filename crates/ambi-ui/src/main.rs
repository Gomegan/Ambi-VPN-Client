#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app_icons;
mod controller;
mod flags;
mod fonts;
mod icons;
mod platform;
mod win32_tray;

use app_icons::{get_app_icon_png, AppIconCache};
use controller::{
    add_app_rule_exe_impl, add_app_rule_folder_impl, add_domain_rule_impl,
    add_subscription_impl, apply_app_preset_impl, apply_backup_impl,
    auto_refresh_due_subscriptions_impl, build_snapshot, check_desktop_update_async,
    check_live_control, check_tun_conflicts_async, connect_vpn, connect_vpn_profile,
    delete_app_rule_impl,
    delete_subscription_impl, disconnect_vpn, download_and_launch_desktop_update,
    ensure_traffic_and_failover, export_backup_to_file_impl, list_running_processes_async,
    load_and_validate_backup_file, lock_or_recover, open_data_dir_impl,
    open_third_party_notices_impl, open_zashboard_impl, read_diagnostics_logs,
    refresh_all_subscriptions_impl, refresh_clash_resolved_routes, refresh_subscription_impl,
    regenerate_local_proxy_credentials_impl, remove_domain_rule_impl, reset_all_settings_impl,
    reset_device_hwid_impl, reset_network_impl, resolve_conflicts_and_connect_vpn,
    select_ai_node_impl, select_main_node_impl, set_allow_insecure_tls_impl,
    set_auto_connect_on_launch_impl, set_auto_update_subscriptions_impl, set_autostart_impl,
    set_device_hwid_impl, set_direct_dns_impl, set_force_tls_fragment_impl,
    set_minimize_to_tray_impl, set_mode_profile_impl, set_node_role_impl, set_route_policy_impl,
    set_stack_impl, set_sub_update_interval_hours_impl, set_tun_mtu_impl,
    spawn_coexistence_marker_refresh, start_ping_scan_impl,
    start_primary_scan_impl, start_reserve_scan_impl, start_single_speed_test_impl,
    stop_all_watchers, stop_scan_impl, toggle_app_rule_impl, try_classify_clipboard_subscription,
    uninstall_ambi_impl, update_rf_geo_databases_impl, update_subscription_settings_impl,
    AppSnapshot, ResolvedRoutesCache, SharedApp, APP_VERSION,
};
use flags::flag_svg_bytes;
use fonts::font_woff2_bytes;
use icons::{mascot_svg_bytes, MascotState, APP_DEFAULT_SVG};
use platform::{
    acquire_single_instance, apply_win32_chrome_to_tao_window, extract_deeplink_from_args,
    install_panic_hook, SingleInstanceGuard,
};
use rf_vpn_core::coexistence::remove_ambi_coexistence_marker_if_owner;
use rf_vpn_core::conflicts::ConflictReport;
use rf_vpn_core::models::{AppMode, RoleOverride, RoutePolicy, TrafficScenario, TunStack};
use rf_vpn_core::runner::{cleanup_orphan_system_proxy, read_active_control, stop_active, Paths};
use rf_vpn_core::scanner::ScannerManager;
use rf_vpn_core::store::load_state;
use rf_vpn_core::subscriptions::resolve_subscription_input;
use serde::Deserialize;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::window::{Window, WindowBuilder};
use win32_tray::{notify_tray_state, spawn_win32_tray, TrayCommand};
use wry::http::{header::CONTENT_TYPE, Response, StatusCode};
use wry::{WebContext, WebView, WebViewBuilder, WebViewBuilderExtWindows};

const INDEX_HTML: &str = include_str!("../web/index.html");
const TOKENS_CSS: &str = include_str!("../web/tokens.css");
const APP_CSS: &str = include_str!("../web/app.css");
const APP_JS: &str = include_str!("../web/app.js");

#[derive(Debug)]
enum UserEvent {
    Tray(TrayCommand),
    EvalJs(String),
    ExitNow,
}

#[derive(Debug, Deserialize)]
struct IpcEnvelope {
    id: u64,
    cmd: String,
    #[serde(default)]
    payload: Value,
}

struct ActiveWindow {
    window: Window,
    webview: WebView,
}

fn read_file_mtime(path: &std::path::Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok().and_then(|m| m.modified().ok())
}

fn stop_traffic_watcher(shared: &SharedApp) {
    stop_all_watchers(shared);
}

async fn refresh_and_build_snapshot(shared: Arc<SharedApp>) -> AppSnapshot {
    let paths = shared.paths.clone();
    let ctrl_opt = tokio::task::spawn_blocking(move || check_live_control(&paths))
        .await
        .ok()
        .flatten();
    if let Some(ctrl) = ctrl_opt {
        refresh_clash_resolved_routes(&shared, &ctrl).await;
        ensure_traffic_and_failover(&shared, &ctrl);
    } else {
        stop_traffic_watcher(&shared);
        *lock_or_recover(&shared.resolved_routes) = ResolvedRoutesCache::default();
    }
    let snap = tokio::task::spawn_blocking(move || build_snapshot(&shared))
        .await
        .expect("snapshot worker failed");
    notify_tray_state(
        snap.connected,
        snap.active_mode,
        snap.active_local_proxy_only,
        snap.auto_failover_bypass || snap.active_scenario == TrafficScenario::Bypass,
        snap.busy,
    );
    snap
}

fn push_event_js(proxy: &EventLoopProxy<UserEvent>, event_type: &str, data: &Value) {
    let type_json = serde_json::to_string(event_type).unwrap_or_else(|_| "\"noop\"".to_string());
    let data_json = serde_json::to_string(data).unwrap_or_else(|_| "null".to_string());
    let _ = proxy.send_event(UserEvent::EvalJs(format!(
        "window.__ambiEvent && window.__ambiEvent({type_json}, {data_json});"
    )));
}

fn push_snapshot_bg(shared: Arc<SharedApp>, proxy: EventLoopProxy<UserEvent>) {
    tokio::spawn(async move {
        let snap = refresh_and_build_snapshot(shared).await;
        if let Ok(val) = serde_json::to_value(&snap) {
            push_event_js(&proxy, "snapshot", &val);
        }
    });
}

fn push_rpc_result(proxy: &EventLoopProxy<UserEvent>, id: u64, res: Result<Value, String>) {
    let js = match res {
        Ok(val) => {
            let v = serde_json::to_string(&val).unwrap_or_else(|_| "null".to_string());
            format!("window.__ambiRpcResolve && window.__ambiRpcResolve({id}, true, {v});")
        }
        Err(err) => {
            let e = serde_json::to_string(&err).unwrap_or_else(|_| "\"Ошибка\"".to_string());
            format!("window.__ambiRpcResolve && window.__ambiRpcResolve({id}, false, {e});")
        }
    };
    let _ = proxy.send_event(UserEvent::EvalJs(js));
}

fn build_http_response(
    status: StatusCode,
    mime: &str,
    body: Cow<'static, [u8]>,
) -> Response<Cow<'static, [u8]>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, mime)
        .header("Cache-Control", "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .header(
            "Content-Security-Policy",
            "default-src 'self' http://ambi.localhost; font-src 'self' http://ambi.localhost; img-src 'self' http://ambi.localhost data:; style-src 'self' http://ambi.localhost 'unsafe-inline'; script-src 'self' http://ambi.localhost; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        )
        .body(body)
        .unwrap_or_else(|_| Response::new(Cow::Borrowed(b"")))
}

fn percent_decode_path_segment(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn handle_static_custom_protocol(path: &str) -> Option<Response<Cow<'static, [u8]>>> {
    if path == "/" || path == "/index.html" {
        return Some(build_http_response(
            StatusCode::OK,
            "text/html; charset=utf-8",
            Cow::Borrowed(INDEX_HTML.as_bytes()),
        ));
    }
    if path == "/tokens.css" {
        return Some(build_http_response(
            StatusCode::OK,
            "text/css; charset=utf-8",
            Cow::Borrowed(TOKENS_CSS.as_bytes()),
        ));
    }
    if path == "/app.css" {
        return Some(build_http_response(
            StatusCode::OK,
            "text/css; charset=utf-8",
            Cow::Borrowed(APP_CSS.as_bytes()),
        ));
    }
    if let Some(font_name) = path.strip_prefix("/fonts/") {
        if let Some(bytes) = font_woff2_bytes(font_name) {
            return Some(build_http_response(StatusCode::OK, "font/woff2", Cow::Borrowed(bytes)));
        }
        return Some(build_http_response(StatusCode::NOT_FOUND, "text/plain", Cow::Borrowed(b"Not Found")));
    }
    if path == "/app.js" {
        return Some(build_http_response(
            StatusCode::OK,
            "application/javascript; charset=utf-8",
            Cow::Borrowed(APP_JS.as_bytes()),
        ));
    }
    if let Some(state_name) = path.strip_prefix("/mascot/") {
        let state = match state_name {
            "normal.svg" => MascotState::Normal,
            "bypass.svg" => MascotState::Bypass,
            _ => MascotState::Off,
        };
        return Some(build_http_response(
            StatusCode::OK,
            "image/svg+xml; charset=utf-8",
            Cow::Borrowed(mascot_svg_bytes(state)),
        ));
    }
    if path == "/icon-default.svg" {
        return Some(build_http_response(
            StatusCode::OK,
            "image/svg+xml; charset=utf-8",
            Cow::Borrowed(APP_DEFAULT_SVG),
        ));
    }
    if let Some(rest) = path.strip_prefix("/flag/") {
        let code = rest.strip_suffix(".svg").unwrap_or(rest);
        return Some(build_http_response(
            StatusCode::OK,
            "image/svg+xml; charset=utf-8",
            Cow::Borrowed(flag_svg_bytes(code)),
        ));
    }
    None
}

fn is_safe_icon_request_target(decoded: &str) -> bool {
    let trimmed = decoded.trim().trim_matches('"');
    if trimmed.is_empty()
        || trimmed.len() > 260
        || trimmed.contains("..")
        || trimmed.starts_with(r"\\")
        || trimmed.starts_with("//")
        || trimmed.chars().any(|c| c.is_control())
    {
        return false;
    }
    trimmed.to_ascii_lowercase().ends_with(".exe")
}

fn create_main_window(
    event_loop: &tao::event_loop::EventLoopWindowTarget<UserEvent>,
    web_context: &mut WebContext,
    shared: Arc<SharedApp>,
    proxy: EventLoopProxy<UserEvent>,
    rt_handle: tokio::runtime::Handle,
) -> Result<ActiveWindow, String> {
    let window = WindowBuilder::new()
        .with_title("Ambi")
        .with_inner_size(LogicalSize::new(980.0, 680.0))
        .with_min_inner_size(LogicalSize::new(880.0, 560.0))
        .with_visible(false)
        .build(event_loop)
        .map_err(|e| format!("Не удалось создать окно: {e}"))?;

    apply_win32_chrome_to_tao_window(&window);

    WEBVIEW_READY.store(false, Ordering::SeqCst);
    let shared_proto = Arc::clone(&shared);
    let shared_ipc = Arc::clone(&shared);
    let proxy_ipc = proxy.clone();
    let rt_proto = rt_handle.clone();
    let rt_ipc = rt_handle.clone();

    let webview = WebViewBuilder::new_with_web_context(web_context)
        .with_background_color((13, 13, 15, 255))
        .with_devtools(cfg!(debug_assertions))
        .with_browser_accelerator_keys(cfg!(debug_assertions))
        .with_hotkeys_zoom(false)
        .with_navigation_handler(|uri| {
            let low = uri.to_ascii_lowercase();
            low == "http://ambi.localhost" || low.starts_with("http://ambi.localhost/")
        })
        .with_new_window_req_handler(|_, _| wry::NewWindowResponse::Deny)
        .with_drag_drop_handler(|_| true)
        .with_additional_browser_args(
            "--disable-extensions --disable-background-networking --disable-component-update --disable-sync --disable-features=msEdgeOnRamp,msSmartScreenProtection,Translate,MediaRouter,OptimizationHints,InterestFeedContentSuggestions --js-flags=--max-old-space-size=64",
        )
        .with_asynchronous_custom_protocol("ambi".into(), move |_id, req, responder| {
            let path = req.uri().path();
            if let Some(resp) = handle_static_custom_protocol(path) {
                responder.respond(resp);
                return;
            }
            if let Some(rest) = path.strip_prefix("/icon/") {
                let encoded = rest.strip_suffix(".png").unwrap_or(rest);
                let decoded = percent_decode_path_segment(encoded);
                if !is_safe_icon_request_target(&decoded) {
                    responder.respond(build_http_response(
                        StatusCode::OK,
                        "image/svg+xml; charset=utf-8",
                        Cow::Borrowed(APP_DEFAULT_SVG),
                    ));
                    return;
                }
                let sh = Arc::clone(&shared_proto);
                rt_proto.spawn_blocking(move || {
                    let resp = if let Some(png) = get_app_icon_png(&decoded, &sh.app_icons_cache) {
                        build_http_response(StatusCode::OK, "image/png", Cow::Owned(png))
                    } else {
                        build_http_response(
                            StatusCode::OK,
                            "image/svg+xml; charset=utf-8",
                            Cow::Borrowed(APP_DEFAULT_SVG),
                        )
                    };
                    responder.respond(resp);
                });
                return;
            }
            responder.respond(build_http_response(
                StatusCode::NOT_FOUND,
                "text/plain",
                Cow::Borrowed(b"Not Found"),
            ));
        })
        .with_url("http://ambi.localhost/")
        .with_ipc_handler(move |req| {
            let origin = req.uri().to_string().to_ascii_lowercase();
            if origin != "http://ambi.localhost" && !origin.starts_with("http://ambi.localhost/") {
                return;
            }
            let raw = req.body().clone();
            let sh = Arc::clone(&shared_ipc);
            let px = proxy_ipc.clone();
            rt_ipc.spawn(async move {
                handle_ipc_message(sh, px, raw).await;
            });
        })
        .build(&window)
        .map_err(|e| format!("Не удалось инициализировать WebView2: {e}"))?;

    window.set_visible(true);
    window.set_focus();
    Ok(ActiveWindow { window, webview })
}

fn parse_mode_profile_str(s: Option<&str>) -> Option<(AppMode, Option<bool>)> {
    match s?.trim().to_ascii_lowercase().as_str() {
        "tun" => Some((AppMode::Tun, None)),
        "proxy" | "sysproxy" => Some((AppMode::Proxy, Some(false))),
        "proxy_only" | "local_proxy" => Some((AppMode::Proxy, Some(true))),
        _ => None,
    }
}

fn parse_mode_str(s: Option<&str>) -> Option<AppMode> {
    parse_mode_profile_str(s).map(|(m, _)| m)
}

fn parse_stack_str(s: Option<&str>) -> Option<TunStack> {
    match s?.trim().to_ascii_lowercase().as_str() {
        "gvisor" => Some(TunStack::Gvisor),
        "mixed" => Some(TunStack::Mixed),
        "system" => Some(TunStack::System),
        _ => None,
    }
}

fn parse_policy_str(s: Option<&str>) -> Option<RoutePolicy> {
    match s?.trim().to_ascii_lowercase().as_str() {
        "variant_a" | "a" => Some(RoutePolicy::VariantA),
        "variant_b" | "b" => Some(RoutePolicy::VariantB),
        _ => None,
    }
}

fn parse_force_reserve_str(s: Option<&str>) -> Option<bool> {
    match s.unwrap_or("auto").trim().to_ascii_lowercase().as_str() {
        "primary" => Some(false),
        "reserve" => Some(true),
        _ => None,
    }
}

fn parse_role_override_str(s: Option<&str>) -> RoleOverride {
    match s.unwrap_or("auto").trim().to_ascii_lowercase().as_str() {
        "eu" => RoleOverride::Eu,
        "ai_us" | "aius" => RoleOverride::AiUs,
        "bypass" => RoleOverride::Bypass,
        "voice" => RoleOverride::Voice,
        "direct" => RoleOverride::Direct,
        _ => RoleOverride::Auto,
    }
}

async fn handle_ipc_message(
    shared: Arc<SharedApp>,
    proxy: EventLoopProxy<UserEvent>,
    raw: String,
) {
    let Ok(env) = serde_json::from_str::<IpcEnvelope>(&raw) else {
        return;
    };
    let id = env.id;
    let res = dispatch_ipc(shared, proxy.clone(), env.cmd, env.payload).await;
    push_rpc_result(&proxy, id, res);
}

async fn dispatch_ipc(
    shared: Arc<SharedApp>,
    proxy: EventLoopProxy<UserEvent>,
    cmd: String,
    p: Value,
) -> Result<Value, String> {
    match cmd.as_str() {
        "ready" => {
            WEBVIEW_READY.store(true, Ordering::SeqCst);
            let snap = refresh_and_build_snapshot(Arc::clone(&shared)).await;
            let val = serde_json::to_value(&snap).unwrap_or(Value::Null);
            // Replay cached update banner / pending conflict prompt if window was reopened from tray
            if let Some(info) = lock_or_recover(&shared.pending_update).clone() {
                if let Ok(v) = serde_json::to_value(&info) {
                    push_event_js(&proxy, "update_available", &v);
                }
            }
            if let Some(conflicts_val) = lock_or_recover(&shared.pending_tun_conflicts).take() {
                push_event_js(&proxy, "tun_conflicts", &conflicts_val);
            }
            if let Some(link) = PENDING_DEEPLINK.lock().ok().and_then(|mut g| g.take()) {
                push_event_js(&proxy, "deeplink", &Value::String(link));
            }
            Ok(json!({ "version": APP_VERSION, "snapshot": val }))
        }

        "get_snapshot" => {
            let snap = refresh_and_build_snapshot(Arc::clone(&shared)).await;
            Ok(serde_json::to_value(&snap).unwrap_or(Value::Null))
        }

        "connect" => {
            let (mode, lp_opt) = parse_mode_profile_str(p.get("mode").and_then(|v| v.as_str()))
                .unwrap_or_else(|| {
                    let _g = shared.lock_state();
                    let s = load_state(&shared.paths);
                    (s.mode, Some(s.local_proxy_only))
                });
            if mode == AppMode::Tun {
                let report = check_tun_conflicts_async(Arc::clone(&shared)).await;
                if !report.is_empty() {
                    return Ok(json!({ "conflicts": report, "mode": mode }));
                }
            }
            let r = connect_vpn_profile(Arc::clone(&shared), Some(mode), lp_opt).await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| json!({ "connected": true }))
        }

        "resolve_conflicts_and_connect" => {
            let mode = parse_mode_str(p.get("mode").and_then(|v| v.as_str())).unwrap_or(AppMode::Tun);
            let report: ConflictReport = p
                .get("report")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let r = resolve_conflicts_and_connect_vpn(Arc::clone(&shared), mode, report).await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|warn| json!({ "warning": warn }))
        }

        "connect_ignoring_conflicts" => {
            let mode = parse_mode_str(p.get("mode").and_then(|v| v.as_str())).unwrap_or(AppMode::Tun);
            let r = connect_vpn(Arc::clone(&shared), Some(mode)).await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| json!({ "connected": true }))
        }

        "disconnect" => {
            let r = disconnect_vpn(Arc::clone(&shared)).await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "reconnect" | "reconnect_tun" => {
            let (mode, lp_opt) = parse_mode_profile_str(p.get("mode").and_then(|v| v.as_str()))
                .unwrap_or_else(|| {
                    let _g = shared.lock_state();
                    let s = load_state(&shared.paths);
                    (s.mode, Some(s.local_proxy_only))
                });
            if mode == AppMode::Tun {
                let report = check_tun_conflicts_async(Arc::clone(&shared)).await;
                if !report.is_empty() {
                    return Ok(json!({ "conflicts": report, "mode": mode }));
                }
            }
            // Perform atomic stop + restart inside `connect_vpn_profile` under a single `busy` lock
            // so disconnect errors or races cannot leave the user silently disconnected.
            let r = connect_vpn_profile(Arc::clone(&shared), Some(mode), lp_opt).await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| json!({ "connected": true }))
        }

        "select_main_node" => {
            let tag = p
                .get("tag")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let r = select_main_node_impl(Arc::clone(&shared), tag, None).await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "select_ai_node" => {
            let tag = p
                .get("tag")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let r = select_ai_node_impl(Arc::clone(&shared), tag).await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "quick_add_subscription_clipboard" => {
            // Security & privacy: never auto-fetch clipboard URLs (avoid leaking x-hwid to random URLs).
            // Only classify the clipboard text and return prefill fields for explicit user confirmation.
            let raw_clip = clipboard_win::get_clipboard_string().unwrap_or_default();
            match try_classify_clipboard_subscription(&raw_clip) {
                Some((is_url, clean)) => {
                    let ua_prof = if clean.to_ascii_lowercase().starts_with("incy://") {
                        "incy"
                    } else {
                        "happ"
                    };
                    let suggested_name = if is_url {
                        resolve_subscription_input(&clean)
                            .ok()
                            .and_then(|r| r.suggested_name)
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    Ok(json!({
                        "detected": true,
                        "is_raw": !is_url,
                        "clipboard": clean,
                        "name": suggested_name,
                        "ua_profile": ua_prof,
                    }))
                }
                None => Ok(json!({
                    "detected": false,
                    "is_raw": false,
                    "clipboard": "",
                    "name": "",
                    "ua_profile": "happ",
                })),
            }
        }

        "parse_deeplink" => {
            let link = p.get("link").and_then(|v| v.as_str()).unwrap_or("").trim();
            let is_incy = link.to_ascii_lowercase().starts_with("incy://");
            let suggested_name = resolve_subscription_input(link)
                .ok()
                .and_then(|r| r.suggested_name)
                .unwrap_or_default();
            Ok(json!({
                "name": suggested_name,
                "url": link,
                "ua_profile": if is_incy { "incy" } else { "happ" },
            }))
        }

        "add_subscription" => {
            let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let is_raw = p.get("is_raw").and_then(|v| v.as_bool()).unwrap_or(false);
            let url_or_raw = p.get("url_or_raw").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let ua_profile = p.get("ua_profile").and_then(|v| v.as_str()).unwrap_or("happ").to_string();
            let custom_ua = p.get("custom_ua").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let force_reserve = parse_force_reserve_str(p.get("priority").and_then(|v| v.as_str()));
            let allow_http = p.get("allow_http").and_then(|v| v.as_bool()).unwrap_or(false);
            let r = add_subscription_impl(
                Arc::clone(&shared),
                name,
                if is_raw { "raw" } else { "url" }.to_string(),
                url_or_raw,
                ua_profile,
                custom_ua,
                force_reserve,
                allow_http,
            )
            .await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "update_subscription" => {
            let sub_id = p.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let url_raw = p.get("url_or_raw").and_then(|v| v.as_str()).unwrap_or("").trim();
            let new_url_opt = if url_raw.is_empty() {
                None
            } else {
                Some(url_raw.to_string())
            };
            let ua_profile = p.get("ua_profile").and_then(|v| v.as_str()).unwrap_or("happ").to_string();
            let custom_ua = p.get("custom_ua").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let force_reserve = parse_force_reserve_str(p.get("priority").and_then(|v| v.as_str()));
            let allow_http = p.get("allow_http").and_then(|v| v.as_bool()).unwrap_or(false);
            let r = update_subscription_settings_impl(
                Arc::clone(&shared),
                sub_id,
                name,
                ua_profile,
                custom_ua,
                new_url_opt,
                force_reserve,
                allow_http,
            )
            .await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "refresh_subscription" => {
            let sub_id = p.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let r = refresh_subscription_impl(Arc::clone(&shared), sub_id).await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "refresh_all_subscriptions" => {
            let r = refresh_all_subscriptions_impl(Arc::clone(&shared)).await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "delete_subscription" => {
            let sub_id = p.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let r = delete_subscription_impl(&shared, sub_id);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "set_node_role" => {
            let key = p.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let role = parse_role_override_str(p.get("role").and_then(|v| v.as_str()));
            let r = set_node_role_impl(&shared, key, role);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "start_ping_scan" => {
            let r = start_ping_scan_impl(&shared);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "start_primary_scan" => {
            let r = start_primary_scan_impl(&shared);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "start_reserve_scan" => {
            let r = start_reserve_scan_impl(&shared);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "start_single_test" => {
            let tag = p.get("tag").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let r = start_single_speed_test_impl(&shared, tag);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "stop_scan" => {
            stop_scan_impl(&shared);
            push_snapshot_bg(shared, proxy.clone());
            Ok(Value::Null)
        }

        "set_route_policy" => {
            let Some(pol) = parse_policy_str(p.get("policy").and_then(|v| v.as_str())) else {
                return Err("Некорректная политика маршрута".into());
            };
            let r = set_route_policy_impl(&shared, pol);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "list_running_processes" => {
            let procs = list_running_processes_async().await?;
            Ok(serde_json::to_value(&procs).unwrap_or(Value::Array(vec![])))
        }

        "add_app_exe" => {
            let exe = p.get("exe").and_then(|v| v.as_str()).unwrap_or("");
            let display = p.get("display").and_then(|v| v.as_str());
            let r = add_app_rule_exe_impl(&shared, exe, display);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "pick_exe_file" => {
            let picked = tokio::task::spawn_blocking(|| {
                rfd::FileDialog::new()
                    .add_filter("Программы (*.exe)", &["exe"])
                    .pick_file()
            })
            .await
            .ok()
            .flatten();
            if let Some(path) = picked {
                let exe = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_string();
                let r = add_app_rule_exe_impl(&shared, &exe, None);
                push_snapshot_bg(shared, proxy.clone());
                r.map(|_| json!({ "added": true }))
            } else {
                Ok(json!({ "added": false }))
            }
        }

        "pick_folder" => {
            let picked = tokio::task::spawn_blocking(|| rfd::FileDialog::new().pick_folder())
                .await
                .ok()
                .flatten();
            if let Some(path) = picked {
                let r = add_app_rule_folder_impl(&shared, &path.to_string_lossy());
                push_snapshot_bg(shared, proxy.clone());
                r.map(|_| json!({ "added": true }))
            } else {
                Ok(json!({ "added": false }))
            }
        }

        "apply_app_preset" => {
            let preset_id = match p.get("preset").and_then(|v| v.as_str()).unwrap_or("") {
                "browsers" => rf_vpn_core::app_rules::AppPresetId::Browsers,
                "messengers" => rf_vpn_core::app_rules::AppPresetId::Messengers,
                "terminals" => rf_vpn_core::app_rules::AppPresetId::Terminals,
                "games" => rf_vpn_core::app_rules::AppPresetId::Games,
                "torrents" => rf_vpn_core::app_rules::AppPresetId::Torrents,
                _ => return Err("Неизвестный набор программ".into()),
            };
            let r = apply_app_preset_impl(&shared, preset_id);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|added| json!({ "added": added }))
        }

        "toggle_app_rule" => {
            let rule_id = p.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let enabled = p.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
            let r = toggle_app_rule_impl(&shared, rule_id, enabled);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "delete_app_rule" => {
            let rule_id = p.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let r = delete_app_rule_impl(&shared, rule_id);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "add_domain_rule" => {
            let cat = p.get("category").and_then(|v| v.as_str()).unwrap_or("direct").to_string();
            let domain = p.get("domain").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let r = add_domain_rule_impl(Arc::clone(&shared), cat, domain).await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| json!({ "ok": true }))
        }

        "remove_domain_rule" => {
            let cat = p.get("category").and_then(|v| v.as_str()).unwrap_or("direct").to_string();
            let domain = p.get("domain").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let r = remove_domain_rule_impl(Arc::clone(&shared), cat, domain).await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "set_mode" => {
            let Some((m, lp_opt)) = parse_mode_profile_str(p.get("mode").and_then(|v| v.as_str()))
            else {
                return Err("Некорректный режим".into());
            };
            let r = set_mode_profile_impl(&shared, m, lp_opt);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "set_stack" => {
            let Some(st) = parse_stack_str(p.get("stack").and_then(|v| v.as_str())) else {
                return Err("Некорректный стек TUN".into());
            };
            let r = set_stack_impl(&shared, st);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "set_direct_dns" => {
            let dns = p.get("dns").and_then(|v| v.as_str()).unwrap_or("");
            let r = set_direct_dns_impl(&shared, dns);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|norm| json!({ "dns": norm }))
        }

        "set_hwid" => {
            let hwid = p.get("hwid").and_then(|v| v.as_str()).unwrap_or("");
            let r = set_device_hwid_impl(&shared, hwid);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|norm| json!({ "hwid": norm }))
        }

        "reset_hwid" => {
            let r = reset_device_hwid_impl(&shared);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|norm| json!({ "hwid": norm }))
        }

        "regen_local_proxy" => {
            let r = regenerate_local_proxy_credentials_impl(&shared);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|(username, password)| json!({ "username": username, "password": password }))
        }

        "set_minimize_to_tray" => {
            let val = p.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
            let r = set_minimize_to_tray_impl(&shared, val);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "set_auto_connect" => {
            let val = p.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
            let r = set_auto_connect_on_launch_impl(&shared, val);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "set_autostart" => {
            let val = p.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
            let r = set_autostart_impl(val);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "set_auto_update_subs" => {
            let val = p.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
            let r = set_auto_update_subscriptions_impl(&shared, val);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "set_sub_update_interval" => {
            let hours = match p.get("hours") {
                Some(v) => v
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| "Некорректный интервал обновления".to_string())?,
                None => 24,
            };
            let r = set_sub_update_interval_hours_impl(&shared, hours);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "set_allow_insecure_tls" => {
            let val = p.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
            let r = set_allow_insecure_tls_impl(&shared, val);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "set_force_tls_fragment" => {
            let val = p.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
            let r = set_force_tls_fragment_impl(&shared, val);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "set_tun_mtu" => {
            let mtu_opt = match p.get("mtu") {
                None | Some(Value::Null) => None,
                Some(v) => {
                    let raw = v
                        .as_u64()
                        .ok_or_else(|| "Некорректное значение MTU".to_string())?;
                    if raw == 0 {
                        None
                    } else {
                        Some(
                            u16::try_from(raw)
                                .map_err(|_| "Некорректное значение MTU".to_string())?,
                        )
                    }
                }
            };
            let r = set_tun_mtu_impl(&shared, mtu_opt);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "update_geo_databases" => {
            let r = update_rf_geo_databases_impl(Arc::clone(&shared)).await;
            push_snapshot_bg(shared, proxy.clone());
            r.map(|msg| json!({ "message": msg }))
        }

        "export_backup" => {
            let include_subs = p.get("include_subs").and_then(|v| v.as_bool()).unwrap_or(false);
            let picked = tokio::task::spawn_blocking(|| {
                rfd::FileDialog::new()
                    .add_filter("Резервная копия Ambi (*.json)", &["json"])
                    .set_file_name("ambi-backup.json")
                    .save_file()
            })
            .await
            .ok()
            .flatten();
            if let Some(path) = picked {
                let r = export_backup_to_file_impl(&shared, &path, include_subs);
                r.map(|_| json!({ "saved": true, "path": path.display().to_string() }))
            } else {
                Ok(json!({ "saved": false }))
            }
        }

        "pick_import_backup" => {
            let picked = tokio::task::spawn_blocking(|| {
                rfd::FileDialog::new()
                    .add_filter("Резервная копия Ambi (*.json)", &["json"])
                    .pick_file()
            })
            .await
            .ok()
            .flatten();
            if let Some(path) = picked {
                let (_, summary) = load_and_validate_backup_file(&path)?;
                *lock_or_recover(&shared.pending_backup_path) = Some(path.clone());
                Ok(json!({
                    "picked": true,
                    "filename": path.file_name().and_then(|n| n.to_str()).unwrap_or("backup.json"),
                    "summary": {
                        "apps_count": summary.apps_count,
                        "domains_count": summary.domains_count,
                        "overrides_count": summary.overrides_count,
                        "subscriptions_imported": summary.subscriptions_imported,
                    }
                }))
            } else {
                *lock_or_recover(&shared.pending_backup_path) = None;
                Ok(json!({ "picked": false }))
            }
        }

        "apply_import_backup" => {
            // Security: only read the file explicitly selected by the user in native rfd FileDialog.
            let path = lock_or_recover(&shared.pending_backup_path)
                .take()
                .ok_or_else(|| "Сначала выберите файл резервной копии".to_string())?;
            let (backup, _) = load_and_validate_backup_file(&path)?;
            let r = apply_backup_impl(&shared, backup);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|msg| json!({ "message": msg }))
        }

        "reset_all_settings" => {
            let delete_subs = p.get("delete_subscriptions").and_then(|v| v.as_bool()).unwrap_or(false);
            let r = reset_all_settings_impl(&shared, delete_subs);
            push_snapshot_bg(shared, proxy.clone());
            r.map(|_| Value::Null)
        }

        "uninstall_ambi" => {
            let launched = uninstall_ambi_impl(&shared)?;
            if launched {
                shared.exit_requested.store(true, Ordering::SeqCst);
                let _ = proxy.send_event(UserEvent::ExitNow);
            }
            Ok(json!({ "launched": launched }))
        }

        "load_diagnostics_logs" => {
            let sh = Arc::clone(&shared);
            let logs = tokio::task::spawn_blocking(move || read_diagnostics_logs(&sh))
                .await
                .map_err(|e| format!("{e}"))?;
            Ok(serde_json::to_value(&logs).unwrap_or(Value::Null))
        }

        "copy_text" => {
            let txt = p.get("text").and_then(|v| v.as_str()).unwrap_or("");
            clipboard_win::set_clipboard_string(txt)
                .map_err(|e| format!("Не удалось скопировать в буфер обмена: {e}"))?;
            Ok(Value::Null)
        }

        "read_clipboard" => {
            let txt = clipboard_win::get_clipboard_string().unwrap_or_default();
            Ok(Value::String(txt))
        }

        "open_data_dir" => {
            open_data_dir_impl(&shared);
            Ok(Value::Null)
        }

        "open_zashboard" => {
            let r = open_zashboard_impl(&shared);
            r.map(|_| Value::Null)
        }

        "reset_network" => {
            let r = reset_network_impl(&shared);
            r.map(|_| Value::Null)
        }

        "open_third_party_notices" => {
            let r = open_third_party_notices_impl(&shared);
            r.map(|_| Value::Null)
        }

        "check_updates" => {
            let res = check_desktop_update_async(Arc::clone(&shared)).await?;
            *lock_or_recover(&shared.pending_update) = res.clone();
            Ok(serde_json::to_value(&res).unwrap_or(Value::Null))
        }

        "install_update" => {
            // Security: never trust UpdateInfo (download_url/asset_name/expected_sha256) from WebView IPC.
            // Always install the verified UpdateInfo stored in Rust state by check_updates.
            let info = lock_or_recover(&shared.pending_update)
                .clone()
                .ok_or_else(|| "Нет проверенного обновления. Сначала проверьте наличие обновлений.".to_string())?;
            download_and_launch_desktop_update(Arc::clone(&shared), info).await?;
            shared.exit_requested.store(true, Ordering::SeqCst);
            let _ = proxy.send_event(UserEvent::ExitNow);
            Ok(Value::Null)
        }

        "force_exit" => {
            shared.exit_requested.store(true, Ordering::SeqCst);
            let _ = proxy.send_event(UserEvent::ExitNow);
            Ok(Value::Null)
        }

        other => Err(format!("Неизвестная команда: {other}")),
    }
}

static PENDING_DEEPLINK: Mutex<Option<String>> = Mutex::new(None);
static WINDOW_VISIBLE_FLAG: AtomicBool = AtomicBool::new(false);
static WEBVIEW_READY: AtomicBool = AtomicBool::new(false);

fn ui_is_ready() -> bool {
    WINDOW_VISIBLE_FLAG.load(Ordering::Relaxed) && WEBVIEW_READY.load(Ordering::Relaxed)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let boot_deeplink = extract_deeplink_from_args(&args);
    let start_minimized = args
        .iter()
        .any(|a| a == "--autostart" || a == "--minimized")
        && boot_deeplink.is_none();

    let _single_instance: SingleInstanceGuard =
        match acquire_single_instance(!start_minimized, boot_deeplink.as_deref()) {
            Some(g) => g,
            None => return,
        };

    if let Some(link) = boot_deeplink {
        if let Ok(mut g) = PENDING_DEEPLINK.lock() {
            *g = Some(link);
        }
    }

    let paths = match Paths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Ошибка инициализации путей Ambi: {e}");
            std::process::exit(1);
        }
    };

    install_panic_hook(paths.runtime_dir.join("crash.log"));
    let _ = std::fs::remove_file(&paths.tray_log);
    let _ = cleanup_orphan_system_proxy(&paths);

    let scanner = ScannerManager::new();
    {
        let st = load_state(&paths);
        scanner.load_cached_results(&paths, &st);
    }

    let shared = Arc::new(SharedApp {
        paths,
        state_lock: Mutex::new(()),
        busy: AtomicBool::new(false),
        exit_requested: AtomicBool::new(false),
        scanner,
        last_error: Mutex::new(None),
        resolved_routes: Mutex::new(ResolvedRoutesCache::default()),
        traffic_cancel: Mutex::new(None),
        traffic_stats: Mutex::new((0, 0)),
        failover_cancel: Mutex::new(None),
        auto_failover_bypass: AtomicBool::new(false),
        bypass_failover_reason: Mutex::new(None),
        demoted_until: Mutex::new(std::collections::HashMap::new()),
        probe_128kb_running: AtomicBool::new(false),
        dual_bridge_switched_at: Mutex::new(std::collections::HashMap::new()),
        udp_cancel: Mutex::new(None),
        udp_timeline: Mutex::new(VecDeque::new()),
        app_icons_cache: Mutex::new(AppIconCache::new()),
        adapter_summary_cache: Mutex::new(None),
        service_available_cache: Mutex::new(None),
        core_versions_cache: OnceLock::new(),
        auto_sub_updating: AtomicBool::new(false),
        geo_updating: AtomicBool::new(false),
        pending_update: Mutex::new(None),
        pending_backup_path: Mutex::new(None),
        pending_tun_conflicts: Mutex::new(None),
    });

    {
        let weak_sh = Arc::downgrade(&shared);
        shared.scanner.set_demoted_checker(Arc::new(move |tag: &str| {
            let Some(sh) = weak_sh.upgrade() else {
                return false;
            };
            let now = std::time::Instant::now();
            let is_demoted = lock_or_recover(&sh.demoted_until)
                .get(tag)
                .is_some_and(|&until| until > now);
            is_demoted
        }));
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let rt_handle = rt.handle().clone();

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let tray_proxy = proxy.clone();
    spawn_win32_tray(Arc::clone(&shared), move |cmd| {
        let _ = tray_proxy.send_event(UserEvent::Tray(cmd));
    });

    // Startup background update check + auto-connect (works even when launched with `--autostart` minimized to tray!)
    {
        let sh_boot = Arc::clone(&shared);
        let px_boot = proxy.clone();
        rt_handle.spawn(async move {
            let st_boot = {
                let _g = sh_boot.lock_state();
                load_state(&sh_boot.paths)
            };
            let paths_c = sh_boot.paths.clone();
            let already_connected = tokio::task::spawn_blocking(move || check_live_control(&paths_c))
                .await
                .ok()
                .flatten()
                .is_some();

            if st_boot.auto_connect_on_launch && !already_connected {
                let mode = st_boot.mode;
                if mode == AppMode::Tun {
                    let report = check_tun_conflicts_async(Arc::clone(&sh_boot)).await;
                    if report.is_empty() {
                        if let Err(e) = connect_vpn(Arc::clone(&sh_boot), Some(mode)).await {
                            push_event_js(&px_boot, "notice", &json!({ "is_err": true, "text": e }));
                        }
                        push_snapshot_bg(Arc::clone(&sh_boot), px_boot.clone());
                    } else {
                        let payload = json!({ "mode": mode, "report": report });
                        if ui_is_ready() {
                            push_event_js(&px_boot, "tun_conflicts", &payload);
                        } else {
                            *lock_or_recover(&sh_boot.pending_tun_conflicts) = Some(payload);
                        }
                    }
                } else {
                    if let Err(e) = connect_vpn(Arc::clone(&sh_boot), Some(mode)).await {
                        push_event_js(&px_boot, "notice", &json!({ "is_err": true, "text": e }));
                    }
                    push_snapshot_bg(Arc::clone(&sh_boot), px_boot.clone());
                }
            }

            tokio::time::sleep(Duration::from_secs(3)).await;
            if let Ok(Some(info)) = check_desktop_update_async(Arc::clone(&sh_boot)).await {
                *lock_or_recover(&sh_boot.pending_update) = Some(info.clone());
                if ui_is_ready() {
                    if let Ok(v) = serde_json::to_value(&info) {
                        push_event_js(&px_boot, "update_available", &v);
                    }
                }
            }
        });
    }

    // Background monitor loop (traffic ticks + auto-refresh subscriptions)
    {
        let sh_mon = Arc::clone(&shared);
        let px_mon = proxy.clone();
        rt_handle.spawn(async move {
            let mut last_mtime = read_file_mtime(&sh_mon.paths.state_file);
            let mut last_scan_rev = sh_mon.scanner.revision();
            let mut last_busy = sh_mon.busy.load(Ordering::Relaxed);
            let mut last_geo_updating = sh_mon.geo_updating.load(Ordering::Relaxed);
            let mut last_failover = sh_mon.auto_failover_bypass.load(Ordering::Relaxed);
            let mut last_connected = check_live_control(&sh_mon.paths).is_some();
            if last_connected {
                if let Some(ctrl) = check_live_control(&sh_mon.paths) {
                    ensure_traffic_and_failover(&sh_mon, &ctrl);
                    spawn_coexistence_marker_refresh(Arc::clone(&sh_mon), Some(ctrl.pid));
                }
            }
            let mut ticks: u64 = 0;
            loop {
                let fast_tick = sh_mon.scanner.get_snapshot().running
                    || sh_mon.busy.load(Ordering::Relaxed)
                    || sh_mon.geo_updating.load(Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(if fast_tick { 500 } else { 1000 })).await;
                if sh_mon.exit_requested.load(Ordering::Relaxed) {
                    break;
                }
                ticks = ticks.wrapping_add(1);

                // Every 15 minutes refresh due subscriptions asynchronously so monitor/tray ticks never block.
                if ticks.is_multiple_of(900) {
                    let sh_sub = Arc::clone(&sh_mon);
                    let px_sub = px_mon.clone();
                    tokio::spawn(async move {
                        let count = auto_refresh_due_subscriptions_impl(Arc::clone(&sh_sub)).await;
                        if count > 0 && ui_is_ready() {
                            push_snapshot_bg(sh_sub, px_sub);
                        }
                    });
                }

                if !ui_is_ready() {
                    let busy_now = sh_mon.busy.load(Ordering::Relaxed);
                    let failover_now = sh_mon.auto_failover_bypass.load(Ordering::Relaxed);
                    let mut tray_dirty = busy_now != last_busy || failover_now != last_failover;
                    let mut live_ctrl: Option<rf_vpn_core::models::ControlInfo> = None;
                    if ticks.is_multiple_of(4) || tray_dirty {
                        let paths_c = sh_mon.paths.clone();
                        live_ctrl = tokio::task::spawn_blocking(move || check_live_control(&paths_c))
                            .await
                            .ok()
                            .flatten();
                        let now_conn = live_ctrl.is_some();
                        if now_conn != last_connected {
                            last_connected = now_conn;
                            tray_dirty = true;
                            if !now_conn {
                                let _ = rf_vpn_core::coexistence::remove_ambi_coexistence_marker_if_owner(
                                    None,
                                    Some(std::process::id()),
                                );
                            }
                        }
                        if let Some(ref ctrl) = live_ctrl {
                            ensure_traffic_and_failover(&sh_mon, ctrl);
                        }
                    }
                    if tray_dirty {
                        last_busy = busy_now;
                        last_failover = failover_now;
                        let (active_mode, active_lpo, active_scen) = {
                            let _g = sh_mon.lock_state();
                            let st = load_state(&sh_mon.paths);
                            (
                                live_ctrl.as_ref().map(|c| c.mode).unwrap_or(st.mode),
                                live_ctrl
                                    .as_ref()
                                    .map(|c| c.local_proxy_only)
                                    .unwrap_or(st.local_proxy_only),
                                st.active_scenario,
                            )
                        };
                        notify_tray_state(
                            last_connected,
                            last_connected.then_some(active_mode),
                            active_lpo,
                            failover_now || active_scen == TrafficScenario::Bypass,
                            busy_now,
                        );
                    }
                    continue;
                }

                let cur_mtime = read_file_mtime(&sh_mon.paths.state_file);
                let cur_scan_rev = sh_mon.scanner.revision();
                let busy = sh_mon.busy.load(Ordering::Relaxed);
                let geo_updating = sh_mon.geo_updating.load(Ordering::Relaxed);

                if cur_scan_rev != last_scan_rev
                    || busy != last_busy
                    || busy
                    || geo_updating != last_geo_updating
                    || geo_updating
                    || cur_mtime != last_mtime
                {
                    last_mtime = cur_mtime;
                    last_scan_rev = cur_scan_rev;
                    last_busy = busy;
                    last_geo_updating = geo_updating;
                    let snap = refresh_and_build_snapshot(Arc::clone(&sh_mon)).await;
                    last_connected = snap.connected;
                    if let Ok(v) = serde_json::to_value(&snap) {
                        push_event_js(&px_mon, "snapshot", &v);
                    }
                    continue;
                }

                if ticks.is_multiple_of(4) {
                    let paths_c = sh_mon.paths.clone();
                    let ctrl_opt = tokio::task::spawn_blocking(move || check_live_control(&paths_c))
                        .await
                        .ok()
                        .flatten();
                    let now_conn = ctrl_opt.is_some();
                    if now_conn != last_connected {
                        last_connected = now_conn;
                        let snap = refresh_and_build_snapshot(Arc::clone(&sh_mon)).await;
                        if let Ok(v) = serde_json::to_value(&snap) {
                            push_event_js(&px_mon, "snapshot", &v);
                        }
                        continue;
                    }
                    if let Some(ctrl) = ctrl_opt {
                        refresh_clash_resolved_routes(&sh_mon, &ctrl).await;
                        ensure_traffic_and_failover(&sh_mon, &ctrl);
                    }
                }

                if last_connected {
                    let (up_bps, down_bps) = *lock_or_recover(&sh_mon.traffic_stats);
                    let resolved = lock_or_recover(&sh_mon.resolved_routes).clone();
                    let failover = sh_mon.auto_failover_bypass.load(Ordering::Relaxed);
                    let failover_reason = if failover {
                        lock_or_recover(&sh_mon.bypass_failover_reason).clone()
                    } else {
                        None
                    };
                    push_event_js(
                        &px_mon,
                        "traffic",
                        &json!({
                            "connected": true,
                            "up_bps": up_bps,
                            "down_bps": down_bps,
                            "auto_failover_bypass": failover,
                            "bypass_failover_reason": failover_reason,
                            "resolved_eu_now": resolved.eu_now,
                            "resolved_ai_now": resolved.ai_now,
                            "ai_delay_ms": resolved.ai_delay_ms,
                        }),
                    );
                }
            }
        });
    }

    let webview_data_dir = shared.paths.runtime_dir.join("webview2");
    let _ = std::fs::create_dir_all(&webview_data_dir);
    let mut web_context = WebContext::new(Some(webview_data_dir));
    let mut active_window: Option<ActiveWindow> = None;

    if !start_minimized {
        match create_main_window(
            &event_loop,
            &mut web_context,
            Arc::clone(&shared),
            proxy.clone(),
            rt_handle.clone(),
        ) {
            Ok(aw) => {
                WINDOW_VISIBLE_FLAG.store(true, Ordering::SeqCst);
                active_window = Some(aw);
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    }

    event_loop.run(move |event, elwt, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                let min_to_tray = {
                    let _g = shared.lock_state();
                    load_state(&shared.paths).minimize_to_tray
                };
                if min_to_tray && !shared.exit_requested.load(Ordering::Relaxed) {
                    WINDOW_VISIBLE_FLAG.store(false, Ordering::SeqCst);
                    WEBVIEW_READY.store(false, Ordering::SeqCst);
                    active_window = None;
                } else {
                    shared.exit_requested.store(true, Ordering::SeqCst);
                    stop_traffic_watcher(&shared);
                    let prev_pid = read_active_control(&shared.paths).map(|c| c.pid);
                    let _ = stop_active(&shared.paths);
                    let _ = remove_ambi_coexistence_marker_if_owner(
                        prev_pid,
                        Some(std::process::id()),
                    );
                    WINDOW_VISIBLE_FLAG.store(false, Ordering::SeqCst);
                    WEBVIEW_READY.store(false, Ordering::SeqCst);
                    active_window = None;
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::UserEvent(UserEvent::EvalJs(js)) => {
                if let Some(ref aw) = active_window {
                    let _ = aw.webview.evaluate_script(&js);
                }
            }
            Event::UserEvent(UserEvent::ExitNow) => {
                shared.exit_requested.store(true, Ordering::SeqCst);
                stop_traffic_watcher(&shared);
                let prev_pid = read_active_control(&shared.paths).map(|c| c.pid);
                let _ = stop_active(&shared.paths);
                let _ = remove_ambi_coexistence_marker_if_owner(
                    prev_pid,
                    Some(std::process::id()),
                );
                WINDOW_VISIBLE_FLAG.store(false, Ordering::SeqCst);
                WEBVIEW_READY.store(false, Ordering::SeqCst);
                active_window = None;
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UserEvent::Tray(cmd)) => match cmd {
                TrayCommand::ShowWindow => {
                    if let Some(ref aw) = active_window {
                        aw.window.set_minimized(false);
                        aw.window.set_visible(true);
                        aw.window.set_focus();
                    } else if let Ok(aw) = create_main_window(
                        elwt,
                        &mut web_context,
                        Arc::clone(&shared),
                        proxy.clone(),
                        rt_handle.clone(),
                    ) {
                        WINDOW_VISIBLE_FLAG.store(true, Ordering::SeqCst);
                        active_window = Some(aw);
                    }
                }
                TrayCommand::OpenDeeplink(link) => {
                    if let Some(ref aw) = active_window {
                        aw.window.set_minimized(false);
                        aw.window.set_visible(true);
                        aw.window.set_focus();
                        if WEBVIEW_READY.load(Ordering::Relaxed) {
                            push_event_js(&proxy, "deeplink", &Value::String(link));
                        } else if let Ok(mut g) = PENDING_DEEPLINK.lock() {
                            *g = Some(link);
                        }
                    } else {
                        if let Ok(mut g) = PENDING_DEEPLINK.lock() {
                            *g = Some(link);
                        }
                        if let Ok(aw) = create_main_window(
                            elwt,
                            &mut web_context,
                            Arc::clone(&shared),
                            proxy.clone(),
                            rt_handle.clone(),
                        ) {
                            WINDOW_VISIBLE_FLAG.store(true, Ordering::SeqCst);
                            active_window = Some(aw);
                        }
                    }
                }
                TrayCommand::Connect(mode) => {
                    let sh = Arc::clone(&shared);
                    let px = proxy.clone();
                    rt_handle.spawn(async move {
                        if mode == AppMode::Tun {
                            let report = check_tun_conflicts_async(Arc::clone(&sh)).await;
                            if !report.is_empty() {
                                let payload = json!({ "mode": mode, "report": report });
                                if ui_is_ready() {
                                    push_event_js(&px, "tun_conflicts", &payload);
                                } else {
                                    *lock_or_recover(&sh.pending_tun_conflicts) = Some(payload);
                                    let _ = px.send_event(UserEvent::Tray(TrayCommand::ShowWindow));
                                }
                                return;
                            }
                        }
                        if let Err(e) = connect_vpn(Arc::clone(&sh), Some(mode)).await {
                            push_event_js(&px, "notice", &json!({ "is_err": true, "text": e }));
                        }
                        push_snapshot_bg(sh, px);
                    });
                }
                TrayCommand::Disconnect => {
                    let sh = Arc::clone(&shared);
                    let px = proxy.clone();
                    rt_handle.spawn(async move {
                        let _ = disconnect_vpn(Arc::clone(&sh)).await;
                        push_snapshot_bg(sh, px);
                    });
                }
                TrayCommand::SetPolicy(pol) => {
                    let _ = set_route_policy_impl(&shared, pol);
                    push_snapshot_bg(Arc::clone(&shared), proxy.clone());
                }
                TrayCommand::OpenZashboard => {
                    let _ = open_zashboard_impl(&shared);
                }
                TrayCommand::ResetNetwork => {
                    let _ = reset_network_impl(&shared);
                }
                TrayCommand::ExitApp => {
                    shared.exit_requested.store(true, Ordering::SeqCst);
                    stop_traffic_watcher(&shared);
                    let prev_pid = read_active_control(&shared.paths).map(|c| c.pid);
                    let _ = stop_active(&shared.paths);
                    let _ = remove_ambi_coexistence_marker_if_owner(
                        prev_pid,
                        Some(std::process::id()),
                    );
                    WINDOW_VISIBLE_FLAG.store(false, Ordering::SeqCst);
                    WEBVIEW_READY.store(false, Ordering::SeqCst);
                    active_window = None;
                    *control_flow = ControlFlow::Exit;
                }
            },
            _ => {}
        }
    });
}
