use crate::clash_api;
use crate::models::{AppState, ControlInfo, Node, NodeRole, NodeScanMetrics, ScanSnapshot};
use crate::paths::{read_control_file_checked, Paths};
#[cfg(windows)]
use crate::runner::{start_scan_runner_from_state, stop_active};
use crate::singbox_gen::{
    build_selector_plan_for_paths, is_gemini_ok_status, is_openai_ok_status,
};
use crate::store::{load_scan_cache, load_state, resolve_nodes_from_state, save_scan_cache};
use futures_util::StreamExt;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Semaphore};

const PROBE_BYTES_TARGET: usize = 131_072; // 128 KB anti-TSPU probe
const PHASE2_BYTES_TARGET: usize = 8_388_608; // 8 MB speed ramp
const PHASE2_WARMUP_MS: u64 = 800; // discard TCP slow-start window
const PHASE2_WINDOW_MS: u64 = 3_500; // cap per-node speed window to 3.5s
const PHASE1_CONCURRENCY: usize = 4;
const PHASE1_NODE_HARD_TIMEOUT_SECS: u64 = 30;
const PHASE2_NODE_HARD_TIMEOUT_SECS: u64 = 18;
const PHASE2_TOP_N: usize = 5;

#[derive(Debug, Clone)]
enum ScanJobKind {
    PrimaryFull,
    PrimaryPhase1Only,
    ReservePhase1Only,
    SingleSpeed { node_tag: String },
}

type DemotedChecker = Arc<dyn Fn(&str) -> bool + Send + Sync>;

#[derive(Clone)]
pub struct ScannerManager {
    snapshot: Arc<Mutex<ScanSnapshot>>,
    revision: Arc<AtomicU64>,
    cancel_flag: Arc<AtomicBool>,
    cancel_tx: watch::Sender<bool>,
    demoted_checker: Arc<Mutex<Option<DemotedChecker>>>,
}

struct RunningResetGuard<'a>(&'a ScannerManager);
impl Drop for RunningResetGuard<'_> {
    fn drop(&mut self) {
        let mut changed = false;
        let mut s = self.0.lock_snapshot();
        if s.running {
            s.running = false;
            if s.phase != "done" && s.phase != "stopped" && s.phase != "error" {
                s.phase = "error".to_string();
                s.message = "Сканирование прервано".to_string();
            }
            changed = true;
        }
        drop(s);
        if changed {
            self.0.bump_revision();
        }
    }
}

impl ScannerManager {
    fn lock_snapshot(&self) -> std::sync::MutexGuard<'_, ScanSnapshot> {
        self.snapshot.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub fn new() -> Self {
        let (cancel_tx, _rx) = watch::channel(false);
        Self {
            snapshot: Arc::new(Mutex::new(ScanSnapshot {
                running: false,
                phase: "idle".to_string(),
                message: "Готов к проверке".to_string(),
                completed: 0,
                total: 0,
                results: HashMap::new(),
            })),
            revision: Arc::new(AtomicU64::new(0)),
            cancel_flag: Arc::new(AtomicBool::new(false)),
            cancel_tx,
            demoted_checker: Arc::new(Mutex::new(None)),
        }
    }

    pub fn set_demoted_checker(&self, checker: DemotedChecker) {
        if let Ok(mut g) = self.demoted_checker.lock() {
            *g = Some(checker);
        }
    }

    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    fn bump_revision(&self) {
        self.revision.fetch_add(1, Ordering::Release);
    }

    pub fn load_cached_results(&self, paths: &Paths, state: &AppState) {
        let cached = load_scan_cache(paths);
        if cached.is_empty() {
            return;
        }
        let Ok((nodes, _)) = resolve_nodes_from_state(paths, state) else {
            return;
        };
        let mut s = self.lock_snapshot();
        if s.running {
            return;
        }
        for n in nodes {
            let legacy_key = format!("{}:{}:{}", n.server, n.port, n.name);
            if let Some(m) = cached.get(&n.key).or_else(|| cached.get(&legacy_key)) {
                let mut entry = m.clone();
                entry.tag = n.tag.clone();
                entry.key = n.key.clone();
                entry.name = if n.display_name.is_empty() {
                    n.name.clone()
                } else {
                    n.display_name.clone()
                };
                s.results.insert(n.tag.clone(), entry);
            }
        }
        drop(s);
        self.bump_revision();
    }

    pub fn get_snapshot(&self) -> ScanSnapshot {
        self.lock_snapshot().clone()
    }

    pub fn request_stop(&self) {
        let mut s = self.lock_snapshot();
        self.cancel_flag.store(true, Ordering::SeqCst);
        let _ = self.cancel_tx.send(true);
        if s.running {
            s.message = "Остановка сканирования...".to_string();
        }
        drop(s);
        self.bump_revision();
    }

    pub fn start_scan(
        &self,
        handle: &tokio::runtime::Handle,
        paths: Paths,
        state: AppState,
    ) -> Result<(), String> {
        self.start_job(handle, paths, state, ScanJobKind::PrimaryFull)
    }

    pub fn start_ping_scan(
        &self,
        handle: &tokio::runtime::Handle,
        paths: Paths,
        state: AppState,
    ) -> Result<(), String> {
        self.start_job(handle, paths, state, ScanJobKind::PrimaryPhase1Only)
    }

    pub fn start_reserve_scan(
        &self,
        handle: &tokio::runtime::Handle,
        paths: Paths,
        state: AppState,
    ) -> Result<(), String> {
        self.start_job(handle, paths, state, ScanJobKind::ReservePhase1Only)
    }

    pub fn start_single_speed_test(
        &self,
        handle: &tokio::runtime::Handle,
        paths: Paths,
        state: AppState,
        node_tag: String,
    ) -> Result<(), String> {
        self.start_job(handle, paths, state, ScanJobKind::SingleSpeed { node_tag })
    }

    fn start_job(
        &self,
        handle: &tokio::runtime::Handle,
        paths: Paths,
        state: AppState,
        kind: ScanJobKind,
    ) -> Result<(), String> {
        {
            let mut s = self.lock_snapshot();
            if s.running {
                return Err("Сканирование уже запущено".to_string());
            }
            s.running = true;
            s.phase = "preparing".to_string();
            s.message = "Подготовка тестового прокси...".to_string();
            s.completed = 0;
            s.total = 0;
            // Reset cancel state under the snapshot lock so a concurrent request_stop() cannot race.
            self.cancel_flag.store(false, Ordering::SeqCst);
            let _ = self.cancel_tx.send(false);
        }

        self.bump_revision();
        let mgr = self.clone();

        handle.spawn(async move {
            let _reset_guard = RunningResetGuard(&mgr);
            let apply_eu = matches!(
                kind,
                ScanJobKind::PrimaryFull | ScanJobKind::SingleSpeed { .. }
            );
            let apply_ai = matches!(
                kind,
                ScanJobKind::PrimaryFull
                    | ScanJobKind::PrimaryPhase1Only
                    | ScanJobKind::SingleSpeed { .. }
            );
            let res = mgr.run_scan_inner(&paths, &state, kind).await;

            // Persist scan-cache.json and switch live `proxy-eu` / `proxy-ai` BEFORE clearing `running`
            // so the immediate UI refresh sees both updated metrics and the newly chosen optimal nodes.
            let results_snapshot = mgr.lock_snapshot().results.clone();
            let paths_for_cache = paths.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let mut cache = load_scan_cache(&paths_for_cache);
                for m in results_snapshot.values() {
                    if !m.key.is_empty() && m.anti_tspu_ok.is_some() {
                        cache.insert(m.key.clone(), m.clone());
                    }
                }
                save_scan_cache(&paths_for_cache, &cache);
            })
            .await;

            if matches!(&res, Ok(false)) && (apply_eu || apply_ai) {
                let checker = mgr
                    .demoted_checker
                    .lock()
                    .ok()
                    .and_then(|g| g.clone());
                apply_auto_routes_after_scan(&paths, apply_eu, apply_ai, checker.as_ref()).await;
            }

            {
                let mut s = mgr.lock_snapshot();
                s.running = false;
                match res {
                    Ok(cancelled) => {
                        if cancelled {
                            s.phase = "stopped".to_string();
                            s.message = "Сканирование остановлено пользователем".to_string();
                        } else {
                            s.phase = "done".to_string();
                            s.completed = s.total;
                            s.message = "Проверка завершена".to_string();
                        }
                    }
                    Err(e) => {
                        s.phase = "error".to_string();
                        s.message = format!("Ошибка сканера: {e}");
                    }
                }
            }
            mgr.bump_revision();
        });

        Ok(())
    }

    async fn run_scan_inner(
        &self,
        paths: &Paths,
        state: &AppState,
        kind: ScanJobKind,
    ) -> Result<bool, String> {
        let p_nodes = paths.clone();
        let s_nodes = state.clone();
        let (nodes, _) = tokio::task::spawn_blocking(move || resolve_nodes_from_state(&p_nodes, &s_nodes))
            .await
            .map_err(|_| "Внутренняя ошибка разбора подписок".to_string())??;
        if nodes.is_empty() {
            return Err("Нет узлов для проверки".to_string());
        }

        let target_nodes = select_nodes_for_job(&nodes, &kind)?;
        if target_nodes.is_empty() {
            return Err(match kind {
                ScanJobKind::PrimaryFull | ScanJobKind::PrimaryPhase1Only => {
                    "Нет основных (безлимитных) узлов для общего сканирования — используйте проверку резерва вручную."
                        .to_string()
                }
                ScanJobKind::ReservePhase1Only => {
                    "Нет узлов из резервных подписок для проверки.".to_string()
                }
                ScanJobKind::SingleSpeed { .. } => "Узел для теста скорости не найден.".to_string(),
            });
        }

        let mut temp_pid: Option<u32> = None;
        let p_ctrl = paths.clone();
        let existing_ctrl = tokio::task::spawn_blocking(move || read_control_file_checked(&p_ctrl))
            .await
            .ok()
            .flatten();
        let ctrl: ControlInfo = if let Some(active) = existing_ctrl {
            active
        } else {
            #[cfg(windows)]
            {
                let p_clone = paths.clone();
                let s_clone = state.clone();
                let c = tokio::task::spawn_blocking(move || {
                    start_scan_runner_from_state(&p_clone, &s_clone)
                })
                .await
                .map_err(|_| "Ошибка задачи запуска тестового ядра".to_string())??;
                temp_pid = Some(c.pid);
                c
            }
            #[cfg(not(windows))]
            {
                let _ = &mut temp_pid;
                return Err(
                    "Для проверки серверов сначала включите VPN (или дождитесь запуска тестового прокси)"
                        .to_string(),
                );
            }
        };

        if ctrl.test_socks_port == 0 {
            return Err("Тестовый прокси-порт ядра не инициализирован — переподключите VPN".to_string());
        }

        let result = if self.cancel_flag.load(Ordering::SeqCst) {
            Ok(true)
        } else {
            if temp_pid.is_some() {
                // Give freshly spawned sing-box / xray listeners 800ms to settle before firing probes
                let mut rx = self.cancel_tx.subscribe();
                tokio::select! {
                    _ = rx.wait_for(|&c| c) => {}
                    _ = tokio::time::sleep(Duration::from_millis(800)) => {}
                }
            }
            if self.cancel_flag.load(Ordering::SeqCst) {
                Ok(true)
            } else {
                self.execute_phases(&nodes, &target_nodes, &ctrl, &kind).await
            }
        };

        #[cfg(windows)]
        if let Some(pid) = temp_pid {
            // Only stop if no other start/restart replaced the temporary runner while scanning
            if read_control_file_checked(paths).map(|cur| cur.pid) == Some(pid) {
                let p_clone = paths.clone();
                let _ = tokio::task::spawn_blocking(move || stop_active(&p_clone)).await;
            }
        }

        result
    }

    async fn execute_phases(
        &self,
        all_nodes: &[Node],
        target_nodes: &[Node],
        ctrl: &ControlInfo,
        kind: &ScanJobKind,
    ) -> Result<bool, String> {
        let active_set: HashSet<&str> = ctrl.active_node_tags.iter().map(|s| s.as_str()).collect();
        let enforce_active = !active_set.is_empty();
        let mut scannable_nodes: Vec<Node> = Vec::with_capacity(target_nodes.len());

        {
            let mut s = self.lock_snapshot();
            s.phase = "phase1".to_string();
            s.total = target_nodes.len();
            s.completed = 0;

            if matches!(kind, ScanJobKind::PrimaryFull) {
                for n in all_nodes.iter().filter(|n| n.is_reserve) {
                    s.results.entry(n.tag.clone()).or_insert_with(|| NodeScanMetrics {
                        tag: n.tag.clone(),
                        key: n.key.clone(),
                        name: n.display_name.clone(),
                        status_text: "Резерв (пропущено при общем скане)".to_string(),
                        ttfb_ms: None,
                        probe_bytes: 0,
                        anti_tspu_ok: None,
                        exit_ip: None,
                        country: None,
                        gemini_status: None,
                        openai_status: None,
                        phase2_mbps: None,
                        measured_via_bridge: None,
                        udp_ok: None,
                        udp_rtt_ms: None,
                        udp_jitter_ms: None,
                        udp_loss_pct: None,
                        needs_fragment: None,
                    });
                }
            }

            for n in target_nodes {
                let is_applied = !enforce_active || active_set.contains(n.tag.as_str());
                let prev_metrics = s.results.get(&n.tag).cloned();
                let status_text = if is_applied {
                    scannable_nodes.push(n.clone());
                    "В очереди...".to_string()
                } else {
                    s.completed += 1;
                    "Требуется перезапуск VPN (новый узел)".to_string()
                };
                s.results.insert(
                    n.tag.clone(),
                    NodeScanMetrics {
                        tag: n.tag.clone(),
                        key: n.key.clone(),
                        name: n.display_name.clone(),
                        status_text,
                        ttfb_ms: prev_metrics.as_ref().and_then(|m| m.ttfb_ms),
                        probe_bytes: 0,
                        anti_tspu_ok: prev_metrics.as_ref().and_then(|m| m.anti_tspu_ok),
                        exit_ip: prev_metrics.as_ref().and_then(|m| m.exit_ip.clone()),
                        country: prev_metrics.as_ref().and_then(|m| m.country.clone()),
                        gemini_status: prev_metrics.as_ref().and_then(|m| m.gemini_status.clone()),
                        openai_status: prev_metrics.as_ref().and_then(|m| m.openai_status.clone()),
                        phase2_mbps: prev_metrics.as_ref().and_then(|m| m.phase2_mbps),
                        measured_via_bridge: prev_metrics
                            .as_ref()
                            .and_then(|m| m.measured_via_bridge)
                            .filter(|&b| b == n.needs_xray_bridge),
                        udp_ok: prev_metrics.as_ref().and_then(|m| m.udp_ok),
                        udp_rtt_ms: prev_metrics.as_ref().and_then(|m| m.udp_rtt_ms),
                        udp_jitter_ms: prev_metrics.as_ref().and_then(|m| m.udp_jitter_ms),
                        udp_loss_pct: prev_metrics.as_ref().and_then(|m| m.udp_loss_pct),
                        needs_fragment: prev_metrics.as_ref().and_then(|m| m.needs_fragment),
                    },
                );
            }
            s.message = match kind {
                ScanJobKind::PrimaryFull => format!(
                    "Проверка серверов ({})...",
                    scannable_nodes.len()
                ),
                ScanJobKind::PrimaryPhase1Only => format!(
                    "Проверка пинга и ИИ ({})...",
                    scannable_nodes.len()
                ),
                ScanJobKind::ReservePhase1Only => format!(
                    "Проверка резерва ({})...",
                    scannable_nodes.len()
                ),
                ScanJobKind::SingleSpeed { .. } => {
                    let title = target_nodes
                        .first()
                        .map(|n| n.display_name.as_str())
                        .unwrap_or("узла");
                    format!("Замер скорости: {title}...")
                }
            };
        }
        self.bump_revision();

        // Skip Phase 1 in single-speed mode only if we run fresh Phase 1+2 cleanly
        let sem = Arc::new(Semaphore::new(PHASE1_CONCURRENCY));
        let active_probe_tags: Arc<std::sync::Mutex<HashMap<String, String>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let mut handles = Vec::with_capacity(scannable_nodes.len());

        for node in scannable_nodes.iter().cloned() {
            let sem_c = Arc::clone(&sem);
            let snap = Arc::clone(&self.snapshot);
            let rev = Arc::clone(&self.revision);
            let cancel = Arc::clone(&self.cancel_flag);
            let probe_tags_c = Arc::clone(&active_probe_tags);
            let port = ctrl.test_socks_port;
            let pass = ctrl.test_socks_password.clone();

            handles.push(tokio::spawn(async move {
                let _permit = sem_c.acquire().await.ok();
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                {
                    let mut st = snap.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(m) = st.results.get_mut(&node.tag) {
                        m.status_text = "Фаза 1: проверка...".to_string();
                    }
                    rev.fetch_add(1, Ordering::Release);
                }
                let (metrics, used_probe_tag) = match tokio::time::timeout(
                    Duration::from_secs(PHASE1_NODE_HARD_TIMEOUT_SECS),
                    run_phase1_node(&node, port, &pass, &cancel),
                )
                .await
                {
                    Ok(pair) => pair,
                    Err(_) => (
                        NodeScanMetrics {
                            tag: node.tag.clone(),
                            key: node.key.clone(),
                            name: if node.display_name.is_empty() {
                                node.name.clone()
                            } else {
                                node.display_name.clone()
                            },
                            status_text: "Таймаут проверки".to_string(),
                            ttfb_ms: None,
                            probe_bytes: 0,
                            anti_tspu_ok: Some(false),
                            exit_ip: None,
                            country: None,
                            gemini_status: None,
                            openai_status: None,
                            phase2_mbps: None,
                            measured_via_bridge: Some(node.needs_xray_bridge),
                            udp_ok: None,
                            udp_rtt_ms: None,
                            udp_jitter_ms: None,
                            udp_loss_pct: None,
                            needs_fragment: None,
                        },
                        node.tag.clone(),
                    ),
                };
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                {
                    let mut pt = probe_tags_c.lock().unwrap_or_else(|e| e.into_inner());
                    pt.insert(node.tag.clone(), used_probe_tag);
                }
                let mut st = snap.lock().unwrap_or_else(|e| e.into_inner());
                let merged = merge_phase1_metrics(
                    st.results.get(&node.tag),
                    metrics,
                    node.needs_xray_bridge,
                );
                st.results.insert(node.tag.clone(), merged);
                st.completed += 1;
                rev.fetch_add(1, Ordering::Release);
            }));
        }

        let abort_handles: Vec<tokio::task::AbortHandle> =
            handles.iter().map(|h| h.abort_handle()).collect();
        let mut cancel_rx = self.cancel_tx.subscribe();
        if self.cancel_flag.load(Ordering::SeqCst) {
            for ah in abort_handles {
                ah.abort();
            }
            return Ok(true);
        }

        let join_all_fut = async {
            for h in handles {
                let _ = h.await;
            }
        };
        tokio::select! {
            _ = cancel_rx.wait_for(|&c| c) => {
                for ah in abort_handles {
                    ah.abort();
                }
                return Ok(true);
            }
            _ = join_all_fut => {}
        }

        if self.cancel_flag.load(Ordering::Relaxed) {
            return Ok(true);
        }

        // Never run 8 MB Phase 2 on ping-only or reserve-only scans!
        let top_nodes = {
            let st = self.lock_snapshot();
            select_phase2_candidates(&scannable_nodes, &st.results, kind)
        };

        if top_nodes.is_empty() {
            return Ok(false);
        }

        {
            let mut st = self.lock_snapshot();
            st.phase = "phase2".to_string();
            st.completed = 0;
            st.total = top_nodes.len();
            st.message = format!(
                "Замер скорости (топ-{})...",
                top_nodes.len()
            );
        }
        self.bump_revision();

        for node in &top_nodes {
            if self.cancel_flag.load(Ordering::SeqCst) {
                return Ok(true);
            }
            {
                let mut st = self.lock_snapshot();
                let label = if node.display_name.is_empty() {
                    node.tag.as_str()
                } else {
                    node.display_name.as_str()
                };
                st.message = format!("Замер скорости: {label}...");
                if let Some(m) = st.results.get_mut(&node.tag) {
                    m.status_text = "Фаза 2: замер скорости...".to_string();
                }
            }
            self.bump_revision();

            let phase2_probe_tag = active_probe_tags
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&node.tag)
                .cloned()
                .unwrap_or_else(|| node.tag.clone());
            let mut cancel_rx = self.cancel_tx.subscribe();
            let speed_res = tokio::select! {
                _ = cancel_rx.wait_for(|&c| c) => return Ok(true),
                res = tokio::time::timeout(
                    Duration::from_secs(PHASE2_NODE_HARD_TIMEOUT_SECS),
                    run_phase2_node(
                        &phase2_probe_tag,
                        ctrl.test_socks_port,
                        &ctrl.test_socks_password,
                        &self.cancel_flag,
                    ),
                ) => match res {
                    Ok(inner) => inner,
                    Err(_) => Err("Таймаут замера скорости".to_string()),
                },
            };

            {
                let mut st = self.lock_snapshot();
                if let Some(m) = st.results.get_mut(&node.tag) {
                    match speed_res {
                        Ok(mbps) => {
                            m.phase2_mbps = Some(mbps);
                            m.status_text = format!("ОК ({mbps:.1} Мбит/с)");
                        }
                        Err(e) => {
                            m.status_text = format!("Фаза 1 ОК, Фаза 2: {e}");
                        }
                    }
                }
                st.completed += 1;
            }
            self.bump_revision();
        }

        Ok(self.cancel_flag.load(Ordering::Relaxed))
    }
}

impl Default for ScannerManager {
    fn default() -> Self {
        Self::new()
    }
}

async fn apply_auto_routes_after_scan(
    paths: &Paths,
    apply_eu: bool,
    apply_ai: bool,
    demoted_checker: Option<&DemotedChecker>,
) {
    let p_clone = paths.clone();
    let prep = tokio::task::spawn_blocking(move || {
        let ctrl = read_control_file_checked(&p_clone).filter(|c| !c.scan_only)?;
        let fresh_state = load_state(&p_clone);
        let (nodes, _) = resolve_nodes_from_state(&p_clone, &fresh_state).ok()?;
        let plan = build_selector_plan_for_paths(&p_clone, &nodes, &fresh_state).ok()?;
        Some((ctrl, plan))
    })
    .await
    .ok()
    .flatten();
    let Some((ctrl, plan)) = prep else {
        return;
    };
    if !(apply_eu && plan.auto_mode_active) && !(apply_ai && plan.ai_auto_mode_active) {
        return;
    }
    let Ok(proxies) = clash_api::get_proxies_state(&ctrl).await else {
        return;
    };
    let is_target_demoted = |tag: &str| -> bool {
        let Some(chk) = demoted_checker else {
            return false;
        };
        if chk(tag) {
            return true;
        }
        // If `tag` is a urltest group (`auto-eu`, `auto-udp`, `auto-ai`), check its current leader too
        // so scan completion does not pull a watchdog-demoted selector back onto a bad leader.
        if let Some(now) = proxies.get(tag).and_then(|e| e.now.as_deref()) {
            if chk(now) {
                return true;
            }
        }
        false
    };

    let mut changed_groups: Vec<&str> = Vec::new();
    if apply_eu && plan.auto_mode_active {
        if let Some(proxy_eu) = proxies.get("proxy-eu") {
            if proxy_eu.now.as_deref() != Some("auto-bypass") {
                if let Some(target) = std::iter::once(&plan.eu_target)
                    .chain(plan.auto_eu_tags.iter())
                    .find(|t| {
                        !is_target_demoted(t)
                            && (proxy_eu.all.is_empty()
                                || proxy_eu.all.iter().any(|x| x == *t))
                    })
                    .cloned()
                {
                    if proxy_eu.now.as_deref() != Some(target.as_str())
                        && clash_api::select_proxy_group(&ctrl, "proxy-eu", &target)
                            .await
                            .is_ok()
                    {
                        changed_groups.push("proxy-eu");
                    }
                }
            }
        }
        if let Some(proxy_udp) = proxies.get("proxy-udp") {
            if proxy_udp.now.as_deref() != Some("auto-bypass") {
                if let Some(target) = std::iter::once(&plan.udp_target)
                    .chain(plan.auto_udp_tags.iter())
                    .find(|t| {
                        !is_target_demoted(t)
                            && (proxy_udp.all.is_empty()
                                || proxy_udp.all.iter().any(|x| x == *t))
                    })
                    .cloned()
                {
                    if proxy_udp.now.as_deref() != Some(target.as_str())
                        && clash_api::select_proxy_group(&ctrl, "proxy-udp", &target)
                            .await
                            .is_ok()
                    {
                        changed_groups.push("proxy-udp");
                    }
                }
            }
        }
        if let Some(proxy_voice) = proxies.get("proxy-voice") {
            if proxy_voice.now.as_deref() != Some("auto-bypass")
                && !is_target_demoted(&plan.voice_target)
                && (proxy_voice.all.is_empty()
                    || proxy_voice.all.iter().any(|x| x == &plan.voice_target))
                && proxy_voice.now.as_deref() != Some(plan.voice_target.as_str())
                && clash_api::select_proxy_group(&ctrl, "proxy-voice", &plan.voice_target)
                    .await
                    .is_ok()
            {
                changed_groups.push("proxy-voice");
            }
        }
    }

    if apply_ai && plan.ai_auto_mode_active {
        if let Some(proxy_ai) = proxies.get("proxy-ai") {
            if proxy_ai.now.as_deref() != Some("auto-bypass") {
                if let Some(target) = std::iter::once(&plan.ai_target)
                    .chain(plan.auto_ai_tags.iter())
                    .find(|t| {
                        !is_target_demoted(t)
                            && (proxy_ai.all.is_empty()
                                || proxy_ai.all.iter().any(|x| x == *t))
                    })
                    .cloned()
                {
                    if proxy_ai.now.as_deref() != Some(target.as_str())
                        && clash_api::select_proxy_group(&ctrl, "proxy-ai", &target)
                            .await
                            .is_ok()
                    {
                        changed_groups.push("proxy-ai");
                    }
                }
            }
        }
    }

    if !changed_groups.is_empty() {
        let _ = clash_api::close_connections_by_chains(&ctrl, &changed_groups).await;
    }
}

fn select_phase2_candidates(
    scannable_nodes: &[Node],
    results: &HashMap<String, NodeScanMetrics>,
    kind: &ScanJobKind,
) -> Vec<Node> {
    if matches!(
        kind,
        ScanJobKind::ReservePhase1Only | ScanJobKind::PrimaryPhase1Only
    ) {
        return Vec::new();
    }

    if let ScanJobKind::SingleSpeed { node_tag } = kind {
        return scannable_nodes
            .iter()
            .filter(|n| {
                n.tag == *node_tag
                    && results.get(&n.tag).and_then(|m| m.anti_tspu_ok) == Some(true)
            })
            .take(1)
            .cloned()
            .collect();
    }

    let working: Vec<(&Node, u64)> = scannable_nodes
        .iter()
        .filter_map(|n| {
            if matches!(kind, ScanJobKind::PrimaryFull) && n.is_reserve {
                return None;
            }
            let m = results.get(&n.tag)?;
            if m.anti_tspu_ok == Some(true) {
                Some((n, m.ttfb_ms.unwrap_or(9999)))
            } else {
                None
            }
        })
        .collect();

    // Never run 8 MB speed test on white-list/BS bypass relays when ordinary nodes are working.
    // Within working ordinary nodes:
    // 1) Up to Top-5 Auto-eligible (non-specialty EU: excluding TikTok and YouTube/no-ads) nodes
    //    for Main route ranking (backfilling from other regular nodes only if < 5 EU nodes succeeded).
    // 2) Up to Top-5 AI-eligible (non-specialty Gemini-OK / OpenAI-OK / AiUs) nodes so "ИИ и сервисы"
    //    also benchmarks and ranks its own Top-5 even when AI-capable nodes sit outside EU Top-5.
    let has_working_regular = working.iter().any(|(n, _)| n.role != NodeRole::Bypass);
    if has_working_regular {
        let regular_working: Vec<(&Node, u64)> = working
            .into_iter()
            .filter(|(n, _)| n.role != NodeRole::Bypass)
            .collect();

        let mut eu_non_specialty: Vec<(&Node, u64)> = Vec::new();
        let mut other_regular: Vec<(&Node, u64)> = Vec::new();
        for &(n, t) in &regular_working {
            if n.role == NodeRole::Eu && !n.is_specialty_auto_excluded() {
                eu_non_specialty.push((n, t));
            } else {
                other_regular.push((n, t));
            }
        }
        eu_non_specialty.sort_by_key(|(_, t)| *t);
        other_regular.sort_by_key(|(_, t)| *t);

        let mut picked: Vec<Node> = eu_non_specialty
            .into_iter()
            .take(PHASE2_TOP_N)
            .map(|(n, _)| n.clone())
            .collect();
        if picked.len() < PHASE2_TOP_N {
            let remaining = PHASE2_TOP_N - picked.len();
            picked.extend(
                other_regular
                    .into_iter()
                    .take(remaining)
                    .map(|(n, _)| n.clone()),
            );
        }

        let gemini_pool: Vec<(&Node, u64)> = regular_working
            .iter()
            .copied()
            .filter(|(n, _)| {
                !n.is_specialty_auto_excluded()
                    && results
                        .get(&n.tag)
                        .is_some_and(|m| is_gemini_ok_status(m.gemini_status.as_deref()))
            })
            .collect();
        let mut ai_pool: Vec<(&Node, u64)> = if !gemini_pool.is_empty() {
            gemini_pool
        } else {
            let openai_pool: Vec<(&Node, u64)> = regular_working
                .iter()
                .copied()
                .filter(|(n, _)| {
                    !n.is_specialty_auto_excluded()
                        && results
                            .get(&n.tag)
                            .is_some_and(|m| is_openai_ok_status(m.openai_status.as_deref()))
                })
                .collect();
            if !openai_pool.is_empty() {
                openai_pool
            } else {
                regular_working
                    .iter()
                    .copied()
                    .filter(|(n, _)| !n.is_specialty_auto_excluded() && n.role == NodeRole::AiUs)
                    .collect()
            }
        };
        ai_pool.sort_by_key(|(_, t)| *t);

        let mut seen_tags: HashSet<String> = picked.iter().map(|n| n.tag.clone()).collect();
        for (n, _) in ai_pool.into_iter().take(PHASE2_TOP_N) {
            if seen_tags.insert(n.tag.clone()) {
                picked.push(n.clone());
            }
        }
        return picked;
    }

    let mut candidates = working;
    candidates.sort_by_key(|(_, t)| *t);
    candidates
        .into_iter()
        .take(PHASE2_TOP_N)
        .map(|(n, _)| n.clone())
        .collect()
}

fn select_nodes_for_job(nodes: &[Node], kind: &ScanJobKind) -> Result<Vec<Node>, String> {
    let selected: Vec<Node> = match kind {
        ScanJobKind::PrimaryFull => nodes
            .iter()
            .filter(|n| n.role != NodeRole::Direct && !n.is_reserve)
            .cloned()
            .collect(),
        ScanJobKind::PrimaryPhase1Only => {
            let primary: Vec<Node> = nodes
                .iter()
                .filter(|n| n.role != NodeRole::Direct && !n.is_reserve)
                .cloned()
                .collect();
            if primary.is_empty() {
                nodes
                    .iter()
                    .filter(|n| n.role != NodeRole::Direct)
                    .cloned()
                    .collect()
            } else {
                primary
            }
        }
        ScanJobKind::ReservePhase1Only => nodes
            .iter()
            .filter(|n| n.role != NodeRole::Direct && n.is_reserve)
            .cloned()
            .collect(),
        ScanJobKind::SingleSpeed { node_tag } => nodes
            .iter()
            .filter(|n| n.tag == *node_tag && n.role != NodeRole::Direct)
            .cloned()
            .collect(),
    };
    Ok(selected)
}

fn build_socks_client(
    tag: &str,
    password: &str,
    socks_port: u16,
    timeout_secs: u64,
) -> Result<reqwest::Client, String> {
    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}"))
        .map_err(|_| "Ошибка конфигурации локального прокси".to_string())?
        .basic_auth(tag, password);

    reqwest::Client::builder()
        .proxy(proxy)
        .connect_timeout(Duration::from_secs(6))
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(crate::http_safe::safe_redirect_policy(3, false, None))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .build()
        .map_err(|_| "Ошибка инициализации HTTP-клиента".to_string())
}

/// Preserves prior Phase 2 speed and `needs_fragment = Some(true)` across rescans when the
/// backend (`needs_xray_bridge`) is unchanged, preventing ping-pong resets after `singbox_gen`
/// bakes fragmentation directly onto the primary `node.tag`.
fn merge_phase1_metrics(
    prev: Option<&NodeScanMetrics>,
    mut fresh: NodeScanMetrics,
    node_needs_bridge: bool,
) -> NodeScanMetrics {
    if let Some(prev) = prev {
        if fresh.phase2_mbps.is_none() {
            fresh.phase2_mbps = prev.phase2_mbps;
        }
        if fresh.needs_fragment.is_none()
            && prev.needs_fragment == Some(true)
            && prev.measured_via_bridge == Some(node_needs_bridge)
        {
            fresh.needs_fragment = Some(true);
        }
    }
    fresh
}

async fn run_phase1_node(
    node: &Node,
    socks_port: u16,
    password: &str,
    cancel: &AtomicBool,
) -> (NodeScanMetrics, String) {
    let mut out = NodeScanMetrics {
        tag: node.tag.clone(),
        key: node.key.clone(),
        name: if node.display_name.is_empty() {
            node.name.clone()
        } else {
            node.display_name.clone()
        },
        status_text: String::new(),
        ttfb_ms: None,
        probe_bytes: 0,
        anti_tspu_ok: None,
        exit_ip: None,
        country: None,
        gemini_status: None,
        openai_status: None,
        phase2_mbps: None,
        measured_via_bridge: Some(node.needs_xray_bridge),
        udp_ok: None,
        udp_rtt_ms: None,
        udp_jitter_ms: None,
        udp_loss_pct: None,
        needs_fragment: None,
    };

    let client = match build_socks_client(&node.tag, password, socks_port, 12) {
        Ok(c) => c,
        Err(e) => {
            out.status_text = e;
            out.anti_tspu_ok = Some(false);
            return (out, node.tag.clone());
        }
    };

    // 1. Anti-TSPU 128 KB stream probe (detects 16-64 KB DPI hangs!)
    let (mut probe_ok, mut ttfb, mut got_bytes, mut probe_msg) = probe_128kb(&client, cancel).await;
    if cancel.load(Ordering::Relaxed) {
        out.status_text = "Отменено".to_string();
        out.anti_tspu_ok = None;
        return (out, node.tag.clone());
    }

    let mut active_probe_tag = node.tag.clone();
    let mut active_client = client;

    // 1b. Adaptive per-node anti-TSPU: if an eligible TLS/Xray node failed without fragmentation,
    // retry via the pre-emitted `<tag>-frag` outbound and persist `needs_fragment = true` on success.
    if !probe_ok && crate::singbox_gen::node_supports_frag_retry(node) {
        let frag_tag = format!("{}-frag", node.tag);
        if let Ok(frag_client) = build_socks_client(&frag_tag, password, socks_port, 12) {
            let (f_ok, f_ttfb, f_bytes, _f_msg) = probe_128kb(&frag_client, cancel).await;
            if cancel.load(Ordering::Relaxed) {
                out.status_text = "Отменено".to_string();
                out.anti_tspu_ok = None;
                return (out, node.tag.clone());
            }
            if f_ok {
                probe_ok = true;
                ttfb = f_ttfb;
                got_bytes = f_bytes;
                probe_msg = "Фаза 1 ОК (128 КБ · фрагм.)".to_string();
                out.needs_fragment = Some(true);
                active_probe_tag = frag_tag;
                active_client = frag_client;
            }
        }
    }

    out.ttfb_ms = ttfb;
    out.probe_bytes = got_bytes;
    out.anti_tspu_ok = Some(probe_ok);
    out.status_text = probe_msg;

    if !probe_ok {
        return (out, active_probe_tag);
    }

    // 2. Exit IP + Country + Gemini + OpenAI + real 20-pkt UDP STUN burst concurrently for alive nodes
    let trace_fut = fetch_trace(&active_client);
    let gemini_fut = check_gemini(&active_probe_tag, password, socks_port);
    let openai_fut = check_openai(&active_client);
    let udp_fut = probe_udp_stun(&active_probe_tag, password, socks_port, cancel);

    let (trace_res, gem_res, oai_res, udp_res) =
        tokio::join!(trace_fut, gemini_fut, openai_fut, udp_fut);
    if let Some((ip, loc)) = trace_res {
        out.exit_ip = Some(ip);
        out.country = Some(loc);
    }
    out.gemini_status = Some(gem_res);
    out.openai_status = Some(oai_res);
    if let Some(u) = udp_res {
        out.udp_ok = Some(u.ok);
        out.udp_rtt_ms = u.rtt_ms;
        out.udp_jitter_ms = u.jitter_ms;
        out.udp_loss_pct = u.loss_pct;
    }
    (out, active_probe_tag)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpProbeResult {
    pub ok: bool,
    pub rtt_ms: Option<u64>,
    pub jitter_ms: Option<u64>,
    pub loss_pct: Option<u8>,
}

const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

pub fn build_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0] = 0x00;
    pkt[1] = 0x01; // Binding Request
    pkt[2] = 0x00;
    pkt[3] = 0x00; // Message Length = 0
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

pub fn is_valid_stun_binding_response(payload: &[u8], expected_tx_id: &[u8; 12]) -> bool {
    payload.len() >= 20
        && payload[0] == 0x01
        && payload[1] == 0x01
        && payload[4..8] == STUN_MAGIC_COOKIE
        && &payload[8..20] == expected_tx_id
}

pub fn wrap_socks5_udp_domain(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let hb = host.as_bytes();
    let mut out = Vec::with_capacity(7 + hb.len() + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x03, hb.len() as u8]);
    out.extend_from_slice(hb);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn unwrap_socks5_udp_payload(datagram: &[u8]) -> Option<&[u8]> {
    if datagram.len() < 4 || datagram[2] != 0x00 {
        return None;
    }
    let hdr_len = match datagram[3] {
        0x01 => 4 + 4 + 2,
        0x04 => 4 + 16 + 2,
        0x03 => {
            let dlen = *datagram.get(4)? as usize;
            5 + dlen + 2
        }
        _ => return None,
    };
    datagram.get(hdr_len..)
}

pub fn summarize_udp_rtts(sent: usize, rtts_ms: &[u64]) -> UdpProbeResult {
    if sent == 0 || rtts_ms.is_empty() {
        return UdpProbeResult {
            ok: false,
            rtt_ms: None,
            jitter_ms: None,
            loss_pct: Some(100),
        };
    }
    let received = rtts_ms.len().min(sent);
    let loss_pct = (((sent - received) * 100) / sent).min(100) as u8;
    let mut sorted = rtts_ms.to_vec();
    sorted.sort_unstable();
    let median = sorted[sorted.len() / 2];
    let jitter = if rtts_ms.len() >= 2 {
        let sum_diff: u64 = rtts_ms
            .windows(2)
            .map(|w| w[0].abs_diff(w[1]))
            .sum();
        sum_diff / ((rtts_ms.len() - 1) as u64)
    } else {
        0
    };
    UdpProbeResult {
        ok: true,
        rtt_ms: Some(median),
        jitter_ms: Some(jitter),
        loss_pct: Some(loss_pct),
    }
}

async fn open_socks5_udp_associate(
    tag: &str,
    password: &str,
    socks_port: u16,
) -> Option<(tokio::net::TcpStream, std::net::SocketAddr)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut tcp = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::TcpStream::connect(("127.0.0.1", socks_port)),
    )
    .await
    .ok()?
    .ok()?;
    let _ = tcp.set_nodelay(true);

    // Greeting: SOCKS5 + username/password auth (0x02)
    tcp.write_all(&[0x05, 0x01, 0x02]).await.ok()?;
    let mut greet = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut greet))
        .await
        .ok()?
        .ok()?;
    if greet != [0x05, 0x02] {
        return None;
    }

    let ub = tag.as_bytes();
    let pb = password.as_bytes();
    if ub.len() > 255 || pb.len() > 255 {
        return None;
    }
    let mut auth = Vec::with_capacity(3 + ub.len() + pb.len());
    auth.push(0x01);
    auth.push(ub.len() as u8);
    auth.extend_from_slice(ub);
    auth.push(pb.len() as u8);
    auth.extend_from_slice(pb);
    tcp.write_all(&auth).await.ok()?;
    let mut auth_resp = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut auth_resp))
        .await
        .ok()?
        .ok()?;
    if auth_resp[1] != 0x00 {
        return None;
    }

    // UDP ASSOCIATE 0.0.0.0:0
    tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .ok()?;
    let mut hdr = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut hdr))
        .await
        .ok()?
        .ok()?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return None;
    }

    let relay_addr = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 6];
            tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut b))
                .await
                .ok()?
                .ok()?;
            let mut ip = std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            if ip.is_unspecified() {
                ip = std::net::Ipv4Addr::LOCALHOST;
            }
            let port = u16::from_be_bytes([b[4], b[5]]);
            std::net::SocketAddr::new(std::net::IpAddr::V4(ip), port)
        }
        0x04 => {
            let mut b = [0u8; 18];
            tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut b))
                .await
                .ok()?
                .ok()?;
            let port = u16::from_be_bytes([b[16], b[17]]);
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port)
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut len_b))
                .await
                .ok()?
                .ok()?;
            let mut rest = vec![0u8; len_b[0] as usize + 2];
            tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut rest))
                .await
                .ok()?
                .ok()?;
            let port = u16::from_be_bytes([rest[rest.len() - 2], rest[rest.len() - 1]]);
            std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port)
        }
        _ => return None,
    };

    if relay_addr.port() == 0 {
        return None;
    }
    Some((tcp, relay_addr))
}

async fn stun_ping_once(
    udp: &tokio::net::UdpSocket,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Option<u64> {
    use rand::Rng;
    let tx_id: [u8; 12] = rand::thread_rng().gen();
    let stun = build_stun_binding_request(tx_id);
    let dgram = wrap_socks5_udp_domain(host, port, &stun);
    let t0 = Instant::now();
    udp.send(&dgram).await.ok()?;

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 512];
    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        let Ok(Ok(n)) = tokio::time::timeout(rem, udp.recv(&mut buf)).await else {
            return None;
        };
        if let Some(payload) = unwrap_socks5_udp_payload(&buf[..n]) {
            if is_valid_stun_binding_response(payload, &tx_id) {
                return Some(t0.elapsed().as_millis().max(1) as u64);
            }
        }
    }
    None
}

/// Runs a pipelined real UDP STUN burst probe (`count` packets spaced `interval_ms` apart)
/// through a SOCKS5 `UDP ASSOCIATE` inbound (either `socks-test` or `socks-telemetry`) to
/// measure real UDP forwarding, packet loss under gaming/VoIP pacing, median RTT, and jitter.
pub async fn probe_udp_stun_burst(
    user: &str,
    password: &str,
    socks_port: u16,
    count: usize,
    interval_ms: u64,
    cancel: &AtomicBool,
) -> Option<UdpProbeResult> {
    let total_packets = count.clamp(1, 40);
    if cancel.load(Ordering::Relaxed) || socks_port == 0 {
        return None;
    }
    let Some((_ctrl_tcp, relay_addr)) = open_socks5_udp_associate(user, password, socks_port).await
    else {
        return Some(summarize_udp_rtts(total_packets, &[]));
    };
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.ok()?;
    udp.connect(relay_addr).await.ok()?;

    let targets = [("stun.cloudflare.com", 3478u16), ("stun.l.google.com", 19302u16)];
    let mut chosen_target: Option<(&str, u16)> = None;
    let mut seq_rtts: Vec<(usize, u64)> = Vec::with_capacity(total_packets);

    for &(host, port) in &targets {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        if let Some(ms) = stun_ping_once(&udp, host, port, Duration::from_millis(850)).await {
            chosen_target = Some((host, port));
            seq_rtts.push((0, ms));
            break;
        }
    }

    let Some((host, port)) = chosen_target else {
        return Some(summarize_udp_rtts(total_packets, &[]));
    };
    if total_packets == 1 {
        return Some(summarize_udp_rtts(1, &[seq_rtts[0].1]));
    }

    use rand::Rng;
    let mut in_flight: HashMap<[u8; 12], (usize, Instant)> = HashMap::with_capacity(total_packets);
    let mut sent = 1usize;
    let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms.max(10)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // First tick fires immediately — consume it so packet #2 waits `interval_ms`.
    ticker.tick().await;

    let mut drain_deadline: Option<Instant> = None;
    let mut buf = [0u8; 512];

    loop {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        if sent >= total_packets && in_flight.is_empty() {
            break;
        }
        if let Some(dl) = drain_deadline {
            if Instant::now() >= dl {
                break;
            }
        }

        if sent < total_packets {
            tokio::select! {
                _ = ticker.tick() => {
                    let tx_id: [u8; 12] = rand::thread_rng().gen();
                    let stun = build_stun_binding_request(tx_id);
                    let dgram = wrap_socks5_udp_domain(host, port, &stun);
                    let now = Instant::now();
                    if udp.send(&dgram).await.is_ok() {
                        in_flight.insert(tx_id, (sent, now));
                    }
                    sent += 1;
                    if sent >= total_packets {
                        drain_deadline = Some(Instant::now() + Duration::from_millis(650));
                    }
                }
                recv_res = udp.recv(&mut buf) => {
                    if let Ok(n) = recv_res {
                        if let Some(payload) = unwrap_socks5_udp_payload(&buf[..n]) {
                            if payload.len() >= 20
                                && payload[0] == 0x01
                                && payload[1] == 0x01
                                && payload[4..8] == STUN_MAGIC_COOKIE
                            {
                                let mut rx_tx = [0u8; 12];
                                rx_tx.copy_from_slice(&payload[8..20]);
                                if let Some((seq, t0)) = in_flight.remove(&rx_tx) {
                                    seq_rtts.push((seq, t0.elapsed().as_millis().max(1) as u64));
                                }
                            }
                        }
                    }
                }
            }
        } else {
            let rem = drain_deadline
                .unwrap_or_else(Instant::now)
                .saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, udp.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    if let Some(payload) = unwrap_socks5_udp_payload(&buf[..n]) {
                        if payload.len() >= 20
                            && payload[0] == 0x01
                            && payload[1] == 0x01
                            && payload[4..8] == STUN_MAGIC_COOKIE
                        {
                            let mut rx_tx = [0u8; 12];
                            rx_tx.copy_from_slice(&payload[8..20]);
                            if let Some((seq, t0)) = in_flight.remove(&rx_tx) {
                                seq_rtts.push((seq, t0.elapsed().as_millis().max(1) as u64));
                            }
                        }
                    }
                }
                _ => break,
            }
        }
    }

    seq_rtts.sort_by_key(|(seq, _)| *seq);
    let ordered_rtts: Vec<u64> = seq_rtts.into_iter().map(|(_, ms)| ms).collect();
    Some(summarize_udp_rtts(sent, &ordered_rtts))
}

/// Runs a 20-packet fast UDP STUN burst (40 pkt/s, ~0.8s total) through sing-box `socks-test`
/// (`UDP ASSOCIATE`) to detect gaming/VoIP packet loss (5%+) and jitter for `auto-udp` ranking.
pub async fn probe_udp_stun(
    tag: &str,
    password: &str,
    socks_port: u16,
    cancel: &AtomicBool,
) -> Option<UdpProbeResult> {
    probe_udp_stun_burst(tag, password, socks_port, 20, 25, cancel).await
}

pub async fn probe_node_128kb(
    tag: &str,
    password: &str,
    socks_port: u16,
    timeout_secs: u64,
) -> (bool, Option<u64>, usize, String) {
    let client = match build_socks_client(tag, password, socks_port, timeout_secs) {
        Ok(c) => c,
        Err(e) => return (false, None, 0, e),
    };
    let cancel = AtomicBool::new(false);
    probe_128kb(&client, &cancel).await
}

async fn probe_128kb(
    client: &reqwest::Client,
    cancel: &AtomicBool,
) -> (bool, Option<u64>, usize, String) {
    let targets = [
        (format!("https://speed.cloudflare.com/__down?bytes={PROBE_BYTES_TARGET}"), false),
        ("https://proof.ovh.net/files/1Mb.dat".to_string(), true),
    ];

    let mut last_failure: Option<(Option<u64>, usize, String)> = None;

    for (url, use_range) in &targets {
        for attempt in 0..2 {
            if cancel.load(Ordering::Relaxed) {
                return (false, None, 0, "Отменено".to_string());
            }
            let start = Instant::now();
            let mut req = client.get(url);
            if *use_range {
                req = req.header("Range", format!("bytes=0-{}", PROBE_BYTES_TARGET - 1));
            }

            let resp = match req.send().await {
                Ok(r) => r,
                Err(_) => {
                    if attempt == 0 {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        continue;
                    }
                    break;
                }
            };
            let ttfb = start.elapsed().as_millis() as u64;
            if !resp.status().is_success() {
                break;
            }

            let mut received = 0usize;
            let mut stream_err = false;
            let mut stream = resp.bytes_stream();
            while let Some(item) = stream.next().await {
                if cancel.load(Ordering::Relaxed) {
                    return (false, Some(ttfb), received, "Отменено".to_string());
                }
                match item {
                    Ok(chunk) => {
                        received += chunk.len();
                        if received >= PROBE_BYTES_TARGET {
                            return (true, Some(ttfb), received, "Фаза 1 ОК (128 КБ)".to_string());
                        }
                    }
                    Err(_) => {
                        stream_err = true;
                        let kb = received / 1024;
                        last_failure =
                            Some((Some(ttfb), received, format!("Обрыв ТСПУ на {kb} КБ")));
                        break;
                    }
                }
            }

            if received >= PROBE_BYTES_TARGET {
                return (true, Some(ttfb), received, "Фаза 1 ОК (128 КБ)".to_string());
            }
            if !stream_err && received > 0 {
                let kb = received / 1024;
                last_failure = Some((Some(ttfb), received, format!("Неполный поток ({kb} КБ)")));
            }
            if attempt == 0 {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
            break;
        }
    }

    if let Some((ttfb, bytes, msg)) = last_failure {
        (false, ttfb, bytes, msg)
    } else {
        (false, None, 0, "Нет ответа / таймаут".to_string())
    }
}

async fn fetch_trace(client: &reqwest::Client) -> Option<(String, String)> {
    let resp = client
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;
    let text = crate::http_safe::read_response_text_bounded(resp, 64 * 1024)
        .await
        .ok()?;
    let mut ip = None;
    let mut loc = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("ip=") {
            ip = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("loc=") {
            loc = Some(v.trim().to_string());
        }
    }
    Some((ip.unwrap_or_default(), loc.unwrap_or_default()))
}

fn has_gemini_geoblock_text(body: &str) -> bool {
    let low = body.to_lowercase();
    low.contains("user location is not supported")
        || low.contains("location is not supported")
        || low.contains("not available in your country")
        || low.contains("not supported in your country")
        || low.contains("isn't currently supported")
        || low.contains("isn’t currently supported")
        || low.contains("gemini isn't available")
        || low.contains("currently unavailable")
        || low.contains("пока не поддерживается")
}

fn extract_google_region_code(body: &str) -> Option<String> {
    for pattern in [",2,1,200,\"", ",2,1,200,\\\""] {
        let mut search = body;
        let close_quote = if pattern.ends_with("\\\"") { "\\\"" } else { "\"" };
        while let Some(pos) = search.find(pattern) {
            let after = &search[pos + pattern.len()..];
            if let Some(end) = after.find(close_quote) {
                let candidate = &after[..end];
                if candidate.len() == 3 && candidate.chars().all(|c| c.is_ascii_alphabetic()) {
                    return Some(candidate.to_ascii_uppercase());
                }
            }
            search = &search[pos + pattern.len()..];
        }
    }
    None
}

fn with_region(label: &str, region: Option<&str>) -> String {
    match region {
        Some(r) if !r.is_empty() => format!("{label} ({r})"),
        _ => label.to_string(),
    }
}

const GEMINI_BLOCKED_REGIONS: &[&str] = &["RUS", "BLR", "CHN", "HKG", "IRN", "PRK", "SYR", "CUB"];

fn parse_gemini_page_response(status: u16, final_url: &str, body: &str) -> String {
    let url_low = final_url.to_lowercase();
    let region = extract_google_region_code(body);

    if url_low.contains("sorry.google.") || status == 429 {
        return "Капча (HTTP 429)".to_string();
    }
    if url_low.contains("/faq") || url_low.contains("support.google.com") || url_low.contains("unsupported") {
        return with_region("Геоблок", region.as_deref());
    }

    let has_blocked_text = body.contains("45631641,null,false") || has_gemini_geoblock_text(body);
    let is_blocked_region = region
        .as_deref()
        .map(|r| GEMINI_BLOCKED_REGIONS.contains(&r))
        .unwrap_or(false);

    if has_blocked_text || is_blocked_region {
        return with_region("Геоблок", region.as_deref());
    }
    if url_low.contains("consent.google.") {
        return with_region("Consent", region.as_deref());
    }
    if status == 200 {
        if let Some(ref reg) = region {
            return format!("ОК ({reg})");
        }
        if url_low.contains("accounts.google.com") {
            return "Требует вход".to_string();
        }
        return "Нет доступа".to_string();
    }
    format!("HTTP {status}")
}

async fn check_gemini(tag: &str, password: &str, socks_port: u16) -> String {
    let proxy = match reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}")) {
        Ok(p) => p.basic_auth(tag, password),
        Err(_) => return "Ошибка клиента".to_string(),
    };

    let mut default_headers = reqwest::header::HeaderMap::new();
    default_headers.insert(
        reqwest::header::COOKIE,
        reqwest::header::HeaderValue::from_static("SOCS=CAI"),
    );
    default_headers.insert(
        reqwest::header::ACCEPT_LANGUAGE,
        reqwest::header::HeaderValue::from_static("en-US,en;q=0.9"),
    );

    let google_redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.stop();
        }
        if attempt.url().scheme() != "https" {
            return attempt.stop();
        }
        let host = attempt.url().host_str().unwrap_or("").to_ascii_lowercase();
        if host == "google.com" || host.ends_with(".google.com") {
            attempt.follow()
        } else {
            attempt.stop()
        }
    });

    let client = match reqwest::Client::builder()
        .proxy(proxy)
        .connect_timeout(Duration::from_secs(6))
        .timeout(Duration::from_secs(10))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .default_headers(default_headers)
        .redirect(google_redirect_policy)
        .build()
    {
        Ok(c) => c,
        Err(_) => return "Ошибка клиента".to_string(),
    };

    let resp = match client.get("https://gemini.google.com/").send().await {
        Ok(r) => r,
        Err(_) => return "Таймаут".to_string(),
    };

    let status = resp.status().as_u16();
    let final_url = resp.url().as_str().to_string();
    let body = crate::http_safe::read_response_text_bounded(resp, 2 * 1024 * 1024)
        .await
        .unwrap_or_default();
    parse_gemini_page_response(status, &final_url, &body)
}

async fn check_openai(client: &reqwest::Client) -> String {
    let resp = match client
        .get("https://api.openai.com/v1/models")
        .timeout(Duration::from_secs(5))
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => return "Таймаут".to_string(),
    };
    let status = resp.status().as_u16();
    let cf_mitigated = resp
        .headers()
        .get("cf-mitigated")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    if cf_mitigated.contains("challenge") {
        return "WAF (CF Challenge)".to_string();
    }
    if status == 200 || status == 401 {
        return "ОК".to_string();
    }
    let body = crate::http_safe::read_response_text_bounded(resp, 256 * 1024)
        .await
        .unwrap_or_default()
        .to_lowercase();
    if body.contains("just a moment") || body.contains("cf_chl") {
        return "WAF (CF Challenge)".to_string();
    }
    if body.contains("unsupported_country") || body.contains("not available in your country") {
        return "Геоблок".to_string();
    }
    format!("HTTP {status}")
}

async fn run_phase2_node(
    probe_tag: &str,
    socks_port: u16,
    password: &str,
    cancel: &AtomicBool,
) -> Result<f64, String> {
    let client = build_socks_client(probe_tag, password, socks_port, 9)?;
    let targets = [
        (format!("https://speed.cloudflare.com/__down?bytes={PHASE2_BYTES_TARGET}"), false),
        ("https://proof.ovh.net/files/10Mb.dat".to_string(), true),
    ];

    let mut last_err = "Не удалось скачать тестовый файл".to_string();
    for (url, use_range) in &targets {
        if cancel.load(Ordering::Relaxed) {
            return Err("Отменено".to_string());
        }
        let mut req = client.get(url);
        if *use_range {
            req = req.header("Range", format!("bytes=0-{}", PHASE2_BYTES_TARGET - 1));
        }

        let resp = match req.send().await {
            Ok(r) if r.status().is_success() => r,
            _ => continue,
        };

        let start = Instant::now();
        let warmup_cutoff = Duration::from_millis(PHASE2_WARMUP_MS);
        let max_window = Duration::from_millis(PHASE2_WINDOW_MS);
        let mut warmup_mark: Option<Instant> = None;
        let mut last_chunk_time: Option<Instant> = None;
        let mut total_bytes = 0usize;
        let mut steady_bytes = 0usize;
        let mut stream_broken = false;

        let mut stream = resp.bytes_stream();
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err("Отменено".to_string());
            }
            let elapsed = start.elapsed();
            if elapsed >= max_window {
                break;
            }
            let remaining = max_window - elapsed;
            let next_item = match tokio::time::timeout(remaining, stream.next()).await {
                Ok(Some(item)) => item,
                Ok(None) | Err(_) => break,
            };

            match next_item {
                Ok(chunk) => {
                    let now = Instant::now();
                    last_chunk_time = Some(now);
                    total_bytes += chunk.len();
                    if now.duration_since(start) >= warmup_cutoff {
                        if warmup_mark.is_none() {
                            warmup_mark = Some(now);
                        } else {
                            steady_bytes += chunk.len();
                        }
                    }
                    if total_bytes >= PHASE2_BYTES_TARGET {
                        break;
                    }
                }
                Err(_) => {
                    stream_broken = true;
                    break;
                }
            }
        }

        if stream_broken && total_bytes < 256 * 1024 {
            last_err = "Обрыв при тесте".to_string();
            continue;
        }

        let end_mark = last_chunk_time.unwrap_or_else(Instant::now);
        let total_elapsed = end_mark.duration_since(start).as_secs_f64();
        if total_bytes < 256 * 1024 || total_elapsed <= 0.001 {
            last_err = "Мало данных".to_string();
            continue;
        }

        let mbps = if let Some(wm) = warmup_mark {
            let steady_elapsed = end_mark.saturating_duration_since(wm).as_secs_f64();
            if total_elapsed >= 1.25 && steady_bytes >= 256 * 1024 && steady_elapsed >= 0.40 {
                (steady_bytes as f64 * 8.0) / steady_elapsed / 1_000_000.0
            } else {
                (total_bytes as f64 * 8.0) / total_elapsed / 1_000_000.0
            }
        } else {
            (total_bytes as f64 * 8.0) / total_elapsed / 1_000_000.0
        };
        return Ok(mbps);
    }

    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_phase1_preserves_needs_fragment_and_speed_only_for_same_backend() {
        let mk_metric = |bridge: Option<bool>, frag: Option<bool>, mbps: Option<f64>| {
            NodeScanMetrics {
                tag: "DE-1".into(),
                key: "DE-1".into(),
                name: "DE-1".into(),
                status_text: "ОК".into(),
                ttfb_ms: Some(120),
                probe_bytes: 131_072,
                anti_tspu_ok: Some(true),
                exit_ip: None,
                country: None,
                gemini_status: None,
                openai_status: None,
                phase2_mbps: mbps,
                measured_via_bridge: bridge,
                udp_ok: None,
                udp_rtt_ms: None,
                udp_jitter_ms: None,
                udp_loss_pct: None,
                needs_fragment: frag,
            }
        };

        let prev = mk_metric(Some(false), Some(true), Some(85.0));
        let fresh = mk_metric(Some(false), None, None);
        let merged = merge_phase1_metrics(Some(&prev), fresh, false);
        assert_eq!(merged.needs_fragment, Some(true));
        assert_eq!(merged.phase2_mbps, Some(85.0));

        let fresh_bridge_changed = mk_metric(Some(true), None, None);
        let merged_changed = merge_phase1_metrics(Some(&prev), fresh_bridge_changed, true);
        assert_eq!(merged_changed.needs_fragment, None);

        let fresh_explicit_false = mk_metric(Some(false), Some(false), None);
        let merged_false = merge_phase1_metrics(Some(&prev), fresh_explicit_false, false);
        assert_eq!(merged_false.needs_fragment, Some(false));
    }

    #[test]
    fn gemini_detects_ok_with_google_region_code() {
        let html_no_old_flag = r#"<script>window.WIZ_global_data={"loc":[1,2,1,200,"USA"]};</script>"#;
        assert_eq!(
            parse_gemini_page_response(200, "https://gemini.google.com/", html_no_old_flag),
            "ОК (USA)"
        );
        let html_deu = r#"<script>window.WIZ_global_data={"loc":[1,2,1,200,\"FRA\"]};</script>"#;
        assert_eq!(
            parse_gemini_page_response(200, "https://gemini.google.com/app", html_deu),
            "ОК (FRA)"
        );
    }

    #[test]
    fn gemini_detects_ru_node_or_blocked_regions_and_429() {
        let html_ru = r#"<script>window.WIZ_global_data={"foo":[45631641,null,false],"loc":[1,2,1,200,"RUS"]};</script><body>Not available</body>"#;
        assert_eq!(
            parse_gemini_page_response(200, "https://gemini.google.com/", html_ru),
            "Геоблок (RUS)"
        );

        let html_de_as_ru = r#"<script>window.WIZ_global_data={"loc":[0,2,1,200,"RUS"]};</script>"#;
        assert_eq!(
            parse_gemini_page_response(200, "https://gemini.google.com/", html_de_as_ru),
            "Геоблок (RUS)"
        );

        let html_blr = r#"<script>window.WIZ_global_data={"loc":[0,2,1,200,"BLR"]};</script>"#;
        assert_eq!(
            parse_gemini_page_response(200, "https://gemini.google.com/", html_blr),
            "Геоблок (BLR)"
        );

        assert_eq!(
            parse_gemini_page_response(429, "https://www.google.com/sorry/index", ""),
            "Капча (HTTP 429)"
        );
        assert_eq!(
            parse_gemini_page_response(200, "https://gemini.google.com/faq", ""),
            "Геоблок"
        );
    }

    #[test]
    fn gemini_without_region_and_without_geoblock_returns_no_access() {
        assert_eq!(
            parse_gemini_page_response(200, "https://gemini.google.com/", "<html>empty</html>"),
            "Нет доступа"
        );
    }

    #[test]
    fn primary_scan_skips_reserve_nodes_while_reserve_scan_selects_only_reserve() {
        let mk = |tag: &str, role: NodeRole, is_reserve: bool| Node {
            id: tag.into(),
            key: tag.into(),
            tag: tag.into(),
            name: tag.into(),
            display_name: tag.into(),
            country_code: "XX".into(),
            country_name_ru: "Тест".into(),
            subscription_id: "sub".into(),
            subscription_name: "sub".into(),
            is_reserve,
            server: "example.invalid".into(),
            port: 443,
            auto_role: role,
            role,
            protocol: "vless".into(),
            needs_xray_bridge: false,
            bridge_reason: None,
            insecure_tls: false,
            backend: crate::models::NodeBackend::SingBox(serde_json::json!({})),
            fallback_xray_outbound: None,
        };

        let nodes = vec![
            mk("DE-1", NodeRole::Eu, false),
            mk("RU-1", NodeRole::Direct, false),
            mk("WL-Reserve", NodeRole::Bypass, true),
        ];

        let primary = select_nodes_for_job(&nodes, &ScanJobKind::PrimaryFull).unwrap();
        assert_eq!(primary.len(), 1);
        assert_eq!(primary[0].tag, "DE-1");

        let ping_only = select_nodes_for_job(&nodes, &ScanJobKind::PrimaryPhase1Only).unwrap();
        assert_eq!(ping_only.len(), 1);
        assert_eq!(ping_only[0].tag, "DE-1");

        let reserve = select_nodes_for_job(&nodes, &ScanJobKind::ReservePhase1Only).unwrap();
        assert_eq!(reserve.len(), 1);
        assert_eq!(reserve[0].tag, "WL-Reserve");
    }

    #[test]
    fn phase2_skips_bypass_nodes_when_regular_nodes_are_working() {
        let mk_node = |tag: &str, role: NodeRole| Node {
            id: tag.into(),
            key: tag.into(),
            tag: tag.into(),
            name: tag.into(),
            display_name: tag.into(),
            country_code: "XX".into(),
            country_name_ru: "Тест".into(),
            subscription_id: "sub".into(),
            subscription_name: "sub".into(),
            is_reserve: false,
            server: "example.invalid".into(),
            port: 443,
            auto_role: role,
            role,
            protocol: "vless".into(),
            needs_xray_bridge: false,
            bridge_reason: None,
            insecure_tls: false,
            backend: crate::models::NodeBackend::SingBox(serde_json::json!({})),
            fallback_xray_outbound: None,
        };
        let mk_metric = |tag: &str, ok: bool, ping_ms: u64| NodeScanMetrics {
            tag: tag.into(),
            key: tag.into(),
            name: tag.into(),
            status_text: if ok { "OK".into() } else { "ERR".into() },
            ttfb_ms: Some(ping_ms),
            probe_bytes: if ok { PROBE_BYTES_TARGET } else { 0 },
            anti_tspu_ok: Some(ok),
            exit_ip: None,
            country: None,
            gemini_status: None,
            openai_status: None,
            phase2_mbps: None,
            measured_via_bridge: Some(false),
            udp_ok: None,
            udp_rtt_ms: None,
            udp_jitter_ms: None,
            udp_loss_pct: None,
            needs_fragment: None,
        };

        let nodes = vec![
            mk_node("LTE-1", NodeRole::Bypass),
            mk_node("LTE-2", NodeRole::Bypass),
            mk_node("DE-1", NodeRole::Eu),
            mk_node("SE-1", NodeRole::Eu),
        ];

        // Regular nodes are available -> NEVER test Bypass in Phase 2 even when Bypass ping is lower
        let mut results = HashMap::new();
        results.insert("LTE-1".into(), mk_metric("LTE-1", true, 50));
        results.insert("LTE-2".into(), mk_metric("LTE-2", true, 60));
        results.insert("DE-1".into(), mk_metric("DE-1", true, 140));
        results.insert("SE-1".into(), mk_metric("SE-1", true, 160));

        let picked = select_phase2_candidates(&nodes, &results, &ScanJobKind::PrimaryFull);
        let tags: Vec<&str> = picked.iter().map(|n| n.tag.as_str()).collect();
        assert_eq!(tags, vec!["DE-1", "SE-1"]);

        // Ordinary nodes failed -> fall back cleanly to speed-testing working Bypass nodes
        results.insert("DE-1".into(), mk_metric("DE-1", false, 999));
        results.insert("SE-1".into(), mk_metric("SE-1", false, 999));
        let fallback = select_phase2_candidates(&nodes, &results, &ScanJobKind::PrimaryFull);
        let fallback_tags: Vec<&str> = fallback.iter().map(|n| n.tag.as_str()).collect();
        assert_eq!(fallback_tags, vec!["LTE-1", "LTE-2"]);

        // SingleSpeed on a specific Bypass node still works even when ordinary nodes are working
        results.insert("DE-1".into(), mk_metric("DE-1", true, 140));
        let single = select_phase2_candidates(
            &nodes,
            &results,
            &ScanJobKind::SingleSpeed {
                node_tag: "LTE-1".into(),
            },
        );
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].tag, "LTE-1");
    }

    #[test]
    fn select_phase2_candidates_prioritizes_non_tiktok_eu_nodes_before_tiktok_and_other() {
        let mk_node = |tag: &str, role: NodeRole| Node {
            id: tag.into(),
            key: tag.into(),
            tag: tag.into(),
            name: tag.into(),
            display_name: tag.into(),
            country_code: "EU".into(),
            country_name_ru: "Тест".into(),
            subscription_id: "sub".into(),
            subscription_name: "Sub".into(),
            is_reserve: false,
            server: "example.invalid".into(),
            port: 443,
            auto_role: role,
            role,
            protocol: "vless".into(),
            needs_xray_bridge: false,
            bridge_reason: None,
            insecure_tls: false,
            backend: crate::models::NodeBackend::SingBox(serde_json::json!({})),
            fallback_xray_outbound: None,
        };
        let mk_metric = |tag: &str, ping_ms: u64| NodeScanMetrics {
            tag: tag.into(),
            key: tag.into(),
            name: tag.into(),
            status_text: "OK".into(),
            ttfb_ms: Some(ping_ms),
            probe_bytes: PROBE_BYTES_TARGET,
            anti_tspu_ok: Some(true),
            exit_ip: None,
            country: None,
            gemini_status: None,
            openai_status: None,
            phase2_mbps: None,
            measured_via_bridge: Some(false),
            udp_ok: None,
            udp_rtt_ms: None,
            udp_jitter_ms: None,
            udp_loss_pct: None,
            needs_fragment: None,
        };

        let nodes = vec![
            mk_node("DE-TikTok-1", NodeRole::Eu),
            mk_node("DE-TikTok-2", NodeRole::Eu),
            mk_node("EU-albaniya-YouTube-bez-reklamy", NodeRole::Eu),
            mk_node("DE-1", NodeRole::Eu),
            mk_node("SE-1", NodeRole::Eu),
            mk_node("NL-1", NodeRole::Eu),
            mk_node("FI-1", NodeRole::Eu),
            mk_node("PL-1", NodeRole::Eu),
            mk_node("FR-1", NodeRole::Eu),
        ];
        let mut results = HashMap::new();
        // Specialty TikTok and YouTube-no-ads nodes have lower ping, yet 6 normal EU nodes are working
        // -> pick Top-5 normal EU nodes.
        results.insert("DE-TikTok-1".into(), mk_metric("DE-TikTok-1", 110));
        results.insert("DE-TikTok-2".into(), mk_metric("DE-TikTok-2", 120));
        results.insert(
            "EU-albaniya-YouTube-bez-reklamy".into(),
            mk_metric("EU-albaniya-YouTube-bez-reklamy", 95),
        );
        results.insert("DE-1".into(), mk_metric("DE-1", 140));
        results.insert("SE-1".into(), mk_metric("SE-1", 150));
        results.insert("NL-1".into(), mk_metric("NL-1", 160));
        results.insert("FI-1".into(), mk_metric("FI-1", 170));
        results.insert("PL-1".into(), mk_metric("PL-1", 180));
        results.insert("FR-1".into(), mk_metric("FR-1", 210));

        let picked = select_phase2_candidates(&nodes, &results, &ScanJobKind::PrimaryFull);
        let tags: Vec<&str> = picked.iter().map(|n| n.tag.as_str()).collect();
        assert_eq!(tags, vec!["DE-1", "SE-1", "NL-1", "FI-1", "PL-1"]);

        // If fewer than 5 normal EU nodes work, remaining slots fill from other regular nodes
        let few_nodes = vec![
            mk_node("DE-TikTok-1", NodeRole::Eu),
            mk_node("US-AI-1", NodeRole::AiUs),
            mk_node("DE-1", NodeRole::Eu),
            mk_node("SE-1", NodeRole::Eu),
        ];
        let mut few_results = HashMap::new();
        few_results.insert("DE-TikTok-1".into(), mk_metric("DE-TikTok-1", 110));
        few_results.insert("US-AI-1".into(), mk_metric("US-AI-1", 190));
        few_results.insert("DE-1".into(), mk_metric("DE-1", 140));
        few_results.insert("SE-1".into(), mk_metric("SE-1", 150));

        let picked_few = select_phase2_candidates(&few_nodes, &few_results, &ScanJobKind::PrimaryFull);
        let few_tags: Vec<&str> = picked_few.iter().map(|n| n.tag.as_str()).collect();
        assert_eq!(few_tags, vec!["DE-1", "SE-1", "DE-TikTok-1", "US-AI-1"]);
    }

    #[test]
    fn select_phase2_candidates_includes_ai_top5_beyond_eu_top5() {
        let mk_node = |tag: &str, role: NodeRole| Node {
            id: tag.into(),
            key: tag.into(),
            tag: tag.into(),
            name: tag.into(),
            display_name: tag.into(),
            country_code: "EU".into(),
            country_name_ru: "Тест".into(),
            subscription_id: "sub".into(),
            subscription_name: "Sub".into(),
            is_reserve: false,
            server: "example.invalid".into(),
            port: 443,
            auto_role: role,
            role,
            protocol: "vless".into(),
            needs_xray_bridge: false,
            bridge_reason: None,
            insecure_tls: false,
            backend: crate::models::NodeBackend::SingBox(serde_json::json!({})),
            fallback_xray_outbound: None,
        };
        let mk_metric = |tag: &str, ping_ms: u64, gemini: Option<&str>| NodeScanMetrics {
            tag: tag.into(),
            key: tag.into(),
            name: tag.into(),
            status_text: "OK".into(),
            ttfb_ms: Some(ping_ms),
            probe_bytes: PROBE_BYTES_TARGET,
            anti_tspu_ok: Some(true),
            exit_ip: None,
            country: None,
            gemini_status: gemini.map(str::to_string),
            openai_status: None,
            phase2_mbps: None,
            measured_via_bridge: Some(false),
            udp_ok: None,
            udp_rtt_ms: None,
            udp_jitter_ms: None,
            udp_loss_pct: None,
            needs_fragment: None,
        };

        let nodes = vec![
            mk_node("EU-1", NodeRole::Eu),
            mk_node("EU-2", NodeRole::Eu),
            mk_node("EU-3-Gem", NodeRole::Eu),
            mk_node("EU-4", NodeRole::Eu),
            mk_node("EU-5", NodeRole::Eu),
            mk_node("FR-6-Gem", NodeRole::Eu),
            mk_node("US-7-Gem", NodeRole::AiUs),
        ];
        let mut results = HashMap::new();
        results.insert("EU-1".into(), mk_metric("EU-1", 110, Some("Геоблок")));
        results.insert("EU-2".into(), mk_metric("EU-2", 120, Some("Геоблок")));
        results.insert("EU-3-Gem".into(), mk_metric("EU-3-Gem", 130, Some("ОК (DEU)")));
        results.insert("EU-4".into(), mk_metric("EU-4", 140, Some("Геоблок")));
        results.insert("EU-5".into(), mk_metric("EU-5", 150, Some("Геоблок")));
        results.insert("FR-6-Gem".into(), mk_metric("FR-6-Gem", 170, Some("ОК (FRA)")));
        results.insert("US-7-Gem".into(), mk_metric("US-7-Gem", 220, Some("ОК (USA)")));

        let picked = select_phase2_candidates(&nodes, &results, &ScanJobKind::PrimaryFull);
        let tags: Vec<&str> = picked.iter().map(|n| n.tag.as_str()).collect();
        // EU Top-5 + extra Gemini-OK nodes without duplicating EU-3-Gem
        assert_eq!(
            tags,
            vec!["EU-1", "EU-2", "EU-3-Gem", "EU-4", "EU-5", "FR-6-Gem", "US-7-Gem"]
        );
    }

    #[test]
    fn stun_and_socks5_udp_codec_and_jitter_math_work() {
        let tx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_stun_binding_request(tx);
        assert_eq!(req.len(), 20);
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(&req[4..8], &STUN_MAGIC_COOKIE);
        assert_eq!(&req[8..20], &tx);

        let wrapped = wrap_socks5_udp_domain("stun.cloudflare.com", 3478, &req);
        let unwrapped = unwrap_socks5_udp_payload(&wrapped).expect("domain header unwraps");
        assert_eq!(unwrapped, &req);

        let mut resp = req;
        resp[0] = 0x01;
        resp[1] = 0x01;
        assert!(is_valid_stun_binding_response(&resp, &tx));
        let mut wrong_tx = tx;
        wrong_tx[0] ^= 0xFF;
        assert!(!is_valid_stun_binding_response(&resp, &wrong_tx));

        let good = summarize_udp_rtts(5, &[40, 44, 42, 46, 40]);
        assert!(good.ok);
        assert_eq!(good.loss_pct, Some(0));
        assert_eq!(good.rtt_ms, Some(42));
        assert_eq!(good.jitter_ms, Some(4)); // |44-40|+|42-44|+|46-42|+|40-46| = 4+2+4+6 = 16 / 4 = 4

        let partial = summarize_udp_rtts(5, &[50, 70, 60]);
        assert!(partial.ok);
        assert_eq!(partial.loss_pct, Some(40));
        assert_eq!(partial.rtt_ms, Some(60));
        assert_eq!(partial.jitter_ms, Some(15));

        let dead = summarize_udp_rtts(5, &[]);
        assert!(!dead.ok);
        assert_eq!(dead.loss_pct, Some(100));
    }
}
