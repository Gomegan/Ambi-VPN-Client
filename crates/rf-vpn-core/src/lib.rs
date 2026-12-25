#[cfg(windows)]
pub mod app_rules;
pub mod backup;
pub mod clash_api;
#[cfg(windows)]
pub mod coexistence;
#[cfg(windows)]
pub mod conflicts;
pub mod doh_probe;
pub mod geo_update;
pub mod http_safe;
#[cfg(windows)]
pub mod ipc;
#[cfg(windows)]
pub mod local_dns;
pub mod models;
pub mod parser;
pub mod paths;
#[cfg(windows)]
pub mod runner;
pub mod scanner;
#[cfg(windows)]
pub mod service_ipc;
pub mod singbox_gen;
pub mod store;
pub mod subscriptions;
pub mod updater;
#[cfg(windows)]
pub mod win_net;
#[cfg(windows)]
pub mod win_util;
pub mod xray_convert;
pub mod xray_gen;
