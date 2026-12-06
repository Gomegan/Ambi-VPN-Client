use iced::widget::svg::Handle;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MascotState {
    Off,
    Normal,
    Bypass,
}

const MASCOT_OFF: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="38 112 436 296">
  <g stroke="#60646e" stroke-width="46" stroke-linecap="round">
    <line x1="156" y1="212" x2="108" y2="164"/>
    <line x1="144" y1="260" x2="84" y2="244"/>
    <line x1="152" y1="304" x2="102" y2="318"/>
    <line x1="356" y1="212" x2="404" y2="164"/>
    <line x1="368" y1="260" x2="428" y2="244"/>
    <line x1="360" y1="304" x2="410" y2="318"/>
  </g>
  <path d="M 256 168 C 334 168, 386 210, 386 274 C 386 330, 336 360, 256 360 C 176 360, 126 330, 126 274 C 126 210, 178 168, 256 168 Z" fill="#c8ccd4"/>
  <g fill="none" stroke="#18181c" stroke-width="14" stroke-linecap="round">
    <line x1="168" y1="272" x2="208" y2="272"/>
    <line x1="304" y1="272" x2="344" y2="272"/>
  </g>
</svg>"##;

const MASCOT_NORMAL: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="38 112 436 296">
  <g stroke="#d47a74" stroke-width="46" stroke-linecap="round">
    <line x1="156" y1="212" x2="108" y2="164"/>
    <line x1="144" y1="260" x2="84" y2="244"/>
    <line x1="152" y1="304" x2="102" y2="318"/>
    <line x1="356" y1="212" x2="404" y2="164"/>
    <line x1="368" y1="260" x2="428" y2="244"/>
    <line x1="360" y1="304" x2="410" y2="318"/>
  </g>
  <path d="M 256 168 C 334 168, 386 210, 386 274 C 386 330, 336 360, 256 360 C 176 360, 126 330, 126 274 C 126 210, 178 168, 256 168 Z" fill="#e6e8ec"/>
  <circle cx="188" cy="272" r="18" fill="#18181c"/>
  <circle cx="324" cy="272" r="18" fill="#18181c"/>
</svg>"##;

const MASCOT_BYPASS: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="38 112 436 296">
  <g stroke="#d49b54" stroke-width="46" stroke-linecap="round">
    <line x1="156" y1="212" x2="108" y2="164"/>
    <line x1="144" y1="260" x2="84" y2="244"/>
    <line x1="152" y1="304" x2="102" y2="318"/>
    <line x1="356" y1="212" x2="404" y2="164"/>
    <line x1="368" y1="260" x2="428" y2="244"/>
    <line x1="360" y1="304" x2="410" y2="318"/>
  </g>
  <path d="M 256 168 C 334 168, 386 210, 386 274 C 386 330, 336 360, 256 360 C 176 360, 126 330, 126 274 C 126 210, 178 168, 256 168 Z" fill="#e6e8ec"/>
  <circle cx="188" cy="272" r="18" fill="#18181c"/>
  <circle cx="324" cy="272" r="18" fill="#18181c"/>
</svg>"##;

pub fn mascot_svg(state: MascotState) -> Handle {
    static OFF: OnceLock<Handle> = OnceLock::new();
    static NORMAL: OnceLock<Handle> = OnceLock::new();
    static BYPASS: OnceLock<Handle> = OnceLock::new();
    match state {
        MascotState::Off => OFF.get_or_init(|| Handle::from_memory(MASCOT_OFF.as_bytes())).clone(),
        MascotState::Normal => NORMAL
            .get_or_init(|| Handle::from_memory(MASCOT_NORMAL.as_bytes()))
            .clone(),
        MascotState::Bypass => BYPASS
            .get_or_init(|| Handle::from_memory(MASCOT_BYPASS.as_bytes()))
            .clone(),
    }
}

pub fn nav_connect_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#c8cdd6" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}

pub fn nav_servers_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#c8cdd6" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><circle cx="6.5" cy="6.5" r="1" fill="#c8cdd6"/><circle cx="6.5" cy="17.5" r="1" fill="#c8cdd6"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}

pub fn nav_apps_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#c8cdd6" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7.5" height="7.5" rx="1.5"/><rect x="13.5" y="3" width="7.5" height="7.5" rx="1.5"/><rect x="3" y="13.5" width="7.5" height="7.5" rx="1.5"/><rect x="13.5" y="13.5" width="7.5" height="7.5" rx="1.5"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}

pub fn nav_settings_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#c8cdd6" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}

pub fn globe_route_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none" stroke="#c8cdd6" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="7.2"/><path d="M3.2 10h13.6"/><path d="M10 2.8a10.5 10.5 0 0 1 0 14.4"/><path d="M10 2.8a10.5 10.5 0 0 0 0 14.4"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}

pub fn ai_star_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        // Bold geometric "AI" monogram on rounded badge (never depends on system fonts in resvg)
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect x="1.5" y="1.5" width="21" height="21" rx="6" fill="#23232a" stroke="#525763" stroke-width="1.3"/><path d="M5.2 17L8.1 7H10.1L13 17H11.1L10.5 14.6H7.7L7.1 17H5.2ZM8.1 12.9H10.1L9.1 9.1L8.1 12.9Z" fill="#e6e8ec"/><rect x="15.1" y="7" width="2.0" height="10" rx="0.5" fill="#e6e8ec"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}

pub fn speedometer_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none" stroke="#c8cdd6" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3.4 14.4a7 7 0 1 1 13.2 0"/><path d="M10 11.6l3.6-3.6"/><circle cx="10" cy="12.2" r="1.25" fill="#c8cdd6" stroke="none"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}

pub fn gear_sm_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#c8cdd6" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}

pub fn folder_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="#9ea3ad"><path d="M2 4.5A1.75 1.75 0 0 1 3.75 2.75H7.6L9.2 4.5H16.25A1.75 1.75 0 0 1 18 6.25V15.25A1.75 1.75 0 0 1 16.25 17H3.75A1.75 1.75 0 0 1 2 15.25V4.5Z"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}

pub fn app_default_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none" stroke="#9ea3ad" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="2.5" y="3" width="15" height="14" rx="2.5"/><path d="M2.5 7.5h15"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}

pub fn refresh_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none" stroke="#c8cdd6" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M16.5 4.5v4h-4"/><path d="M3.5 15.5v-4h4"/><path d="M5.1 7.3A6.5 6.5 0 0 1 16 8.5"/><path d="M14.9 12.7A6.5 6.5 0 0 1 4 11.5"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}

pub fn trash_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none" stroke="#eba4a4" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h12"/><path d="M8 6V4h4v2"/><path d="M6 6l1 10.5h6L14 6"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}

pub fn chevron_right_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none" stroke="#9ea3ad" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M7.5 4.5l5.5 5.5-5.5 5.5"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}

pub fn chevron_down_svg() -> Handle {
    static H: OnceLock<Handle> = OnceLock::new();
    H.get_or_init(|| {
        Handle::from_memory(
            br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="none" stroke="#9ea3ad" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 7.5l5.5 5.5 5.5-5.5"/></svg>"##
                .as_slice(),
        )
    })
    .clone()
}
