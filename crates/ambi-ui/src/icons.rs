#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MascotState {
    Off,
    Normal,
    Bypass,
}

const MASCOT_OFF: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="38 112 436 296">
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

const MASCOT_NORMAL: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="38 112 436 296">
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

const MASCOT_BYPASS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="38 112 436 296">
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

pub const GLOBE_ROUTE_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#a8adb8" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8"/><path d="M3.6 15h16.8"/><path d="M12 3a13 13 0 0 1 0 18"/><path d="M12 3a13 13 0 0 0 0 18"/></svg>"##;

pub const APP_DEFAULT_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#9ba1ae" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="M3 9h18"/><circle cx="6.5" cy="6.5" r="0.8" fill="#9ba1ae" stroke="none"/><circle cx="9.5" cy="6.5" r="0.8" fill="#9ba1ae" stroke="none"/></svg>"##;

pub fn mascot_svg_bytes(state: MascotState) -> &'static [u8] {
    match state {
        MascotState::Off => MASCOT_OFF,
        MascotState::Normal => MASCOT_NORMAL,
        MascotState::Bypass => MASCOT_BYPASS,
    }
}
