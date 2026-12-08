use crate::flags::flag_svg;
use crate::icons::{chevron_right_svg, globe_route_svg, mascot_svg, MascotState};
use crate::state::{Message, PickerTarget};
use crate::theme::{
    banner_error_style, banner_warn_style, card_button_style, card_style, danger_button_style,
    font_bold, font_mono_semibold, font_semibold, icon_circle_style, page_scrollbar,
    primary_connect_button_style, secondary_button_style, segmented_bg_style, segmented_item_style,
    TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::views::{badge, gemini_badge_label, is_gemini_ok, node_scan, BadgeTone, UiViewCtx};
use iced::widget::{button, column, container, row, scrollable, space, svg, text};
use iced::{color, Alignment, Element, Length, Theme};
use rf_vpn_core::models::{AppMode, NodePublicView, NodeRole, RoutePolicy, TrafficScenario};

enum RouteMeta {
    Badge(String, BadgeTone),
    Mono(String),
    Hint(String),
}

fn find_node<'a>(nodes: &'a [NodePublicView], tag: Option<&str>) -> Option<&'a NodePublicView> {
    let t = tag?;
    nodes.iter().find(|n| n.tag == t)
}

fn ping_meta(snap: &crate::controller::AppSnapshot, node: &NodePublicView, is_ai: bool) -> Option<RouteMeta> {
    let m = node_scan(snap, node);
    if is_ai {
        if let Some(lbl) = gemini_badge_label(m) {
            return Some(RouteMeta::Badge(lbl, BadgeTone::Ok));
        }
    }
    let ping = m.and_then(|x| x.ttfb_ms);
    let speed = m.and_then(|x| x.phase2_mbps);
    match (ping, speed) {
        (Some(ms), Some(mbps)) => Some(RouteMeta::Mono(format!("{ms} мс · {mbps:.1} Мбит/с"))),
        (None, Some(mbps)) => Some(RouteMeta::Mono(format!("{mbps:.1} Мбит/с"))),
        (Some(ms), None) => Some(RouteMeta::Mono(format!("{ms} мс"))),
        (None, None) => None,
    }
}

fn lead_icon<'a>(is_ai: bool) -> Element<'a, Message, Theme> {
    let inner: Element<'a, Message, Theme> = if is_ai {
        text("AI")
            .size(13.5)
            .font(font_bold())
            .color(color!(0xe6e8ec))
            .into()
    } else {
        svg(globe_route_svg()).width(18).height(18).into()
    };
    container(inner)
        .width(34)
        .height(34)
        .center_x(34)
        .center_y(34)
        .style(icon_circle_style)
        .into()
}

fn build_route_card<'a>(
    title: &'a str,
    selected_name: String,
    country_code: Option<String>,
    is_ai: bool,
    meta: Option<RouteMeta>,
    target: PickerTarget,
) -> Element<'a, Message, Theme> {
    let lead = lead_icon(is_ai);
    let flag_widget: Element<'a, Message, Theme> = if let Some(ref cc) = country_code {
        svg(flag_svg(cc, is_ai)).width(18).height(18).into()
    } else if is_ai {
        container(
            text("AI")
                .size(9.5)
                .font(font_bold())
                .color(color!(0xe6e8ec)),
        )
        .width(18)
        .height(18)
        .center_x(18)
        .center_y(18)
        .style(icon_circle_style)
        .into()
    } else {
        svg(globe_route_svg()).width(16).height(16).into()
    };

    let mut content_col = column![
        text(title).size(12.5).color(TEXT_SECONDARY),
        row![
            flag_widget,
            text(selected_name)
                .size(14)
                .font(font_semibold())
                .color(TEXT_PRIMARY),
        ]
        .spacing(7)
        .align_y(Alignment::Center),
    ]
    .spacing(4)
    .width(Length::Fill);

    if let Some(m) = meta {
        match m {
            RouteMeta::Badge(txt, tone) => {
                content_col = content_col.push(badge(txt, tone));
            }
            RouteMeta::Mono(txt) => {
                content_col = content_col.push(
                    text(txt)
                        .size(12)
                        .font(font_mono_semibold())
                        .color(TEXT_SECONDARY),
                );
            }
            RouteMeta::Hint(txt) => {
                content_col = content_col.push(text(txt).size(12).color(TEXT_MUTED));
            }
        }
    }

    let inner = row![lead, content_col, svg(chevron_right_svg()).width(16).height(16)]
        .spacing(12)
        .align_y(Alignment::Center);

    button(inner)
        .width(Length::FillPortion(1))
        .padding([13, 14])
        .style(card_button_style(false))
        .on_press(Message::OpenPicker(target))
        .into()
}

pub fn view_connect<'a>(ctx: &UiViewCtx<'a>) -> Element<'a, Message, Theme> {
    let mascot_state = if ctx.snap.connected {
        if ctx.snap.active_scenario == TrafficScenario::Bypass {
            MascotState::Bypass
        } else {
            MascotState::Normal
        }
    } else {
        MascotState::Off
    };

    let mascot = svg(mascot_svg(mascot_state)).width(76).height(54);

    let mode_label = match ctx.snap.active_mode.unwrap_or(ctx.snap.mode) {
        AppMode::Tun => match ctx.snap.route_policy {
            RoutePolicy::VariantA => "Выбранные программы · TUN",
            RoutePolicy::VariantB => "Все программы · TUN",
        },
        AppMode::Proxy => "Системный прокси",
    };

    let connect_btn_label = if ctx.snap.busy {
        "Переключение…"
    } else if ctx.snap.connected {
        "Отключить"
    } else {
        "Подключить"
    };

    let mut connect_btn = button(
        container(text(connect_btn_label).size(15).font(font_bold()))
            .width(Length::Fill)
            .center_x(Length::Fill),
    )
    .width(220)
    .padding([11, 20])
    .style(if ctx.snap.connected {
        danger_button_style
    } else {
        primary_connect_button_style
    });

    if !ctx.snap.busy {
        connect_btn = connect_btn.on_press(Message::ToggleConnect);
    }

    let scen = ctx.snap.active_scenario;
    let scen_switch = container(
        row![
            button(container(text("Обычный").size(13.5).font(font_semibold())).center_x(Length::Fill))
                .width(Length::FillPortion(1))
                .padding([7, 12])
                .style(segmented_item_style(scen == TrafficScenario::Normal))
                .on_press(Message::SetScenario(TrafficScenario::Normal)),
            button(
                container(text("Обход блокировок").size(13.5).font(font_semibold()))
                    .center_x(Length::Fill)
            )
            .width(Length::FillPortion(1))
            .padding([7, 12])
            .style(segmented_item_style(scen == TrafficScenario::Bypass))
            .on_press(Message::SetScenario(TrafficScenario::Bypass)),
        ]
        .spacing(4),
    )
    .width(340)
    .padding(4)
    .style(segmented_bg_style);

    let hero = container(
        column![
            mascot,
            text(&ctx.snap.status_text)
                .size(21)
                .font(font_bold())
                .color(TEXT_PRIMARY),
            text(mode_label).size(13).color(TEXT_SECONDARY),
            connect_btn,
            scen_switch,
        ]
        .spacing(12)
        .align_x(Alignment::Center)
        .width(Length::Fill),
    )
    .width(Length::Fill)
    .padding([24, 20])
    .style(card_style);

    // Resolve Main node summary
    let main_sel_tag = if scen == TrafficScenario::Bypass {
        ctx.snap.selected_bypass_tag.as_deref()
    } else {
        ctx.snap.selected_main_tag.as_deref()
    };
    let active_eu_node = find_node(&ctx.snap.nodes, main_sel_tag)
        .filter(|n| scen == TrafficScenario::Bypass || n.role != NodeRole::Bypass)
        .or_else(|| {
            find_node(&ctx.snap.nodes, ctx.snap.resolved_eu_now.as_deref())
                .filter(|n| scen == TrafficScenario::Bypass || n.role != NodeRole::Bypass)
        });

    let (main_name, main_cc, main_meta) = if let Some(n) = active_eu_node {
        let meta = ping_meta(ctx.snap, n, false);
        (n.display_name.clone(), Some(n.country_code.clone()), meta)
    } else if scen == TrafficScenario::Bypass {
        (
            "Автообход (LTE)".to_string(),
            Some("EU".to_string()),
            Some(RouteMeta::Hint("Лучший по пингу".to_string())),
        )
    } else {
        (
            "Автовыбор".to_string(),
            Some("EU".to_string()),
            Some(RouteMeta::Hint("Лучший по пингу".to_string())),
        )
    };

    // Resolve AI node summary
    let ai_sel_node = find_node(&ctx.snap.nodes, ctx.snap.selected_ai_tag.as_deref())
        .filter(|n| scen == TrafficScenario::Bypass || n.role != NodeRole::Bypass)
        .or_else(|| {
            find_node(&ctx.snap.nodes, ctx.snap.resolved_ai_now.as_deref())
                .filter(|n| scen == TrafficScenario::Bypass || n.role != NodeRole::Bypass)
        })
        .or_else(|| {
            ctx.snap.nodes.iter().find(|n| {
                is_gemini_ok(node_scan(ctx.snap, n))
                    && !n.is_reserve
                    && (scen == TrafficScenario::Bypass || n.role != NodeRole::Bypass)
            })
        });
    let (ai_name, ai_cc, ai_meta) = if let Some(n) = ai_sel_node {
        let mut m = ping_meta(ctx.snap, n, true);
        if m.is_none() {
            m = Some(RouteMeta::Hint(format!("ИИ · {}", n.country_code)));
        }
        (n.display_name.clone(), Some(n.country_code.clone()), m)
    } else {
        (
            "Автовыбор ИИ".to_string(),
            None,
            Some(RouteMeta::Hint("Gemini / ChatGPT".to_string())),
        )
    };

    let main_card = build_route_card(
        if scen == TrafficScenario::Bypass {
            "Маршрут обхода"
        } else {
            "Основной маршрут"
        },
        main_name,
        main_cc,
        false,
        main_meta,
        PickerTarget::Main,
    );
    let ai_card = build_route_card(
        "ИИ и сервисы",
        ai_name,
        ai_cc,
        true,
        ai_meta,
        PickerTarget::Ai,
    );

    let routes_row = row![main_card, ai_card].spacing(12).width(Length::Fill);

    let pol = ctx.snap.route_policy;
    let policy_strip = container(
        row![
            container(
                row![
                    button(
                        text(format!("Только выбранные ({})", ctx.snap.variant_a_count))
                            .size(13)
                            .font(font_semibold())
                            .wrapping(text::Wrapping::None)
                    )
                    .padding([6, 12])
                    .style(segmented_item_style(pol == RoutePolicy::VariantA))
                    .on_press(Message::SetRoutePolicy(RoutePolicy::VariantA)),
                    button(
                        text(format!("Все, кроме исключений ({})", ctx.snap.variant_b_count))
                            .size(13)
                            .font(font_semibold())
                            .wrapping(text::Wrapping::None)
                    )
                    .padding([6, 12])
                    .style(segmented_item_style(pol == RoutePolicy::VariantB))
                    .on_press(Message::SetRoutePolicy(RoutePolicy::VariantB)),
                ]
                .spacing(4)
            )
            .padding(4)
            .style(segmented_bg_style),
            space::horizontal(),
            button(
                text("Настроить")
                    .size(13)
                    .font(font_semibold())
                    .wrapping(text::Wrapping::None)
            )
            .padding([6, 12])
            .style(secondary_button_style)
            .on_press(Message::OpenAppsRules),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([9, 12])
    .style(card_style);

    let mut page = column![hero, routes_row, policy_strip].spacing(12);

    if ctx.snap.subscriptions.is_empty() {
        page = page.push(
            container(
                row![
                    text("Нет подписок. Добавьте ссылку, чтобы подключиться.")
                        .size(13)
                        .color(TEXT_SECONDARY),
                    space::horizontal(),
                    button(text("+ Добавить подписку").size(13).font(font_semibold()))
                        .padding([6, 12])
                        .style(secondary_button_style)
                        .on_press(Message::QuickAddSubscriptionFromClipboard),
                ]
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([11, 14])
            .style(banner_warn_style),
        );
    }

    if ctx.snap.app_rules_dirty {
        page = page.push(
            container(
                row![
                    text("Список программ изменён — переподключитесь для применения.")
                        .size(13),
                    space::horizontal(),
                    button(text("Переподключить").size(13).font(font_semibold()))
                        .padding([6, 12])
                        .style(secondary_button_style)
                        .on_press(Message::ReconnectTun),
                ]
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([10, 14])
            .style(banner_warn_style),
        );
    }

    if let Some(ref err) = ctx.snap.last_error {
        page = page.push(
            container(text(err).size(13))
                .width(Length::Fill)
                .padding([10, 14])
                .style(banner_error_style),
        );
    }

    scrollable(page.padding([20, 22]))
        .height(Length::Fill)
        .width(Length::Fill)
        .direction(page_scrollbar())
        .style(crate::theme::scrollable_style)
        .into()
}
