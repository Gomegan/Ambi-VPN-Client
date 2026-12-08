use crate::icons::{
    mascot_svg, nav_apps_svg, nav_connect_svg, nav_servers_svg, nav_settings_svg, MascotState,
};
use crate::state::{format_speed, Message, Tab};
use crate::theme::{
    font_bold, font_medium, font_mono, font_semibold, nav_button_style, sidebar_style,
    subtle_rule_style, ACCENT_CONNECT, AMBER_TEXT, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::views::UiViewCtx;
use iced::widget::{button, column, container, row, rule, space, svg, text};
use iced::{Alignment, Border, Color, Element, Length, Theme};
use rf_vpn_core::models::{AppMode, TrafficScenario};

fn nav_item<'a>(
    label: &'a str,
    icon_handle: svg::Handle,
    active: bool,
    target: Tab,
) -> Element<'a, Message, Theme> {
    button(
        row![
            svg(icon_handle).width(17).height(17),
            text(label)
                .size(14)
                .font(if active { font_semibold() } else { font_medium() }),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([9, 12])
    .style(nav_button_style(active))
    .on_press(Message::SwitchTab(target))
    .into()
}

pub fn view_sidebar<'a>(ctx: &UiViewCtx<'a>) -> Element<'a, Message, Theme> {
    let mascot_state = if ctx.snap.connected {
        if ctx.snap.active_scenario == TrafficScenario::Bypass {
            MascotState::Bypass
        } else {
            MascotState::Normal
        }
    } else {
        MascotState::Off
    };

    let brand = container(
        row![
            svg(mascot_svg(mascot_state)).width(32).height(22),
            text("Ambi").size(16).font(font_bold()).color(TEXT_PRIMARY),
        ]
        .spacing(9)
        .align_y(Alignment::Center),
    )
    .padding([4, 8]);

    let nav = column![
        nav_item(
            "Подключение",
            nav_connect_svg(),
            ctx.tab == Tab::Connect,
            Tab::Connect
        ),
        nav_item(
            "Серверы и подписки",
            nav_servers_svg(),
            ctx.tab == Tab::Servers,
            Tab::Servers
        ),
        nav_item(
            "Программы и сайты",
            nav_apps_svg(),
            ctx.tab == Tab::Apps,
            Tab::Apps
        ),
        nav_item(
            "Настройки",
            nav_settings_svg(),
            ctx.tab == Tab::Settings,
            Tab::Settings
        ),
    ]
    .spacing(4);

    let dot_color = if ctx.snap.busy {
        AMBER_TEXT
    } else if ctx.snap.connected {
        ACCENT_CONNECT
    } else {
        Color::from_rgb(0.42, 0.44, 0.49)
    };

    let status_dot = container(space().width(8).height(8)).style(move |_| container::Style {
        background: Some(iced::Background::Color(dot_color)),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: iced::border::Radius::new(4.0),
        },
        ..Default::default()
    });

    let mode_sub = if ctx.snap.connected {
        let mode_s = match ctx.snap.active_mode.unwrap_or(ctx.snap.mode) {
            AppMode::Tun => "TUN",
            AppMode::Proxy => "Proxy",
        };
        let scen_s = if ctx.snap.active_scenario == TrafficScenario::Bypass {
            "Обход"
        } else {
            "Обычный"
        };
        format!("{mode_s} · {scen_s}")
    } else {
        match ctx.snap.mode {
            AppMode::Tun => "Режим: TUN".to_string(),
            AppMode::Proxy => "Режим: Proxy".to_string(),
        }
    };

    let speed_line = if ctx.snap.connected {
        format!(
            "↓ {}   ↑ {}",
            format_speed(ctx.snap.down_bps),
            format_speed(ctx.snap.up_bps)
        )
    } else {
        "↓ 0 Б/с   ↑ 0 Б/с".to_string()
    };

    let status_footer = column![
        rule::horizontal(1).style(subtle_rule_style),
        container(
            column![
                row![
                    status_dot,
                    text(&ctx.snap.status_text)
                        .size(13)
                        .font(font_semibold())
                        .color(TEXT_PRIMARY),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                text(mode_sub).size(12).color(TEXT_SECONDARY),
                text(speed_line).size(12).font(font_mono()).color(TEXT_MUTED),
            ]
            .spacing(5),
        )
        .width(Length::Fill)
        .padding([10, 6]),
    ]
    .spacing(2);

    container(
        column![brand, nav, space::vertical(), status_footer]
            .spacing(16)
            .height(Length::Fill),
    )
    .width(228)
    .height(Length::Fill)
    .padding([16, 12])
    .style(sidebar_style)
    .into()
}
