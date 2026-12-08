use crate::controller::APP_VERSION;
use crate::icons::{chevron_down_svg, chevron_right_svg, mascot_svg, MascotState};
use crate::state::{format_expire_short, LogKind, Message};
use crate::theme::{
    accent_button_style, card_button_style, card_style, compact_scrollbar, danger_button_style,
    font_bold, font_mono, font_semibold, input_style, muted_card_style, page_scrollbar,
    pill_button_style, scrollable_style, secondary_button_style, segmented_bg_style,
    segmented_item_style, subtle_rule_style, toggler_style, TEXT_MUTED, TEXT_PRIMARY,
    TEXT_SECONDARY,
};
use crate::views::UiViewCtx;
use iced::widget::{
    button, column, container, row, rule, scrollable, space, svg, text, text_input, toggler,
};
use iced::{Alignment, Element, Length, Theme};
use rf_vpn_core::models::{AppMode, TunStack};

fn toggle_row<'a>(
    title: &'a str,
    subtitle: &'a str,
    value: bool,
    on_toggle: impl Fn(bool) -> Message + 'a,
) -> Element<'a, Message, Theme> {
    row![
        column![
            text(title).size(14).font(font_semibold()).color(TEXT_PRIMARY),
            text(subtitle).size(12).color(TEXT_SECONDARY),
        ]
        .spacing(2)
        .width(Length::Fill),
        toggler(value).size(20).style(toggler_style).on_toggle(on_toggle),
    ]
    .spacing(12)
    .align_y(Alignment::Center)
    .into()
}

pub fn view_settings<'a>(ctx: &UiViewCtx<'a>) -> Element<'a, Message, Theme> {
    let header = text("Настройки")
        .size(19)
        .font(font_bold())
        .color(TEXT_PRIMARY);

    let mode = ctx.snap.mode;
    let stack = ctx.snap.stack;

    let connection_card = container(
        column![
            text("Подключение")
                .size(15)
                .font(font_semibold())
                .color(TEXT_PRIMARY),
            row![
                text("Режим работы")
                    .size(14)
                    .color(TEXT_PRIMARY)
                    .width(Length::Fill),
                container(
                    row![
                        button(text("TUN").size(13).font(font_semibold()))
                            .padding([6, 12])
                            .style(segmented_item_style(mode == AppMode::Tun))
                            .on_press(Message::SetMode(AppMode::Tun)),
                        button(text("Системный прокси").size(13).font(font_semibold()))
                            .padding([6, 12])
                            .style(segmented_item_style(mode == AppMode::Proxy))
                            .on_press(Message::SetMode(AppMode::Proxy)),
                    ]
                    .spacing(4)
                )
                .padding(4)
                .style(segmented_bg_style),
            ]
            .align_y(Alignment::Center),
            row![
                text("Стек TUN").size(14).color(TEXT_PRIMARY).width(Length::Fill),
                container(
                    row![
                        button(text("gVisor").size(13).font(font_semibold()))
                            .padding([6, 12])
                            .style(segmented_item_style(stack == TunStack::Gvisor))
                            .on_press(Message::SetStack(TunStack::Gvisor)),
                        button(text("Mixed").size(13).font(font_semibold()))
                            .padding([6, 12])
                            .style(segmented_item_style(stack == TunStack::Mixed))
                            .on_press(Message::SetStack(TunStack::Mixed)),
                    ]
                    .spacing(4)
                )
                .padding(4)
                .style(segmented_bg_style),
            ]
            .align_y(Alignment::Center),
            row![
                column![
                    text("Прямой РФ DNS").size(14).color(TEXT_PRIMARY),
                    text("DNS для российских сайтов и исключений")
                        .size(12)
                        .color(TEXT_SECONDARY),
                ]
                .spacing(2)
                .width(Length::Fill),
                text_input("77.88.8.8", ctx.dns_input)
                    .on_input(Message::DirectDnsInputChanged)
                    .on_submit(Message::ApplyDirectDns)
                    .font(font_mono())
                    .padding([7, 10])
                    .size(13)
                    .width(150)
                    .style(input_style),
                button(text("Применить").size(13).font(font_semibold()))
                    .padding([7, 12])
                    .style(secondary_button_style)
                    .on_press(Message::ApplyDirectDns),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            row![
                column![
                    text("Device HWID (для подписок)").size(14).color(TEXT_PRIMARY),
                    text("Идентификатор устройства для привязки подписки")
                        .size(12)
                        .color(TEXT_SECONDARY),
                ]
                .spacing(2)
                .width(Length::Fill),
                text_input("HWID", ctx.hwid_input)
                    .on_input(Message::HwidInputChanged)
                    .on_submit(Message::ApplyHwid)
                    .font(font_mono())
                    .padding([7, 10])
                    .size(12)
                    .width(230)
                    .style(input_style),
                button(text("Сохранить").size(13).font(font_semibold()))
                    .padding([7, 11])
                    .style(secondary_button_style)
                    .on_press(Message::ApplyHwid),
                button(text("Сбросить").size(13).font(font_semibold()))
                    .padding([7, 11])
                    .style(secondary_button_style)
                    .on_press(Message::ResetHwid),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            rule::horizontal(1).style(subtle_rule_style),
            {
                let mixed_port = ctx
                    .snap
                    .mixed_port
                    .unwrap_or(rf_vpn_core::singbox_gen::DEFAULT_MIXED_INBOUND_PORT);
                let http_addr = format!("127.0.0.1:{mixed_port}");
                let socks_addr = format!("127.0.0.1:{mixed_port}");
                let proxy_sub = if ctx.snap.connected && ctx.snap.mixed_port.is_some() {
                    "Активен сейчас (HTTP и SOCKS5 на одном mixed-порту)"
                } else {
                    "Порт по умолчанию (активируется при подключении)"
                };
                column![
                    column![
                        text("Локальные прокси-порты").size(14).color(TEXT_PRIMARY),
                        text(proxy_sub).size(12).color(TEXT_SECONDARY),
                    ]
                    .spacing(2),
                    row![
                        text("HTTP прокси")
                            .size(13)
                            .color(TEXT_SECONDARY)
                            .width(Length::Fill),
                        text(http_addr.clone())
                            .size(13)
                            .font(font_mono())
                            .color(TEXT_PRIMARY),
                        button(text("Копировать").size(12).font(font_semibold()))
                            .padding([5, 10])
                            .style(secondary_button_style)
                            .on_press(Message::CopyText(
                                format!("http://{http_addr}"),
                                format!("HTTP-прокси http://{http_addr} скопирован"),
                            )),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    row![
                        text("SOCKS5 прокси")
                            .size(13)
                            .color(TEXT_SECONDARY)
                            .width(Length::Fill),
                        text(socks_addr.clone())
                            .size(13)
                            .font(font_mono())
                            .color(TEXT_PRIMARY),
                        button(text("Копировать").size(12).font(font_semibold()))
                            .padding([5, 10])
                            .style(secondary_button_style)
                            .on_press(Message::CopyText(
                                format!("socks5://{socks_addr}"),
                                format!("SOCKS5-прокси socks5://{socks_addr} скопирован"),
                            )),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                ]
                .spacing(8)
            },
        ]
        .spacing(12),
    )
    .width(Length::Fill)
    .padding(16)
    .style(card_style);

    let behavior_card = container(
        column![
            text("Поведение")
                .size(15)
                .font(font_semibold())
                .color(TEXT_PRIMARY),
            toggle_row(
                "Сворачивать в трей при закрытии",
                "При закрытии окна программа остаётся в трее",
                ctx.snap.minimize_to_tray,
                Message::SetMinimizeToTray
            ),
            rule::horizontal(1).style(subtle_rule_style),
            toggle_row(
                "Подключаться при запуске Ambi",
                "Подключаться сразу при старте программы",
                ctx.snap.auto_connect_on_launch,
                Message::SetAutoConnect
            ),
            rule::horizontal(1).style(subtle_rule_style),
            toggle_row(
                "Запускать вместе с Windows",
                "Запускать свёрнутым в трей",
                ctx.snap.autostart_enabled,
                Message::SetAutostart
            ),
            rule::horizontal(1).style(subtle_rule_style),
            toggle_row(
                "Автообновление подписок",
                "Обновлять основные подписки в фоне (без лимитных)",
                ctx.snap.auto_update_subscriptions,
                Message::SetAutoUpdateSubs
            ),
            row![
                text("Интервал по умолчанию")
                    .size(13)
                    .color(TEXT_SECONDARY)
                    .width(Length::Fill),
                container(
                    row![
                        button(
                            text("6 ч")
                                .size(12)
                                .font(font_semibold())
                                .wrapping(text::Wrapping::None)
                        )
                        .padding([5, 10])
                        .style(segmented_item_style(ctx.snap.sub_update_interval_hours == 6))
                        .on_press(Message::SetSubUpdateInterval(6)),
                        button(
                            text("12 ч")
                                .size(12)
                                .font(font_semibold())
                                .wrapping(text::Wrapping::None)
                        )
                        .padding([5, 10])
                        .style(segmented_item_style(ctx.snap.sub_update_interval_hours == 12))
                        .on_press(Message::SetSubUpdateInterval(12)),
                        button(
                            text("24 ч")
                                .size(12)
                                .font(font_semibold())
                                .wrapping(text::Wrapping::None)
                        )
                        .padding([5, 10])
                        .style(segmented_item_style(ctx.snap.sub_update_interval_hours == 24))
                        .on_press(Message::SetSubUpdateInterval(24)),
                        button(
                            text("72 ч")
                                .size(12)
                                .font(font_semibold())
                                .wrapping(text::Wrapping::None)
                        )
                        .padding([5, 10])
                        .style(segmented_item_style(ctx.snap.sub_update_interval_hours == 72))
                        .on_press(Message::SetSubUpdateInterval(72)),
                    ]
                    .spacing(4)
                )
                .padding(4)
                .style(segmented_bg_style),
            ]
            .align_y(Alignment::Center),
        ]
        .spacing(11),
    )
    .width(Length::Fill)
    .padding(16)
    .style(card_style);

    let geo_date_label = match ctx.snap.geo_rules_updated_at {
        Some(ts) => format!("Обновлены: {}", format_expire_short(ts)),
        None => "Файлы не найдены".to_string(),
    };
    let geo_btn_label = if ctx.snap.geo_updating {
        "Обновление…"
    } else {
        "Обновить базы РФ"
    };
    let mut geo_btn = button(
        text(geo_btn_label)
            .size(13)
            .font(font_semibold())
            .wrapping(text::Wrapping::None),
    )
    .padding([7, 12])
    .style(secondary_button_style);
    if !ctx.snap.geo_updating {
        geo_btn = geo_btn.on_press(Message::UpdateGeoDatabases);
    }

    let data_backup_card = container(
        column![
            text("Базы и резервные копии")
                .size(15)
                .font(font_semibold())
                .color(TEXT_PRIMARY),
            row![
                column![
                    text("Базы РФ (.srs)").size(14).color(TEXT_PRIMARY),
                    text(geo_date_label).size(12).color(TEXT_SECONDARY),
                ]
                .spacing(2)
                .width(Length::Fill),
                geo_btn,
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            rule::horizontal(1).style(subtle_rule_style),
            row![
                column![
                    text("Резервная копия настроек").size(14).color(TEXT_PRIMARY),
                    text("Программы, домены, роли серверов и параметры")
                        .size(12)
                        .color(TEXT_SECONDARY),
                ]
                .spacing(2)
                .width(Length::Fill),
                button(
                    text("Экспорт")
                        .size(13)
                        .font(font_semibold())
                        .wrapping(text::Wrapping::None)
                )
                .padding([7, 12])
                .style(secondary_button_style)
                .on_press(Message::OpenExportBackupModal),
                button(
                    text("Импорт")
                        .size(13)
                        .font(font_semibold())
                        .wrapping(text::Wrapping::None)
                )
                .padding([7, 12])
                .style(secondary_button_style)
                .on_press(Message::PickImportBackupFile),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            rule::horizontal(1).style(subtle_rule_style),
            row![
                column![
                    text("Сброс настроек").size(14).color(TEXT_PRIMARY),
                    text("Вернуть параметры, списки программ и доменов к исходным")
                        .size(12)
                        .color(TEXT_SECONDARY),
                ]
                .spacing(2)
                .width(Length::Fill),
                button(
                    text("Сбросить настройки")
                        .size(13)
                        .font(font_semibold())
                        .wrapping(text::Wrapping::None)
                )
                .padding([7, 12])
                .style(secondary_button_style)
                .on_press(Message::OpenResetSettingsModal),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            rule::horizontal(1).style(subtle_rule_style),
            row![
                column![
                    text("Удаление Ambi").size(14).color(TEXT_PRIMARY),
                    text(if ctx.snap.has_uninstaller {
                        "Удалить приложение и службу AmbiService"
                    } else {
                        "Отключить автозапуск и открыть папку программы"
                    })
                    .size(12)
                    .color(TEXT_SECONDARY),
                ]
                .spacing(2)
                .width(Length::Fill),
                button(
                    text("Удалить Ambi")
                        .size(13)
                        .font(font_semibold())
                        .wrapping(text::Wrapping::None)
                )
                .padding([7, 12])
                .style(danger_button_style)
                .on_press(Message::OpenUninstallModal),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(11),
    )
    .width(Length::Fill)
    .padding(16)
    .style(card_style);

    let diag_header = button(
        row![
            svg(if ctx.diagnostics_expanded {
                chevron_down_svg()
            } else {
                chevron_right_svg()
            })
            .width(16)
            .height(16),
            text("Диагностика и логи")
                .size(14)
                .font(font_semibold())
                .color(TEXT_PRIMARY),
            space::horizontal(),
            text(if ctx.diagnostics_expanded {
                "Свернуть"
            } else {
                "Открыть"
            })
            .size(12)
            .color(TEXT_MUTED),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([12, 14])
    .style(card_button_style(false))
    .on_press(Message::ToggleDiagnosticsExpanded);

    let mut col = column![
        header,
        connection_card,
        behavior_card,
        data_backup_card,
        diag_header
    ]
    .spacing(12);

    if ctx.diagnostics_expanded {
        let pid_str = ctx
            .snap
            .runner_pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "—".to_string());
        let ports_str = match (ctx.snap.mixed_port, ctx.snap.clash_port) {
            (Some(m), Some(c)) => format!("mixed={m}, clash={c}"),
            _ => "не активны".to_string(),
        };

        let log_text = match ctx.log_kind {
            LogKind::Runner => &ctx.diagnostics_logs.runner_log,
            LogKind::SingBox => &ctx.diagnostics_logs.singbox_log,
            LogKind::Xray => &ctx.diagnostics_logs.xray_log,
            LogKind::Tray => &ctx.diagnostics_logs.tray_log,
        };
        let shown_log = if log_text.trim().is_empty() {
            "Лог пуст"
        } else {
            log_text.as_str()
        };

        let diag_box = container(
            column![
                text(format!("Адаптер: {}", ctx.snap.adapter_summary))
                    .size(13)
                    .color(TEXT_SECONDARY),
                text(format!("Папка данных: {}", ctx.snap.data_root))
                    .size(12)
                    .color(TEXT_MUTED),
                text(format!(
                    "PID ядра: {pid_str} · Права админа: {} · Xray-мост: {} · Порты: {ports_str}",
                    if ctx.snap.elevated_runner {
                        "да"
                    } else {
                        "нет"
                    },
                    if ctx.snap.has_xray_bridge {
                        "активен"
                    } else {
                        "не требуется"
                    }
                ))
                .size(12)
                .color(TEXT_SECONDARY),
                row![
                    button(text("Открыть папку данных").size(13).font(font_semibold()))
                        .padding([7, 11])
                        .style(secondary_button_style)
                        .on_press(Message::OpenDataDir),
                    button(text("Открыть Zashboard").size(13).font(font_semibold()))
                        .padding([7, 11])
                        .style(secondary_button_style)
                        .on_press(Message::OpenZashboard),
                    button(text("Скопировать отчёт").size(13).font(font_semibold()))
                        .padding([7, 11])
                        .style(accent_button_style)
                        .on_press(Message::CopyDiagnosticsReport),
                    button(text("Сбросить сеть").size(13).font(font_semibold()))
                        .padding([7, 11])
                        .style(danger_button_style)
                        .on_press(Message::ResetNetwork),
                ]
                .spacing(6),
                row![
                    button(text("runner.log").size(12).font(font_semibold()))
                        .padding([5, 10])
                        .style(pill_button_style(ctx.log_kind == LogKind::Runner))
                        .on_press(Message::SelectLogKind(LogKind::Runner)),
                    button(text("sing-box.log").size(12).font(font_semibold()))
                        .padding([5, 10])
                        .style(pill_button_style(ctx.log_kind == LogKind::SingBox))
                        .on_press(Message::SelectLogKind(LogKind::SingBox)),
                    button(text("xray.log").size(12).font(font_semibold()))
                        .padding([5, 10])
                        .style(pill_button_style(ctx.log_kind == LogKind::Xray))
                        .on_press(Message::SelectLogKind(LogKind::Xray)),
                    button(text("tray.log").size(12).font(font_semibold()))
                        .padding([5, 10])
                        .style(pill_button_style(ctx.log_kind == LogKind::Tray))
                        .on_press(Message::SelectLogKind(LogKind::Tray)),
                    space::horizontal(),
                    button(text("Обновить логи").size(12).font(font_semibold()))
                        .padding([5, 11])
                        .style(secondary_button_style)
                        .on_press(Message::LoadDiagnosticsLogs),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                container(
                    scrollable(text(shown_log).size(12).font(font_mono()).color(TEXT_SECONDARY))
                        .height(170)
                        .width(Length::Fill)
                        .direction(compact_scrollbar())
                        .style(scrollable_style),
                )
                .width(Length::Fill)
                .padding(10)
                .style(muted_card_style),
            ]
            .spacing(10),
        )
        .width(Length::Fill)
        .padding(14)
        .style(card_style);

        col = col.push(diag_box);
    }

    let pkg_label = if ctx.snap.is_portable {
        "Portable"
    } else {
        "Установленная версия"
    };
    let tun_mode_label = if ctx.snap.service_available {
        "AmbiService"
    } else {
        "UAC"
    };
    let update_btn: Element<'a, Message, Theme> = if let Some(upd) = ctx.available_update {
        let label = if ctx.update_installing {
            "Установка…".to_string()
        } else {
            format!("Обновить до v{}", upd.latest_version)
        };
        let mut b = button(
            text(label)
                .size(13)
                .font(font_semibold())
                .wrapping(text::Wrapping::None),
        )
        .padding([7, 12])
        .style(accent_button_style);
        if !ctx.update_installing {
            b = b.on_press(Message::InstallAvailableUpdate);
        }
        b.into()
    } else {
        let label = if ctx.update_checking {
            "Проверка…"
        } else {
            "Проверить обновления"
        };
        let mut b = button(
            text(label)
                .size(13)
                .font(font_semibold())
                .wrapping(text::Wrapping::None),
        )
        .padding([7, 12])
        .style(secondary_button_style);
        if !ctx.update_checking {
            b = b.on_press(Message::CheckForUpdates(true));
        }
        b.into()
    };

    let about_card = container(
        column![
            row![
                svg(mascot_svg(MascotState::Normal)).width(34).height(24),
                column![
                    text(format!("Ambi v{APP_VERSION} · {pkg_label}"))
                        .size(14)
                        .font(font_semibold())
                        .color(TEXT_PRIMARY),
                    text(format!(
                        "sing-box {} · Xray {} · TUN: {tun_mode_label}",
                        ctx.snap.singbox_version, ctx.snap.xray_version
                    ))
                    .size(12)
                    .font(font_mono())
                    .color(TEXT_SECONDARY),
                ]
                .spacing(3)
                .width(Length::Fill),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            rule::horizontal(1).style(subtle_rule_style),
            row![
                update_btn,
                space::horizontal(),
                button(
                    container(
                        text("Лицензии")
                            .size(13)
                            .font(font_semibold())
                            .wrapping(text::Wrapping::None)
                    )
                    .center_x(Length::Shrink)
                )
                .padding([7, 14])
                .style(secondary_button_style)
                .on_press(Message::OpenThirdPartyNotices),
                button(
                    container(
                        text("Выйти из Ambi")
                            .size(13)
                            .font(font_semibold())
                            .wrapping(text::Wrapping::None)
                    )
                    .center_x(Length::Shrink)
                )
                .padding([7, 14])
                .style(secondary_button_style)
                .on_press(Message::ForceExit),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(12),
    )
    .width(Length::Fill)
    .padding(14)
    .style(card_style);

    col = col.push(about_card);

    scrollable(col.padding([20, 22]))
        .height(Length::Fill)
        .width(Length::Fill)
        .direction(page_scrollbar())
        .style(scrollable_style)
        .into()
}
