use crate::flags::flag_svg;
use crate::icons::{app_default_svg, globe_route_svg};
use crate::state::{
    Message, Modal, NodeRoleFormState, PickerTarget, RunningProcessesState, SubPriorityChoice,
    SubSourceType, SubscriptionFormState, UaProfileChoice,
};
use crate::theme::{
    accent_button_style, banner_error_style, card_button_style, compact_scrollbar,
    danger_button_style, font_bold, font_mono_semibold, font_semibold, ghost_button_style,
    icon_circle_style, input_style, modal_box_style, modal_scrim_style, pick_list_style,
    pill_button_style, scrollable_style, secondary_button_style, toggler_style, OK_TEXT,
    TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::views::{badge, gemini_badge_label, is_gemini_ok, node_scan, BadgeTone, UiViewCtx};
use iced::widget::{
    button, column, container, image, mouse_area, opaque, pick_list, row, scrollable, space, svg,
    text, text_input, toggler,
};
use iced::{color, Alignment, Element, Length, Theme};
use rf_vpn_core::conflicts::ConflictReport;
use rf_vpn_core::models::{AppMode, NodeRole, RoleOverride, TrafficScenario};

fn modal_shell<'a>(
    title: &'a str,
    width: f32,
    body: Element<'a, Message, Theme>,
) -> Element<'a, Message, Theme> {
    let dialog = container(
        column![
            row![
                text(title)
                    .size(17.5)
                    .font(font_bold())
                    .color(TEXT_PRIMARY)
                    .width(Length::Fill),
                button(text("×").size(19).font(font_semibold()).color(TEXT_SECONDARY))
                    .padding([2, 8])
                    .style(ghost_button_style)
                    .on_press(Message::CloseModal),
            ]
            .align_y(Alignment::Center),
            body,
        ]
        .spacing(12),
    )
    .width(width)
    .padding(18)
    .style(modal_box_style);

    mouse_area(
        container(opaque(dialog))
            .width(Length::Fill)
            .height(Length::Fill)
            .center_x(Length::Fill)
            .center_y(Length::Fill)
            .style(modal_scrim_style),
    )
    .on_press(Message::CloseModal)
    .into()
}

fn view_picker_modal<'a>(
    ctx: &UiViewCtx<'a>,
    target: PickerTarget,
    search: &'a str,
) -> Element<'a, Message, Theme> {
    let is_ai = target == PickerTarget::Ai;
    let scen = ctx.snap.active_scenario;
    let title = if is_ai {
        "Выбор сервера для ИИ и сервисов"
    } else if scen == TrafficScenario::Bypass {
        "Выбор сервера обхода блокировок"
    } else {
        "Выбор основного сервера"
    };

    let current_sel = if is_ai {
        ctx.snap.selected_ai_tag.as_deref().filter(|tag| {
            scen == TrafficScenario::Bypass
                || ctx
                    .snap
                    .nodes
                    .iter()
                    .any(|n| n.tag == *tag && n.role != NodeRole::Bypass)
        })
    } else if scen == TrafficScenario::Bypass {
        ctx.snap.selected_bypass_tag.as_deref()
    } else {
        ctx.snap.selected_main_tag.as_deref().filter(|tag| {
            ctx.snap
                .nodes
                .iter()
                .any(|n| n.tag == *tag && n.role != NodeRole::Bypass)
        })
    };

    let search_input = text_input("Поиск по названию или стране…", search)
        .on_input(Message::PickerSearchChanged)
        .padding([8, 12])
        .size(13.5)
        .style(input_style);

    let auto_msg = if is_ai {
        Message::SelectAiNode(None)
    } else {
        Message::SelectMainNode(None)
    };
    let auto_lead: Element<'a, Message, Theme> = if is_ai {
        container(
            text("AI")
                .size(10.5)
                .font(font_bold())
                .color(color!(0xe6e8ec)),
        )
        .width(22)
        .height(22)
        .center_x(22)
        .center_y(22)
        .style(icon_circle_style)
        .into()
    } else {
        svg(globe_route_svg()).width(18).height(18).into()
    };

    let auto_subtitle = if is_ai {
        "Лучший сервер для ИИ"
    } else if scen == TrafficScenario::Bypass {
        "Только серверы обхода блокировок"
    } else {
        "Только основные серверы (без обхода БС)"
    };

    let auto_btn = button(
        row![
            auto_lead,
            column![
                text("Автовыбор (лучший пинг)")
                    .size(14)
                    .font(font_semibold())
                    .color(TEXT_PRIMARY),
                text(auto_subtitle)
                    .size(12.5)
                    .color(TEXT_SECONDARY),
            ]
            .spacing(2)
            .width(Length::Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([10, 12])
    .style(card_button_style(current_sel.is_none()))
    .on_press(auto_msg);

    let q = search.trim().to_ascii_lowercase();
    let mut items: Vec<_> = ctx
        .snap
        .nodes
        .iter()
        .filter(|n| n.role != NodeRole::Direct)
        .filter(|n| {
            if !is_ai && scen == TrafficScenario::Bypass {
                n.role == NodeRole::Bypass
            } else if scen == TrafficScenario::Normal {
                n.role != NodeRole::Bypass
            } else {
                true
            }
        })
        .filter(|n| {
            q.is_empty()
                || n.display_name.to_ascii_lowercase().contains(&q)
                || n.country_name_ru.to_ascii_lowercase().contains(&q)
                || n.country_code.to_ascii_lowercase().contains(&q)
        })
        .collect();

    if is_ai {
        items.sort_by_key(|n| {
            let m = node_scan(ctx.snap, n);
            (
                if is_gemini_ok(m) { 0u8 } else { 1u8 },
                if n.role == NodeRole::AiUs { 0u8 } else { 1u8 },
                m.and_then(|x| x.ttfb_ms).unwrap_or(u64::MAX),
            )
        });
    } else if scen == TrafficScenario::Bypass {
        items.sort_by_key(|n| {
            let m = node_scan(ctx.snap, n);
            (
                if n.role == NodeRole::Bypass { 0u8 } else { 1u8 },
                if n.is_reserve { 1u8 } else { 0u8 },
                m.and_then(|x| x.ttfb_ms).unwrap_or(u64::MAX),
            )
        });
    } else {
        items.sort_by_key(|n| {
            let m = node_scan(ctx.snap, n);
            (
                if n.is_reserve { 1u8 } else { 0u8 },
                m.and_then(|x| x.ttfb_ms).unwrap_or(u64::MAX),
            )
        });
    }

    let mut list_col = column![auto_btn].spacing(6);
    for n in items {
        let selected = current_sel == Some(n.tag.as_str());
        let select_msg = if is_ai {
            Message::SelectAiNode(Some(n.tag.clone()))
        } else {
            Message::SelectMainNode(Some(n.tag.clone()))
        };

        let mut row_el = row![
            svg(flag_svg(&n.country_code, is_ai)).width(20).height(20),
            column![
                text(&n.display_name)
                    .size(14)
                    .font(font_semibold())
                    .color(TEXT_PRIMARY),
                text(&n.subscription_name).size(12).color(TEXT_SECONDARY),
            ]
            .spacing(1)
            .width(Length::Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        let metrics = node_scan(ctx.snap, n);
        if let Some(g) = gemini_badge_label(metrics) {
            row_el = row_el.push(badge(g, BadgeTone::Ok));
        }
        if let Some(mbps) = metrics.and_then(|m| m.phase2_mbps) {
            row_el = row_el.push(
                text(format!("{mbps:.1} Мбит/с"))
                    .size(12)
                    .font(font_mono_semibold())
                    .color(color!(0x9cc8f5)),
            );
        }
        if let Some(ms) = metrics.and_then(|m| m.ttfb_ms) {
            row_el = row_el.push(
                text(format!("{ms} мс"))
                    .size(12)
                    .font(font_mono_semibold())
                    .color(OK_TEXT),
            );
        }
        if n.is_reserve {
            row_el = row_el.push(badge("Резерв".to_string(), BadgeTone::Warn));
        }

        list_col = list_col.push(
            button(row_el)
                .width(Length::Fill)
                .padding([9, 12])
                .style(card_button_style(selected))
                .on_press(select_msg),
        );
    }

    modal_shell(
        title,
        540.0,
        column![
            search_input,
            scrollable(list_col.padding(iced::Padding {
                top: 0.0,
                right: 12.0,
                bottom: 0.0,
                left: 0.0,
            }))
            .height(360)
            .width(Length::Fill)
            .direction(compact_scrollbar())
            .style(scrollable_style),
        ]
        .spacing(10)
        .into(),
    )
}

fn view_subscription_modal<'a>(form: &'a SubscriptionFormState) -> Element<'a, Message, Theme> {
    let title = if form.edit_id.is_some() {
        "Настройка подписки"
    } else {
        "Добавить подписку"
    };

    let source_switch = row![
        button(text("Ссылка / incy://").size(13).font(font_semibold()))
            .padding([6, 12])
            .style(pill_button_style(form.source_type == SubSourceType::Url))
            .on_press(Message::SubFormSourceChanged(SubSourceType::Url)),
        button(text("Список узлов вручную").size(13).font(font_semibold()))
            .padding([6, 12])
            .style(pill_button_style(form.source_type == SubSourceType::Raw))
            .on_press(Message::SubFormSourceChanged(SubSourceType::Raw)),
    ]
    .spacing(6);

    let url_label = match (form.edit_id.is_some(), form.source_type) {
        (true, SubSourceType::Raw) => {
            "Новый список узлов (оставьте пустым, чтобы не менять)"
        }
        (true, SubSourceType::Url) => {
            "Новая ссылка (оставьте пустым, чтобы не менять)"
        }
        (false, SubSourceType::Raw) => {
            "Строки vless://, vmess://, ss://, trojan://, hy2:// или JSON"
        }
        (false, SubSourceType::Url) => {
            "Ссылка подписки (https://... или incy://crypt1/...)"
        }
    };

    let mut body = column![];
    if form.edit_id.is_none() {
        body = body.push(source_switch);
    }

    body = body
        .push(text("Название (необязательно)").size(13).color(TEXT_SECONDARY))
        .push(
            text_input("Из подписки", &form.name)
                .on_input(Message::SubFormNameChanged)
                .padding([8, 11])
                .size(13.5)
                .style(input_style),
        )
        .push(text(url_label).size(13).color(TEXT_SECONDARY))
        .push(
            row![
                text_input(
                    if form.source_type == SubSourceType::Raw {
                        "Вставьте конфигурацию..."
                    } else {
                        "https://... или incy://crypt1/..."
                    },
                    &form.url_or_raw
                )
                .on_input(Message::SubFormUrlChanged)
                .padding([8, 11])
                .size(13.5)
                .width(Length::Fill)
                .style(input_style),
                button(text("Вставить").size(13).font(font_semibold()))
                    .padding([8, 12])
                    .style(secondary_button_style)
                    .on_press(Message::SubFormPasteUrl),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );

    let priority_col = column![
        text("Приоритет").size(13).color(TEXT_SECONDARY),
        pick_list(
            vec![
                SubPriorityChoice::Auto,
                SubPriorityChoice::Primary,
                SubPriorityChoice::Reserve,
            ],
            Some(form.priority),
            Message::SubFormPriorityChanged,
        )
        .padding([7, 10])
        .text_size(13.5)
        .width(Length::Fill)
        .style(pick_list_style),
    ]
    .spacing(5)
    .width(Length::FillPortion(1));

    if form.source_type == SubSourceType::Raw {
        body = body.push(priority_col);
    } else {
        body = body.push(
            row![
                column![
                    text("Профиль User-Agent").size(13).color(TEXT_SECONDARY),
                    pick_list(
                        &UaProfileChoice::ALL[..],
                        Some(form.ua_profile),
                        Message::SubFormUaChanged,
                    )
                    .padding([7, 10])
                    .text_size(13.5)
                    .width(Length::Fill)
                    .style(pick_list_style),
                ]
                .spacing(5)
                .width(Length::FillPortion(1)),
                priority_col,
            ]
            .spacing(10),
        );
    }

    if form.source_type == SubSourceType::Url && form.ua_profile == UaProfileChoice::Custom {
        body = body.push(
            text_input("Свой User-Agent", &form.custom_ua)
                .on_input(Message::SubFormCustomUaChanged)
                .padding([8, 11])
                .size(13.5)
                .style(input_style),
        );
    }

    if let Some(ref err) = form.error {
        body = body.push(
            container(text(err).size(13))
                .width(Length::Fill)
                .padding([8, 11])
                .style(banner_error_style),
        );
    }

    let save_label = if form.saving {
        "Сохранение…"
    } else if form.edit_id.is_some() {
        "Сохранить"
    } else {
        "Добавить"
    };
    let mut save_btn = button(text(save_label).size(13.5).font(font_semibold()))
        .padding([8, 16])
        .style(accent_button_style);
    if !form.saving {
        save_btn = save_btn.on_press(Message::SubmitSubscriptionForm);
    }

    body = body.push(
        row![
            space::horizontal(),
            button(text("Отмена").size(13.5))
                .padding([8, 14])
                .style(secondary_button_style)
                .on_press(Message::CloseModal),
            save_btn,
        ]
        .spacing(8),
    );

    modal_shell(title, 540.0, body.spacing(10).into())
}

fn view_running_processes_modal<'a>(
    ctx: &UiViewCtx<'a>,
    state: &'a RunningProcessesState,
) -> Element<'a, Message, Theme> {
    let top_bar = row![
        text_input("Фильтр по названию или .exe…", &state.search)
            .on_input(Message::RunningProcSearchChanged)
            .padding([8, 11])
            .size(13.5)
            .width(Length::Fill)
            .style(input_style),
        toggler(state.show_system)
            .label("Системные")
            .text_size(12.5)
            .spacing(7)
            .style(toggler_style)
            .on_toggle(Message::ToggleRunningProcShowSystem),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let list_el: Element<'a, Message, Theme> = if state.loading {
        container(text("Загрузка процессов…").size(13.5).color(TEXT_SECONDARY))
            .padding(16)
            .into()
    } else if let Some(ref err) = state.error {
        container(text(err).size(13))
            .padding(12)
            .style(banner_error_style)
            .into()
    } else {
        let q = state.search.trim().to_ascii_lowercase();
        let filtered: Vec<_> = state
            .items
            .iter()
            .filter(|p| state.show_system || !p.is_system)
            .filter(|p| {
                q.is_empty()
                    || p.display_name.to_ascii_lowercase().contains(&q)
                    || p.exe_name.to_ascii_lowercase().contains(&q)
            })
            .collect();

        if filtered.is_empty() {
            container(
                text("Подходящих программ не найдено")
                    .size(13)
                    .color(TEXT_SECONDARY),
            )
            .padding(14)
            .into()
        } else {
            let mut col = column![].spacing(6);
            for p in filtered {
                let key = p.exe_name.trim().to_ascii_lowercase();
                let icon_el: Element<'_, Message, Theme> =
                    if let Some(h) = ctx.icon_handles.get(&key) {
                        image(h.clone()).width(22).height(22).into()
                    } else {
                        svg(app_default_svg()).width(20).height(20).into()
                    };

                let sub_label = if p.is_system {
                    format!("{} · системный", p.exe_name)
                } else {
                    p.exe_name.clone()
                };
                let exe_for_add = p.exe_name.clone();
                let label_for_add = Some(p.display_name.clone());
                col = col.push(
                    button(
                        row![
                            icon_el,
                            column![
                                text(&p.display_name)
                                    .size(13.5)
                                    .font(font_semibold())
                                    .color(TEXT_PRIMARY),
                                text(sub_label).size(12).color(TEXT_MUTED),
                            ]
                            .spacing(1)
                            .width(Length::Fill),
                            text("Добавить")
                                .size(12.5)
                                .font(font_semibold())
                                .color(crate::theme::OK_TEXT),
                        ]
                        .spacing(10)
                        .align_y(Alignment::Center),
                    )
                    .width(Length::Fill)
                    .padding([8, 11])
                    .style(card_button_style(false))
                    .on_press(Message::AddAppByExeInput(exe_for_add, label_for_add)),
                );
            }

            scrollable(col.padding(iced::Padding {
                top: 0.0,
                right: 12.0,
                bottom: 0.0,
                left: 0.0,
            }))
            .height(340)
            .width(Length::Fill)
            .direction(compact_scrollbar())
            .style(scrollable_style)
            .into()
        }
    };

    modal_shell(
        "Запущенные программы",
        500.0,
        column![top_bar, list_el].spacing(10).into(),
    )
}

fn view_node_role_modal<'a>(form: &'a NodeRoleFormState) -> Element<'a, Message, Theme> {
    let options = [
        (RoleOverride::Auto, "Автоматически"),
        (RoleOverride::Eu, "Основной"),
        (RoleOverride::AiUs, "Для ИИ (Gemini, ChatGPT)"),
        (RoleOverride::Bypass, "Обход блокировок (LTE)"),
        (RoleOverride::Direct, "Напрямую (скрыть)"),
    ];

    let mut col = column![text(&form.node_name)
        .size(14)
        .font(font_semibold())
        .color(TEXT_SECONDARY)]
    .spacing(8);

    for (role, label) in options {
        let active = form.current == role;
        col = col.push(
            button(
                row![
                    text(label).size(13.5).color(TEXT_PRIMARY).width(Length::Fill),
                    if active {
                        badge("Активно".to_string(), BadgeTone::Ok)
                    } else {
                        space().into()
                    }
                ]
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([9, 12])
            .style(card_button_style(active))
            .on_press(Message::SetNodeRole(form.node_key.clone(), role)),
        );
    }

    modal_shell("Роль сервера", 420.0, col.into())
}

fn view_confirm_delete_sub_modal<'a>(id: &'a str, name: &'a str) -> Element<'a, Message, Theme> {
    let body = column![
        text(format!(
            "Подписка «{name}» и все её серверы будут удалены."
        ))
        .size(14)
        .color(TEXT_PRIMARY),
        row![
            space::horizontal(),
            button(text("Отмена").size(13.5).font(font_semibold()))
                .padding([8, 14])
                .style(secondary_button_style)
                .on_press(Message::CloseModal),
            button(text("Удалить").size(13.5).font(font_semibold()))
                .padding([8, 16])
                .style(danger_button_style)
                .on_press(Message::DeleteSubscription(id.to_string())),
        ]
        .spacing(8),
    ]
    .spacing(14);

    modal_shell("Удалить подписку?", 420.0, body.into())
}

fn view_export_backup_modal<'a>(include_subscriptions: bool) -> Element<'a, Message, Theme> {
    let body = column![
        text("В файл попадут настройки, списки программ, домены и роли серверов.")
            .size(13.5)
            .color(TEXT_SECONDARY),
        row![
            column![
                text("Включить ссылки подписок")
                    .size(14)
                    .font(font_semibold())
                    .color(TEXT_PRIMARY),
                text("По умолчанию отключено для безопасности приватных ключей")
                    .size(12.5)
                    .color(TEXT_MUTED),
            ]
            .spacing(2)
            .width(Length::Fill),
            toggler(include_subscriptions)
                .size(20)
                .style(toggler_style)
                .on_toggle(Message::ToggleExportIncludeSubs),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
        row![
            space::horizontal(),
            button(text("Отмена").size(13.5).font(font_semibold()))
                .padding([8, 14])
                .style(secondary_button_style)
                .on_press(Message::CloseModal),
            button(text("Сохранить файл…").size(13.5).font(font_semibold()))
                .padding([8, 16])
                .style(accent_button_style)
                .on_press(Message::ConfirmExportBackup),
        ]
        .spacing(8),
    ]
    .spacing(14);

    modal_shell("Экспорт настроек", 460.0, body.into())
}

fn view_confirm_import_backup_modal<'a>(
    file_name: &'a str,
    summary: &'a rf_vpn_core::backup::BackupImportSummary,
) -> Element<'a, Message, Theme> {
    let subs_note = if summary.subscriptions_imported > 0 {
        format!(
            "Подписок в файле: {} (заменят текущие подписки)",
            summary.subscriptions_imported
        )
    } else {
        "Ссылки подписок в файле не содержатся — текущие подписки будут сохранены.".to_string()
    };
    let body = column![
        text(format!("Файл: {file_name}"))
            .size(13.5)
            .font(font_semibold())
            .color(TEXT_PRIMARY),
        text(format!(
            "Будут применены параметры, правил программ: {}, доменов: {}, ролей узлов: {}.",
            summary.apps_count, summary.domains_count, summary.overrides_count
        ))
        .size(13)
        .color(TEXT_SECONDARY),
        text(subs_note).size(12.5).color(TEXT_MUTED),
        row![
            space::horizontal(),
            button(text("Отмена").size(13.5).font(font_semibold()))
                .padding([8, 14])
                .style(secondary_button_style)
                .on_press(Message::CloseModal),
            button(text("Импортировать").size(13.5).font(font_semibold()))
                .padding([8, 16])
                .style(accent_button_style)
                .on_press(Message::ConfirmImportBackup),
        ]
        .spacing(8),
    ]
    .spacing(12);

    modal_shell("Импортировать настройки?", 460.0, body.into())
}

fn view_confirm_reset_settings_modal<'a>(
    delete_subscriptions: bool,
) -> Element<'a, Message, Theme> {
    let body = column![
        text("Все настройки, списки программ и пользовательские домены вернутся к исходным.")
            .size(13.5)
            .color(TEXT_SECONDARY),
        row![
            column![
                text("Также удалить все подписки")
                    .size(14)
                    .font(font_semibold())
                    .color(TEXT_PRIMARY),
                text("По умолчанию ваши подписки сохранятся")
                    .size(12.5)
                    .color(TEXT_MUTED),
            ]
            .spacing(2)
            .width(Length::Fill),
            toggler(delete_subscriptions)
                .size(20)
                .style(toggler_style)
                .on_toggle(Message::ToggleResetDeleteSubs),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
        row![
            space::horizontal(),
            button(text("Отмена").size(13.5).font(font_semibold()))
                .padding([8, 14])
                .style(secondary_button_style)
                .on_press(Message::CloseModal),
            button(text("Сбросить").size(13.5).font(font_semibold()))
                .padding([8, 16])
                .style(danger_button_style)
                .on_press(Message::ConfirmResetSettings),
        ]
        .spacing(8),
    ]
    .spacing(14);

    modal_shell("Сбросить все настройки?", 460.0, body.into())
}

fn view_confirm_uninstall_modal<'a>(has_uninstaller: bool) -> Element<'a, Message, Theme> {
    let desc = if has_uninstaller {
        "VPN и автозапуск будут остановлены, после чего откроется стандартный деинсталлятор Ambi."
    } else {
        "VPN и автозапуск будут отключены, после чего откроется папка портативной версии — её можно просто удалить."
    };
    let body = column![
        text(desc).size(13.5).color(TEXT_SECONDARY),
        row![
            space::horizontal(),
            button(text("Отмена").size(13.5).font(font_semibold()))
                .padding([8, 14])
                .style(secondary_button_style)
                .on_press(Message::CloseModal),
            button(text("Удалить Ambi").size(13.5).font(font_semibold()))
                .padding([8, 16])
                .style(danger_button_style)
                .on_press(Message::ConfirmUninstall),
        ]
        .spacing(8),
    ]
    .spacing(14);

    modal_shell("Удалить Ambi?", 460.0, body.into())
}

fn view_tun_conflict_warning_modal<'a>(
    _mode: AppMode,
    report: &'a ConflictReport,
    resolving: bool,
    error: Option<&'a str>,
) -> Element<'a, Message, Theme> {
    let mut list_col = column![].spacing(8);
    for item in &report.items {
        let card = container(
            column![
                row![
                    badge(item.kind.label_ru().to_string(), BadgeTone::Warn),
                    text(&item.title)
                        .size(13.5)
                        .font(font_semibold())
                        .color(TEXT_PRIMARY),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                text(&item.detail).size(12).color(TEXT_SECONDARY),
            ]
            .spacing(5),
        )
        .width(Length::Fill)
        .padding([10, 12])
        .style(crate::theme::card_style);
        list_col = list_col.push(card);
    }

    let list_scroll = scrollable(list_col)
        .height(Length::Shrink)
        .style(scrollable_style)
        .direction(compact_scrollbar());

    let mut body = column![
        text("Перед запуском TUN найдены активные службы или программы, которые могут перехватывать трафик и мешать подключению:")
            .size(13.5)
            .color(TEXT_SECONDARY),
        container(list_scroll).max_height(240.0),
    ]
    .spacing(12);

    if let Some(err) = error {
        body = body.push(
            container(
                text(err)
                    .size(12.5)
                    .color(crate::theme::DANGER_TEXT),
            )
            .width(Length::Fill)
            .padding([8, 10])
            .style(banner_error_style),
        );
    }

    let mut cancel_btn = button(text("Отмена").size(13.5).font(font_semibold()))
        .padding([8, 14])
        .style(secondary_button_style);
    if !resolving {
        cancel_btn = cancel_btn.on_press(Message::CloseModal);
    }

    let mut ignore_btn = button(text("Подключить всё равно").size(13.5).font(font_semibold()))
        .padding([8, 14])
        .style(secondary_button_style);
    if !resolving {
        ignore_btn = ignore_btn.on_press(Message::ConnectIgnoringConflicts);
    }

    let mut btns = row![space::horizontal(), cancel_btn, ignore_btn].spacing(8);

    if report.has_any_action() {
        let resolve_label = if resolving {
            "Отключение…"
        } else {
            "Отключить и подключить"
        };
        let mut resolve_btn = button(text(resolve_label).size(13.5).font(font_semibold()))
            .padding([8, 16])
            .style(accent_button_style);
        if !resolving {
            resolve_btn = resolve_btn.on_press(Message::ResolveConflictsAndConnect);
        }
        btns = btns.push(resolve_btn);
    }

    body = body.push(btns);
    modal_shell("Обнаружены конфликты перед запуском TUN", 540.0, body.into())
}

pub fn view_modal<'a>(ctx: &UiViewCtx<'a>) -> Option<Element<'a, Message, Theme>> {
    match ctx.modal? {
        Modal::Picker { target, search } => Some(view_picker_modal(ctx, *target, search)),
        Modal::Subscription(form) => Some(view_subscription_modal(form)),
        Modal::ConfirmDeleteSubscription { id, name } => {
            Some(view_confirm_delete_sub_modal(id, name))
        }
        Modal::RunningProcesses(state) => Some(view_running_processes_modal(ctx, state)),
        Modal::NodeRole(form) => Some(view_node_role_modal(form)),
        Modal::ExportBackup {
            include_subscriptions,
        } => Some(view_export_backup_modal(*include_subscriptions)),
        Modal::ConfirmImportBackup {
            file_name, summary, ..
        } => Some(view_confirm_import_backup_modal(file_name, summary)),
        Modal::ConfirmResetSettings {
            delete_subscriptions,
        } => Some(view_confirm_reset_settings_modal(*delete_subscriptions)),
        Modal::ConfirmUninstall { has_uninstaller } => {
            Some(view_confirm_uninstall_modal(*has_uninstaller))
        }
        Modal::TunConflictWarning {
            mode,
            report,
            resolving,
            error,
        } => Some(view_tun_conflict_warning_modal(
            *mode,
            report,
            *resolving,
            error.as_deref(),
        )),
    }
}
