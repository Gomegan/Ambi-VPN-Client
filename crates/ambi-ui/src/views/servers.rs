use crate::controller::SubscriptionPublicView;
use crate::flags::flag_svg;
use crate::icons::{chevron_down_svg, chevron_right_svg, gear_sm_svg, refresh_svg, speedometer_svg, trash_svg};
use crate::state::{
    format_bytes, format_expire_short, Message, ServerFilter, ServerSort,
};
use crate::theme::{
    accent_button_style, card_button_style, card_style, font_bold, font_mono_semibold,
    font_semibold, icon_button_style, icon_danger_button_style, input_style, page_scrollbar,
    pill_button_style, progress_style, scrollable_style, secondary_button_style, OK_TEXT,
    TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::views::{badge, gemini_badge_label, is_gemini_ok, node_scan, BadgeTone, UiViewCtx};
use iced::widget::{
    button, column, container, progress_bar, row, scrollable, space, svg, text, text_input,
};
use iced::{color, Alignment, Element, Length, Theme};
use rf_vpn_core::models::{NodePublicView, NodeRole, SubscriptionPriority, TrafficScenario};

fn role_label_ru(role: NodeRole) -> &'static str {
    match role {
        NodeRole::Eu => "Основной",
        NodeRole::AiUs => "ИИ",
        NodeRole::Bypass => "Обход",
        NodeRole::Voice => "Голос",
        NodeRole::Direct => "Скрыт",
        NodeRole::Other => "Другое",
    }
}

fn plural_nodes_ru(n: usize) -> String {
    let rem100 = n % 100;
    let rem10 = n % 10;
    let word = if (11..=14).contains(&rem100) {
        "узлов"
    } else if rem10 == 1 {
        "узел"
    } else if (2..=4).contains(&rem10) {
        "узла"
    } else {
        "узлов"
    };
    format!("{n} {word}")
}

fn sub_card<'a>(sub: &'a SubscriptionPublicView) -> Element<'a, Message, Theme> {
    let mut actions = row![].spacing(6).align_y(Alignment::Center);
    if sub.has_url {
        actions = actions.push(
            button(svg(refresh_svg()).width(15).height(15))
                .padding([6, 7])
                .style(icon_button_style)
                .on_press(Message::RefreshSubscription(sub.id.clone())),
        );
    }
    actions = actions.push(
        button(svg(gear_sm_svg()).width(15).height(15))
            .padding([6, 7])
            .style(icon_button_style)
            .on_press(Message::OpenEditSubscription(sub.id.clone())),
    );
    actions = actions.push(
        button(svg(trash_svg()).width(15).height(15))
            .padding([6, 7])
            .style(icon_danger_button_style)
            .on_press(Message::RequestDeleteSubscription(
                sub.id.clone(),
                sub.name.clone(),
            )),
    );

    let subtitle = if let Some(ts) = sub.updated_at {
        format!(
            "{} · обновлена {}",
            plural_nodes_ru(sub.node_count),
            format_expire_short(ts)
        )
    } else {
        plural_nodes_ru(sub.node_count)
    };

    let mut header_row = row![text(&sub.name)
        .size(14.5)
        .font(font_semibold())
        .color(TEXT_PRIMARY)
        .width(Length::Fill)]
    .spacing(6)
    .align_y(Alignment::Center);
    if sub.priority == SubscriptionPriority::Reserve {
        header_row = header_row.push(badge("Резерв".to_string(), BadgeTone::Warn));
    }
    header_row = header_row.push(actions);

    let mut col = column![
        header_row,
        text(subtitle).size(12.5).color(TEXT_SECONDARY),
    ]
    .spacing(6);

    if let Some(ref q) = sub.userinfo {
        let left_txt = if q.total_bytes > 0 {
            format!(
                "Использовано {} / {}",
                format_bytes(q.used_bytes),
                format_bytes(q.total_bytes)
            )
        } else {
            "Безлимит по трафику".to_string()
        };
        let mut quota_row = row![text(left_txt).size(12.5).color(TEXT_SECONDARY)].align_y(Alignment::Center);
        if let Some(exp) = q.expire_at {
            quota_row = quota_row
                .push(space::horizontal())
                .push(text(format!("До {}", format_expire_short(exp))).size(12.5).color(TEXT_SECONDARY));
        }
        col = col.push(quota_row);
        if q.total_bytes > 0 {
            let pct = ((q.used_bytes as f32 / q.total_bytes as f32) * 100.0).clamp(0.0, 100.0);
            col = col.push(
                progress_bar(0.0..=100.0, pct)
                    .girth(4)
                    .style(progress_style),
            );
        }
    } else if !sub.has_url {
        col = col.push(text("Ручной список узлов").size(12).color(TEXT_MUTED));
    }

    if let Some(ref err) = sub.last_error {
        col = col.push(text(err).size(12).color(crate::theme::DANGER_TEXT));
    }

    container(col)
        .width(Length::FillPortion(1))
        .padding([11, 13])
        .style(card_style)
        .into()
}

fn server_card<'a>(
    snap: &'a crate::controller::AppSnapshot,
    node: &'a NodePublicView,
    selected_main: bool,
    selected_ai: bool,
    ai_filter_active: bool,
    scanning: bool,
) -> Element<'a, Message, Theme> {
    let metrics = node_scan(snap, node);
    let mut meta_row = row![].spacing(6).align_y(Alignment::Center);
    if let Some(ms) = metrics.and_then(|m| m.ttfb_ms) {
        meta_row = meta_row.push(
            text(format!("{ms} мс"))
                .size(12)
                .font(font_mono_semibold())
                .color(OK_TEXT),
        );
    } else if let Some(m) = metrics.filter(|m| !m.status_text.is_empty() && m.status_text != "OK") {
        let short = if m.status_text.chars().count() > 14 {
            "Ошибка".to_string()
        } else {
            m.status_text.clone()
        };
        meta_row = meta_row.push(badge(short, BadgeTone::Warn));
    } else {
        meta_row = meta_row.push(
            text("— мс")
                .size(12)
                .font(font_mono_semibold())
                .color(TEXT_MUTED),
        );
    }

    if let Some(mbps) = metrics.and_then(|m| m.phase2_mbps) {
        meta_row = meta_row
            .push(text("·").size(12).color(TEXT_MUTED))
            .push(
                text(format!("{mbps:.1} Мбит/с"))
                    .size(12)
                    .font(font_mono_semibold())
                    .color(color!(0x9cc8f5)),
            );
    }

    if selected_ai {
        meta_row = meta_row.push(badge("Выбран для ИИ".to_string(), BadgeTone::Ok));
    } else if node.role != NodeRole::Eu {
        meta_row = meta_row.push(badge(role_label_ru(node.role).to_string(), BadgeTone::Neutral));
    }
    if selected_main && !selected_ai {
        let sel_label = if node.role == NodeRole::Bypass {
            "Выбран (обход)"
        } else {
            "Выбран"
        };
        meta_row = meta_row.push(badge(sel_label.to_string(), BadgeTone::Ok));
    }
    if let Some(g) = gemini_badge_label(metrics) {
        meta_row = meta_row.push(badge(g, BadgeTone::Ok));
    }
    if node.is_reserve {
        meta_row = meta_row.push(badge("Резерв".to_string(), BadgeTone::Warn));
    }

    let mut test_btn = button(svg(speedometer_svg()).width(16).height(16))
        .padding([6, 7])
        .style(icon_button_style);
    if !scanning {
        test_btn = test_btn.on_press(Message::StartSingleTest(node.tag.clone()));
    }

    let role_btn = button(svg(gear_sm_svg()).width(16).height(16))
        .padding([6, 7])
        .style(icon_button_style)
        .on_press(Message::OpenNodeRoleModal(
            node.key.clone(),
            node.display_name.clone(),
            node.override_role,
        ));

    let body = column![
        row![
            svg(flag_svg(&node.country_code, node.role == NodeRole::AiUs))
                .width(20)
                .height(20),
            column![
                text(&node.display_name)
                    .size(14)
                    .font(font_semibold())
                    .color(TEXT_PRIMARY),
                text(format!(
                    "{} · {}",
                    node.subscription_name,
                    node.protocol.to_ascii_uppercase()
                ))
                .size(12.5)
                .color(TEXT_SECONDARY),
            ]
            .spacing(2)
            .width(Length::Fill),
            row![test_btn, role_btn].spacing(6).align_y(Alignment::Center),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        meta_row,
    ]
    .spacing(8);

    let active_border = if ai_filter_active {
        selected_ai
    } else {
        selected_main || selected_ai
    };
    let on_card_click = if ai_filter_active {
        Message::SelectAiNode(Some(node.tag.clone()))
    } else {
        Message::SelectMainNode(Some(node.tag.clone()))
    };

    button(body)
        .width(Length::FillPortion(1))
        .padding([11, 13])
        .style(card_button_style(active_border))
        .on_press(on_card_click)
        .into()
}

pub fn view_servers<'a>(ctx: &UiViewCtx<'a>) -> Element<'a, Message, Theme> {
    let scan = &ctx.snap.scan;

    let has_reserve = ctx
        .snap
        .subscriptions
        .iter()
        .any(|s| s.priority == SubscriptionPriority::Reserve);

    let mut header_btns = row![
        button(text("+ Подписка").size(13).font(font_semibold()))
            .padding([8, 12])
            .style(accent_button_style)
            .on_press(Message::QuickAddSubscriptionFromClipboard),
        button(text("Обновить все").size(13).font(font_semibold()))
            .padding([8, 11])
            .style(secondary_button_style)
            .on_press(Message::RefreshAllSubscriptions),
    ]
    .spacing(7);

    if scan.running {
        header_btns = header_btns.push(
            button(text("Остановить тест").size(13).font(font_semibold()))
                .padding([8, 12])
                .style(crate::theme::danger_button_style)
                .on_press(Message::StopScan),
        );
    } else {
        header_btns = header_btns
            .push(
                button(text("Пинг").size(13).font(font_semibold()))
                    .padding([8, 11])
                    .style(secondary_button_style)
                    .on_press(Message::StartPingScan),
            )
            .push(
                button(text("Пинг и скорость").size(13).font(font_semibold()))
                    .padding([8, 11])
                    .style(secondary_button_style)
                    .on_press(Message::StartPrimaryScan),
            );
    }

    let header = row![
        text("Серверы и подписки")
            .size(19)
            .font(font_bold())
            .color(TEXT_PRIMARY),
        space::horizontal(),
        header_btns,
    ]
    .align_y(Alignment::Center);

    let mut top_section = column![header].spacing(12);

    if scan.running {
        let pct = if scan.total > 0 {
            (scan.completed as f32 / scan.total as f32) * 100.0
        } else {
            0.0
        };
        let label = if scan.message.trim().is_empty() {
            "Проверка серверов..."
        } else {
            scan.message.as_str()
        };
        top_section = top_section.push(
            container(
                column![
                    row![
                        text(format!("{label} ({}/{})", scan.completed, scan.total))
                            .size(13)
                            .color(TEXT_PRIMARY),
                        space::horizontal(),
                        text(format!("{}%", pct.round() as u32))
                            .size(12.5)
                            .color(TEXT_SECONDARY),
                    ],
                    progress_bar(0.0..=100.0, pct)
                        .girth(5)
                        .style(progress_style),
                ]
                .spacing(6),
            )
            .width(Length::Fill)
            .padding([10, 12])
            .style(card_style),
        );
    }

    // Collapsible compact Подписки (N)
    let sub_count = ctx.snap.subscriptions.len();
    let subs_header = button(
        row![
            svg(if ctx.subs_expanded {
                chevron_down_svg()
            } else {
                chevron_right_svg()
            })
            .width(16)
            .height(16),
            text(format!("Подписки ({sub_count})"))
                .size(14)
                .font(font_semibold())
                .color(TEXT_PRIMARY),
            space::horizontal(),
            text(if ctx.subs_expanded {
                "Свернуть"
            } else {
                "Показать"
            })
            .size(12.5)
            .color(TEXT_MUTED),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([9, 12])
    .style(card_button_style(false))
    .on_press(Message::ToggleSubscriptionsExpanded);

    top_section = top_section.push(subs_header);

    if ctx.subs_expanded {
        if ctx.snap.subscriptions.is_empty() {
            top_section = top_section.push(
                container(text("Подписок нет").size(13).color(TEXT_SECONDARY))
                    .width(Length::Fill)
                    .padding(12)
                    .style(card_style),
            );
        } else {
            let mut sub_rows = column![].spacing(10);
            for pair in ctx.snap.subscriptions.chunks(2) {
                let left = sub_card(&pair[0]);
                let right: Element<'_, Message, Theme> = if pair.len() > 1 {
                    sub_card(&pair[1])
                } else {
                    space().width(Length::FillPortion(1)).into()
                };
                sub_rows = sub_rows.push(row![left, right].spacing(10));
            }
            top_section = top_section.push(sub_rows);
        }
    }

    // Search + Filter + Sort bar
    let search = text_input("Поиск сервера или страны…", ctx.server_search)
        .on_input(Message::ServerSearchChanged)
        .padding([8, 11])
        .size(13.5)
        .width(Length::Fill)
        .style(input_style);

    let filters = row![
        button(text("Все").size(12.5).font(font_semibold()).wrapping(text::Wrapping::None))
            .padding([6, 10])
            .style(pill_button_style(ctx.server_filter == ServerFilter::All))
            .on_press(Message::SetServerFilter(ServerFilter::All)),
        button(text("Основные").size(12.5).font(font_semibold()).wrapping(text::Wrapping::None))
            .padding([6, 10])
            .style(pill_button_style(ctx.server_filter == ServerFilter::Primary))
            .on_press(Message::SetServerFilter(ServerFilter::Primary)),
        button(text("Резерв").size(12.5).font(font_semibold()).wrapping(text::Wrapping::None))
            .padding([6, 10])
            .style(pill_button_style(ctx.server_filter == ServerFilter::Reserve))
            .on_press(Message::SetServerFilter(ServerFilter::Reserve)),
        button(text("ИИ").size(12.5).font(font_semibold()).wrapping(text::Wrapping::None))
            .padding([6, 10])
            .style(pill_button_style(ctx.server_filter == ServerFilter::Ai))
            .on_press(Message::SetServerFilter(ServerFilter::Ai)),
        button(text("Обход").size(12.5).font(font_semibold()).wrapping(text::Wrapping::None))
            .padding([6, 10])
            .style(pill_button_style(ctx.server_filter == ServerFilter::Bypass))
            .on_press(Message::SetServerFilter(ServerFilter::Bypass)),
    ]
    .spacing(5);

    let sort_label = match ctx.server_sort {
        ServerSort::Default => "По порядку",
        ServerSort::Ping => "По пингу",
        ServerSort::Speed => "По скорости",
    };
    let next_sort = match ctx.server_sort {
        ServerSort::Default => ServerSort::Ping,
        ServerSort::Ping => ServerSort::Speed,
        ServerSort::Speed => ServerSort::Default,
    };
    let sort_btn = button(
        text(sort_label)
            .size(12.5)
            .font(font_semibold())
            .wrapping(text::Wrapping::None),
    )
    .padding([6, 10])
    .style(secondary_button_style)
    .on_press(Message::SetServerSort(next_sort));

    let mut filter_bar = row![search, filters].spacing(8).align_y(Alignment::Center);
    if has_reserve && !scan.running {
        filter_bar = filter_bar.push(
            button(
                text("Тест резерва")
                    .size(12.5)
                    .font(font_semibold())
                    .wrapping(text::Wrapping::None),
            )
            .padding([6, 10])
            .style(secondary_button_style)
            .on_press(Message::StartReserveScan),
        );
    }
    filter_bar = filter_bar.push(sort_btn);

    top_section = top_section.push(filter_bar);

    // Filter nodes
    let q = ctx.server_search.trim().to_ascii_lowercase();
    let mut filtered: Vec<&NodePublicView> = ctx
        .snap
        .nodes
        .iter()
        .filter(|n| match ctx.server_filter {
            ServerFilter::All => true,
            ServerFilter::Primary => {
                !n.is_reserve && n.role != NodeRole::Bypass && n.role != NodeRole::Direct
            }
            ServerFilter::Reserve => n.is_reserve && n.role != NodeRole::Direct,
            ServerFilter::Ai => {
                (n.role == NodeRole::AiUs || is_gemini_ok(node_scan(ctx.snap, n)))
                    && (ctx.snap.active_scenario == TrafficScenario::Bypass
                        || n.role != NodeRole::Bypass)
            }
            ServerFilter::Bypass => n.role == NodeRole::Bypass,
        })
        .filter(|n| {
            q.is_empty()
                || n.display_name.to_ascii_lowercase().contains(&q)
                || n.country_name_ru.to_ascii_lowercase().contains(&q)
                || n.country_code.to_ascii_lowercase().contains(&q)
                || n.subscription_name.to_ascii_lowercase().contains(&q)
        })
        .collect();

    match ctx.server_sort {
        ServerSort::Default => {}
        ServerSort::Ping => {
            filtered.sort_by_key(|n| {
                node_scan(ctx.snap, n)
                    .and_then(|m| m.ttfb_ms)
                    .unwrap_or(u64::MAX)
            });
        }
        ServerSort::Speed => {
            filtered.sort_by_key(|n| {
                let m = node_scan(ctx.snap, n);
                let mbps_desc = m
                    .and_then(|x| x.phase2_mbps)
                    .map(|v| -((v * 100.0).round() as i64))
                    .unwrap_or(i64::MAX);
                let ping = m.and_then(|x| x.ttfb_ms).unwrap_or(u64::MAX);
                (mbps_desc, ping)
            });
        }
    }

    let selected_ai_tag = ctx.snap.selected_ai_tag.as_deref();
    let ai_filter_active = ctx.server_filter == ServerFilter::Ai;
    let is_card_selected_main = |n: &NodePublicView| -> bool {
        if n.role == NodeRole::Bypass {
            ctx.snap.selected_bypass_tag.as_deref() == Some(n.tag.as_str())
        } else {
            ctx.snap.selected_main_tag.as_deref() == Some(n.tag.as_str())
        }
    };
    let is_card_selected_ai = |n: &NodePublicView| -> bool {
        selected_ai_tag == Some(n.tag.as_str())
            && (ctx.snap.active_scenario == TrafficScenario::Bypass
                || n.role != NodeRole::Bypass)
    };

    let grid_col = if filtered.is_empty() {
        column![container(
            text("Ничего не найдено")
                .size(13.5)
                .color(TEXT_SECONDARY)
        )
        .padding(18)]
    } else {
        let mut col = column![].spacing(10);
        for pair in filtered.chunks(2) {
            let left = server_card(
                ctx.snap,
                pair[0],
                is_card_selected_main(pair[0]),
                is_card_selected_ai(pair[0]),
                ai_filter_active,
                scan.running,
            );
            let right: Element<'_, Message, Theme> = if pair.len() > 1 {
                server_card(
                    ctx.snap,
                    pair[1],
                    is_card_selected_main(pair[1]),
                    is_card_selected_ai(pair[1]),
                    ai_filter_active,
                    scan.running,
                )
            } else {
                space().width(Length::FillPortion(1)).into()
            };
            col = col.push(row![left, right].spacing(10));
        }
        col
    };

    let top_padded = container(top_section).padding(iced::Padding {
        top: 0.0,
        right: 22.0,
        bottom: 0.0,
        left: 22.0,
    });

    let servers_scroll = scrollable(grid_col.padding(iced::Padding {
        top: 0.0,
        right: 22.0,
        bottom: 20.0,
        left: 22.0,
    }))
    .height(Length::Fill)
    .width(Length::Fill)
    .direction(page_scrollbar())
    .style(scrollable_style);

    column![top_padded, servers_scroll]
        .spacing(12)
        .padding(iced::Padding {
            top: 20.0,
            right: 0.0,
            bottom: 0.0,
            left: 0.0,
        })
        .height(Length::Fill)
        .width(Length::Fill)
        .into()
}
