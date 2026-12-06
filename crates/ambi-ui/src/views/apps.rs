use crate::icons::{app_default_svg, folder_svg};
use crate::state::{AppsSubTab, DomainCategory, Message};
use crate::theme::{
    accent_button_style, banner_warn_style, card_style, font_bold, font_semibold,
    ghost_button_style, input_style, page_scrollbar, pill_button_style, scrollable_style,
    secondary_button_style, segmented_bg_style, segmented_item_style, subtle_rule_style,
    toggler_style, DANGER_TEXT, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::views::UiViewCtx;
use iced::widget::{
    button, column, container, image, row, rule, scrollable, space, svg, text, text_input, toggler,
};
use iced::{Alignment, Element, Length, Theme};
use rf_vpn_core::app_rules::AppPresetId;
use rf_vpn_core::models::{AppMatchKind, AppRuleEntry, RoutePolicy};

fn app_icon<'a>(
    entry: &AppRuleEntry,
    icons: &std::collections::HashMap<String, image::Handle>,
) -> Element<'a, Message, Theme> {
    match entry.kind {
        AppMatchKind::ProcessPathRegex => svg(folder_svg()).width(22).height(22).into(),
        AppMatchKind::ProcessName => {
            let key = entry.pattern.trim().to_ascii_lowercase();
            if let Some(handle) = icons.get(&key) {
                image(handle.clone()).width(24).height(24).into()
            } else {
                svg(app_default_svg()).width(22).height(22).into()
            }
        }
    }
}

fn view_apps_list<'a>(ctx: &UiViewCtx<'a>) -> Element<'a, Message, Theme> {
    let policy = ctx.snap.route_policy;
    let policy_switch = container(
        row![
            button(
                container(
                    text(format!("Только выбранные ({})", ctx.snap.variant_a_count))
                        .size(13.5)
                        .font(font_semibold())
                )
                .center_x(Length::Fill)
            )
            .width(Length::FillPortion(1))
            .padding([8, 12])
            .style(segmented_item_style(policy == RoutePolicy::VariantA))
            .on_press(Message::SetRoutePolicy(RoutePolicy::VariantA)),
            button(
                container(
                    text(format!(
                        "Все, кроме исключений ({})",
                        ctx.snap.variant_b_count
                    ))
                    .size(13.5)
                    .font(font_semibold())
                )
                .center_x(Length::Fill)
            )
            .width(Length::FillPortion(1))
            .padding([8, 12])
            .style(segmented_item_style(policy == RoutePolicy::VariantB))
            .on_press(Message::SetRoutePolicy(RoutePolicy::VariantB)),
        ]
        .spacing(4),
    )
    .width(Length::Fill)
    .padding(4)
    .style(segmented_bg_style);

    let actions = column![
        row![
            button(text("Запущенные процессы…").size(13).font(font_semibold()))
                .padding([7, 12])
                .style(accent_button_style)
                .on_press(Message::OpenRunningProcesses),
            button(text("Выбрать .exe").size(13).font(font_semibold()))
                .padding([7, 12])
                .style(secondary_button_style)
                .on_press(Message::PickExeFile),
            button(text("Выбрать папку").size(13).font(font_semibold()))
                .padding([7, 12])
                .style(secondary_button_style)
                .on_press(Message::PickFolder),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        row![
            text("Наборы:").size(12.5).color(TEXT_MUTED),
            button(text("+ Браузеры").size(12.5))
                .padding([5, 10])
                .style(secondary_button_style)
                .on_press(Message::ApplyAppPreset(AppPresetId::Browsers)),
            button(text("+ Мессенджеры").size(12.5))
                .padding([5, 10])
                .style(secondary_button_style)
                .on_press(Message::ApplyAppPreset(AppPresetId::Messengers)),
            button(text("+ Терминалы").size(12.5))
                .padding([5, 10])
                .style(secondary_button_style)
                .on_press(Message::ApplyAppPreset(AppPresetId::Terminals)),
            button(text("+ Игры").size(12.5))
                .padding([5, 10])
                .style(secondary_button_style)
                .on_press(Message::ApplyAppPreset(AppPresetId::Games)),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    ]
    .spacing(8);

    let list = if policy == RoutePolicy::VariantA {
        &ctx.snap.variant_a_apps
    } else {
        &ctx.snap.variant_b_excluded_apps
    };

    let rows_col = if list.is_empty() {
        column![container(
            text("Список пуст. Добавьте программы или выберите набор выше.")
                .size(13.5)
                .color(TEXT_SECONDARY)
        )
        .padding(16)
        .width(Length::Fill)
        .style(card_style)]
    } else {
        let mut inner = column![];
        for (idx, entry) in list.iter().enumerate() {
            if idx > 0 {
                inner = inner.push(rule::horizontal(1).style(subtle_rule_style));
            }
            let icon = container(app_icon(entry, ctx.icon_handles))
                .width(26)
                .height(26)
                .center_x(26)
                .center_y(26);

            let sub_kind = match entry.kind {
                AppMatchKind::ProcessName => entry.pattern.clone(),
                AppMatchKind::ProcessPathRegex => "Все .exe в папке".to_string(),
            };

            let id_toggle = entry.id.clone();
            let id_del = entry.id.clone();
            inner = inner.push(
                container(
                    row![
                        icon,
                        column![
                            text(&entry.label)
                                .size(14)
                                .font(font_semibold())
                                .color(TEXT_PRIMARY),
                            text(sub_kind).size(12.5).color(TEXT_MUTED),
                        ]
                        .spacing(1)
                        .width(Length::Fill),
                        toggler(entry.enabled)
                            .size(20)
                            .style(toggler_style)
                            .on_toggle(move |val| Message::ToggleAppRule(id_toggle.clone(), val)),
                        button(text("×").size(17).color(DANGER_TEXT))
                            .padding([4, 9])
                            .style(ghost_button_style)
                            .on_press(Message::DeleteAppRule(id_del)),
                    ]
                    .spacing(12)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([10, 14]),
            );
        }
        column![container(inner).width(Length::Fill).style(card_style)]
    };

    let mut controls = column![policy_switch, actions].spacing(10);

    if ctx.snap.app_rules_dirty {
        controls = controls.push(
            container(
                row![
                    text("Переподключите TUN для применения изменений.")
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
            .padding([9, 12])
            .style(banner_warn_style),
        );
    }

    column![
        container(controls).padding(iced::Padding {
            top: 0.0,
            right: 22.0,
            bottom: 0.0,
            left: 22.0,
        }),
        scrollable(rows_col.padding(iced::Padding {
            top: 0.0,
            right: 22.0,
            bottom: 20.0,
            left: 22.0,
        }))
        .height(Length::Fill)
        .width(Length::Fill)
        .direction(page_scrollbar())
        .style(scrollable_style),
    ]
    .spacing(10)
    .height(Length::Fill)
    .into()
}

fn view_sites<'a>(ctx: &UiViewCtx<'a>) -> Element<'a, Message, Theme> {
    let cats = [
        DomainCategory::Us,
        DomainCategory::Eu,
        DomainCategory::Direct,
        DomainCategory::Block,
    ];
    let cat_row = row(cats.iter().map(|&c| {
        button(text(c.label()).size(13).font(font_semibold()))
            .padding([7, 12])
            .style(pill_button_style(ctx.domain_category == c))
            .on_press(Message::SetDomainCategory(c))
            .into()
    }))
    .spacing(6);

    let add_bar = row![
        text_input(
            "Например, chatgpt.com или *.openai.com",
            ctx.domain_input
        )
        .on_input(Message::DomainInputChanged)
        .on_submit(Message::AddDomainRule)
        .padding([8, 12])
        .size(13.5)
        .width(Length::Fill)
        .style(input_style),
        button(text("Добавить").size(13.5).font(font_semibold()))
            .padding([8, 16])
            .style(accent_button_style)
            .on_press(Message::AddDomainRule),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let list = match ctx.domain_category {
        DomainCategory::Us => &ctx.snap.domain_rules.us,
        DomainCategory::Eu => &ctx.snap.domain_rules.eu,
        DomainCategory::Direct => &ctx.snap.domain_rules.direct,
        DomainCategory::Block => &ctx.snap.domain_rules.block,
    };

    let list_col = if list.is_empty() {
        column![container(
            text("Доменов нет")
                .size(13.5)
                .color(TEXT_SECONDARY)
        )
        .padding(16)
        .width(Length::Fill)
        .style(card_style)]
    } else {
        let mut inner = column![];
        for (idx, d) in list.iter().enumerate() {
            if idx > 0 {
                inner = inner.push(rule::horizontal(1).style(subtle_rule_style));
            }
            inner = inner.push(
                container(
                    row![
                        text(d).size(13.5).color(TEXT_PRIMARY).width(Length::Fill),
                        button(text("Удалить").size(12.5).color(DANGER_TEXT))
                            .padding([4, 10])
                            .style(ghost_button_style)
                            .on_press(Message::RemoveDomainRule(d.clone())),
                    ]
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([9, 14]),
            );
        }
        column![container(inner).width(Length::Fill).style(card_style)]
    };

    column![
        container(column![cat_row, add_bar].spacing(12)).padding(iced::Padding {
            top: 0.0,
            right: 22.0,
            bottom: 0.0,
            left: 22.0,
        }),
        scrollable(list_col.padding(iced::Padding {
            top: 0.0,
            right: 22.0,
            bottom: 20.0,
            left: 22.0,
        }))
        .height(Length::Fill)
        .width(Length::Fill)
        .direction(page_scrollbar())
        .style(scrollable_style),
    ]
    .spacing(12)
    .height(Length::Fill)
    .into()
}

pub fn view_apps<'a>(ctx: &UiViewCtx<'a>) -> Element<'a, Message, Theme> {
    let active_apps_count = if ctx.snap.route_policy == RoutePolicy::VariantA {
        ctx.snap.variant_a_count
    } else {
        ctx.snap.variant_b_count
    };

    let header = row![
        text("Программы и сайты")
            .size(19)
            .font(font_bold())
            .color(TEXT_PRIMARY),
        space::horizontal(),
        container(
            row![
                button(
                    text(format!("Программы ({active_apps_count})"))
                        .size(13)
                        .font(font_semibold())
                )
                .padding([6, 12])
                .style(segmented_item_style(ctx.apps_subtab == AppsSubTab::Apps))
                .on_press(Message::SetAppsSubTab(AppsSubTab::Apps)),
                button(text("Сайты и домены").size(13).font(font_semibold()))
                    .padding([6, 12])
                    .style(segmented_item_style(ctx.apps_subtab == AppsSubTab::Sites))
                    .on_press(Message::SetAppsSubTab(AppsSubTab::Sites)),
            ]
            .spacing(4)
        )
        .padding(4)
        .style(segmented_bg_style),
    ]
    .align_y(Alignment::Center);

    let content = match ctx.apps_subtab {
        AppsSubTab::Apps => view_apps_list(ctx),
        AppsSubTab::Sites => view_sites(ctx),
    };

    column![
        container(header).padding(iced::Padding {
            top: 0.0,
            right: 22.0,
            bottom: 0.0,
            left: 22.0,
        }),
        content
    ]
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
