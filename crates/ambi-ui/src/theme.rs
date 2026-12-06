use iced::border::{self, Radius};
use iced::font::{Family, Weight};
use iced::theme::Palette;
use iced::widget::{button, container, pick_list, progress_bar, rule, scrollable, text_input, toggler};
use iced::{color, Background, Border, Color, Font, Shadow, Theme};

pub const BG_APP: Color = color!(0x121214);
pub const BG_SIDEBAR: Color = color!(0x161619);
pub const BG_SURFACE: Color = color!(0x19191d);
pub const BG_SURFACE_MUTED: Color = color!(0x141417);
pub const BG_SURFACE_ELEVATED: Color = color!(0x202026);
pub const BG_HOVER: Color = color!(0x24242b);
pub const BORDER_SUBTLE: Color = color!(0x222229);
pub const BORDER_STRONG: Color = color!(0x2b2b34);
pub const BORDER_ACCENT: Color = color!(0x355a7e);

pub const TEXT_PRIMARY: Color = color!(0xe6e8ec);
pub const TEXT_SECONDARY: Color = color!(0xa8adb8);
pub const TEXT_MUTED: Color = color!(0x8e94a1);

pub const ACCENT_PRIMARY: Color = color!(0x376894);
pub const ACCENT_PRIMARY_HOVER: Color = color!(0x4278a8);
pub const ACCENT_CONNECT: Color = color!(0x2c7a56);
pub const ACCENT_CONNECT_HOVER: Color = color!(0x348a62);
pub const ACCENT_SWITCH_ON: Color = color!(0x347c5b);

pub const OK_TEXT: Color = color!(0xa7d7bc);
pub const OK_BG: Color = Color::from_rgba(0.29, 0.87, 0.50, 0.10);
pub const AMBER_TEXT: Color = color!(0xd6a442);
pub const AMBER_BG: Color = Color::from_rgba(0.84, 0.64, 0.26, 0.12);
pub const DANGER: Color = color!(0x9c3838);
pub const DANGER_HOVER: Color = color!(0xaf4242);
pub const DANGER_TEXT: Color = color!(0xeba4a4);
pub const DANGER_BG: Color = Color::from_rgba(0.61, 0.22, 0.22, 0.18);

pub fn font_regular() -> Font {
    Font {
        family: Family::Name("Open Sans"),
        weight: Weight::Normal,
        ..Font::DEFAULT
    }
}

pub fn font_medium() -> Font {
    Font {
        family: Family::Name("Open Sans"),
        weight: Weight::Medium,
        ..Font::DEFAULT
    }
}

pub fn font_semibold() -> Font {
    Font {
        family: Family::Name("Open Sans"),
        weight: Weight::Semibold,
        ..Font::DEFAULT
    }
}

pub fn font_bold() -> Font {
    Font {
        family: Family::Name("Open Sans"),
        weight: Weight::Bold,
        ..Font::DEFAULT
    }
}

pub fn font_mono() -> Font {
    Font {
        family: Family::Name("Consolas"),
        weight: Weight::Normal,
        ..Font::DEFAULT
    }
}

pub fn font_mono_semibold() -> Font {
    Font {
        family: Family::Name("Consolas"),
        weight: Weight::Semibold,
        ..Font::DEFAULT
    }
}

pub fn ambi_theme() -> Theme {
    Theme::custom(
        "Ambi Dark".to_string(),
        Palette {
            background: BG_APP,
            text: TEXT_PRIMARY,
            primary: ACCENT_PRIMARY,
            success: ACCENT_CONNECT,
            warning: AMBER_TEXT,
            danger: DANGER,
        },
    )
}

pub fn app_bg_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_APP)),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn sidebar_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SIDEBAR)),
        border: Border::default(),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn card_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SURFACE)),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: Radius::new(10.0),
        },
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn muted_card_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SURFACE_MUTED)),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: Radius::new(10.0),
        },
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn icon_circle_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SURFACE_ELEVATED)),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: Radius::new(18.0),
        },
        ..Default::default()
    }
}

pub fn modal_scrim_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgba(0.0, 0.0, 0.0, 0.45))),
        ..Default::default()
    }
}

pub fn modal_box_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(color!(0x1c1c21))),
        border: Border {
            color: color!(0x2c2c35),
            width: 1.0,
            radius: Radius::new(12.0),
        },
        shadow: Shadow::default(),
        text_color: Some(TEXT_PRIMARY),
        ..Default::default()
    }
}

pub fn banner_error_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(DANGER_BG)),
        border: Border {
            color: color!(0x5c2e2e),
            width: 1.0,
            radius: Radius::new(8.0),
        },
        text_color: Some(DANGER_TEXT),
        ..Default::default()
    }
}

pub fn banner_warn_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(AMBER_BG)),
        border: Border {
            color: color!(0x4e3c1f),
            width: 1.0,
            radius: Radius::new(8.0),
        },
        text_color: Some(AMBER_TEXT),
        ..Default::default()
    }
}

pub fn badge_ok_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(OK_BG)),
        border: Border {
            color: color!(0x234032),
            width: 1.0,
            radius: Radius::new(6.0),
        },
        text_color: Some(OK_TEXT),
        ..Default::default()
    }
}

pub fn badge_neutral_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SURFACE_ELEVATED)),
        border: Border {
            color: color!(0x282831),
            width: 1.0,
            radius: Radius::new(6.0),
        },
        text_color: Some(TEXT_SECONDARY),
        ..Default::default()
    }
}

pub fn badge_warn_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(AMBER_BG)),
        border: Border {
            color: color!(0x45361e),
            width: 1.0,
            radius: Radius::new(6.0),
        },
        text_color: Some(AMBER_TEXT),
        ..Default::default()
    }
}

pub fn nav_button_style(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            Some(Background::Color(BG_SURFACE_ELEVATED))
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            Some(Background::Color(BG_HOVER))
        } else {
            None
        };
        button::Style {
            background: bg,
            text_color: if active { TEXT_PRIMARY } else { TEXT_SECONDARY },
            border: Border {
                color: if active {
                    BORDER_SUBTLE
                } else {
                    Color::TRANSPARENT
                },
                width: 1.0,
                radius: Radius::new(8.0),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn card_button_style(selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if selected {
            BG_SURFACE_ELEVATED
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            BG_HOVER
        } else {
            BG_SURFACE
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: TEXT_PRIMARY,
            border: Border {
                color: if selected {
                    BORDER_ACCENT
                } else if matches!(status, button::Status::Hovered) {
                    BORDER_STRONG
                } else {
                    BORDER_SUBTLE
                },
                width: 1.0,
                radius: Radius::new(10.0),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn primary_connect_button_style(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => ACCENT_CONNECT_HOVER,
        button::Status::Disabled => color!(0x1d3f30),
        _ => ACCENT_CONNECT,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: color!(0xf4f7fb),
        border: Border {
            color: color!(0x38825e),
            width: 1.0,
            radius: Radius::new(9.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn danger_button_style(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => DANGER_HOVER,
        button::Status::Disabled => color!(0x4b2424),
        _ => DANGER,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: color!(0xf4f7fb),
        border: Border {
            color: color!(0xb34a4a),
            width: 1.0,
            radius: Radius::new(9.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn accent_button_style(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => ACCENT_PRIMARY_HOVER,
        button::Status::Disabled => color!(0x243b50),
        _ => ACCENT_PRIMARY,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: color!(0xf4f7fb),
        border: Border {
            color: color!(0x487cab),
            width: 1.0,
            radius: Radius::new(8.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn secondary_button_style(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => BG_HOVER,
        _ => BG_SURFACE_ELEVATED,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: if matches!(status, button::Status::Disabled) {
            TEXT_MUTED
        } else {
            TEXT_PRIMARY
        },
        border: Border {
            color: BORDER_STRONG,
            width: 1.0,
            radius: Radius::new(8.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn ghost_button_style(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered | button::Status::Pressed => Some(Background::Color(BG_HOVER)),
        _ => None,
    };
    button::Style {
        background: bg,
        text_color: TEXT_SECONDARY,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: Radius::new(7.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn icon_button_style(_: &Theme, status: button::Status) -> button::Style {
    let (bg, border_color) = match status {
        button::Status::Hovered | button::Status::Pressed => (color!(0x282831), color!(0x383844)),
        button::Status::Disabled => (BG_SURFACE_MUTED, color!(0x202026)),
        _ => (BG_SURFACE_ELEVATED, color!(0x2a2a33)),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: if matches!(status, button::Status::Disabled) {
            TEXT_MUTED
        } else {
            TEXT_PRIMARY
        },
        border: Border {
            color: border_color,
            width: 1.0,
            radius: Radius::new(7.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn icon_danger_button_style(_: &Theme, status: button::Status) -> button::Style {
    let (bg, border_color) = match status {
        button::Status::Hovered | button::Status::Pressed => (DANGER_BG, color!(0x663336)),
        button::Status::Disabled => (BG_SURFACE_MUTED, color!(0x202026)),
        _ => (BG_SURFACE_ELEVATED, color!(0x3d2628)),
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: DANGER_TEXT,
        border: Border {
            color: border_color,
            width: 1.0,
            radius: Radius::new(7.0),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn pill_button_style(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            BG_SURFACE_ELEVATED
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            BG_HOVER
        } else {
            BG_SURFACE_MUTED
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active { TEXT_PRIMARY } else { TEXT_SECONDARY },
            border: Border {
                color: if active { BORDER_STRONG } else { BORDER_SUBTLE },
                width: 1.0,
                radius: Radius::new(8.0),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn segmented_item_style(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            Some(Background::Color(BG_SURFACE_ELEVATED))
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            Some(Background::Color(BG_HOVER))
        } else {
            None
        };
        button::Style {
            background: bg,
            text_color: if active { TEXT_PRIMARY } else { TEXT_SECONDARY },
            border: Border {
                color: if active {
                    BORDER_SUBTLE
                } else {
                    Color::TRANSPARENT
                },
                width: if active { 1.0 } else { 0.0 },
                radius: Radius::new(6.0),
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn segmented_bg_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SURFACE_MUTED)),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: Radius::new(9.0),
        },
        ..Default::default()
    }
}

pub fn subtle_rule_style(_: &Theme) -> rule::Style {
    rule::Style {
        color: color!(0x202027),
        radius: Radius::new(0.0),
        fill_mode: rule::FillMode::Full,
        snap: true,
    }
}

pub fn input_style(_: &Theme, status: text_input::Status) -> text_input::Style {
    let border_color = match status {
        text_input::Status::Focused { .. } => color!(0x484856),
        text_input::Status::Hovered => BORDER_STRONG,
        _ => BORDER_SUBTLE,
    };
    text_input::Style {
        background: Background::Color(BG_SURFACE_MUTED),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: Radius::new(8.0),
        },
        icon: TEXT_SECONDARY,
        placeholder: TEXT_MUTED,
        value: TEXT_PRIMARY,
        selection: ACCENT_PRIMARY,
    }
}

pub fn toggler_style(_: &Theme, status: toggler::Status) -> toggler::Style {
    let (bg, fg) = match status {
        toggler::Status::Active { is_toggled } | toggler::Status::Hovered { is_toggled } => {
            if is_toggled {
                (ACCENT_SWITCH_ON, color!(0xf4f7fb))
            } else {
                (color!(0x2b2b33), TEXT_SECONDARY)
            }
        }
        toggler::Status::Disabled { is_toggled } => {
            if is_toggled {
                (color!(0x234435), TEXT_MUTED)
            } else {
                (color!(0x222228), TEXT_MUTED)
            }
        }
    };
    toggler::Style {
        background: Background::Color(bg),
        background_border_width: 1.0,
        background_border_color: BORDER_SUBTLE,
        foreground: Background::Color(fg),
        foreground_border_width: 0.0,
        foreground_border_color: Color::TRANSPARENT,
        text_color: Some(TEXT_PRIMARY),
        border_radius: Some(Radius::new(12.0)),
        padding_ratio: 0.14,
    }
}

pub fn pick_list_style(_: &Theme, status: pick_list::Status) -> pick_list::Style {
    pick_list::Style {
        text_color: TEXT_PRIMARY,
        placeholder_color: TEXT_MUTED,
        handle_color: TEXT_SECONDARY,
        background: Background::Color(BG_SURFACE_MUTED),
        border: Border {
            color: if matches!(status, pick_list::Status::Opened { .. } | pick_list::Status::Hovered) {
                BORDER_STRONG
            } else {
                BORDER_SUBTLE
            },
            width: 1.0,
            radius: Radius::new(8.0),
        },
    }
}

pub fn progress_style(_: &Theme) -> progress_bar::Style {
    progress_bar::Style {
        background: Background::Color(BG_SURFACE_ELEVATED),
        bar: Background::Color(ACCENT_CONNECT),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: border::Radius::new(3.0),
        },
    }
}

pub fn page_scrollbar() -> scrollable::Direction {
    scrollable::Direction::Vertical(
        scrollable::Scrollbar::new()
            .width(6)
            .scroller_width(6)
            .margin(8),
    )
}

pub fn compact_scrollbar() -> scrollable::Direction {
    scrollable::Direction::Vertical(
        scrollable::Scrollbar::new()
            .width(5)
            .scroller_width(5)
            .margin(2),
    )
}

pub fn scrollable_style(_: &Theme, status: scrollable::Status) -> scrollable::Style {
    let thumb_color = match status {
        scrollable::Status::Hovered { .. } | scrollable::Status::Dragged { .. } => color!(0x42424f),
        _ => color!(0x2d2d36),
    };
    let rail = scrollable::Rail {
        background: Some(Background::Color(Color::TRANSPARENT)),
        border: Border::default(),
        scroller: scrollable::Scroller {
            background: Background::Color(thumb_color),
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: Radius::new(3.0),
            },
        },
    };
    scrollable::Style {
        container: container::Style::default(),
        vertical_rail: rail,
        horizontal_rail: rail,
        gap: None,
        auto_scroll: scrollable::AutoScroll {
            background: Background::Color(BG_SURFACE_ELEVATED),
            border: Border {
                color: BORDER_STRONG,
                width: 1.0,
                radius: Radius::new(8.0),
            },
            shadow: Shadow::default(),
            icon: TEXT_SECONDARY,
        },
    }
}
