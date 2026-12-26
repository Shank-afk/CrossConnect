//! USB HID usage page/ID constants, panic-hotkey detection, and `Cmd<->Ctrl` remapping.

use crate::wire::proto;

/// USB HID Usage Page for Keyboard/Keypad.
pub const USAGE_PAGE_KEYBOARD: u16 = 0x07;
/// USB HID Usage Page for Consumer Control (media keys).
pub const USAGE_PAGE_CONSUMER: u16 = 0x0C;
/// USB HID Usage Page for Generic Desktop Controls.
pub const USAGE_PAGE_GENERIC_DESKTOP: u16 = 0x01;

/// Keyboard usage IDs on [`USAGE_PAGE_KEYBOARD`].
pub const KEY_A: u16 = 0x04;
pub const KEY_Z: u16 = 0x1D;
pub const KEY_1: u16 = 0x1E;
pub const KEY_0: u16 = 0x27;
pub const KEY_ENTER: u16 = 0x28;
pub const KEY_ESCAPE: u16 = 0x29;
pub const KEY_BACKSPACE: u16 = 0x2A;
pub const KEY_TAB: u16 = 0x2B;
pub const KEY_SPACE: u16 = 0x2C;
pub const KEY_F1: u16 = 0x3A;
pub const KEY_F12: u16 = 0x45;
pub const KEY_RIGHT_ARROW: u16 = 0x4F;
pub const KEY_LEFT_ARROW: u16 = 0x50;
pub const KEY_DOWN_ARROW: u16 = 0x51;
pub const KEY_UP_ARROW: u16 = 0x52;

/// USB HID modifier key usage IDs on [`USAGE_PAGE_KEYBOARD`].
pub const KEY_LEFT_CTRL: u16 = 0xE0;
pub const KEY_LEFT_SHIFT: u16 = 0xE1;
pub const KEY_LEFT_ALT: u16 = 0xE2;
pub const KEY_LEFT_GUI: u16 = 0xE3;
pub const KEY_RIGHT_CTRL: u16 = 0xE4;
pub const KEY_RIGHT_SHIFT: u16 = 0xE5;
pub const KEY_RIGHT_ALT: u16 = 0xE6;
pub const KEY_RIGHT_GUI: u16 = 0xE7;

/// Modifier bitmask flags matching standard USB HID boot-protocol order.
pub const MOD_LEFT_CTRL: u8 = 1 << 0;
pub const MOD_LEFT_SHIFT: u8 = 1 << 1;
pub const MOD_LEFT_ALT: u8 = 1 << 2;
pub const MOD_LEFT_GUI: u8 = 1 << 3;
pub const MOD_RIGHT_CTRL: u8 = 1 << 4;
pub const MOD_RIGHT_SHIFT: u8 = 1 << 5;
pub const MOD_RIGHT_ALT: u8 = 1 << 6;
pub const MOD_RIGHT_GUI: u8 = 1 << 7;

/// Errors produced when validating normalized HID events.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HidError {
    /// Usage page or usage ID exceeded 16-bit USB HID range.
    #[error("HID usage value out of u16 range: page={usage_page:#x}, id={usage_id:#x}")]
    UsageOutOfRange {
        /// Raw wire usage page.
        usage_page: u32,
        /// Raw wire usage ID.
        usage_id: u32,
    },

    /// Modifier mask contained undefined bits above bit 7.
    #[error("HID modifiers_mask out of u8 range: {mask:#x}")]
    ModifiersOutOfRange {
        /// Raw wire modifier mask.
        mask: u32,
    },

    /// Mouse button index outside `1..=5` (left/right/middle/back/forward).
    #[error("invalid mouse button id: {0} (expected 1..=5)")]
    InvalidMouseButton(u32),
}

/// Normalized USB HID keyboard event shared between protocol and platform traits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HidKeyEvent {
    /// USB HID Usage Page (e.g. `0x07` for Keyboard/Keypad).
    pub usage_page: u16,
    /// USB HID Usage ID normalized at the native OS boundary.
    pub usage_id: u16,
    /// `true` on key press, `false` on key release.
    pub pressed: bool,
    /// USB HID modifier bitmask (`MOD_*`).
    pub modifiers_mask: u8,
}

impl From<HidKeyEvent> for proto::HidKeyEvent {
    fn from(value: HidKeyEvent) -> Self {
        Self {
            usage_page: u32::from(value.usage_page),
            usage_id: u32::from(value.usage_id),
            pressed: value.pressed,
            modifiers_mask: u32::from(value.modifiers_mask),
        }
    }
}

impl TryFrom<proto::HidKeyEvent> for HidKeyEvent {
    type Error = HidError;

    fn try_from(value: proto::HidKeyEvent) -> Result<Self, Self::Error> {
        let usage_page =
            u16::try_from(value.usage_page).map_err(|_| HidError::UsageOutOfRange {
                usage_page: value.usage_page,
                usage_id: value.usage_id,
            })?;
        let usage_id = u16::try_from(value.usage_id).map_err(|_| HidError::UsageOutOfRange {
            usage_page: value.usage_page,
            usage_id: value.usage_id,
        })?;
        let modifiers_mask =
            u8::try_from(value.modifiers_mask).map_err(|_| HidError::ModifiersOutOfRange {
                mask: value.modifiers_mask,
            })?;
        Ok(Self {
            usage_page,
            usage_id,
            pressed: value.pressed,
            modifiers_mask,
        })
    }
}

/// Normalized mouse button transition shared between protocol and platform traits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MouseButtonEvent {
    /// Button number: `1` = left, `2` = right, `3` = middle, `4` = back, `5` = forward.
    pub button: u8,
    /// `true` on button down, `false` on button up.
    pub pressed: bool,
}

impl From<MouseButtonEvent> for proto::MouseButtonEvent {
    fn from(value: MouseButtonEvent) -> Self {
        Self {
            button: u32::from(value.button),
            pressed: value.pressed,
        }
    }
}

impl TryFrom<proto::MouseButtonEvent> for MouseButtonEvent {
    type Error = HidError;

    fn try_from(value: proto::MouseButtonEvent) -> Result<Self, Self::Error> {
        if !(1..=5).contains(&value.button) {
            return Err(HidError::InvalidMouseButton(value.button));
        }
        Ok(Self {
            button: value.button as u8,
            pressed: value.pressed,
        })
    }
}

/// Returns `true` when `ev` is the local-only panic hotkey (`Ctrl+Alt+Shift+Esc`).
///
/// Matches either left or right Ctrl, Alt, and Shift held simultaneously with
/// Escape pressed on [`USAGE_PAGE_KEYBOARD`].
#[must_use]
pub const fn is_local_panic_hotkey(ev: &HidKeyEvent) -> bool {
    let ctrl = (ev.modifiers_mask & (MOD_LEFT_CTRL | MOD_RIGHT_CTRL)) != 0;
    let alt = (ev.modifiers_mask & (MOD_LEFT_ALT | MOD_RIGHT_ALT)) != 0;
    let shift = (ev.modifiers_mask & (MOD_LEFT_SHIFT | MOD_RIGHT_SHIFT)) != 0;
    ev.pressed
        && ev.usage_page == USAGE_PAGE_KEYBOARD
        && ev.usage_id == KEY_ESCAPE
        && ctrl
        && alt
        && shift
}

/// Swaps `Cmd` (`GUI`) and `Ctrl` usage IDs and modifier mask bits when `enabled`.
#[must_use]
pub const fn remap_cmd_ctrl(mut ev: HidKeyEvent, enabled: bool) -> HidKeyEvent {
    if !enabled || ev.usage_page != USAGE_PAGE_KEYBOARD {
        return ev;
    }
    ev.usage_id = match ev.usage_id {
        KEY_LEFT_CTRL => KEY_LEFT_GUI,
        KEY_LEFT_GUI => KEY_LEFT_CTRL,
        KEY_RIGHT_CTRL => KEY_RIGHT_GUI,
        KEY_RIGHT_GUI => KEY_RIGHT_CTRL,
        other => other,
    };
    ev.modifiers_mask = swap_bits(ev.modifiers_mask, MOD_LEFT_CTRL, MOD_LEFT_GUI);
    ev.modifiers_mask = swap_bits(ev.modifiers_mask, MOD_RIGHT_CTRL, MOD_RIGHT_GUI);
    ev
}

const fn swap_bits(mask: u8, bit_a: u8, bit_b: u8) -> u8 {
    let a_set = (mask & bit_a) != 0;
    let b_set = (mask & bit_b) != 0;
    if a_set == b_set {
        mask
    } else {
        mask ^ (bit_a | bit_b)
    }
}
