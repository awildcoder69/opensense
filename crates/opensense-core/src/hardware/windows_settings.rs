//! Windows settings OpenSense switches: Sticky Keys, the classic power plans, and a restart.

use opensense_contract::Guid;
use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE, HLOCAL, LUID, LocalFree};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, SE_SHUTDOWN_NAME,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Power::{
    ACCESS_SCHEME, PowerEnumerate, PowerGetActiveScheme, PowerReadFriendlyName, PowerSetActiveScheme,
};
use windows::Win32::System::Shutdown::{
    InitiateShutdownW, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_APPLICATION, SHTDN_REASON_MINOR_RECONFIG,
    SHUTDOWN_RESTART,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Accessibility::{SKF_HOTKEYACTIVE, SKF_STICKYKEYSON, STICKYKEYS};
use windows::Win32::UI::WindowsAndMessaging::{
    SPI_GETSTICKYKEYS, SPI_SETSTICKYKEYS, SPIF_SENDCHANGE, SPIF_UPDATEINIFILE, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
    SystemParametersInfoW,
};
use windows::core::{GUID, PCWSTR};

/// Windows Sticky Keys, as NitroSense's "Sticky key" switch manages it (feature + Shift×5 shortcut).
pub mod sticky_keys {
    use super::*;

    const MANAGED: u32 = SKF_STICKYKEYSON.0 | SKF_HOTKEYACTIVE.0;

    fn read() -> Option<STICKYKEYS> {
        let mut keys = STICKYKEYS {
            cbSize: size_of::<STICKYKEYS>() as u32,
            ..Default::default()
        };
        // SAFETY: the struct is as large as its size field says.
        unsafe {
            SystemParametersInfoW(
                SPI_GETSTICKYKEYS,
                keys.cbSize,
                Some((&raw mut keys).cast()),
                SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
            )
        }
        .ok()?;
        Some(keys)
    }

    pub fn is_enabled() -> Option<bool> {
        read().map(|keys| keys.dwFlags.0 & MANAGED == MANAGED)
    }

    pub fn set_enabled(enabled: bool) -> bool {
        let Some(mut keys) = read() else {
            return false;
        };
        keys.dwFlags.0 = if enabled {
            keys.dwFlags.0 | MANAGED
        } else {
            keys.dwFlags.0 & !MANAGED
        };
        // SAFETY: as above.
        unsafe {
            SystemParametersInfoW(
                SPI_SETSTICKYKEYS,
                keys.cbSize,
                Some((&raw mut keys).cast()),
                SPIF_UPDATEINIFILE | SPIF_SENDCHANGE,
            )
        }
        .is_ok()
    }
}

/// A classic Windows power plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerPlan {
    pub id: Guid,
    pub name: String,
}

/// Classic Windows power plans (what NitroSense switches on models without operating modes).
pub mod power_plans {
    use super::*;

    pub(crate) fn to_windows(id: Guid) -> GUID {
        GUID::from_u128(id.0)
    }

    pub fn list() -> Vec<PowerPlan> {
        let mut plans = Vec::new();
        for index in 0.. {
            let mut id = GUID::zeroed();
            let mut size = size_of::<GUID>() as u32;
            // SAFETY: the buffer is one GUID, as its size says.
            let result = unsafe {
                PowerEnumerate(
                    None,
                    None,
                    None,
                    ACCESS_SCHEME,
                    index,
                    Some((&raw mut id).cast()),
                    &mut size,
                )
            };
            if result != ERROR_SUCCESS {
                break;
            }
            let id = Guid(id.to_u128());
            plans.push(PowerPlan {
                id,
                name: read_name(id),
            });
        }
        plans
    }

    pub fn active() -> Option<Guid> {
        let mut active: *mut GUID = std::ptr::null_mut();
        // SAFETY: Windows allocates the GUID, which is freed after the copy.
        unsafe {
            if PowerGetActiveScheme(None, &mut active) != ERROR_SUCCESS || active.is_null() {
                return None;
            }
            let id = Guid((*active).to_u128());
            LocalFree(Some(HLOCAL(active.cast())));
            Some(id)
        }
    }

    pub fn set_active(id: Guid) -> bool {
        let id = to_windows(id);
        // SAFETY: a pointer to a local GUID.
        unsafe { PowerSetActiveScheme(None, Some(&id)) == ERROR_SUCCESS }
    }

    fn read_name(id: Guid) -> String {
        let scheme = to_windows(id);
        let mut size = 0u32;
        // SAFETY: the first call asks for the size; the second fills a buffer of that size.
        unsafe {
            if PowerReadFriendlyName(None, Some(&scheme), None, None, None, &mut size) != ERROR_SUCCESS || size == 0 {
                return id.to_string();
            }
            let mut buffer = vec![0u8; size as usize];
            if PowerReadFriendlyName(None, Some(&scheme), None, None, Some(buffer.as_mut_ptr()), &mut size)
                != ERROR_SUCCESS
            {
                return id.to_string();
            }
            let units: Vec<u16> = buffer
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            String::from_utf16_lossy(&units).trim_end_matches('\0').to_owned()
        }
    }

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SCHEME_BALANCED: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
    const SUB_USB: &str = "2a737441-1930-4402-8d77-b2bebba308a3";
    const USB_SELECTIVE_SUSPEND: &str = "48e6b7a6-50f5-4782-a5d4-53bb8f07e226";
    const PCIE_ASPM: &str = "ee12f906-d277-404b-b6da-e5fa1a576df5";
    const COOLING_POLICY: &str = "94d3a615-a899-4ac5-ae2b-e4d8f634367f";

    fn run_powercfg(args: &[&str]) -> Option<String> {
        use std::os::windows::process::CommandExt;
        let output = std::process::Command::new("powercfg")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn parse_duplicated_guid(output: &str) -> Option<String> {
        output
            .split_whitespace()
            .find(|token| token.len() == 36 && token.chars().filter(|&c| c == '-').count() == 4)
            .map(ToOwned::to_owned)
    }

    fn ensure_plan(
        existing: &[PowerPlan],
        base_guid: &str,
        name: &str,
        description: &str,
        max_freq_mhz: Option<u32>,
    ) {
        let guid = if let Some(found) = existing.iter().find(|p| p.name.eq_ignore_ascii_case(name)) {
            found.id.to_string()
        } else {
            let Some(out) = run_powercfg(&["/duplicatescheme", base_guid]) else {
                return;
            };
            let Some(new_guid) = parse_duplicated_guid(&out) else {
                return;
            };
            let _ = run_powercfg(&["/changename", &new_guid, name, description]);
            new_guid
        };

        // Consistent stutter-free AC tuning for all managed presets.
        let _ = run_powercfg(&["/setacvalueindex", &guid, "SUB_PROCESSOR", "PROCTHROTTLEMIN", "5"]);
        let _ = run_powercfg(&["/setacvalueindex", &guid, "SUB_PROCESSOR", "PROCTHROTTLEMAX", "100"]);
        let _ = run_powercfg(&["/setacvalueindex", &guid, "SUB_PROCESSOR", "CPMINCORES", "100"]);
        let _ = run_powercfg(&["/setacvalueindex", &guid, "SUB_PROCESSOR", "PERFBOOSTMODE", "4"]);
        let _ = run_powercfg(&["/setacvalueindex", &guid, "SUB_PROCESSOR", COOLING_POLICY, "1"]);
        let _ = run_powercfg(&["/setacvalueindex", &guid, SUB_USB, USB_SELECTIVE_SUSPEND, "0"]);
        let _ = run_powercfg(&["/setacvalueindex", &guid, "SUB_PCIEXPRESS", PCIE_ASPM, "0"]);
        if let Some(mhz) = max_freq_mhz {
            let mhz_str = mhz.to_string();
            let _ = run_powercfg(&["/setacvalueindex", &guid, "SUB_PROCESSOR", "PROCFREQMAX", &mhz_str]);
        } else {
            let _ = run_powercfg(&["/setacvalueindex", &guid, "SUB_PROCESSOR", "PROCFREQMAX", "0"]);
        }
    }

    /// Creates (or updates in place) the tuned power plan presets without duplicating existing plans.
    pub fn ensure_optimized_plans() -> Vec<PowerPlan> {
        let current = list();
        let base = current
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case("High performance"))
            .map(|p| p.id.to_string())
            .unwrap_or_else(|| SCHEME_BALANCED.to_owned());

        ensure_plan(
            &current,
            &base,
            "Daily High Performance",
            "Unparked cores, active cooling, Efficient Aggressive boost, USB/PCIe power saving off",
            None,
        );
        ensure_plan(
            &current,
            &base,
            "Max FPS Gaming",
            "Sustained 3500 MHz thermal-safe cap, unparked cores, zero USB/PCIe power-saving stutter",
            Some(3500),
        );
        ensure_plan(
            &current,
            &base,
            "Fortnite Cool 60FPS",
            "Capped 3500 MHz boost and active cooling to prevent CPU thermal throttling at 60 FPS",
            Some(3500),
        );

        list()
    }
}

/// Restarts Windows (after a GPU mode switch).
pub fn restart_now() -> bool {
    // SAFETY: the token is the process's own and is closed below; the privilege struct is one entry long.
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut luid = LUID::default();
        let adjusted = LookupPrivilegeValueW(PCWSTR::null(), SE_SHUTDOWN_NAME, &mut luid).is_ok() && {
            let privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None).is_ok()
        };
        let _ = windows::Win32::Foundation::CloseHandle(token);
        if !adjusted {
            return false;
        }
        InitiateShutdownW(
            PCWSTR::null(),
            PCWSTR::null(),
            0,
            SHUTDOWN_RESTART,
            SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_RECONFIG | SHTDN_REASON_FLAG_PLANNED,
        ) == 0
    }
}
