//! Lightweight Win32 process scanner for automatic per-game Windows power plan switching.

use std::time::Duration;

use opensense_core::hardware::windows_settings::power_plans;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};

use crate::app::{Model, post, schedule_after};
use crate::notices::Severity;
use crate::ui_thread;

const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Normalizes a user-entered game executable name (trims whitespace, takes the filename component,
/// and appends `.exe` if missing).
pub fn normalize_exe_name(input: &str) -> Option<String> {
    let trimmed = input.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    let filename = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed).trim();
    if filename.is_empty() {
        return None;
    }
    if filename.to_ascii_lowercase().ends_with(".exe") {
        Some(filename.to_owned())
    } else {
        Some(format!("{filename}.exe"))
    }
}

/// Scans running Windows processes via `CreateToolhelp32Snapshot` (~0.1-0.2 ms, zero child processes)
/// and returns the first configured game executable name currently running, if any.
pub fn find_running_game(games: &[String]) -> Option<String> {
    if games.is_empty() {
        return None;
    }
    let targets: Vec<String> = games.iter().filter_map(|g| normalize_exe_name(g)).collect();
    if targets.is_empty() {
        return None;
    }

    // SAFETY: standard Win32 ToolHelp process snapshot; handle is closed before returning.
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return None;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut matched = None;
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if let Some(target) = targets.iter().find(|t| t.eq_ignore_ascii_case(&exe)) {
                    matched = Some(target.clone());
                    break;
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        matched
    }
}

impl Model {
    /// Initializes power plans and starts the lightweight 2-second game watcher timer.
    pub fn start_power_switcher(&mut self) {
        self.system.refresh_power_plans();
        let has_daily = self.system.plan_index_by_name("Daily High Performance").is_some();
        let has_gaming = self.system.plan_index_by_name("Max FPS Gaming").is_some();
        if !has_daily || !has_gaming {
            self.provision_optimized_plans();
        } else {
            self.assign_default_switcher_plans();
            self.poll_power_switcher();
        }
        self.schedule_power_switcher_tick();
    }

    fn schedule_power_switcher_tick(&mut self) {
        schedule_after(ui_thread::TIMER_POWER_SWITCHER, POLL_INTERVAL, |model| {
            model.poll_power_switcher();
            model.schedule_power_switcher_tick();
        });
    }

    fn assign_default_switcher_plans(&mut self) {
        let default_missing = self
            .system
            .plan_index_by_guid(self.user.current().power_switcher.default_plan.as_deref())
            .is_none();
        let gaming_missing = self
            .system
            .plan_index_by_guid(self.user.current().power_switcher.gaming_plan.as_deref())
            .is_none();

        let default_guid = if default_missing {
            self.system
                .plan_index_by_name("Daily High Performance")
                .or_else(|| self.system.plan_index_by_name("High performance"))
                .or_else(|| self.system.plan_index_by_name("Balanced"))
                .and_then(|i| self.system.power_plans.get(i))
                .map(|p| p.id.to_string())
        } else {
            None
        };
        let gaming_guid = if gaming_missing {
            self.system
                .plan_index_by_name("Max FPS Gaming")
                .or_else(|| self.system.plan_index_by_name("Fortnite Cool 60FPS"))
                .or_else(|| self.system.plan_index_by_name("High performance"))
                .and_then(|i| self.system.power_plans.get(i))
                .map(|p| p.id.to_string())
        } else {
            None
        };

        if default_guid.is_some() || gaming_guid.is_some() {
            self.update_user_settings(|s| {
                if let Some(g) = default_guid {
                    s.power_switcher.default_plan = Some(g);
                }
                if let Some(g) = gaming_guid {
                    s.power_switcher.gaming_plan = Some(g);
                }
            });
        }
    }

    /// Creates or refreshes the tuned Windows power plan presets on a worker thread.
    pub fn provision_optimized_plans(&mut self) {
        self.system.provisioning_plans = true;
        std::thread::spawn(|| {
            let plans = power_plans::ensure_optimized_plans();
            post(move |model| {
                model.system.provisioning_plans = false;
                model.system.power_plans = plans;
                model.system.power_plans_available = !model.system.power_plans.is_empty();
                let active = power_plans::active();
                model.system.selected_power_plan = model
                    .system
                    .power_plans
                    .iter()
                    .position(|p| Some(p.id) == active);
                model.assign_default_switcher_plans();
                model.poll_power_switcher();
                model.show_notice(
                    "Power plans ready",
                    "Daily High Performance, Max FPS Gaming, and Fortnite Cool 60FPS are configured.",
                    Severity::Success,
                    false,
                );
            });
        });
    }

    /// Scans running processes and switches Windows power plans automatically when enabled.
    pub fn poll_power_switcher(&mut self) {
        let settings = self.user.current().power_switcher.clone();
        if !settings.enabled {
            self.system.active_game = None;
            self.system.switcher_status = "Off".to_owned();
            return;
        }

        let running = find_running_game(&settings.games);
        let target_idx = if running.is_some() {
            self.system
                .plan_index_by_guid(settings.gaming_plan.as_deref())
                .or_else(|| self.system.plan_index_by_name("Max FPS Gaming"))
                .or_else(|| self.system.plan_index_by_name("Fortnite Cool 60FPS"))
        } else {
            self.system
                .plan_index_by_guid(settings.default_plan.as_deref())
                .or_else(|| self.system.plan_index_by_name("Daily High Performance"))
                .or_else(|| self.system.plan_index_by_name("Balanced"))
        };

        let mut target_name = String::from("Unset");
        if let Some(idx) = target_idx
            && let Some(plan) = self.system.power_plans.get(idx).cloned()
        {
            target_name = plan.name.clone();
            if power_plans::active() != Some(plan.id) && power_plans::set_active(plan.id) {
                log::info!(
                    "Auto Power Switcher: switched to '{}' (game={:?})",
                    plan.name,
                    running
                );
            }
            self.system.selected_power_plan = Some(idx);
        }

        self.system.switcher_status = match &running {
            Some(exe) => format!("Gaming active — {exe} → {target_name}"),
            None => {
                let count = settings.games.len();
                let noun = if count == 1 { "game" } else { "games" };
                format!("Idle — {target_name} (monitoring {count} {noun})")
            }
        };
        self.system.active_game = running;
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_exe_name;

    #[test]
    fn normalizes_paths_and_missing_extension() {
        assert_eq!(
            normalize_exe_name("FortniteClient-Win64-Shipping"),
            Some("FortniteClient-Win64-Shipping.exe".to_owned())
        );
        assert_eq!(
            normalize_exe_name(r#""C:\Games\Valorant\VALORANT-Win64-Shipping.exe""#),
            Some("VALORANT-Win64-Shipping.exe".to_owned())
        );
        assert_eq!(normalize_exe_name("   "), None);
    }
}
