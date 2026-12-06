use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, RwLock};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, PhysicalPosition};

use crate::core::Result;

const STATE_FILENAME: &str = "window-state.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowState {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    /// 记录保存该物理尺寸时的显示器缩放比，跨异 DPI 显示器恢复时用于换算逻辑尺寸，
    /// 彻底杜绝 150% ↔ 100% 切换造成的窗口尺寸雪球式放大/缩小。
    #[serde(default)]
    pub scale_factor: Option<f64>,
}

pub struct WindowStateStore {
    path: RwLock<PathBuf>,
    states: Mutex<HashMap<String, WindowState>>,
}

impl WindowStateStore {
    pub fn new(app: &AppHandle) -> Result<Self> {
        let dir = crate::core::paths::state_dir(app)?;

        fs::create_dir_all(&dir).with_context(|| format!("failed to create dir at {dir:?}"))?;

        let path = dir.join(STATE_FILENAME);
        let states = load_states(&path);

        log::info!("window state store ready at {path:?}");
        Ok(Self {
            path: RwLock::new(path),
            states: Mutex::new(states),
        })
    }

    pub fn save(&self, label: &str, state: WindowState) -> Result<()> {
        let mut states = self.states.lock().unwrap_or_else(|poisoned| {
            log::error!("window state mutex poisoned on save, recovering");
            poisoned.into_inner()
        });
        states.insert(label.to_owned(), state);
        let json =
            serde_json::to_string_pretty(&*states).context("failed to serialize window states")?;
        let path = self.path();
        fs::write(&path, json)
            .with_context(|| format!("failed to write window state to {:?}", path))?;
        Ok(())
    }

    pub fn get(&self, label: &str) -> Option<WindowState> {
        let states = self.states.lock().unwrap_or_else(|poisoned| {
            log::error!("window state mutex poisoned on get, recovering");
            poisoned.into_inner()
        });
        states.get(label).cloned()
    }

    /// 数据目录热切换后重新绑定窗口状态文件，并重新读取新目录里的状态。
    pub fn rebase(&self, app: &AppHandle) -> Result<()> {
        let dir = crate::core::paths::state_dir(app)?;
        fs::create_dir_all(&dir).with_context(|| format!("failed to create dir at {dir:?}"))?;
        let path = dir.join(STATE_FILENAME);
        let next_states = load_states(&path);

        *self.path.write().expect("window state path poisoned") = path;
        *self.states.lock().unwrap_or_else(|poisoned| {
            log::error!("window state mutex poisoned on rebase, recovering");
            poisoned.into_inner()
        }) = next_states;
        Ok(())
    }

    fn path(&self) -> PathBuf {
        self.path
            .read()
            .expect("window state path poisoned")
            .clone()
    }
}

fn load_states(path: &PathBuf) -> HashMap<String, WindowState> {
    if !path.exists() {
        return HashMap::new();
    }

    match fs::read_to_string(path) {
        Ok(content) => serde_json::from_str(&content).unwrap_or_else(|e| {
            log::warn!("failed to parse window state at {path:?}, using defaults: {e}");
            HashMap::new()
        }),
        Err(e) => {
            log::warn!("failed to read window state at {path:?}, using defaults: {e}");
            HashMap::new()
        }
    }
}

fn sanitize_scale(scale: f64) -> f64 {
    if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    }
}

/// 读取窗口当前的实时几何（`outer_position` + `inner_size` + `scale_factor`）并落盘。
/// 过滤 Windows 最小化/异常坐标（如 -32000）或零尺寸，防止脏几何污染存档。
pub fn save_window_state(app: &AppHandle, label: &str) -> Result<()> {
    let window = app
        .get_webview_window(label)
        .ok_or_else(|| anyhow::anyhow!("window not found: {label}"))?;

    let pos = window.outer_position().map_err(|e| anyhow::anyhow!(e))?;
    let size = window.inner_size().map_err(|e| anyhow::anyhow!(e))?;

    if size.width < 100 || size.height < 100 || pos.x <= -30000 || pos.y <= -30000 {
        return Ok(());
    }

    let scale_factor = window
        .scale_factor()
        .ok()
        .filter(|s| s.is_finite() && *s > 0.0);

    let store = app.state::<WindowStateStore>();
    store.save(
        label,
        WindowState {
            x: pos.x,
            y: pos.y,
            width: size.width,
            height: size.height,
            scale_factor,
        },
    )
}

/// 将已保存的窗口物理尺寸按保存时的 DPI 还原为与显示器无关的逻辑宽高。
pub fn saved_logical_size(app: &AppHandle, label: &str) -> Option<(f64, f64)> {
    let store = app.state::<WindowStateStore>();
    let state = store.get(label)?;
    if state.width < 100 || state.height < 100 {
        return None;
    }

    let scale = if let Some(saved_scale) = state.scale_factor.filter(|s| s.is_finite() && *s > 0.0)
    {
        saved_scale
    } else if let Some(window) = app.get_webview_window(label) {
        // 兼容旧版未写 scale_factor 的存档：优先按保存坐标所在屏幕的缩放比推算。
        let monitor_scale = window.available_monitors().ok().and_then(|monitors| {
            monitors.into_iter().find_map(|m| {
                let mx = m.position().x;
                let my = m.position().y;
                let mw = m.size().width as i32;
                let mh = m.size().height as i32;
                if state.x >= mx && state.x < mx + mw && state.y >= my && state.y < my + mh {
                    Some(sanitize_scale(m.scale_factor()))
                } else {
                    None
                }
            })
        });
        monitor_scale.unwrap_or_else(|| sanitize_scale(window.scale_factor().unwrap_or(1.0)))
    } else {
        1.0
    };

    Some((state.width as f64 / scale, state.height as f64 / scale))
}

/// 恢复窗口的尺寸 + 位置。无存档返回 `Ok(false)`。
///
/// 始终按逻辑尺寸跨 DPI 归一化，并采用“先移动到目标屏 -> 再按目标屏 DPI 设物理尺寸”的顺序，
/// 避免 Windows 跨异缩放比显示器时被 `WM_DPICHANGED` 重复缩放。
pub fn restore_window_state(app: &AppHandle, label: &str) -> Result<bool> {
    let store = app.state::<WindowStateStore>();
    let Some(state) = store.get(label) else {
        return Ok(false);
    };

    let window = app
        .get_webview_window(label)
        .ok_or_else(|| anyhow::anyhow!("window not found: {label}"))?;

    let logical_size = saved_logical_size(app, label);
    let monitors = window
        .available_monitors()
        .map_err(|e| anyhow::anyhow!(e))?;

    let matched_monitor = monitors.iter().find(|m| {
        let mx = m.position().x;
        let my = m.position().y;
        let mw = m.size().width as i32;
        let mh = m.size().height as i32;
        state.x >= mx && state.x < mx + mw && state.y >= my && state.y < my + mh
    });

    if let Some(monitor) = matched_monitor {
        let target_scale = sanitize_scale(monitor.scale_factor());
        let target_size = match logical_size {
            Some(logical) => super::position::scaled_physical_size(logical, target_scale),
            None => tauri::PhysicalSize::new(state.width, state.height),
        };
        super::position::place_window_with_dpi_normalization(
            &window,
            PhysicalPosition::new(state.x, state.y),
            target_size,
            target_scale,
        )?;
    } else {
        super::position::center_on_cursor_monitor(&window, logical_size)?;
    }

    Ok(true)
}
