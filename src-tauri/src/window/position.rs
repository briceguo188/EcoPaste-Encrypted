use tauri::{PhysicalPosition, PhysicalSize, WebviewWindow};

use crate::core::Result;
use crate::settings::WindowPosition;

#[derive(Debug, Clone, Copy)]
pub(super) struct MonitorInfo {
    /// 显示器完整物理边界（用于用物理光标坐标准确命中所在屏幕，包含任务栏区域）。
    pub bounds_pos: PhysicalPosition<i32>,
    pub bounds_size: PhysicalSize<u32>,
    /// 显示器可用工作区（不含任务栏，用于钳制窗口不越界也不被任务栏遮挡）。
    pub work_pos: PhysicalPosition<i32>,
    pub work_size: PhysicalSize<u32>,
    pub scale_factor: f64,
}

impl MonitorInfo {
    fn from_tauri(monitor: &tauri::Monitor) -> Self {
        let work = monitor.work_area();
        let scale = monitor.scale_factor();
        Self {
            bounds_pos: *monitor.position(),
            bounds_size: *monitor.size(),
            work_pos: work.position,
            work_size: work.size,
            scale_factor: if scale.is_finite() && scale > 0.0 {
                scale
            } else {
                1.0
            },
        }
    }
}

/// 用物理光标坐标在所有显示器中精准匹配所在屏幕。
///
/// 原实现将物理光标除以“窗口旧屏幕的 scale_factor”再传给 `monitor_from_point`，
/// 在 Windows 双屏异缩放比（例如 150% + 100%）时会算错屏幕。直接拿物理像素
/// 匹配 `available_monitors()` 可彻底避免混合 DPI 坐标错位。
fn find_monitor_for_physical_cursor(
    monitors: &[MonitorInfo],
    cursor: PhysicalPosition<f64>,
) -> Option<MonitorInfo> {
    if monitors.is_empty() {
        return None;
    }

    // 1. 精确命中完整物理边界
    if let Some(found) = monitors.iter().find(|m| {
        let mx = m.bounds_pos.x as f64;
        let my = m.bounds_pos.y as f64;
        let mw = m.bounds_size.width as f64;
        let mh = m.bounds_size.height as f64;
        cursor.x >= mx && cursor.x < mx + mw && cursor.y >= my && cursor.y < my + mh
    }) {
        return Some(*found);
    }

    // 2. 边缘 1px 兜底：取欧氏距离最近的显示器
    monitors
        .iter()
        .copied()
        .min_by(|a, b| {
            let da = distance_sq_to_monitor(a, cursor);
            let db = distance_sq_to_monitor(b, cursor);
            da.total_cmp(&db)
        })
}

fn distance_sq_to_monitor(m: &MonitorInfo, cursor: PhysicalPosition<f64>) -> f64 {
    let min_x = m.bounds_pos.x as f64;
    let max_x = min_x + m.bounds_size.width as f64;
    let min_y = m.bounds_pos.y as f64;
    let max_y = min_y + m.bounds_size.height as f64;

    let dx = if cursor.x < min_x {
        min_x - cursor.x
    } else if cursor.x > max_x {
        cursor.x - max_x
    } else {
        0.0
    };
    let dy = if cursor.y < min_y {
        min_y - cursor.y
    } else if cursor.y > max_y {
        cursor.y - max_y
    } else {
        0.0
    };
    dx * dx + dy * dy
}

pub(super) fn scaled_physical_size(
    logical_size: (f64, f64),
    target_scale: f64,
) -> PhysicalSize<u32> {
    let scale = if target_scale.is_finite() && target_scale > 0.0 {
        target_scale
    } else {
        1.0
    };
    let w = (logical_size.0 * scale).round().max(1.0) as u32;
    let h = (logical_size.1 * scale).round().max(1.0) as u32;
    PhysicalSize::new(w, h)
}

fn clamp_position_in_work_area(
    desired_x: f64,
    desired_y: f64,
    win_size: PhysicalSize<u32>,
    work_pos: PhysicalPosition<i32>,
    work_size: PhysicalSize<u32>,
) -> PhysicalPosition<i32> {
    let min_x = work_pos.x as f64;
    let min_y = work_pos.y as f64;
    let max_x = (min_x + work_size.width as f64 - win_size.width as f64).max(min_x);
    let max_y = (min_y + work_size.height as f64 - win_size.height as f64).max(min_y);

    let x = desired_x.clamp(min_x, max_x).round() as i32;
    let y = desired_y.clamp(min_y, max_y).round() as i32;
    PhysicalPosition::new(x, y)
}

fn current_logical_size(window: &WebviewWindow) -> Result<(f64, f64)> {
    let win_size = window.inner_size().map_err(|e| anyhow::anyhow!(e))?;
    let scale = window.scale_factor().map_err(|e| anyhow::anyhow!(e))?;
    let safe_scale = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    Ok((
        (win_size.width as f64 / safe_scale).max(1.0),
        (win_size.height as f64 / safe_scale).max(1.0),
    ))
}

fn monitor_from_cursor(
    window: &WebviewWindow,
) -> Result<Option<(MonitorInfo, PhysicalPosition<f64>)>> {
    let cursor = window.cursor_position().map_err(|e| anyhow::anyhow!(e))?;
    let monitors: Vec<MonitorInfo> = window
        .available_monitors()
        .map_err(|e| anyhow::anyhow!(e))?
        .iter()
        .map(MonitorInfo::from_tauri)
        .collect();

    if let Some(info) = find_monitor_for_physical_cursor(&monitors, cursor) {
        return Ok(Some((info, cursor)));
    }

    if let Some(primary) = window.primary_monitor().map_err(|e| anyhow::anyhow!(e))? {
        return Ok(Some((MonitorInfo::from_tauri(&primary), cursor)));
    }

    Ok(None)
}

/// 按“先移到目标屏 -> 再按目标屏 DPI 精确设物理尺寸 -> 如有漂移修正位置”顺序放置窗口，
/// 防止 Windows 跨异缩放比显示器触发 `WM_DPICHANGED` 导致窗口反复放大/缩小或位置偏移。
pub(super) fn place_window_with_dpi_normalization(
    window: &WebviewWindow,
    target_pos: PhysicalPosition<i32>,
    target_size: PhysicalSize<u32>,
    target_scale: f64,
) -> Result<()> {
    let old_scale = window.scale_factor().unwrap_or(target_scale);
    let dpi_changed = (old_scale - target_scale).abs() > 0.001;

    window
        .set_position(target_pos)
        .map_err(|e| anyhow::anyhow!(e))?;
    window
        .set_size(target_size)
        .map_err(|e| anyhow::anyhow!(e))?;

    if dpi_changed {
        // 跨 DPI 屏后，Windows WM_DPICHANGED 可能微调窗口尺寸或原点，做一次幂等校准。
        if let Ok(actual_size) = window.inner_size() {
            if actual_size.width != target_size.width || actual_size.height != target_size.height {
                let _ = window.set_size(target_size);
            }
        }
        if let Ok(actual_pos) = window.outer_position() {
            if actual_pos.x != target_pos.x || actual_pos.y != target_pos.y {
                let _ = window.set_position(target_pos);
            }
        }
    }

    Ok(())
}

pub fn position_window(window: &WebviewWindow, position: WindowPosition) -> Result<()> {
    position_window_with_logical_size(window, position, None)
}

pub(super) fn position_window_with_logical_size(
    window: &WebviewWindow,
    position: WindowPosition,
    saved_logical: Option<(f64, f64)>,
) -> Result<()> {
    let Some((monitor, cursor)) = monitor_from_cursor(window)? else {
        return Ok(());
    };

    let logical_size = match saved_logical {
        Some((w, h)) if w >= 100.0 && h >= 100.0 => (w, h),
        _ => current_logical_size(window)?,
    };

    match position {
        WindowPosition::Remember => {}
        WindowPosition::FollowCursor => apply_follow(window, &monitor, &cursor, logical_size)?,
        WindowPosition::Center => apply_center(window, &monitor, logical_size)?,
    }

    Ok(())
}

fn apply_follow(
    window: &WebviewWindow,
    monitor: &MonitorInfo,
    cursor: &PhysicalPosition<f64>,
    logical_size: (f64, f64),
) -> Result<()> {
    let target_size = scaled_physical_size(logical_size, monitor.scale_factor);
    let target_pos = clamp_position_in_work_area(
        cursor.x,
        cursor.y,
        target_size,
        monitor.work_pos,
        monitor.work_size,
    );

    place_window_with_dpi_normalization(window, target_pos, target_size, monitor.scale_factor)
}

/// 将窗口居中到当前光标所在显示器。
/// 用于存档位置已失效（显示器被拔出）时的 fallback。
pub(super) fn center_on_cursor_monitor(
    window: &WebviewWindow,
    saved_logical: Option<(f64, f64)>,
) -> Result<()> {
    let Some((monitor, _)) = monitor_from_cursor(window)? else {
        return Ok(());
    };
    let logical_size = match saved_logical {
        Some((w, h)) if w >= 100.0 && h >= 100.0 => (w, h),
        _ => current_logical_size(window)?,
    };
    apply_center(window, &monitor, logical_size)
}

fn apply_center(
    window: &WebviewWindow,
    monitor: &MonitorInfo,
    logical_size: (f64, f64),
) -> Result<()> {
    let target_size = scaled_physical_size(logical_size, monitor.scale_factor);
    let desired_x =
        monitor.work_pos.x as f64 + (monitor.work_size.width as f64 - target_size.width as f64) / 2.0;
    let desired_y = monitor.work_pos.y as f64
        + (monitor.work_size.height as f64 - target_size.height as f64) / 2.0;
    let target_pos = clamp_position_in_work_area(
        desired_x,
        desired_y,
        target_size,
        monitor.work_pos,
        monitor.work_size,
    );

    place_window_with_dpi_normalization(window, target_pos, target_size, monitor.scale_factor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_monitor(x: i32, y: i32, w: u32, h: u32, taskbar_h: u32, scale: f64) -> MonitorInfo {
        MonitorInfo {
            bounds_pos: PhysicalPosition::new(x, y),
            bounds_size: PhysicalSize::new(w, h),
            work_pos: PhysicalPosition::new(x, y),
            work_size: PhysicalSize::new(w, h.saturating_sub(taskbar_h)),
            scale_factor: scale,
        }
    }

    #[test]
    fn test_mixed_dpi_monitor_selection_uses_physical_cursor() {
        // 主屏 2560x1440 @ 150%，右侧副屏 1920x1080 @ 100%
        let monitors = vec![
            make_monitor(0, 0, 2560, 1440, 72, 1.5),
            make_monitor(2560, 0, 1920, 1080, 48, 1.0),
        ];

        // 鼠标在副屏 (3000, 500) —— 若错误除以主屏 1.5 会算出 x=2000 误判回主屏
        let m = find_monitor_for_physical_cursor(&monitors, PhysicalPosition::new(3000.0, 500.0))
            .expect("should match secondary monitor");
        assert_eq!(m.bounds_pos.x, 2560);
        assert_eq!(m.scale_factor, 1.0);

        // 鼠标在主屏任务栏区域仍应正确命中主屏
        let m2 = find_monitor_for_physical_cursor(&monitors, PhysicalPosition::new(500.0, 1430.0))
            .expect("should match primary monitor");
        assert_eq!(m2.bounds_pos.x, 0);
        assert_eq!(m2.scale_factor, 1.5);
    }

    #[test]
    fn test_negative_coordinate_left_monitor_selection_and_clamping() {
        // 左侧副屏 (-1920, 0) @ 100%，右侧主屏 (0, 0) @ 150%
        let monitors = vec![
            make_monitor(-1920, 0, 1920, 1080, 48, 1.0),
            make_monitor(0, 0, 2560, 1440, 72, 1.5),
        ];

        let m = find_monitor_for_physical_cursor(&monitors, PhysicalPosition::new(-200.0, 950.0))
            .expect("should match left negative-coord monitor");
        assert_eq!(m.bounds_pos.x, -1920);

        let win_size = scaled_physical_size((360.0, 600.0), m.scale_factor);
        assert_eq!(win_size, PhysicalSize::new(360, 600));

        let pos = clamp_position_in_work_area(-200.0, 950.0, win_size, m.work_pos, m.work_size);
        // x 被钳制到 -1920 + 1920 - 360 = -360；y 被钳制到 1032 - 600 = 432（不压任务栏）
        assert_eq!(pos.x, -360);
        assert_eq!(pos.y, 432);
    }

    #[test]
    fn test_cross_dpi_roundtrip_has_zero_size_drift() {
        let mut logical = (360.0_f64, 600.0_f64);
        for _ in 0..50 {
            let phys_150 = scaled_physical_size(logical, 1.5);
            assert_eq!(phys_150, PhysicalSize::new(540, 900));
            logical = (phys_150.width as f64 / 1.5, phys_150.height as f64 / 1.5);

            let phys_100 = scaled_physical_size(logical, 1.0);
            assert_eq!(phys_100, PhysicalSize::new(360, 600));
            logical = (phys_100.width as f64 / 1.0, phys_100.height as f64 / 1.0);

            let phys_125 = scaled_physical_size(logical, 1.25);
            assert_eq!(phys_125, PhysicalSize::new(450, 750));
            logical = (phys_125.width as f64 / 1.25, phys_125.height as f64 / 1.25);
        }
        assert_eq!(logical, (360.0, 600.0));
    }
}
