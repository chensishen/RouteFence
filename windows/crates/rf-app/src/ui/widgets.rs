//! 界面共用的绘制组件：卡片、标签、指标块、状态灯、自绘柱状图。
//!
//! 这里只负责"把数据画出来"，不读取应用状态，也不做业务判断。

use egui::{Align2, Color32, FontId, Painter, Pos2, Rect, RichText, Stroke, Ui};

use crate::app::AlertSeverity;
use crate::ui::formatting;

/// 把 RGB 颜色转换为带透明度的界面颜色（`alpha` 取值 0 到 255）。
///
/// `egui` 使用预乘 alpha，这里先把各颜色通道乘以透明度。
pub fn rgb(color: [u8; 3], alpha: u8) -> Color32 {
    let scale = alpha as f32 / 255.0;
    let premultiply = |channel: u8| (channel as f32 * scale).round() as u8;
    Color32::from_rgba_premultiplied(
        premultiply(color[0]),
        premultiply(color[1]),
        premultiply(color[2]),
        alpha,
    )
}

/// 状态灯光晕：原色降低透明度。
fn soft_color(color: Color32) -> Color32 {
    Color32::from_rgba_premultiplied(color.r(), color.g(), color.b(), 110)
}

/// 状态灯或徽章颜色的半透明背景。
pub fn tint(color: [u8; 3]) -> Color32 {
    let base = Color32::from_rgb(color[0], color[1], color[2]);
    Color32::from_rgba_premultiplied(base.r(), base.g(), base.b(), 36)
}

/// 画一个实心圆点（状态灯）。
pub fn status_dot(painter: &Painter, center: Pos2, radius: f32, color: Color32) {
    painter.circle_filled(center, radius + 2.0, soft_color(color));
    painter.circle_filled(center, radius, color);
}

/// 带底色的圆角标签（如"专线通行"）。
pub fn pill(ui: &mut Ui, text: &str, color: [u8; 3]) {
    let text = RichText::new(text).color(Color32::from_rgb(color[0], color[1], color[2])).monospace().size(11.0);
    egui::Frame::NONE
        .fill(tint(color))
        .stroke(Stroke::new(0.5, rgb(color, 60)))
        .corner_radius(10.0_f32)
        .inner_margin(egui::Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(text);
        });
}

/// 次要文字。
pub fn muted(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).weak()
}

/// 小节标题。
pub fn section_title(ui: &mut Ui, text: impl Into<String>) {
    ui.label(RichText::new(text.into()).size(13.5).strong());
}

/// 圆角卡片容器；`border` 为 `None` 时使用默认的细分隔线颜色。
pub fn card<R>(ui: &mut Ui, border: Option<Color32>, add: impl FnOnce(&mut Ui) -> R) -> R {
    let stroke = border.map_or_else(
        || Stroke::new(0.5, ui.visuals().widgets.noninteractive.bg_stroke.color),
        |color| Stroke::new(0.8, color),
    );
    egui::Frame::NONE
        .fill(ui.visuals().window_fill())
        .stroke(stroke)
        .corner_radius(8.0_f32)
        .inner_margin(egui::Margin::symmetric(14, 12))
        .show(ui, add)
        .inner
}

/// 指标块：标题、数值与可选的副标题。
pub fn metric_tile(ui: &mut Ui, title: &str, value: &str, subtitle: &str, color: [u8; 3]) {
    card(ui, Some(rgb(color, 50)), |ui| {
        ui.set_min_width(110.0);
        ui.vertical(|ui| {
            ui.label(muted(title).size(11.0));
            ui.label(
                RichText::new(value)
                    .size(15.0)
                    .strong()
                    .color(Color32::from_rgb(color[0], color[1], color[2])),
            );
            if !subtitle.is_empty() {
                ui.label(muted(subtitle).size(10.5));
            }
        });
    });
}

/// 计算柱状图横轴需要标注标签的下标：柱子较多时等间隔标注，并始终包含最后一个。
///
/// 如果等间隔的最后一个标签离末尾太近，就用最后一个下标替换它，避免两个标签重叠。
pub fn chart_label_indexes(count: usize, max_labels: usize) -> Vec<usize> {
    if count == 0 {
        return Vec::new();
    }
    let stride = count.div_ceil(max_labels.max(1)).max(1);
    let mut indexes: Vec<usize> = (0..count).step_by(stride).collect();
    let last = count - 1;
    match indexes.last().copied() {
        Some(previous) if last - previous < stride => {
            indexes.pop();
            indexes.push(last);
        }
        Some(previous) if previous != last => indexes.push(last),
        _ => {}
    }
    indexes
}

/// 一行告警或列表项前的图标圆点：通过/警告/失败。
pub fn status_icon(ui: &mut Ui, ok: bool, color: [u8; 3]) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, 4.0_f32, tint(color));
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        if ok { "OK" } else { "!" },
        FontId::proportional(10.0),
        Color32::from_rgb(color[0], color[1], color[2]),
    );
}

/// 告警等级对应的颜色。
pub fn severity_color(severity: AlertSeverity) -> [u8; 3] {
    crate::app::alert_severity_rgb(severity)
}

/// 自绘流量柱状图：每个位置并排画出下载与上传两根柱子，并带纵轴刻度。
pub fn traffic_chart(ui: &mut Ui, series: &[(String, i64, i64)], height: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), height), egui::Sense::hover());
    let painter = ui.painter();

    let max_bytes = series.iter().map(|(_, up, down)| (*up).max(*down)).max().unwrap_or(0);
    if max_bytes <= 0 {
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "所选时间范围内暂无流量统计数据",
            FontId::proportional(12.0),
            ui.visuals().weak_text_color(),
        );
        return;
    }

    let (unit, unit_suffix) = formatting::axis_unit(max_bytes);
    let ticks = formatting::axis_ticks(max_bytes, 4);
    let top = ticks.last().copied().unwrap_or(max_bytes).max(1) as f32;
    let axis_width = 44.0;
    let plot = Rect::from_min_max(rect.min + egui::vec2(axis_width, 4.0), rect.max - egui::vec2(0.0, 18.0));
    let grid_color = ui.visuals().widgets.noninteractive.bg_stroke.color;
    let muted_color = ui.visuals().weak_text_color();

    // 纵轴刻度与横向网格线。
    for tick in &ticks {
        let y = plot.bottom() - plot.height() * (*tick as f32 / top);
        painter.line_segment([Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)], Stroke::new(0.5, grid_color));
        let label = format!("{:.1}", *tick as f64 / unit);
        painter.text(
            Pos2::new(plot.left() - 4.0, y),
            Align2::RIGHT_CENTER,
            label,
            FontId::monospace(10.0),
            muted_color,
        );
    }
    painter.text(
        Pos2::new(rect.left(), rect.top()),
        Align2::LEFT_TOP,
        unit_suffix,
        FontId::monospace(10.0),
        muted_color,
    );

    let download_color = Color32::from_rgb(10, 132, 255);
    let upload_color = Color32::from_rgb(52, 199, 89);
    let count = series.len().max(1);
    let label_indexes = chart_label_indexes(series.len(), 8);
    let slot = plot.width() / count as f32;
    let bar_width = (slot * 0.32).min(26.0).max(2.0);
    let gap = bar_width * 0.18;

    for (index, (label, up, down)) in series.iter().enumerate() {
        let center = plot.left() + slot * (index as f32 + 0.5);
        let up_height = plot.height() * (*up as f64 / top as f64) as f32;
        let down_height = plot.height() * (*down as f64 / top as f64) as f32;
        let up_rect = Rect::from_min_max(
            Pos2::new(center - bar_width - gap, plot.bottom() - up_height),
            Pos2::new(center - gap, plot.bottom()),
        );
        let down_rect = Rect::from_min_max(
            Pos2::new(center + gap, plot.bottom() - down_height),
            Pos2::new(center + bar_width + gap, plot.bottom()),
        );
        painter.rect_filled(up_rect, 2.0_f32, upload_color);
        painter.rect_filled(down_rect, 2.0_f32, download_color);

        // 横轴标签：柱子较多时等间隔标注，避免重叠。
        if label_indexes.contains(&index) {
            painter.text(
                Pos2::new(center, plot.bottom() + 9.0),
                Align2::CENTER_CENTER,
                label,
                FontId::monospace(10.0),
                muted_color,
            );
        }
    }

    // 图例。
    let legend_y = rect.bottom();
    let mut x = plot.right() - 150.0;
    for (name, color) in [("上传", upload_color), ("下载", download_color)] {
        painter.rect_filled(Rect::from_min_size(Pos2::new(x, legend_y - 8.0), egui::vec2(8.0, 8.0)), 2.0_f32, color);
        painter.text(
            Pos2::new(x + 12.0, legend_y - 4.0),
            Align2::LEFT_CENTER,
            name,
            FontId::proportional(10.0),
            muted_color,
        );
        x += 60.0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn few_bars_are_all_labelled() {
        assert_eq!(chart_label_indexes(0, 8), Vec::<usize>::new());
        assert_eq!(chart_label_indexes(1, 8), vec![0]);
        assert_eq!(chart_label_indexes(6, 8), vec![0, 1, 2, 3, 4, 5]);
        assert_eq!(chart_label_indexes(8, 8), vec![0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn many_bars_are_labelled_at_even_spacing_including_the_last() {
        // 24 个小时桶、最多 8 个标签：每 3 个标注一次；21 离末尾太近，改标 23。
        assert_eq!(chart_label_indexes(24, 8), vec![0, 3, 6, 9, 12, 15, 18, 23]);
        // 30 个天桶：每 4 个标注一次；28 离末尾太近，改标 29。
        assert_eq!(chart_label_indexes(30, 8), vec![0, 4, 8, 12, 16, 20, 24, 29]);
        // 23 个柱子：21 之后只剩一格，同样改标最后一个。
        assert_eq!(chart_label_indexes(23, 8), vec![0, 3, 6, 9, 12, 15, 18, 22]);
        assert_eq!(chart_label_indexes(9, 8), vec![0, 2, 4, 6, 8]);
    }

    #[test]
    fn colors_keep_their_channels() {
        let color = rgb([10, 132, 255], 255);
        assert_eq!((color.r(), color.g(), color.b()), (10, 132, 255));
        // alpha 预乘：全透明时各分量都归零。
        assert_eq!(rgb([10, 132, 255], 0).to_tuple(), (0, 0, 0, 0));
    }
}
