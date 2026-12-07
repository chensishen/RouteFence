//! 界面模块（`egui`）。所有显示用的字符串与颜色计算都在纯函数中完成并有单元测试。

pub mod formatting;
pub mod widgets;
#[cfg(test)]
mod formatting_tests;
