//! 四步引导向导的状态机（移植自 macOS 版 `OnboardingWizardView` 的步骤流转）。
//!
//! 纯逻辑，不依赖界面或后端，便于单元测试。

use rf_core::models::OutboundSafetyStatus;

/// 向导的四个步骤。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WizardStep {
    /// 自动探测本机 Clash 客户端。
    DiscoverClient,
    /// 选择专属代理叶子出站。
    SelectOutbound,
    /// 一键修补围栏规则并验证出口 IP。
    PatchAndVerify,
    /// 启用围栏守护服务（可选）。
    AuthorizeGuardian,
}

impl WizardStep {
    pub const ALL: [WizardStep; 4] = [
        WizardStep::DiscoverClient,
        WizardStep::SelectOutbound,
        WizardStep::PatchAndVerify,
        WizardStep::AuthorizeGuardian,
    ];

    /// 从 1 开始的步骤序号。
    pub fn number(self) -> usize {
        Self::ALL.iter().position(|step| *step == self).map_or(1, |index| index + 1)
    }

    pub fn title(self) -> &'static str {
        match self {
            WizardStep::DiscoverClient => "探测客户端",
            WizardStep::SelectOutbound => "专属出站",
            WizardStep::PatchAndVerify => "修补与验证",
            WizardStep::AuthorizeGuardian => "围栏守护",
        }
    }

    fn next(self) -> Option<WizardStep> {
        match self {
            WizardStep::DiscoverClient => Some(WizardStep::SelectOutbound),
            WizardStep::SelectOutbound => Some(WizardStep::PatchAndVerify),
            WizardStep::PatchAndVerify => Some(WizardStep::AuthorizeGuardian),
            WizardStep::AuthorizeGuardian => None,
        }
    }
}

/// 向导步骤间的输入校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WizardAdvanceError {
    /// 已填写出站名称，但它在当前出站列表中不合规。
    OutboundNotValid(String),
}

/// 向导状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WizardState {
    pub step: WizardStep,
    /// 用户是否已完成或跳过向导。
    pub completed: bool,
}

impl Default for WizardState {
    fn default() -> Self {
        Self { step: WizardStep::DiscoverClient, completed: false }
    }
}

impl WizardState {
    pub fn new(completed: bool) -> Self {
        Self { step: WizardStep::DiscoverClient, completed }
    }

    /// 是否可以从"选择出站"进入下一步。
    ///
    /// 出站名称为空时允许继续（用户可以稍后配置）；已填写时，如果当前已经拿到出站列表，
    /// 则该名称必须是合规的独立代理叶子节点。
    pub fn validate_advance(
        &self,
        outbound_input: &str,
        outbound_safety: Option<OutboundSafetyStatus>,
    ) -> Result<(), WizardAdvanceError> {
        if self.step != WizardStep::SelectOutbound {
            return Ok(());
        }
        let trimmed = outbound_input.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        match outbound_safety {
            Some(status) if !status.is_valid() => Err(WizardAdvanceError::OutboundNotValid(status.summary())),
            _ => Ok(()),
        }
    }

    /// 进入下一步；返回是否发生了移动。
    pub fn advance(&mut self) -> bool {
        match self.step.next() {
            Some(next) => {
                self.step = next;
                true
            }
            None => false,
        }
    }

    /// 回到上一步；返回是否发生了移动。
    pub fn go_back(&mut self) -> bool {
        let Some(index) = Self::index_of(self.step) else {
            return false;
        };
        if index == 0 {
            return false;
        }
        self.step = WizardStep::ALL[index - 1];
        true
    }

    /// 结束向导（完成或稍后配置）。
    pub fn finish(&mut self) {
        self.completed = true;
    }

    fn index_of(step: WizardStep) -> Option<usize> {
        WizardStep::ALL.iter().position(|candidate| *candidate == step)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_are_numbered_and_ordered() {
        let numbers: Vec<usize> = WizardStep::ALL.iter().map(|step| step.number()).collect();
        assert_eq!(numbers, vec![1, 2, 3, 4]);
        assert_eq!(WizardStep::SelectOutbound.title(), "专属出站");
    }

    #[test]
    fn advancing_stops_at_the_last_step() {
        let mut wizard = WizardState::default();
        assert_eq!(wizard.step, WizardStep::DiscoverClient);
        assert!(wizard.advance());
        assert!(wizard.advance());
        assert!(wizard.advance());
        assert_eq!(wizard.step, WizardStep::AuthorizeGuardian);
        assert!(!wizard.advance());
        assert_eq!(wizard.step.number(), 4);
    }

    #[test]
    fn going_back_stops_at_the_first_step() {
        let mut wizard = WizardState::default();
        assert!(!wizard.go_back());
        wizard.advance();
        assert!(wizard.go_back());
        assert_eq!(wizard.step, WizardStep::DiscoverClient);
    }

    #[test]
    fn finish_marks_the_wizard_completed() {
        let mut wizard = WizardState::default();
        assert!(!wizard.completed);
        wizard.finish();
        assert!(wizard.completed);
    }

    #[test]
    fn blank_outbound_can_advance_without_a_proxy_list() {
        let mut wizard = WizardState::default();
        wizard.advance();
        assert_eq!(
            wizard.validate_advance("   ", None),
            Ok(())
        );
        assert_eq!(wizard.validate_advance("wg", None), Ok(()));
    }

    #[test]
    fn invalid_outbound_blocks_advancing_when_proxies_are_known() {
        let mut wizard = WizardState::default();
        wizard.advance();
        let unsafe_status = OutboundSafetyStatus::StrategyGroup {
            name: String::from("PROXY"),
            type_: String::from("selector"),
        };
        assert_eq!(
            wizard.validate_advance("PROXY", Some(unsafe_status.clone())),
            Err(WizardAdvanceError::OutboundNotValid(unsafe_status.summary()))
        );
        assert_eq!(
            wizard.validate_advance("wg", Some(OutboundSafetyStatus::ValidProxyLeaf)),
            Ok(())
        );
    }

    #[test]
    fn outbound_is_not_checked_on_other_steps() {
        let wizard = WizardState::default();
        let unsafe_status = OutboundSafetyStatus::NotConfigured;
        assert_eq!(wizard.validate_advance("PROXY", Some(unsafe_status)), Ok(()));
    }
}
