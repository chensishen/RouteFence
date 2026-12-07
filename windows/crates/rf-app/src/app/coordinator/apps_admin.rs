//! 围栏内应用的增删改（对应 macOS 版协调器的"Managed Apps CRUD"部分）。

use rf_core::models::ManagedApp;
use rf_core::AppPathMatcher;

use crate::integration::PatchRequest;

use super::AppCoordinator;


/// 添加应用时的校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddAppError {
    InvalidPath,
    ProtectedPath(String),
    AlreadyAdded(String),
}

/// 校验一个可执行文件路径能否加入围栏。
pub fn validate_new_app(path: &str, existing: &[ManagedApp]) -> Result<(), AddAppError> {
    let normalized = AppPathMatcher::normalize_path(path);
    if normalized.is_empty() {
        return Err(AddAppError::InvalidPath);
    }
    if AppPathMatcher::is_protected_system_or_clash_path(&normalized) {
        return Err(AddAppError::ProtectedPath(normalized));
    }
    let lower = normalized.to_lowercase();
    if existing.iter().any(|app| app.exe_path.to_lowercase() == lower) {
        let name = file_name_without_extension(&normalized);
        return Err(AddAppError::AlreadyAdded(name));
    }
    Ok(())
}

/// 取路径最后一段并去掉扩展名，作为应用的显示名称。
pub fn file_name_without_extension(path: &str) -> String {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    match name.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem.to_string(),
        _ => name.to_string(),
    }
}

/// 清理扩展路径：规范化、按不区分大小写去重，并拒绝相对路径与受保护路径。
///
/// 是否为绝对路径以**原始输入**判断：`rf-core` 的规范化会折叠 UNC 路径开头的 `\\`，
/// 规范化后的结果只用于存储与规则匹配。
pub fn clean_extra_paths(paths: &[String]) -> Result<Vec<String>, String> {
    let mut cleaned: Vec<String> = Vec::new();
    for raw in paths {
        let normalized = AppPathMatcher::normalize_path(raw);
        if normalized.is_empty() {
            continue;
        }
        if !is_absolute(raw.trim()) {
            return Err(format!("扩展路径必须为绝对路径：{raw}"));
        }
        if AppPathMatcher::is_protected_system_or_clash_path(&normalized) {
            return Err(format!(
                "安全拒绝：不能将系统或 Clash 受保护路径加入扩展路径（{normalized}）。"
            ));
        }
        // Windows 文件系统不区分大小写。
        if !cleaned.iter().any(|existing| existing.eq_ignore_ascii_case(&normalized)) {
            cleaned.push(normalized);
        }
    }
    Ok(cleaned)
}

/// Windows 绝对路径：`C:\...` 或 `\\server\share\...`。
fn is_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    let drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    drive || path.starts_with(r"\\")
}

/// 把添加应用的校验错误转换为可直接显示的中文说明。
pub fn describe_add_error(error: AddAppError) -> String {
    match error {
        AddAppError::InvalidPath => String::from("无效的应用路径。"),
        AddAppError::ProtectedPath(path) => format!(
            "安全拒绝：不能将系统关键路径、Clash 客户端或 RouteFence 自身加入围栏（{path}）。"
        ),
        AddAppError::AlreadyAdded(name) => format!("该应用已在围栏列表中：{name}"),
    }
}

impl AppCoordinator {
    /// 把一个可执行文件加入围栏。
    pub fn add_app(&mut self, path: &str) -> Result<(), String> {
        validate_new_app(path, &self.state.apps).map_err(describe_add_error)?;
        let exe_path = AppPathMatcher::normalize_path(path);
        let name = file_name_without_extension(&exe_path);
        let app = ManagedApp::new(
            crate::ui::formatting::unique_id(),
            name,
            exe_path.to_lowercase(),
            exe_path,
            Vec::new(),
            true,
            true,
            crate::ui::formatting::now(),
        );
        if let Err(error) = self.backends.store.upsert_app(&app) {
            self.report_error("添加应用失败", &error);
            return Ok(());
        }
        let id = app.id.clone();
        let display_name = app.name.clone();
        self.state.apps.push(app);
        self.state.selected_app_id = Some(id.clone());
        self.sync_after_app_fenced(&[id]);
        self.show_notice(format!("已将「{display_name}」加入围栏"));
        Ok(())
    }

    /// 把应用移出围栏列表。
    pub fn remove_app(&mut self, app_id: &str) {
        let Some(index) = self.state.apps.iter().position(|app| app.id == app_id) else {
            return;
        };
        if let Err(error) = self.backends.store.delete_app(app_id) {
            self.report_error("移除应用失败", &error);
            return;
        }
        let app = self.state.apps.remove(index);
        if self.state.selected_app_id.as_deref() == Some(app_id) {
            self.state.selected_app_id = self.state.apps.first().map(|app| app.id.clone());
        }
        if app.enabled {
            self.sync_after_app_unfenced(&[app.id]);
        } else {
            self.sync_expected_rule_counts();
        }
        self.show_notice(format!("已移除「{}」", app.name));
    }

    /// 设置应用是否在围栏内。
    pub fn set_app_enabled(&mut self, app_id: &str, enabled: bool) {
        let Some(app) = self.state.apps.iter_mut().find(|app| app.id == app_id) else {
            return;
        };
        if app.enabled == enabled {
            return;
        }
        app.enabled = enabled;
        if let Err(error) = self.backends.store.set_app_enabled(app_id, enabled) {
            if let Some(app) = self.state.apps.iter_mut().find(|app| app.id == app_id) {
                app.enabled = !enabled;
            }
            self.report_error("更新围栏状态失败", &error);
            return;
        }
        if enabled {
            self.sync_after_app_fenced(&[app_id.to_string()]);
        } else {
            self.sync_after_app_unfenced(&[app_id.to_string()]);
        }
    }

    /// 更新应用的扩展关联路径。
    pub fn update_extra_paths(&mut self, app_id: &str, paths: Vec<String>) {
        let cleaned = match clean_extra_paths(&paths) {
            Ok(cleaned) => cleaned,
            Err(message) => {
                self.state.last_error_message = Some(message);
                return;
            }
        };
        let Some(app) = self.state.apps.iter().find(|app| app.id == app_id) else {
            return;
        };
        let name = app.name.clone();
        let enabled = app.enabled;
        if let Err(error) = self.backends.store.update_extra_paths(app_id, &cleaned) {
            self.report_error("保存扩展路径失败", &error);
            return;
        }
        if let Some(app) = self.state.apps.iter_mut().find(|app| app.id == app_id) {
            app.extra_paths = cleaned;
        }
        self.sync_rules_to_clash();
        if enabled {
            self.close_connections_for_apps(&[app_id.to_string()]);
        }
        self.sync_guardian_now(false);
        self.show_notice(format!("已更新「{name}」的扩展路径"));
    }

    fn sync_after_app_fenced(&mut self, app_ids: &[String]) {
        if self.state.settings.master_enabled {
            self.sync_rules_to_clash();
            self.close_connections_for_apps(app_ids);
            self.sync_guardian_now(false);
        } else {
            self.sync_expected_rule_counts();
            self.sync_guardian_now(false);
        }
    }

    fn sync_after_app_unfenced(&mut self, app_ids: &[String]) {
        self.sync_expected_rule_counts();
        self.sync_rules_to_clash();
        self.close_connections_for_apps(app_ids);
        self.sync_guardian_now(true);
    }

    /// 更新与 Clash 相关的设置并重新同步规则。
    pub fn update_connection_settings(&mut self, api_url: String) -> Result<(), String> {
        let trimmed = api_url.trim().to_string();
        if !trimmed.is_empty() {
            rf_core::models::ClashEndpoint::parse(&trimmed).map_err(|error| error.to_string())?;
        }
        let changed = self.state.settings.clash_api_url != trimmed;
        self.state.settings.clash_api_url = trimmed;
        self.persist_settings();
        if changed {
            self.refresh_proxies(false);
            self.backends.watchdog.configure(
                &self.watchdog_context(),
                self.state.settings.has_configured_outbound(),
            );
            self.sync_rules_to_clash();
            let ids = self.enabled_app_ids();
            self.close_connections_for_apps(&ids);
        }
        Ok(())
    }

    /// 更新专属出站名称；`repair` 为 `true` 时随后执行一次一键修复。
    pub fn update_outbound(&mut self, outbound: String, repair: bool) -> Result<(), String> {
        let trimmed = outbound.trim().to_string();
        if !self.state.proxies_map.is_empty() && !trimmed.is_empty() {
            let status = self.state.outbound_safety(&trimmed);
            if !status.is_valid() {
                let verb = if repair { "拒绝修补" } else { "拒绝保存" };
                return Err(format!("{verb}：{}", status.summary()));
            }
        }
        self.state.settings.wg_outbound_name = trimmed.clone();
        if !trimmed.is_empty() {
            let mode = self.state.settings.access_mode;
            self.state.settings.outbound_by_client.insert(mode_key(mode), trimmed.clone());
            self.state.is_smart_node_unsafe_selection = false;
            self.state.smart_node_unsafe_reason = None;
        }
        self.persist_settings();
        if repair {
            return self.apply_one_click_repair();
        }
        self.backends.watchdog.configure(
            &self.watchdog_context(),
            self.state.settings.has_configured_outbound(),
        );
        if trimmed.is_empty() {
            self.sync_rules_to_clash();
        } else {
            self.apply_one_click_repair()?;
        }
        let ids = self.enabled_app_ids();
        self.close_connections_for_apps(&ids);
        Ok(())
    }

    /// 修补 Clash 配置并热重载。
    pub fn apply_one_click_repair(&mut self) -> Result<(), String> {
        let outbound = self.state.settings.wg_outbound_name.trim().to_string();
        if outbound.is_empty() {
            return Err(String::from("请先在设置或向导中指定专属代理叶子出站，再执行一键修复。"));
        }
        if !self.state.proxies_map.is_empty() {
            let status = self.state.outbound_safety(&outbound);
            if !status.is_valid() {
                return Err(format!("拒绝修补：{}", status.summary()));
            }
        }
        let request = PatchRequest {
            rule_sets: self.build_current_rule_sets(),
            outbound,
            allow_lan: self.state.settings.allow_lan,
        };
        self.backends.watchdog.set_config_reloading(true);
        let result = self.backends.clash.apply_and_reload(&request);
        self.backends.watchdog.set_config_reloading(false);
        match result {
            Ok(_) => {
                self.record_valid_outbound(&request.outbound);
                self.persist_settings();
                self.sync_expected_rule_counts();
                let ids = self.enabled_app_ids();
                self.close_connections_for_apps(&ids);
                self.show_notice(String::from("已完成围栏配置修补与规则热更新"));
                Ok(())
            }
            Err(error) => Err(format!("一键修复失败：{error}")),
        }
    }

}

/// `outboundByClient` 的键：接入模式的序列化值（与 `AppSettings` 落盘格式一致）。
fn mode_key(mode: rf_core::models::AccessMode) -> String {
    match serde_json::to_value(mode) {
        Ok(serde_json::Value::String(key)) => key,
        _ => String::from("flclash_controller"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(id: &str, exe: &str) -> ManagedApp {
        ManagedApp::new(id, id, id, exe, vec![], true, true, 0)
    }

    #[test]
    fn new_apps_are_validated() {
        let existing = vec![app("a", r"C:\Tools\Alpha\alpha.exe")];
        assert_eq!(validate_new_app("  ", &existing), Err(AddAppError::InvalidPath));
        assert_eq!(
            validate_new_app(r"C:\Tools\Alpha\ALPHA.exe", &existing),
            Err(AddAppError::AlreadyAdded(String::from("ALPHA")))
        );
        assert_eq!(validate_new_app(r"C:\Windows\System32\csrss.exe", &existing), Err(AddAppError::ProtectedPath(String::from(r"C:\Windows\System32\csrss.exe"))));
        assert_eq!(validate_new_app(r"C:\Tools\Beta\beta.exe", &existing), Ok(()));
    }

    #[test]
    fn display_name_drops_the_extension() {
        assert_eq!(file_name_without_extension(r"C:\Tools\Alpha\alpha.exe"), "alpha");
        assert_eq!(file_name_without_extension(r"C:\Tools\Alpha"), "Alpha");
        assert_eq!(file_name_without_extension("C:\\.hidden"), ".hidden");
    }

    #[test]
    fn extra_paths_are_normalized_and_deduplicated() {
        let cleaned = clean_extra_paths(&[
            String::from(r"C:\Tools\helper.exe"),
            String::from(r"c:\tools\HELPER.exe"),
            String::from("   "),
        ])
        .expect("valid paths");
        assert_eq!(cleaned, vec![String::from(r"C:\Tools\helper.exe")]);
    }

    #[test]
    fn extra_paths_must_be_absolute_and_unprotected() {
        assert!(clean_extra_paths(&[String::from(r"helper.exe")]).is_err());
        assert!(clean_extra_paths(&[String::from(r"C:\Windows\System32")]).is_err());
        let unc = clean_extra_paths(&[r"\\server\share\helper.exe".to_string()])
            .expect("UNC paths are absolute");
        assert_eq!(unc.len(), 1);
    }
}
