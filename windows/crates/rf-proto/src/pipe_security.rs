//! 管道安全描述符（SDDL）构造。
//!
//! SDDL 字符串的构造是纯函数，可在 macOS 上单元测试；`ConvertStringSecurityDescriptor...`
//! 的调用放在 `pipe_win.rs` 的 Windows 层。
//!
//! 依据：CreateNamedPipeW 文档指出，传入 `NULL` 安全描述符时命名管道的默认 DACL
//! "向 LocalSystem、管理员与创建者授予完全控制，并向 Everyone 组和匿名账户授予读访问"。
//! 因此必须显式给出 DACL，只授予授权用户读写。

/// SDDL 中的访问权限缩写：
/// - `GA`：GENERIC_ALL
/// - `GR`：GENERIC_READ，`GW`：GENERIC_WRITE
///
/// 管道以 `PIPE_ACCESS_DUPLEX` 创建，客户端需要读写两个方向。
const ACCESS_READ_WRITE: &str = "GRGW";

/// 内置 SID：
/// - `SY`：LocalSystem（服务自身以 LocalSystem 运行）
/// - `BA`：Builtin Administrators（管理员仍可用 IPC 客户端做安装/排障）
///
/// DACL 只列出这三个主体，其他本机用户、远程用户与低完整性进程在 `CreateFile` 打开
/// 管道时即被拒绝。管道创建时另带 `PIPE_REJECT_REMOTE_CLIENTS`（拒绝远程连接）。
/// DACL 是第一道闸；真正的按进程判定仍在每次连接时由 `peer_auth::authorize_peer`
/// 完成，因为同一个授权用户启动的低完整性/AppContainer 进程也持有相同的用户 SID。
const SID_LOCAL_SYSTEM: &str = "SY";
const SID_ADMINISTRATORS: &str = "BA";

/// 构造管道的 SDDL 字符串。
///
/// ACL：LocalSystem 与管理员完全控制；授权用户读写；其余主体（含 Everyone、匿名）无任何
/// 权限。受保护 DACL（`P`）防止父容器 ACL 继承进来放宽权限。
///
/// `authorized_sid` 必须是 `S-1-...` 形式的 SID 字符串，否则返回 `None`。
pub fn pipe_security_descriptor_sddl(authorized_sid: &str) -> Option<String> {
    let sid = authorized_sid.trim();
    if !is_valid_sid_string(sid) {
        return None;
    }
    Some(format!(
        "D:P(A;;GA;;;{SID_LOCAL_SYSTEM})(A;;GA;;;{SID_ADMINISTRATORS})(A;;{ACCESS_READ_WRITE};;;{sid})",
    ))
}

/// 校验 SID 字符串的词法形态：`S-<revision>-<authority>(-<sub>)*`，各段为十进制数字，
/// 不含 SDDL 元字符（`;()`、空白），防止把访问控制项注入到安全描述符里。
pub fn is_valid_sid_string(sid: &str) -> bool {
    let mut parts = sid.split('-');
    let Some(s) = parts.next() else {
        return false;
    };
    if s != "S" {
        return false;
    }
    let mut count = 0usize;
    for part in parts {
        if part.is_empty() || part.len() > 10 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    // 至少有 revision 与 authority 两段，至多再加 15 个子授权。
    (2..=17).contains(&count)
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "S-1-5-21-3623811015-3361044348-30300820-1013";

    #[test]
    fn sddl_grants_only_system_admins_and_authorized_user() {
        let sddl = pipe_security_descriptor_sddl(USER).unwrap();
        assert!(sddl.starts_with("D:P"));
        assert!(sddl.contains("(A;;GA;;;SY)"));
        assert!(sddl.contains("(A;;GA;;;BA)"));
        assert!(sddl.contains(&format!("(A;;GRGW;;;{USER})")));
        assert!(!sddl.contains("WD"), "不得向 Everyone (WD) 授权");
        assert!(!sddl.contains("AN"), "不得向匿名 (AN) 授权");
        assert_eq!(sddl.matches("(A;").count(), 3);
    }

    #[test]
    fn rejects_sids_that_could_inject_aces() {
        for bad in [
            "",
            "S-1-5-21-1)(A;;GA;;;WD)",
            "S-1-5-21-1 ;;;WD",
            "s-1-5-21-1",
            "S-1-5-21-abc",
            "S-1-5-21-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
            "S-1",
            "S--5",
            "S-1-5-21-1\n",
            "S-1-5-21-+1",
            // 校验器针对原始值；构造函数会先去掉首尾空白再校验。
            "S-1-5-21-1\n",
        ] {
            assert!(!is_valid_sid_string(bad), "should reject {bad:?}");
        }
        for bad in [
            "",
            "S-1-5-21-1)(A;;GA;;;WD)",
            "S-1-5-21-1 ;;;WD",
            "s-1-5-21-1",
            "S-1-5-21-abc",
            "S-1",
        ] {
            assert!(
                pipe_security_descriptor_sddl(bad).is_none(),
                "should reject {bad:?}"
            );
        }
        // 首尾空白被去掉后是合法 SID。
        assert!(pipe_security_descriptor_sddl("S-1-5-21-1\n").is_some());
    }

    #[test]
    fn accepts_well_known_and_domain_sids() {
        for ok in ["S-1-5-18", "S-1-5-32-544", USER, " S-1-5-18 "] {
            assert!(is_valid_sid_string(ok.trim()), "should accept {ok:?}");
        }
        assert_eq!(
            pipe_security_descriptor_sddl(" S-1-5-18 ")
                .unwrap()
                .match_indices("S-1-5-18")
                .count(),
            1
        );
    }
}
