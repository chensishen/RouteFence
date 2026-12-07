//! 本机 SQLite 持久化管理器（对应 Swift `DatabaseManager`）。
//!
//! 保存应用设置、围栏内应用列表、告警记录，以及按小时桶 / 按天归档的流量统计。
//!
//! 设计取舍：
//! - **引擎**：使用纯 Rust 的 `turso_core`，不链接 `libsqlite3`，因此交叉编译到
//!   `x86_64-pc-windows-gnu` 不需要 C 工具链。它写出的文件是标准 SQLite 格式，
//!   日志模式为 WAL，可被系统 `sqlite3` 读取。
//! - **表结构与 SQL**：与 Swift 版逐字一致（表名、列名、主键、索引），JSON 键名也一致，
//!   因此两版的数据库文件可以互相读取。Swift 版把时间戳以 `REAL` 秒存储；本版模型统一
//!   使用整数秒，写入 `REAL` 列时存为整数值的浮点数，读取时截断为整数秒。
//! - **并发**：`turso_core` 不支持 `busy_timeout`，而 GUI 与守护进程是两个进程。遇到
//!   `Busy` 时在固定窗口内重试，取代 SQLite 的忙等待。
//! - **PRAGMA**：`foreign_keys` 与 `busy_timeout` 在 `turso_core` 上被接受但不返回值，且
//!   实际不生效。本库的表之间没有外键，所以前者无影响；后者由上一条的重试代替。
//! - **本地时区**：日桶按本地时区划分。`turso_core` 的 `strftime(..., 'localtime')` 可用，
//!   但为避免依赖引擎的时区实现，由调用方传入本地日字符串。
//!
//! 公开接口：
//! - [`DatabaseManager`]：`open` / `in_memory` 及全部读写方法
//! - [`DatabaseError`]
//! - [`DatabaseManager::hour_timestamp`]、[`DatabaseManager::day_string`]
//! - [`DatabaseManager::sanitize_host_for_storage`]
//! - [`DatabaseManager::APP_SETTINGS_KEY`]

use std::num::NonZero;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use turso_core::{
    Connection, Database, IO, LimboError, MemoryIO, PlatformIO, Result as TursoResult, SqliteDialect,
    Value,
};

use crate::models::{
    AlertRecord, AlertType, AppSettings, HostStat, ManagedApp, StatsRange, TrafficBucket,
    TrafficDailyBucket, TrafficSummary,
};
use crate::rules::app_path_matcher::AppPathMatcher;

/// 遇到 `Busy` 时的重试窗口（取代 SQLite 的 `busy_timeout=5000`）。
const BUSY_RETRY_WINDOW: Duration = Duration::from_millis(5000);
/// 每次重试之间的间隔。
const BUSY_RETRY_INTERVAL: Duration = Duration::from_millis(25);

/// 存储错误（对应 Swift `DatabaseError`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatabaseError {
    OpenFailed(String),
    PrepareFailed(String),
    StepFailed(String),
    ProtectedPathRejected(String),
    InvalidInput(String),
    EncodingFailed(String),
    DecodingFailed(String),
}

impl std::fmt::Display for DatabaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OpenFailed(msg) => write!(f, "无法打开数据库：{msg}"),
            Self::PrepareFailed(msg) => write!(f, "SQL 编译失败：{msg}"),
            Self::StepFailed(msg) => write!(f, "SQL 执行失败：{msg}"),
            Self::ProtectedPathRejected(path) => {
                write!(f, "安全拒绝将系统或 Clash 受保护路径加入围栏：{path}")
            }
            Self::InvalidInput(msg) => write!(f, "非法数据库输入：{msg}"),
            Self::EncodingFailed(msg) => write!(f, "数据序列化失败：{msg}"),
            Self::DecodingFailed(msg) => write!(f, "数据反序列化失败：{msg}"),
        }
    }
}

impl std::error::Error for DatabaseError {}

/// 本机 SQLite（WAL 模式）持久化管理器。
///
/// 所有方法接收 `&self`，内部对连接加互斥锁串行执行，对应 Swift 版 actor 的串行隔离。
pub struct DatabaseManager {
    connection: Arc<Connection>,
    /// 平台 IO 句柄；必须与连接同寿命。
    _io: Arc<dyn IO>,
    path: PathBuf,
}

impl DatabaseManager {
    pub const APP_SETTINGS_KEY: &'static str = "app_settings";

    /// 打开（必要时创建）指定路径上的数据库，建立表结构并启用 WAL。
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DatabaseError> {
        let path = path.as_ref();
        let text = path.to_string_lossy().to_string();
        if text != ":memory:" && !text.is_empty() {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| DatabaseError::OpenFailed(e.to_string()))?;
                }
            }
        }

        let (io, database): (Arc<dyn IO>, TursoResult<Arc<Database>>) = if text == ":memory:" {
            let io: Arc<dyn IO> = Arc::new(MemoryIO::new());
            let db = Database::open_file(io.clone(), ":memory:", Arc::new(SqliteDialect));
            (io, db)
        } else {
            let io: Arc<dyn IO> = Arc::new(
                PlatformIO::new().map_err(|e| DatabaseError::OpenFailed(e.to_string()))?,
            );
            let db = Database::open_file(io.clone(), &text, Arc::new(SqliteDialect));
            (io, db)
        };
        let database = database.map_err(|e| DatabaseError::OpenFailed(e.to_string()))?;
        let connection = database
            .connect()
            .map_err(|e| DatabaseError::OpenFailed(e.to_string()))?;

        let manager = Self {
            connection,
            _io: io,
            path: path.to_path_buf(),
        };
        manager.configure_pragmas()?;
        manager.create_schema()?;
        Ok(manager)
    }

    /// 内存数据库（对应 Swift `DatabaseManager.inMemory()`）。
    pub fn in_memory() -> Result<Self, DatabaseError> {
        Self::open(":memory:")
    }

    /// 数据库文件路径；内存数据库为 `:memory:`。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 对应 Swift `hourTimestamp(for:)`：截断到整点。
    pub fn hour_timestamp(unix_seconds: i64) -> i64 {
        (unix_seconds.div_euclid(3600)) * 3600
    }

    /// 对应 Swift `dayString(for:)`：本地时区的 `YYYY-MM-DD`。
    pub fn day_string(unix_seconds: i64) -> String {
        Self::day_string_in(unix_seconds, chrono::Local)
    }

    /// 以指定时区计算 `YYYY-MM-DD`（测试与压缩归档使用，避免依赖主机时区）。
    pub fn day_string_in<Tz: chrono::TimeZone>(unix_seconds: i64, tz: Tz) -> String
    where
        Tz::Offset: Copy,
    {
        use chrono::Datelike;
        match tz.timestamp_opt(unix_seconds, 0).single() {
            Some(datetime) => format!(
                "{:04}-{:02}-{:02}",
                datetime.year(),
                datetime.month(),
                datetime.day()
            ),
            None => String::new(),
        }
    }

    fn configure_pragmas(&self) -> Result<(), DatabaseError> {
        self.execute_ignore_rows("PRAGMA journal_mode=WAL;")?;
        self.execute_ignore_rows("PRAGMA foreign_keys=ON;")?;
        self.execute_ignore_rows("PRAGMA busy_timeout=5000;")?;
        Ok(())
    }

    fn create_schema(&self) -> Result<(), DatabaseError> {
        const STATEMENTS: &[&str] = &[
            "CREATE TABLE IF NOT EXISTS managed_apps (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                bundle_id TEXT NOT NULL,
                bundle_path TEXT NOT NULL UNIQUE,
                extra_paths TEXT NOT NULL DEFAULT '[]',
                enabled INTEGER NOT NULL DEFAULT 1,
                block_network INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL
            );",
            "CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );",
            "CREATE TABLE IF NOT EXISTS traffic_buckets (
                app_id TEXT NOT NULL,
                hour_ts INTEGER NOT NULL,
                up_bytes INTEGER NOT NULL DEFAULT 0,
                down_bytes INTEGER NOT NULL DEFAULT 0,
                conn_count INTEGER NOT NULL DEFAULT 0,
                via_wg_up INTEGER NOT NULL DEFAULT 0,
                via_wg_down INTEGER NOT NULL DEFAULT 0,
                off_route_conn INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (app_id, hour_ts)
            );",
            "CREATE INDEX IF NOT EXISTS idx_traffic_buckets_hour_ts ON traffic_buckets(hour_ts);",
            "CREATE TABLE IF NOT EXISTS traffic_daily_buckets (
                app_id TEXT NOT NULL,
                day TEXT NOT NULL,
                up_bytes INTEGER NOT NULL DEFAULT 0,
                down_bytes INTEGER NOT NULL DEFAULT 0,
                conn_count INTEGER NOT NULL DEFAULT 0,
                via_wg_up INTEGER NOT NULL DEFAULT 0,
                via_wg_down INTEGER NOT NULL DEFAULT 0,
                off_route_conn INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (app_id, day)
            );",
            "CREATE INDEX IF NOT EXISTS idx_traffic_daily_buckets_day ON traffic_daily_buckets(day);",
            "CREATE TABLE IF NOT EXISTS host_stats (
                app_id TEXT NOT NULL,
                day TEXT NOT NULL,
                host TEXT NOT NULL,
                up_bytes INTEGER NOT NULL DEFAULT 0,
                down_bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (app_id, day, host)
            );",
            "CREATE INDEX IF NOT EXISTS idx_host_stats_day ON host_stats(day);",
            "CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                app_id TEXT,
                type TEXT NOT NULL,
                detail TEXT NOT NULL
            );",
            "CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC);",
        ];
        for sql in STATEMENTS {
            self.execute_ignore_rows(sql)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 底层执行（对应 Swift 的 prepare / stepDone / withTransaction）
// ---------------------------------------------------------------------------

/// 执行一条不返回行的语句，遇到 `Busy` 时在重试窗口内等待后重试。
fn run_ignore_rows(connection: &Arc<Connection>, sql: &str, params: Vec<Value>) -> Result<(), DatabaseError> {
    let deadline = std::time::Instant::now() + BUSY_RETRY_WINDOW;
    loop {
        let mut statement = connection
            .prepare(sql)
            .map_err(|e| DatabaseError::PrepareFailed(e.to_string()))?;
        bind(&mut statement, &params)?;
        match statement.run_ignore_rows() {
            Ok(()) => return Ok(()),
            Err(LimboError::Busy) if std::time::Instant::now() < deadline => {
                std::thread::sleep(BUSY_RETRY_INTERVAL);
            }
            Err(e) => return Err(DatabaseError::StepFailed(e.to_string())),
        }
    }
}

/// 执行一条返回行的语句，把每一行收集为若干列。
///
/// 每行恰好产出 `column_count` 个 `Value`；此函数返回的 `Value` 已是独立副本。
fn run_collect_rows(
    connection: &Arc<Connection>,
    sql: &str,
    params: Vec<Value>,
) -> Result<Vec<Vec<Value>>, DatabaseError> {
    let deadline = std::time::Instant::now() + BUSY_RETRY_WINDOW;
    loop {
        let mut statement = connection
            .prepare(sql)
            .map_err(|e| DatabaseError::PrepareFailed(e.to_string()))?;
        bind(&mut statement, &params)?;
        let mut rows: Vec<Vec<Value>> = Vec::new();
        let outcome = statement.run_with_row_callback(|row| {
            let mut columns = Vec::with_capacity(row.len());
            for index in 0..row.len() {
                // 行数据只在回调期间有效，必须在此处复制出来。
                columns.push(row.get_value(index).clone());
            }
            rows.push(columns);
            Ok(())
        });
        match outcome {
            Ok(()) => return Ok(rows),
            Err(LimboError::Busy) if std::time::Instant::now() < deadline => {
                std::thread::sleep(BUSY_RETRY_INTERVAL);
            }
            Err(e) => return Err(DatabaseError::StepFailed(e.to_string())),
        }
    }
}

/// 由借用的字符串构造 SQLite 文本值（`turso_core` 的文本值要求拥有所有权）。
fn text(value: &str) -> Value {
    Value::build_text(value.to_string())
}

fn bind(statement: &mut turso_core::Statement, params: &[Value]) -> Result<(), DatabaseError> {
    for (index, value) in params.iter().enumerate() {
        let position = NonZero::new(index + 1).ok_or_else(|| DatabaseError::InvalidInput(String::from("参数序号无效")))?;
        statement
            .bind_at(position, value.clone())
            .map_err(|e| DatabaseError::StepFailed(e.to_string()))?;
    }
    Ok(())
}

impl DatabaseManager {
    fn execute_ignore_rows(&self, sql: &str) -> Result<(), DatabaseError> {
        run_ignore_rows(&self.connection, sql, Vec::new())
    }

    fn query(&self, sql: &str, params: Vec<Value>) -> Result<Vec<Vec<Value>>, DatabaseError> {
        run_collect_rows(&self.connection, sql, params)
    }

    /// 在单个事务中执行 `body`；`body` 出错时回滚并返回该错误。
    fn with_transaction<T>(&self, body: impl FnOnce(&Self) -> Result<T, DatabaseError>) -> Result<T, DatabaseError> {
        self.execute_ignore_rows("BEGIN IMMEDIATE;")?;
        match body(self) {
            Ok(value) => {
                self.execute_ignore_rows("COMMIT;")?;
                Ok(value)
            }
            Err(error) => {
                let _ = self.execute_ignore_rows("ROLLBACK;");
                Err(error)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 列值读取
// ---------------------------------------------------------------------------

fn column_text(row: &[Value], index: usize) -> String {
    match row.get(index) {
        Some(Value::Text(text)) => text.as_str().to_string(),
        Some(Value::Numeric(turso_core::Numeric::Integer(i))) => i.to_string(),
        Some(Value::Numeric(turso_core::Numeric::Float(f))) => f64::from(*f).to_string(),
        Some(Value::Blob(bytes)) => String::from_utf8_lossy(bytes).to_string(),
        _ => String::new(),
    }
}

fn column_optional_text(row: &[Value], index: usize) -> Option<String> {
    match row.get(index) {
        Some(Value::Null) | None => None,
        Some(_) => Some(column_text(row, index)),
    }
}

fn column_int(row: &[Value], index: usize) -> i64 {
    match row.get(index) {
        Some(Value::Numeric(turso_core::Numeric::Integer(i))) => *i,
        Some(Value::Numeric(turso_core::Numeric::Float(f))) => f64::from(*f) as i64,
        Some(Value::Text(text)) => text.as_str().parse().unwrap_or(0),
        _ => 0,
    }
}

/// 读取以 `REAL` 秒存储的时间戳列，截断为整数秒（Swift 版同样向下取整到秒）。
fn column_real_seconds(row: &[Value], index: usize) -> i64 {
    match row.get(index) {
        Some(Value::Numeric(turso_core::Numeric::Float(f))) => f64::from(*f).floor() as i64,
        Some(Value::Numeric(turso_core::Numeric::Integer(i))) => *i,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// 围栏内应用 CRUD
// ---------------------------------------------------------------------------

/// 判断规范化后的路径是否为 Windows 绝对路径（`C:\...`，盘符 + 冒号 + 分隔符）。
///
/// 对应 Swift 版的 `hasPrefix("/")`；判据与 `GuardianConfig::sanitized()` 一致。
fn is_absolute_windows_path(normalized: &str) -> bool {
    let bytes = normalized.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\'
}

/// 规范化扩展路径列表：去空白、去重，并拒绝相对路径与受保护路径。
fn normalize_extra_paths(extra_paths: &[String]) -> Result<Vec<String>, DatabaseError> {
    let mut normalized: Vec<String> = Vec::new();
    for raw in extra_paths {
        let candidate = AppPathMatcher::normalize_path(raw);
        if candidate.is_empty() {
            continue;
        }
        if !is_absolute_windows_path(&candidate) {
            return Err(DatabaseError::InvalidInput(format!("扩展路径必须为绝对路径：{raw}")));
        }
        if AppPathMatcher::is_protected_system_or_clash_path(&candidate) {
            return Err(DatabaseError::ProtectedPathRejected(candidate));
        }
        if !normalized.contains(&candidate) {
            normalized.push(candidate);
        }
    }
    Ok(normalized)
}

fn encode_json<T: serde::Serialize>(value: &T) -> Result<String, DatabaseError> {
    serde_json::to_string(value).map_err(|e| DatabaseError::EncodingFailed(e.to_string()))
}

/// 从 `managed_apps` 的一行还原 `ManagedApp`。`extra_paths` 解析失败时按空列表处理（与 Swift 一致）。
fn app_from_row(row: &[Value]) -> ManagedApp {
    let extra_json = column_text(row, 4);
    let extra_paths: Vec<String> = serde_json::from_str(&extra_json).unwrap_or_default();
    ManagedApp {
        id: column_text(row, 0),
        name: column_text(row, 1),
        app_id: column_text(row, 2),
        exe_path: column_text(row, 3),
        extra_paths,
        enabled: column_int(row, 5) != 0,
        block_network: column_int(row, 6) != 0,
        created_at: column_real_seconds(row, 7),
    }
}

const APP_COLUMNS: &str = "id, name, bundle_id, bundle_path, extra_paths, enabled, block_network, created_at";

impl DatabaseManager {
    /// 全部围栏内应用，按创建时间、名称升序。
    pub fn fetch_apps(&self) -> Result<Vec<ManagedApp>, DatabaseError> {
        let rows = self.query(
            &format!("SELECT {APP_COLUMNS} FROM managed_apps ORDER BY created_at ASC, name ASC;"),
            Vec::new(),
        )?;
        Ok(rows.iter().map(|row| app_from_row(row)).collect())
    }

    /// 按 ID 取单个应用；不存在时返回 `None`。
    pub fn fetch_app(&self, id: &str) -> Result<Option<ManagedApp>, DatabaseError> {
        let rows = self.query(
            &format!("SELECT {APP_COLUMNS} FROM managed_apps WHERE id = ?1 LIMIT 1;"),
            vec![text(id)],
        )?;
        Ok(rows.first().map(|row| app_from_row(row.as_slice())))
    }

    /// 新增或更新应用。`id` 冲突时更新其余字段（创建时间保持首次写入的值）。
    pub fn upsert_app(&self, app: &ManagedApp) -> Result<(), DatabaseError> {
        let normalized_exe = AppPathMatcher::normalize_path(&app.exe_path);
        if normalized_exe.is_empty() || !is_absolute_windows_path(&normalized_exe) {
            return Err(DatabaseError::InvalidInput(format!(
                "应用路径必须为绝对路径：{}",
                app.exe_path
            )));
        }
        if AppPathMatcher::is_protected_system_or_clash_path(&normalized_exe) {
            return Err(DatabaseError::ProtectedPathRejected(normalized_exe.clone()));
        }
        let normalized_extras = normalize_extra_paths(&app.extra_paths)?;
        let extra_json = encode_json(&normalized_extras)?;

        let sql = "INSERT INTO managed_apps (id, name, bundle_id, bundle_path, extra_paths, enabled, block_network, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                bundle_id = excluded.bundle_id,
                bundle_path = excluded.bundle_path,
                extra_paths = excluded.extra_paths,
                enabled = excluded.enabled,
                block_network = excluded.block_network;";
        run_ignore_rows(
            &self.connection,
            sql,
            vec![
                text(&app.id),
                text(&app.name),
                text(&app.app_id),
                text(&normalized_exe),
                text(&extra_json),
                Value::from_i64(i64::from(app.enabled)),
                Value::from_i64(i64::from(app.block_network)),
                Value::from_f64(app.created_at as f64),
            ],
        )
    }

    /// 启用或停用某个应用。
    pub fn set_app_enabled(&self, id: &str, enabled: bool) -> Result<(), DatabaseError> {
        run_ignore_rows(
            &self.connection,
            "UPDATE managed_apps SET enabled = ?1 WHERE id = ?2;",
            vec![Value::from_i64(i64::from(enabled)), text(id)],
        )
    }

    /// 替换某个应用的扩展路径列表。
    pub fn update_extra_paths(&self, id: &str, extra_paths: &[String]) -> Result<(), DatabaseError> {
        let normalized = normalize_extra_paths(extra_paths)?;
        let json = encode_json(&normalized)?;
        run_ignore_rows(
            &self.connection,
            "UPDATE managed_apps SET extra_paths = ?1 WHERE id = ?2;",
            vec![text(&json), text(id)],
        )
    }

    /// 删除某个应用。
    pub fn delete_app(&self, id: &str) -> Result<(), DatabaseError> {
        run_ignore_rows(
            &self.connection,
            "DELETE FROM managed_apps WHERE id = ?1;",
            vec![text(id)],
        )
    }
}

// ---------------------------------------------------------------------------
// 设置
// ---------------------------------------------------------------------------

impl DatabaseManager {
    /// 读取应用设置；表为空时返回默认值。
    ///
    /// 若存储的 JSON 残留旧版 `quit` / `freeze` 策略或历史 `clashSecret` 字段，
    /// 会立即回写清洗后的规范 JSON（与 Swift 版一致）。
    pub fn load_settings(&self) -> Result<AppSettings, DatabaseError> {
        let Some(raw_json) = self.raw_setting_value(Self::APP_SETTINGS_KEY)? else {
            return Ok(AppSettings::default());
        };
        let settings: AppSettings = serde_json::from_str(&raw_json)
            .map_err(|e| DatabaseError::DecodingFailed(e.to_string()))?;

        let legacy: Option<serde_json::Map<String, serde_json::Value>> =
            serde_json::from_str(&raw_json).ok();
        let needs_rewrite = legacy.is_some_and(|object| {
            let legacy_action = object
                .get("onCoreDown")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| value == "quit" || value == "freeze");
            let has_legacy_secret = object.contains_key("clashSecret") || object.contains_key("clash_secret");
            legacy_action || has_legacy_secret
        });
        if needs_rewrite {
            self.save_settings(&settings)?;
        }
        Ok(settings)
    }

    /// 保存应用设置（键按字典序输出，与 Swift 版 `sortedKeys` 一致）。
    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), DatabaseError> {
        let json = encode_json(settings)?;
        self.set_raw_setting_value(&json, Self::APP_SETTINGS_KEY)
    }

    /// 读取原始设置值；键不存在时返回 `None`。
    pub fn raw_setting_value(&self, key: &str) -> Result<Option<String>, DatabaseError> {
        let rows = self.query(
            "SELECT value FROM settings WHERE key = ?1 LIMIT 1;",
            vec![text(key)],
        )?;
        Ok(rows.first().map(|row| column_text(row, 0)))
    }

    /// 写入原始设置值（键已存在时覆盖）。仅供存储层内部与测试使用。
    pub fn set_raw_setting_value(&self, value: &str, key: &str) -> Result<(), DatabaseError> {
        run_ignore_rows(
            &self.connection,
            "INSERT INTO settings (key, value)
            VALUES (?1, ?2)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value;",
            vec![text(key), text(value)],
        )
    }
}

// ---------------------------------------------------------------------------
// 流量记录与压缩
// ---------------------------------------------------------------------------

impl DatabaseManager {
    /// 把一段流量增量累加到某个应用的小时桶上。所有负值按 0 处理；全为 0 时不写库。
    #[allow(clippy::too_many_arguments)]
    pub fn record_traffic_delta(
        &self,
        app_id: &str,
        hour_timestamp: i64,
        up_delta: i64,
        down_delta: i64,
        conn_delta: i64,
        via_wg_up: i64,
        via_wg_down: i64,
        off_route_delta: i64,
    ) -> Result<(), DatabaseError> {
        let up = up_delta.max(0);
        let down = down_delta.max(0);
        let conn = conn_delta.max(0);
        let wg_up = via_wg_up.max(0);
        let wg_down = via_wg_down.max(0);
        let off = off_route_delta.max(0);
        if up == 0 && down == 0 && conn == 0 && wg_up == 0 && wg_down == 0 && off == 0 {
            return Ok(());
        }

        run_ignore_rows(
            &self.connection,
            "INSERT INTO traffic_buckets (app_id, hour_ts, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(app_id, hour_ts) DO UPDATE SET
                up_bytes = up_bytes + excluded.up_bytes,
                down_bytes = down_bytes + excluded.down_bytes,
                conn_count = conn_count + excluded.conn_count,
                via_wg_up = via_wg_up + excluded.via_wg_up,
                via_wg_down = via_wg_down + excluded.via_wg_down,
                off_route_conn = off_route_conn + excluded.off_route_conn;",
            vec![
                text(app_id),
                Value::from_i64(hour_timestamp),
                Value::from_i64(up),
                Value::from_i64(down),
                Value::from_i64(conn),
                Value::from_i64(wg_up),
                Value::from_i64(wg_down),
                Value::from_i64(off),
            ],
        )
    }

    /// 把一段主机流量增量累加到某天的主机统计上。主机名会先做隐私清洗；无流量时不写库。
    pub fn record_host_delta(
        &self,
        app_id: &str,
        day: &str,
        host: &str,
        up_delta: i64,
        down_delta: i64,
    ) -> Result<(), DatabaseError> {
        let cleaned_host = Self::sanitize_host_for_storage(host);
        if cleaned_host.is_empty() {
            return Ok(());
        }
        let up = up_delta.max(0);
        let down = down_delta.max(0);
        if up == 0 && down == 0 {
            return Ok(());
        }

        run_ignore_rows(
            &self.connection,
            "INSERT INTO host_stats (app_id, day, host, up_bytes, down_bytes)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(app_id, day, host) DO UPDATE SET
                up_bytes = up_bytes + excluded.up_bytes,
                down_bytes = down_bytes + excluded.down_bytes;",
            vec![
                text(app_id),
                text(day),
                text(&cleaned_host),
                Value::from_i64(up),
                Value::from_i64(down),
            ],
        )
    }
}

impl DatabaseManager {
    /// 压缩早于 `older_than_days` 天（默认 90 天）的小时桶：按应用与本地日期聚合写入
    /// `traffic_daily_buckets`，然后删除这些小时行。整个过程在一个事务内完成。
    ///
    /// 返回被删除的小时行数。日桶按 `day_of` 划分的本地日期归档。
    pub fn compact_hourly_buckets(
        &self,
        older_than_days: i64,
        now: i64,
        day_of: impl Fn(i64) -> String,
    ) -> Result<usize, DatabaseError> {
        let cutoff = now - older_than_days.max(0) * 86_400;
        self.with_transaction(|manager| {
            let rows = manager.query(
                "SELECT app_id, hour_ts, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
                FROM traffic_buckets WHERE hour_ts < ?1 ORDER BY hour_ts ASC;",
                vec![Value::from_i64(cutoff)],
            )?;
            if rows.is_empty() {
                return Ok(0);
            }

            // 先按「应用 + 本地日期」在内存中聚合，再逐行累加到日桶。
            let mut by_day: std::collections::BTreeMap<(String, String), [i64; 6]> =
                std::collections::BTreeMap::new();
            for row in &rows {
                let app_id = column_text(row, 0);
                let hour_ts = column_int(row, 1);
                let day = day_of(hour_ts);
                let entry = by_day.entry((app_id, day)).or_insert([0; 6]);
                for (slot, column) in (2..8).enumerate() {
                    entry[slot] += column_int(row, column);
                }
            }

            for ((app_id, day), totals) in by_day {
                run_ignore_rows(
                    &manager.connection,
                    "INSERT INTO traffic_daily_buckets (app_id, day, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn)
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                    ON CONFLICT(app_id, day) DO UPDATE SET
                        up_bytes = up_bytes + excluded.up_bytes,
                        down_bytes = down_bytes + excluded.down_bytes,
                        conn_count = conn_count + excluded.conn_count,
                        via_wg_up = via_wg_up + excluded.via_wg_up,
                        via_wg_down = via_wg_down + excluded.via_wg_down,
                        off_route_conn = off_route_conn + excluded.off_route_conn;",
                    vec![
                        text(&app_id),
                        text(&day),
                        Value::from_i64(totals[0]),
                        Value::from_i64(totals[1]),
                        Value::from_i64(totals[2]),
                        Value::from_i64(totals[3]),
                        Value::from_i64(totals[4]),
                        Value::from_i64(totals[5]),
                    ],
                )?;
            }

            run_ignore_rows(
                &manager.connection,
                "DELETE FROM traffic_buckets WHERE hour_ts < ?1;",
                vec![Value::from_i64(cutoff)],
            )?;
            Ok(rows.len())
        })
    }

    /// 清空全部流量统计（小时桶、日桶、主机统计），保留应用列表。
    pub fn clear_traffic_stats(&self) -> Result<(), DatabaseError> {
        self.with_transaction(|manager| {
            manager.execute_ignore_rows("DELETE FROM traffic_buckets;")?;
            manager.execute_ignore_rows("DELETE FROM traffic_daily_buckets;")?;
            manager.execute_ignore_rows("DELETE FROM host_stats;")
        })
    }

    /// 计算统计范围的小时桶与日期边界（对应 Swift `dateRangeBounds`）。
    /// 返回 `(起始秒, 结束秒, 起始日, 结束日)`。
    fn date_range_bounds(&self, range: StatsRange, now: i64) -> (i64, i64, String, String) {
        use chrono::{Datelike, TimeZone};
        let today = chrono::Local.timestamp_opt(now, 0).single();
        let start_ts = match today {
            Some(datetime) => {
                let start_of_today = chrono::Local
                    .with_ymd_and_hms(datetime.year(), datetime.month(), datetime.day(), 0, 0, 0)
                    .single();
                let day = chrono::Duration::days(range.day_count() - 1);
                start_of_today.map_or(now, |start| start.timestamp() - day.num_seconds())
            }
            None => now,
        };
        let end_ts = now;
        (
            start_ts,
            end_ts,
            Self::day_string(start_ts),
            Self::day_string(now),
        )
    }

    /// 范围内流量汇总；`app_id` 为 `None` 时统计全部应用。
    pub fn traffic_summary(&self, app_id: Option<&str>, range: StatsRange, now: i64) -> Result<TrafficSummary, DatabaseError> {
        let (start_ts, end_ts, start_day, end_day) = self.date_range_bounds(range, now);
        let app_filter_hourly = if app_id.is_some() { "AND app_id = ?" } else { "" };
        let app_filter_daily = if app_id.is_some() { "AND app_id = ?" } else { "" };
        let sql = format!(
            "SELECT
                COALESCE(SUM(up_bytes), 0),
                COALESCE(SUM(down_bytes), 0),
                COALESCE(SUM(conn_count), 0),
                COALESCE(SUM(via_wg_up), 0),
                COALESCE(SUM(via_wg_down), 0),
                COALESCE(SUM(off_route_conn), 0)
            FROM (
                SELECT up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
                FROM traffic_buckets
                WHERE hour_ts >= ? AND hour_ts <= ? {app_filter_hourly}
                UNION ALL
                SELECT up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
                FROM traffic_daily_buckets
                WHERE day >= ? AND day <= ? {app_filter_daily}
            );"
        );
        let mut params: Vec<Value> = vec![Value::from_i64(start_ts), Value::from_i64(end_ts)];
        if let Some(app) = app_id {
            params.push(text(app));
        }
        params.push(text(&start_day));
        params.push(text(&end_day));
        if let Some(app) = app_id {
            params.push(text(app));
        }

        let rows = self.query(&sql, params)?;
        let Some(row) = rows.first() else {
            return Ok(TrafficSummary {
                app_id: app_id.map(str::to_string),
                ..TrafficSummary::default()
            });
        };
        Ok(TrafficSummary {
            app_id: app_id.map(str::to_string),
            up_bytes: column_int(row, 0),
            down_bytes: column_int(row, 1),
            conn_count: column_int(row, 2),
            via_wg_up: column_int(row, 3),
            via_wg_down: column_int(row, 4),
            off_route_conn: column_int(row, 5),
        })
    }
}

impl DatabaseManager {
    /// 时间范围内的小时桶，按时间升序。`app_id` 为 `None` 时各应用合并为 `""`。
    pub fn hourly_buckets(
        &self,
        app_id: Option<&str>,
        since: i64,
        until: i64,
    ) -> Result<Vec<TrafficBucket>, DatabaseError> {
        let (sql, params): (String, Vec<Value>) = match app_id {
            Some(app) => (
                String::from(
                    "SELECT app_id, hour_ts, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
                    FROM traffic_buckets
                    WHERE app_id = ?1 AND hour_ts >= ?2 AND hour_ts <= ?3
                    ORDER BY hour_ts ASC;",
                ),
                vec![text(app), Value::from_i64(since), Value::from_i64(until)],
            ),
            None => (
                String::from(
                    "SELECT '', hour_ts, SUM(up_bytes), SUM(down_bytes), SUM(conn_count), SUM(via_wg_up), SUM(via_wg_down), SUM(off_route_conn)
                    FROM traffic_buckets
                    WHERE hour_ts >= ?1 AND hour_ts <= ?2
                    GROUP BY hour_ts
                    ORDER BY hour_ts ASC;",
                ),
                vec![Value::from_i64(since), Value::from_i64(until)],
            ),
        };
        Ok(self
            .query(&sql, params)?
            .iter()
            .map(|row| TrafficBucket {
                app_id: column_text(row, 0),
                hour_timestamp: column_int(row, 1),
                up_bytes: column_int(row, 2),
                down_bytes: column_int(row, 3),
                conn_count: column_int(row, 4),
                via_wg_up: column_int(row, 5),
                via_wg_down: column_int(row, 6),
                off_route_conn: column_int(row, 7),
            })
            .collect())
    }

    /// 统计范围内按天汇总的流量（小时桶与已归档日桶合并），按日期升序。
    pub fn daily_buckets(
        &self,
        app_id: Option<&str>,
        range: StatsRange,
        now: i64,
    ) -> Result<Vec<TrafficDailyBucket>, DatabaseError> {
        let (start_ts, end_ts, start_day, end_day) = self.date_range_bounds(range, now);
        let app_filter = if app_id.is_some() { "AND app_id = ?" } else { "" };
        let sql = format!(
            "SELECT
                day,
                SUM(up_bytes),
                SUM(down_bytes),
                SUM(conn_count),
                SUM(via_wg_up),
                SUM(via_wg_down),
                SUM(off_route_conn)
            FROM (
                SELECT
                    strftime('%Y-%m-%d', hour_ts, 'unixepoch', 'localtime') AS day,
                    up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
                FROM traffic_buckets
                WHERE hour_ts >= ? AND hour_ts <= ? {app_filter}
                UNION ALL
                SELECT
                    day,
                    up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
                FROM traffic_daily_buckets
                WHERE day >= ? AND day <= ? {app_filter}
            )
            GROUP BY day
            ORDER BY day ASC;"
        );
        let mut params: Vec<Value> = vec![Value::from_i64(start_ts), Value::from_i64(end_ts)];
        if let Some(app) = app_id {
            params.push(text(app));
        }
        params.push(text(&start_day));
        params.push(text(&end_day));
        if let Some(app) = app_id {
            params.push(text(app));
        }

        Ok(self
            .query(&sql, params)?
            .iter()
            .map(|row| TrafficDailyBucket {
                app_id: app_id.unwrap_or_default().to_string(),
                day: column_text(row, 0),
                up_bytes: column_int(row, 1),
                down_bytes: column_int(row, 2),
                conn_count: column_int(row, 3),
                via_wg_up: column_int(row, 4),
                via_wg_down: column_int(row, 5),
                off_route_conn: column_int(row, 6),
            })
            .collect())
    }

    /// 直接读取已归档的日桶行（历史查询与压缩校验），按日期升序。
    pub fn compacted_daily_buckets(&self, app_id: Option<&str>) -> Result<Vec<TrafficDailyBucket>, DatabaseError> {
        let (sql, params): (String, Vec<Value>) = match app_id {
            Some(app) => (
                String::from(
                    "SELECT app_id, day, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
                    FROM traffic_daily_buckets
                    WHERE app_id = ?1
                    ORDER BY day ASC;",
                ),
                vec![text(app)],
            ),
            None => (
                String::from(
                    "SELECT app_id, day, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
                    FROM traffic_daily_buckets
                    ORDER BY day ASC, app_id ASC;",
                ),
                Vec::new(),
            ),
        };
        Ok(self
            .query(&sql, params)?
            .iter()
            .map(|row| TrafficDailyBucket {
                app_id: column_text(row, 0),
                day: column_text(row, 1),
                up_bytes: column_int(row, 2),
                down_bytes: column_int(row, 3),
                conn_count: column_int(row, 4),
                via_wg_up: column_int(row, 5),
                via_wg_down: column_int(row, 6),
                off_route_conn: column_int(row, 7),
            })
            .collect())
    }

    /// 范围内流量最大的前 `limit` 个主机。`app_id` 为 `None` 时跨应用合并。
    pub fn top_hosts(
        &self,
        app_id: Option<&str>,
        range: StatsRange,
        limit: usize,
        now: i64,
    ) -> Result<Vec<HostStat>, DatabaseError> {
        let (_, _, start_day, end_day) = self.date_range_bounds(range, now);
        let effective_limit = limit.max(1);
        let app_filter = if app_id.is_some() { "AND app_id = ?" } else { "" };
        let sql = format!(
            "SELECT host, MAX(day), SUM(up_bytes), SUM(down_bytes)
            FROM host_stats
            WHERE day >= ? AND day <= ? {app_filter}
            GROUP BY host
            ORDER BY (SUM(up_bytes) + SUM(down_bytes)) DESC, host ASC
            LIMIT ?;"
        );
        let mut params: Vec<Value> = vec![text(&start_day), text(&end_day)];
        if let Some(app) = app_id {
            params.push(text(app));
        }
        params.push(Value::from_i64(effective_limit as i64));

        Ok(self
            .query(&sql, params)?
            .iter()
            .map(|row| HostStat {
                app_id: app_id.unwrap_or_default().to_string(),
                day: column_text(row, 1),
                host: column_text(row, 0),
                up_bytes: column_int(row, 2),
                down_bytes: column_int(row, 3),
            })
            .collect())
    }
}

/// 告警类型的持久化名称（即 serde 重命名值，与 Swift 版 `rawValue` 一致）。
fn alert_type_name(alert_type: &AlertType) -> String {
    serde_json::to_value(alert_type)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// 由持久化名称还原告警类型；无法识别时返回 `None`。
fn alert_type_from_name(raw: &str) -> Option<AlertType> {
    serde_json::from_value(serde_json::Value::String(raw.to_string())).ok()
}

// ---------------------------------------------------------------------------
// 告警
// ---------------------------------------------------------------------------

impl DatabaseManager {
    /// 插入一条告警，返回带有数据库分配 ID 的记录。
    pub fn insert_alert(&self, alert: &AlertRecord) -> Result<AlertRecord, DatabaseError> {
        run_ignore_rows(
            &self.connection,
            "INSERT INTO alerts (ts, app_id, type, detail) VALUES (?1, ?2, ?3, ?4);",
            vec![
                Value::from_f64(alert.timestamp as f64),
                match &alert.app_id {
                    Some(app_id) => text(app_id),
                    None => Value::Null,
                },
                text(&alert_type_name(&alert.alert_type)),
                text(&alert.detail),
            ],
        )?;
        let rows = self.query("SELECT last_insert_rowid();", Vec::new())?;
        let inserted_id = rows.first().map_or(0, |row| column_int(row, 0));
        Ok(AlertRecord {
            id: inserted_id,
            timestamp: alert.timestamp,
            app_id: alert.app_id.clone(),
            alert_type: alert.alert_type,
            detail: alert.detail.clone(),
        })
    }

    /// 最近的告警，按时间倒序（同一时间按 ID 倒序）。`app_id` 为 `None` 时不过滤应用。
    /// 类型未知的记录会被跳过。
    pub fn recent_alerts(&self, limit: usize, app_id: Option<&str>) -> Result<Vec<AlertRecord>, DatabaseError> {
        let effective_limit = limit.max(1);
        let (sql, params): (String, Vec<Value>) = match app_id {
            Some(app) => (
                String::from(
                    "SELECT id, ts, app_id, type, detail
                    FROM alerts
                    WHERE app_id = ?1
                    ORDER BY ts DESC, id DESC
                    LIMIT ?2;",
                ),
                vec![text(app), Value::from_i64(effective_limit as i64)],
            ),
            None => (
                String::from(
                    "SELECT id, ts, app_id, type, detail
                    FROM alerts
                    ORDER BY ts DESC, id DESC
                    LIMIT ?1;",
                ),
                vec![Value::from_i64(effective_limit as i64)],
            ),
        };
        let mut alerts = Vec::new();
        for row in self.query(&sql, params)? {
            let raw_type = column_text(&row, 3);
            // 与 Swift 版一致：无法识别的类型直接跳过该条记录。
            let Some(alert_type) = alert_type_from_name(&raw_type) else {
                continue;
            };
            alerts.push(AlertRecord {
                id: column_int(&row, 0),
                timestamp: column_real_seconds(&row, 1),
                app_id: column_optional_text(&row, 2),
                alert_type,
                detail: column_text(&row, 4),
            });
        }
        Ok(alerts)
    }

    /// 清空全部告警。
    pub fn clear_alerts(&self) -> Result<(), DatabaseError> {
        self.execute_ignore_rows("DELETE FROM alerts;")
    }

    /// 剥离 URL 协议、路径、查询参数与端口，仅保留主机名或 IP（隐私红线）。
    pub fn sanitize_host_for_storage(raw: &str) -> String {
        let mut value = raw.trim();
        if value.is_empty() {
            return String::new();
        }

        if value.contains("://") {
            if let Some(host) = url_host(value) {
                value = host;
            } else if let Some(cut) = value.find(['/', '?', '#']) {
                value = &value[..cut];
            }
        } else if let Some(cut) = value.find(['/', '?', '#']) {
            value = &value[..cut];
        }

        // 去掉端口；方括号形式的 IPv6 取括号内的地址。
        if let Some(rest) = value.strip_prefix('[') {
            if let Some(close) = rest.find(']') {
                value = &rest[..close];
            }
        } else if value.matches(':').count() == 1 {
            if let Some(colon) = value.rfind(':') {
                value = &value[..colon];
            }
        }

        let mut lowered = value.trim().to_lowercase();
        while lowered.ends_with('.') {
            lowered.pop();
        }
        lowered
    }
}

/// 从 URL 文本中取出主机名（对应 Swift `URL.host`）。仅做轻量解析，不引入 URL 库。
fn url_host(raw: &str) -> Option<&str> {
    let after_scheme = raw.split_once("://")?.1;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split_once(']')?.0
    } else {
        host_port.rsplit_once(':').map_or(host_port, |(host, port)| {
            if port.chars().all(|c| c.is_ascii_digit()) {
                host
            } else {
                host_port
            }
        })
    };
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}
