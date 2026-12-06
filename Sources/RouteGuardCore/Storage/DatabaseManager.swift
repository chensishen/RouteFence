import Foundation
import SQLite3

public enum DatabaseError: Error, LocalizedError, Equatable, Sendable {
    case openFailed(String)
    case prepareFailed(String)
    case stepFailed(String)
    case protectedPathRejected(String)
    case invalidInput(String)
    case encodingFailed(String)
    case decodingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .openFailed(let msg): return "无法打开数据库：\(msg)"
        case .prepareFailed(let msg): return "SQL 编译失败：\(msg)"
        case .stepFailed(let msg): return "SQL 执行失败：\(msg)"
        case .protectedPathRejected(let path): return "安全拒绝将系统或 Clash 受保护路径加入围栏：\(path)"
        case .invalidInput(let msg): return "非法数据库输入：\(msg)"
        case .encodingFailed(let msg): return "数据序列化失败：\(msg)"
        case .decodingFailed(let msg): return "数据反序列化失败：\(msg)"
        }
    }
}

/// 本机 SQLite3（WAL 模式）持久化管理器（actor 串行隔离，零第三方依赖）
public actor DatabaseManager {
    private static let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
    public static let appSettingsKey = "app_settings"

    /// RAII 句柄：独占持有 `sqlite3*`，由 actor 内部独占访问，随 actor 释放自动关闭连接
    private final class ConnectionHandle {
        let pointer: OpaquePointer

        init(pointer: OpaquePointer) {
            self.pointer = pointer
        }

        deinit {
            sqlite3_close_v2(pointer)
        }
    }

    private let connection: ConnectionHandle
    public let path: String

    public init(databaseURL: URL = RouteGuardPaths.databaseURL) throws {
        try self.init(path: databaseURL.path)
    }

    public init(path: String) throws {
        self.path = path
        if path != ":memory:" && !path.isEmpty {
            let parentDir = URL(fileURLWithPath: path).deletingLastPathComponent()
            try FileManager.default.createDirectory(at: parentDir, withIntermediateDirectories: true)
        }

        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(path, &handle, flags, nil)
        guard rc == SQLITE_OK, let opened = handle else {
            let msg = handle.flatMap { String(cString: sqlite3_errmsg($0)) } ?? "sqlite3_open_v2 returned \(rc)"
            if let handle { sqlite3_close(handle) }
            throw DatabaseError.openFailed(msg)
        }

        do {
            try Self.configurePragmas(on: opened)
            try Self.createSchema(on: opened)
        } catch {
            sqlite3_close(opened)
            throw error
        }
        self.connection = ConnectionHandle(pointer: opened)
    }

    public static func inMemory() throws -> DatabaseManager {
        try DatabaseManager(path: ":memory:")
    }

    // MARK: - Date / Bucket Formatting Helpers

    public static func hourTimestamp(for date: Date) -> Int64 {
        let secs = Int64(floor(date.timeIntervalSince1970))
        return (secs / 3600) * 3600
    }

    public static func dayString(for date: Date, timeZone: TimeZone = .current) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = timeZone
        let comps = calendar.dateComponents([.year, .month, .day], from: date)
        let year = comps.year ?? 1970
        let month = comps.month ?? 1
        let day = comps.day ?? 1
        return String(format: "%04d-%02d-%02d", year, month, day)
    }

    // MARK: - Schema & Low-level SQLite Helpers

    private static func configurePragmas(on db: OpaquePointer) throws {
        try executeStatic("PRAGMA journal_mode=WAL;", on: db)
        try executeStatic("PRAGMA foreign_keys=ON;", on: db)
        try executeStatic("PRAGMA busy_timeout=5000;", on: db)
    }

    private static func createSchema(on db: OpaquePointer) throws {
        let statements = [
            """
            CREATE TABLE IF NOT EXISTS managed_apps (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                bundle_id TEXT NOT NULL,
                bundle_path TEXT NOT NULL UNIQUE,
                extra_paths TEXT NOT NULL DEFAULT '[]',
                enabled INTEGER NOT NULL DEFAULT 1,
                block_network INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS traffic_buckets (
                app_id TEXT NOT NULL,
                hour_ts INTEGER NOT NULL,
                up_bytes INTEGER NOT NULL DEFAULT 0,
                down_bytes INTEGER NOT NULL DEFAULT 0,
                conn_count INTEGER NOT NULL DEFAULT 0,
                via_wg_up INTEGER NOT NULL DEFAULT 0,
                via_wg_down INTEGER NOT NULL DEFAULT 0,
                off_route_conn INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (app_id, hour_ts)
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_traffic_buckets_hour_ts ON traffic_buckets(hour_ts);",
            """
            CREATE TABLE IF NOT EXISTS traffic_daily_buckets (
                app_id TEXT NOT NULL,
                day TEXT NOT NULL,
                up_bytes INTEGER NOT NULL DEFAULT 0,
                down_bytes INTEGER NOT NULL DEFAULT 0,
                conn_count INTEGER NOT NULL DEFAULT 0,
                via_wg_up INTEGER NOT NULL DEFAULT 0,
                via_wg_down INTEGER NOT NULL DEFAULT 0,
                off_route_conn INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (app_id, day)
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_traffic_daily_buckets_day ON traffic_daily_buckets(day);",
            """
            CREATE TABLE IF NOT EXISTS host_stats (
                app_id TEXT NOT NULL,
                day TEXT NOT NULL,
                host TEXT NOT NULL,
                up_bytes INTEGER NOT NULL DEFAULT 0,
                down_bytes INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (app_id, day, host)
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_host_stats_day ON host_stats(day);",
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                app_id TEXT,
                type TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            """,
            "CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts DESC);"
        ]
        for sql in statements {
            try executeStatic(sql, on: db)
        }
    }

    private static func executeStatic(_ sql: String, on db: OpaquePointer) throws {
        var errMsg: UnsafeMutablePointer<CChar>?
        let rc = sqlite3_exec(db, sql, nil, nil, &errMsg)
        if rc != SQLITE_OK {
            let msg = errMsg.map { String(cString: $0) } ?? String(cString: sqlite3_errmsg(db))
            if let errMsg { sqlite3_free(errMsg) }
            throw DatabaseError.stepFailed(msg)
        }
    }

    private func requireDB() -> OpaquePointer {
        connection.pointer
    }

    private func execute(_ sql: String) throws {
        let db = requireDB()
        try Self.executeStatic(sql, on: db)
    }

    private func prepare(_ sql: String) throws -> OpaquePointer {
        let db = requireDB()
        var stmt: OpaquePointer?
        let rc = sqlite3_prepare_v2(db, sql, -1, &stmt, nil)
        guard rc == SQLITE_OK, let prepared = stmt else {
            let msg = String(cString: sqlite3_errmsg(db))
            throw DatabaseError.prepareFailed(msg)
        }
        return prepared
    }

    private func bindText(_ stmt: OpaquePointer, index: Int32, value: String) {
        sqlite3_bind_text(stmt, index, value, -1, Self.sqliteTransient)
    }

    private func bindOptionalText(_ stmt: OpaquePointer, index: Int32, value: String?) {
        if let value {
            sqlite3_bind_text(stmt, index, value, -1, Self.sqliteTransient)
        } else {
            sqlite3_bind_null(stmt, index)
        }
    }

    private func columnText(_ stmt: OpaquePointer, index: Int32) -> String {
        guard let cStr = sqlite3_column_text(stmt, index) else { return "" }
        return String(cString: cStr)
    }

    private func columnOptionalText(_ stmt: OpaquePointer, index: Int32) -> String? {
        guard sqlite3_column_type(stmt, index) != SQLITE_NULL,
              let cStr = sqlite3_column_text(stmt, index) else {
            return nil
        }
        return String(cString: cStr)
    }

    private func stepDone(_ stmt: OpaquePointer) throws {
        let db = requireDB()
        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_DONE else {
            let msg = String(cString: sqlite3_errmsg(db))
            throw DatabaseError.stepFailed(msg)
        }
    }

    private func withTransaction<T>(_ body: () throws -> T) throws -> T {
        try execute("BEGIN IMMEDIATE;")
        do {
            let result = try body()
            try execute("COMMIT;")
            return result
        } catch {
            try? execute("ROLLBACK;")
            throw error
        }
    }

    // MARK: - Managed Apps CRUD

    public func fetchApps() throws -> [ManagedApp] {
        let sql = """
        SELECT id, name, bundle_id, bundle_path, extra_paths, enabled, block_network, created_at
        FROM managed_apps
        ORDER BY created_at ASC, name ASC;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }

        var apps: [ManagedApp] = []
        let decoder = JSONDecoder()
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                let id = columnText(stmt, index: 0)
                let name = columnText(stmt, index: 1)
                let bundleID = columnText(stmt, index: 2)
                let bundlePath = columnText(stmt, index: 3)
                let extraJSON = columnText(stmt, index: 4)
                let enabled = sqlite3_column_int(stmt, 5) != 0
                let blockNetwork = sqlite3_column_int(stmt, 6) != 0
                let createdAt = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 7))
                let extraPaths = (try? decoder.decode([String].self, from: Data(extraJSON.utf8))) ?? []
                apps.append(ManagedApp(
                    id: id,
                    name: name,
                    bundleID: bundleID,
                    bundlePath: bundlePath,
                    extraPaths: extraPaths,
                    enabled: enabled,
                    blockNetwork: blockNetwork,
                    createdAt: createdAt
                ))
            } else if rc == SQLITE_DONE {
                break
            } else {
                let msg = String(cString: sqlite3_errmsg(requireDB()))
                throw DatabaseError.stepFailed(msg)
            }
        }
        return apps
    }

    public func fetchApp(id: String) throws -> ManagedApp? {
        let sql = """
        SELECT id, name, bundle_id, bundle_path, extra_paths, enabled, block_network, created_at
        FROM managed_apps
        WHERE id = ?
        LIMIT 1;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: id)

        let rc = sqlite3_step(stmt)
        if rc == SQLITE_ROW {
            let extraJSON = columnText(stmt, index: 4)
            let extraPaths = (try? JSONDecoder().decode([String].self, from: Data(extraJSON.utf8))) ?? []
            return ManagedApp(
                id: columnText(stmt, index: 0),
                name: columnText(stmt, index: 1),
                bundleID: columnText(stmt, index: 2),
                bundlePath: columnText(stmt, index: 3),
                extraPaths: extraPaths,
                enabled: sqlite3_column_int(stmt, 5) != 0,
                blockNetwork: sqlite3_column_int(stmt, 6) != 0,
                createdAt: Date(timeIntervalSince1970: sqlite3_column_double(stmt, 7))
            )
        } else if rc == SQLITE_DONE {
            return nil
        } else {
            let msg = String(cString: sqlite3_errmsg(requireDB()))
            throw DatabaseError.stepFailed(msg)
        }
    }

    public func upsertApp(_ app: ManagedApp) throws {
        let normalizedBundle = AppPathMatcher.normalizePath(app.bundlePath)
        guard !normalizedBundle.isEmpty, normalizedBundle.hasPrefix("/") else {
            throw DatabaseError.invalidInput("应用路径必须为绝对路径：\(app.bundlePath)")
        }
        guard !AppPathMatcher.isProtectedSystemOrClashPath(normalizedBundle) else {
            throw DatabaseError.protectedPathRejected(normalizedBundle)
        }

        var normalizedExtras: [String] = []
        for rawExtra in app.extraPaths {
            let norm = AppPathMatcher.normalizePath(rawExtra)
            guard !norm.isEmpty else { continue }
            guard norm.hasPrefix("/") else {
                throw DatabaseError.invalidInput("扩展路径必须为绝对路径：\(rawExtra)")
            }
            guard !AppPathMatcher.isProtectedSystemOrClashPath(norm) else {
                throw DatabaseError.protectedPathRejected(norm)
            }
            if !normalizedExtras.contains(norm) {
                normalizedExtras.append(norm)
            }
        }

        let extraData: Data
        do {
            extraData = try JSONEncoder().encode(normalizedExtras)
        } catch {
            throw DatabaseError.encodingFailed(error.localizedDescription)
        }
        let extraJSON = String(decoding: extraData, as: UTF8.self)

        let sql = """
        INSERT INTO managed_apps (id, name, bundle_id, bundle_path, extra_paths, enabled, block_network, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            name = excluded.name,
            bundle_id = excluded.bundle_id,
            bundle_path = excluded.bundle_path,
            extra_paths = excluded.extra_paths,
            enabled = excluded.enabled,
            block_network = excluded.block_network;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: app.id)
        bindText(stmt, index: 2, value: app.name)
        bindText(stmt, index: 3, value: app.bundleID)
        bindText(stmt, index: 4, value: normalizedBundle)
        bindText(stmt, index: 5, value: extraJSON)
        sqlite3_bind_int(stmt, 6, app.enabled ? 1 : 0)
        sqlite3_bind_int(stmt, 7, app.blockNetwork ? 1 : 0)
        sqlite3_bind_double(stmt, 8, app.createdAt.timeIntervalSince1970)
        try stepDone(stmt)
    }

    public func setAppEnabled(id: String, enabled: Bool) throws {
        let sql = "UPDATE managed_apps SET enabled = ? WHERE id = ?;"
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_int(stmt, 1, enabled ? 1 : 0)
        bindText(stmt, index: 2, value: id)
        try stepDone(stmt)
    }

    public func updateExtraPaths(id: String, extraPaths: [String]) throws {
        var normalizedExtras: [String] = []
        for rawExtra in extraPaths {
            let norm = AppPathMatcher.normalizePath(rawExtra)
            guard !norm.isEmpty else { continue }
            guard norm.hasPrefix("/") else {
                throw DatabaseError.invalidInput("扩展路径必须为绝对路径：\(rawExtra)")
            }
            guard !AppPathMatcher.isProtectedSystemOrClashPath(norm) else {
                throw DatabaseError.protectedPathRejected(norm)
            }
            if !normalizedExtras.contains(norm) {
                normalizedExtras.append(norm)
            }
        }
        let data: Data
        do {
            data = try JSONEncoder().encode(normalizedExtras)
        } catch {
            throw DatabaseError.encodingFailed(error.localizedDescription)
        }
        let json = String(decoding: data, as: UTF8.self)
        let sql = "UPDATE managed_apps SET extra_paths = ? WHERE id = ?;"
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: json)
        bindText(stmt, index: 2, value: id)
        try stepDone(stmt)
    }

    public func deleteApp(id: String) throws {
        let sql = "DELETE FROM managed_apps WHERE id = ?;"
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: id)
        try stepDone(stmt)
    }

    // MARK: - Settings

    public func loadSettings() throws -> AppSettings {
        guard let rawJSON = try rawSettingValue(forKey: Self.appSettingsKey) else {
            return AppSettings()
        }
        let data = Data(rawJSON.utf8)
        let settings: AppSettings
        do {
            settings = try JSONDecoder().decode(AppSettings.self, from: data)
        } catch {
            throw DatabaseError.decodingFailed(error.localizedDescription)
        }

        // 若旧版数据残留 quit / freeze 或历史 clashSecret 字段，自动回写清洗后的规范 JSON
        if let rawObj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            let legacyAction = (rawObj["onCoreDown"] as? String).map { $0 == "quit" || $0 == "freeze" } ?? false
            let hasLegacySecret = rawObj["clashSecret"] != nil || rawObj["clash_secret"] != nil
            if legacyAction || hasLegacySecret {
                try saveSettings(settings)
            }
        }
        return settings
    }

    public func saveSettings(_ settings: AppSettings) throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data: Data
        do {
            data = try encoder.encode(settings)
        } catch {
            throw DatabaseError.encodingFailed(error.localizedDescription)
        }
        let json = String(decoding: data, as: UTF8.self)
        try setRawSettingValue(json, forKey: Self.appSettingsKey)
    }

    public func rawSettingValue(forKey key: String) throws -> String? {
        let sql = "SELECT value FROM settings WHERE key = ? LIMIT 1;"
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: key)

        let rc = sqlite3_step(stmt)
        if rc == SQLITE_ROW {
            return columnText(stmt, index: 0)
        } else if rc == SQLITE_DONE {
            return nil
        } else {
            let msg = String(cString: sqlite3_errmsg(requireDB()))
            throw DatabaseError.stepFailed(msg)
        }
    }

    internal func setRawSettingValue(_ value: String, forKey key: String) throws {
        let sql = """
        INSERT INTO settings (key, value)
        VALUES (?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: key)
        bindText(stmt, index: 2, value: value)
        try stepDone(stmt)
    }

    // MARK: - Traffic Recording & Compaction

    public func recordTrafficDelta(
        appID: String,
        hourTimestamp: Int64,
        upDelta: Int64,
        downDelta: Int64,
        connDelta: Int64,
        viaWGUp: Int64,
        viaWGDown: Int64,
        offRouteDelta: Int64
    ) throws {
        let up = max(0, upDelta)
        let down = max(0, downDelta)
        let conn = max(0, connDelta)
        let wgUp = max(0, viaWGUp)
        let wgDown = max(0, viaWGDown)
        let off = max(0, offRouteDelta)
        guard up > 0 || down > 0 || conn > 0 || wgUp > 0 || wgDown > 0 || off > 0 else {
            return
        }

        let sql = """
        INSERT INTO traffic_buckets (app_id, hour_ts, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(app_id, hour_ts) DO UPDATE SET
            up_bytes = up_bytes + excluded.up_bytes,
            down_bytes = down_bytes + excluded.down_bytes,
            conn_count = conn_count + excluded.conn_count,
            via_wg_up = via_wg_up + excluded.via_wg_up,
            via_wg_down = via_wg_down + excluded.via_wg_down,
            off_route_conn = off_route_conn + excluded.off_route_conn;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: appID)
        sqlite3_bind_int64(stmt, 2, hourTimestamp)
        sqlite3_bind_int64(stmt, 3, up)
        sqlite3_bind_int64(stmt, 4, down)
        sqlite3_bind_int64(stmt, 5, conn)
        sqlite3_bind_int64(stmt, 6, wgUp)
        sqlite3_bind_int64(stmt, 7, wgDown)
        sqlite3_bind_int64(stmt, 8, off)
        try stepDone(stmt)
    }

    public func recordHostDelta(
        appID: String,
        day: String,
        host: String,
        upDelta: Int64,
        downDelta: Int64
    ) throws {
        let cleanedHost = Self.sanitizeHostForStorage(host)
        guard !cleanedHost.isEmpty else { return }
        let up = max(0, upDelta)
        let down = max(0, downDelta)
        guard up > 0 || down > 0 else { return }

        let sql = """
        INSERT INTO host_stats (app_id, day, host, up_bytes, down_bytes)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(app_id, day, host) DO UPDATE SET
            up_bytes = up_bytes + excluded.up_bytes,
            down_bytes = down_bytes + excluded.down_bytes;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        bindText(stmt, index: 1, value: appID)
        bindText(stmt, index: 2, value: day)
        bindText(stmt, index: 3, value: cleanedHost)
        sqlite3_bind_int64(stmt, 4, up)
        sqlite3_bind_int64(stmt, 5, down)
        try stepDone(stmt)
    }

    /// 压缩早于 `olderThanDays`（默认 90 天）的小时桶，在单事务中聚合写入 `traffic_daily_buckets` 并删除已压缩小时行
    @discardableResult
    public func compactHourlyBuckets(olderThanDays: Int = 90, now: Date = Date()) throws -> Int {
        let cutoffTS = Int64(floor(now.timeIntervalSince1970)) - Int64(max(0, olderThanDays)) * 86_400
        return try withTransaction {
            let db = requireDB()

            let upsertSQL = """
            INSERT INTO traffic_daily_buckets (app_id, day, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn)
            SELECT
                app_id,
                strftime('%Y-%m-%d', hour_ts, 'unixepoch', 'localtime') AS day,
                SUM(up_bytes),
                SUM(down_bytes),
                SUM(conn_count),
                SUM(via_wg_up),
                SUM(via_wg_down),
                SUM(off_route_conn)
            FROM traffic_buckets
            WHERE hour_ts < ?
            GROUP BY app_id, day
            ON CONFLICT(app_id, day) DO UPDATE SET
                up_bytes = up_bytes + excluded.up_bytes,
                down_bytes = down_bytes + excluded.down_bytes,
                conn_count = conn_count + excluded.conn_count,
                via_wg_up = via_wg_up + excluded.via_wg_up,
                via_wg_down = via_wg_down + excluded.via_wg_down,
                off_route_conn = off_route_conn + excluded.off_route_conn;
            """
            let upsertStmt = try prepare(upsertSQL)
            defer { sqlite3_finalize(upsertStmt) }
            sqlite3_bind_int64(upsertStmt, 1, cutoffTS)
            try stepDone(upsertStmt)

            let deleteSQL = "DELETE FROM traffic_buckets WHERE hour_ts < ?;"
            let deleteStmt = try prepare(deleteSQL)
            defer { sqlite3_finalize(deleteStmt) }
            sqlite3_bind_int64(deleteStmt, 1, cutoffTS)
            try stepDone(deleteStmt)

            return Int(sqlite3_changes(db))
        }
    }

    // MARK: - Traffic Query APIs

    private func dateRangeBounds(for range: StatsRange, now: Date) -> (startTS: Int64, endTS: Int64, startDay: String, endDay: String) {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .current
        let startOfToday = calendar.startOfDay(for: now)
        let startDate = calendar.date(byAdding: .day, value: -(range.dayCount - 1), to: startOfToday) ?? startOfToday
        let startTS = Int64(floor(startDate.timeIntervalSince1970))
        let endTS = Int64(ceil(now.timeIntervalSince1970))
        let startDay = Self.dayString(for: startDate)
        let endDay = Self.dayString(for: now)
        return (startTS, endTS, startDay, endDay)
    }

    public func trafficSummary(
        appID: String? = nil,
        range: StatsRange,
        now: Date = Date()
    ) throws -> TrafficSummary {
        let bounds = dateRangeBounds(for: range, now: now)
        let appFilterHourly = appID != nil ? "AND app_id = ?" : ""
        let appFilterDaily = appID != nil ? "AND app_id = ?" : ""
        let sql = """
        SELECT
            COALESCE(SUM(up_bytes), 0),
            COALESCE(SUM(down_bytes), 0),
            COALESCE(SUM(conn_count), 0),
            COALESCE(SUM(via_wg_up), 0),
            COALESCE(SUM(via_wg_down), 0),
            COALESCE(SUM(off_route_conn), 0)
        FROM (
            SELECT up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
            FROM traffic_buckets
            WHERE hour_ts >= ? AND hour_ts <= ? \(appFilterHourly)
            UNION ALL
            SELECT up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
            FROM traffic_daily_buckets
            WHERE day >= ? AND day <= ? \(appFilterDaily)
        );
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        var idx: Int32 = 1
        sqlite3_bind_int64(stmt, idx, bounds.startTS); idx += 1
        sqlite3_bind_int64(stmt, idx, bounds.endTS); idx += 1
        if let appID {
            bindText(stmt, index: idx, value: appID); idx += 1
        }
        bindText(stmt, index: idx, value: bounds.startDay); idx += 1
        bindText(stmt, index: idx, value: bounds.endDay); idx += 1
        if let appID {
            bindText(stmt, index: idx, value: appID); idx += 1
        }

        let rc = sqlite3_step(stmt)
        guard rc == SQLITE_ROW else {
            if rc == SQLITE_DONE {
                return TrafficSummary(appID: appID)
            }
            let msg = String(cString: sqlite3_errmsg(requireDB()))
            throw DatabaseError.stepFailed(msg)
        }
        return TrafficSummary(
            appID: appID,
            upBytes: sqlite3_column_int64(stmt, 0),
            downBytes: sqlite3_column_int64(stmt, 1),
            connCount: sqlite3_column_int64(stmt, 2),
            viaWGUp: sqlite3_column_int64(stmt, 3),
            viaWGDown: sqlite3_column_int64(stmt, 4),
            offRouteConn: sqlite3_column_int64(stmt, 5)
        )
    }

    public func hourlyBuckets(
        appID: String? = nil,
        since: Date,
        until: Date = Date()
    ) throws -> [TrafficBucket] {
        let sinceTS = Int64(floor(since.timeIntervalSince1970))
        let untilTS = Int64(ceil(until.timeIntervalSince1970))
        let sql: String
        if appID != nil {
            sql = """
            SELECT app_id, hour_ts, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
            FROM traffic_buckets
            WHERE app_id = ? AND hour_ts >= ? AND hour_ts <= ?
            ORDER BY hour_ts ASC;
            """
        } else {
            sql = """
            SELECT '', hour_ts, SUM(up_bytes), SUM(down_bytes), SUM(conn_count), SUM(via_wg_up), SUM(via_wg_down), SUM(off_route_conn)
            FROM traffic_buckets
            WHERE hour_ts >= ? AND hour_ts <= ?
            GROUP BY hour_ts
            ORDER BY hour_ts ASC;
            """
        }

        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        if let appID {
            bindText(stmt, index: 1, value: appID)
            sqlite3_bind_int64(stmt, 2, sinceTS)
            sqlite3_bind_int64(stmt, 3, untilTS)
        } else {
            sqlite3_bind_int64(stmt, 1, sinceTS)
            sqlite3_bind_int64(stmt, 2, untilTS)
        }

        var buckets: [TrafficBucket] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                buckets.append(TrafficBucket(
                    appID: columnText(stmt, index: 0),
                    hourTimestamp: sqlite3_column_int64(stmt, 1),
                    upBytes: sqlite3_column_int64(stmt, 2),
                    downBytes: sqlite3_column_int64(stmt, 3),
                    connCount: sqlite3_column_int64(stmt, 4),
                    viaWGUp: sqlite3_column_int64(stmt, 5),
                    viaWGDown: sqlite3_column_int64(stmt, 6),
                    offRouteConn: sqlite3_column_int64(stmt, 7)
                ))
            } else if rc == SQLITE_DONE {
                break
            } else {
                let msg = String(cString: sqlite3_errmsg(requireDB()))
                throw DatabaseError.stepFailed(msg)
            }
        }
        return buckets
    }

    public func dailyBuckets(
        appID: String? = nil,
        range: StatsRange,
        now: Date = Date()
    ) throws -> [TrafficDailyBucket] {
        let bounds = dateRangeBounds(for: range, now: now)
        let appFilter = appID != nil ? "AND app_id = ?" : ""
        let sql = """
        SELECT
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
            WHERE hour_ts >= ? AND hour_ts <= ? \(appFilter)
            UNION ALL
            SELECT
                day,
                up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
            FROM traffic_daily_buckets
            WHERE day >= ? AND day <= ? \(appFilter)
        )
        GROUP BY day
        ORDER BY day ASC;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        var idx: Int32 = 1
        sqlite3_bind_int64(stmt, idx, bounds.startTS); idx += 1
        sqlite3_bind_int64(stmt, idx, bounds.endTS); idx += 1
        if let appID {
            bindText(stmt, index: idx, value: appID); idx += 1
        }
        bindText(stmt, index: idx, value: bounds.startDay); idx += 1
        bindText(stmt, index: idx, value: bounds.endDay); idx += 1
        if let appID {
            bindText(stmt, index: idx, value: appID); idx += 1
        }

        var result: [TrafficDailyBucket] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                result.append(TrafficDailyBucket(
                    appID: appID ?? "",
                    day: columnText(stmt, index: 0),
                    upBytes: sqlite3_column_int64(stmt, 1),
                    downBytes: sqlite3_column_int64(stmt, 2),
                    connCount: sqlite3_column_int64(stmt, 3),
                    viaWGUp: sqlite3_column_int64(stmt, 4),
                    viaWGDown: sqlite3_column_int64(stmt, 5),
                    offRouteConn: sqlite3_column_int64(stmt, 6)
                ))
            } else if rc == SQLITE_DONE {
                break
            } else {
                let msg = String(cString: sqlite3_errmsg(requireDB()))
                throw DatabaseError.stepFailed(msg)
            }
        }
        return result
    }

    /// 直接读取已归档的 `traffic_daily_buckets` 行（用于历史查询与压缩校验）
    public func compactedDailyBuckets(appID: String? = nil) throws -> [TrafficDailyBucket] {
        let sql: String
        if appID != nil {
            sql = """
            SELECT app_id, day, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
            FROM traffic_daily_buckets
            WHERE app_id = ?
            ORDER BY day ASC;
            """
        } else {
            sql = """
            SELECT app_id, day, up_bytes, down_bytes, conn_count, via_wg_up, via_wg_down, off_route_conn
            FROM traffic_daily_buckets
            ORDER BY day ASC, app_id ASC;
            """
        }
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        if let appID {
            bindText(stmt, index: 1, value: appID)
        }
        var rows: [TrafficDailyBucket] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                rows.append(TrafficDailyBucket(
                    appID: columnText(stmt, index: 0),
                    day: columnText(stmt, index: 1),
                    upBytes: sqlite3_column_int64(stmt, 2),
                    downBytes: sqlite3_column_int64(stmt, 3),
                    connCount: sqlite3_column_int64(stmt, 4),
                    viaWGUp: sqlite3_column_int64(stmt, 5),
                    viaWGDown: sqlite3_column_int64(stmt, 6),
                    offRouteConn: sqlite3_column_int64(stmt, 7)
                ))
            } else if rc == SQLITE_DONE {
                break
            } else {
                let msg = String(cString: sqlite3_errmsg(requireDB()))
                throw DatabaseError.stepFailed(msg)
            }
        }
        return rows
    }

    public func topHosts(
        appID: String? = nil,
        range: StatsRange,
        limit: Int = 10,
        now: Date = Date()
    ) throws -> [HostStat] {
        let bounds = dateRangeBounds(for: range, now: now)
        let effectiveLimit = max(1, limit)
        let appFilter = appID != nil ? "AND app_id = ?" : ""
        let sql = """
        SELECT host, MAX(day), SUM(up_bytes), SUM(down_bytes)
        FROM host_stats
        WHERE day >= ? AND day <= ? \(appFilter)
        GROUP BY host
        ORDER BY (SUM(up_bytes) + SUM(down_bytes)) DESC, host ASC
        LIMIT ?;
        """
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        var idx: Int32 = 1
        bindText(stmt, index: idx, value: bounds.startDay); idx += 1
        bindText(stmt, index: idx, value: bounds.endDay); idx += 1
        if let appID {
            bindText(stmt, index: idx, value: appID); idx += 1
        }
        sqlite3_bind_int64(stmt, idx, Int64(effectiveLimit))

        var hosts: [HostStat] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                hosts.append(HostStat(
                    appID: appID ?? "",
                    day: columnText(stmt, index: 1),
                    host: columnText(stmt, index: 0),
                    upBytes: sqlite3_column_int64(stmt, 2),
                    downBytes: sqlite3_column_int64(stmt, 3)
                ))
            } else if rc == SQLITE_DONE {
                break
            } else {
                let msg = String(cString: sqlite3_errmsg(requireDB()))
                throw DatabaseError.stepFailed(msg)
            }
        }
        return hosts
    }

    public func clearTrafficStats() throws {
        try withTransaction {
            try execute("DELETE FROM traffic_buckets;")
            try execute("DELETE FROM traffic_daily_buckets;")
            try execute("DELETE FROM host_stats;")
        }
    }

    // MARK: - Alerts

    @discardableResult
    public func insertAlert(_ alert: AlertRecord) throws -> AlertRecord {
        let db = requireDB()
        let sql = "INSERT INTO alerts (ts, app_id, type, detail) VALUES (?, ?, ?, ?);"
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_double(stmt, 1, alert.timestamp.timeIntervalSince1970)
        bindOptionalText(stmt, index: 2, value: alert.appID)
        bindText(stmt, index: 3, value: alert.type.rawValue)
        bindText(stmt, index: 4, value: alert.detail)
        try stepDone(stmt)
        let insertedID = sqlite3_last_insert_rowid(db)
        return AlertRecord(
            id: insertedID,
            timestamp: alert.timestamp,
            appID: alert.appID,
            type: alert.type,
            detail: alert.detail
        )
    }

    public func recentAlerts(limit: Int = 100, appID: String? = nil) throws -> [AlertRecord] {
        let effectiveLimit = max(1, limit)
        let sql: String
        if appID != nil {
            sql = """
            SELECT id, ts, app_id, type, detail
            FROM alerts
            WHERE app_id = ?
            ORDER BY ts DESC, id DESC
            LIMIT ?;
            """
        } else {
            sql = """
            SELECT id, ts, app_id, type, detail
            FROM alerts
            ORDER BY ts DESC, id DESC
            LIMIT ?;
            """
        }
        let stmt = try prepare(sql)
        defer { sqlite3_finalize(stmt) }
        if let appID {
            bindText(stmt, index: 1, value: appID)
            sqlite3_bind_int64(stmt, 2, Int64(effectiveLimit))
        } else {
            sqlite3_bind_int64(stmt, 1, Int64(effectiveLimit))
        }

        var alerts: [AlertRecord] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                let id = sqlite3_column_int64(stmt, 0)
                let ts = Date(timeIntervalSince1970: sqlite3_column_double(stmt, 1))
                let recAppID = columnOptionalText(stmt, index: 2)
                let rawType = columnText(stmt, index: 3)
                let detail = columnText(stmt, index: 4)
                guard let type = AlertType(rawValue: rawType) else { continue }
                alerts.append(AlertRecord(id: id, timestamp: ts, appID: recAppID, type: type, detail: detail))
            } else if rc == SQLITE_DONE {
                break
            } else {
                let msg = String(cString: sqlite3_errmsg(requireDB()))
                throw DatabaseError.stepFailed(msg)
            }
        }
        return alerts
    }

    public func clearAlerts() throws {
        try execute("DELETE FROM alerts;")
    }

    // MARK: - Privacy Sanitization

    /// 剥离 URL 协议、路径、查询参数与端口，仅保留主机名或 IP（隐私红线）
    public static func sanitizeHostForStorage(_ raw: String) -> String {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return "" }

        if value.contains("://"), let url = URL(string: value), let host = url.host, !host.isEmpty {
            value = host
        } else {
            if let cut = value.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) {
                value = String(value[..<cut])
            }
            if value.hasPrefix("["), let closeBracket = value.firstIndex(of: "]") {
                value = String(value[value.index(after: value.startIndex)..<closeBracket])
            } else {
                let colonCount = value.filter { $0 == ":" }.count
                if colonCount == 1, let colon = value.lastIndex(of: ":") {
                    value = String(value[..<colon])
                }
            }
        }

        value = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while value.hasSuffix(".") {
            value.removeLast()
        }
        return value
    }
}
