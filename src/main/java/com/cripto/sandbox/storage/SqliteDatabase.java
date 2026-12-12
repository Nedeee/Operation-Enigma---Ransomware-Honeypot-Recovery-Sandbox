package com.cripto.sandbox.storage;

import com.cripto.sandbox.crypto.RsaKeyPairPem;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Repository;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

@Repository
public class SqliteDatabase {

    private final String jdbcUrl;

    @Autowired
    public SqliteDatabase(@Value("${sandbox.db.path:./data/crypto_sandbox.db}") String dbPath) {
        Objects.requireNonNull(dbPath, "dbPath must not be null");
        Path normalized = Path.of(dbPath).toAbsolutePath().normalize();
        Path parent = normalized.getParent();
        if (parent != null) {
            try {
                Files.createDirectories(parent);
            } catch (IOException e) {
                throw new UncheckedIOException("Failed to create parent directory for SQLite database: " + parent, e);
            }
        }
        this.jdbcUrl = "jdbc:sqlite:" + normalized;
        initializeSchema();
    }

    private synchronized void initializeSchema() {
        try (Connection conn = openConnection();
             Statement stmt = conn.createStatement()) {
            try {
                stmt.execute("PRAGMA journal_mode = WAL");
            } catch (SQLException ignored) {
                // WAL may be unsupported on certain filesystems; continue with default journal mode.
            }
            stmt.execute("""
                    CREATE TABLE IF NOT EXISTS file_baselines (
                        file_name TEXT PRIMARY KEY,
                        is_canary INTEGER NOT NULL,
                        size_bytes INTEGER NOT NULL,
                        initial_sha256 TEXT NOT NULL,
                        initial_entropy REAL NOT NULL
                    )
                    """);
            stmt.execute("""
                    CREATE TABLE IF NOT EXISTS rsa_keys (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        key_id TEXT NOT NULL UNIQUE,
                        public_key_pem TEXT NOT NULL,
                        private_key_pem TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """);
            stmt.execute("""
                    CREATE TABLE IF NOT EXISTS simulation_runs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        started_at TEXT NOT NULL,
                        honeypot_enabled INTEGER NOT NULL,
                        status TEXT NOT NULL,
                        total_files INTEGER NOT NULL,
                        encrypted_files INTEGER NOT NULL DEFAULT 0,
                        saved_files INTEGER NOT NULL DEFAULT 0,
                        reaction_time_ms INTEGER,
                        key_id TEXT,
                        wrapped_aes_key_base64 TEXT
                    )
                    """);
            stmt.execute("""
                    CREATE TABLE IF NOT EXISTS honeypot_alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        run_id INTEGER,
                        triggered_at TEXT NOT NULL,
                        file_name TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        measured_entropy REAL NOT NULL,
                        message TEXT NOT NULL
                    )
                    """);
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to initialize SQLite schema", e);
        }
    }

    public synchronized void saveBaselines(List<FileBaselineRecord> baselines) {
        List<FileBaselineRecord> items = baselines == null ? List.of() : baselines;
        try (Connection conn = openConnection()) {
            conn.setAutoCommit(false);
            try {
                try (Statement clearStmt = conn.createStatement()) {
                    clearStmt.executeUpdate("DELETE FROM file_baselines");
                }
                String sql = """
                        INSERT INTO file_baselines (file_name, is_canary, size_bytes, initial_sha256, initial_entropy)
                        VALUES (?, ?, ?, ?, ?)
                        """;
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    for (FileBaselineRecord record : items) {
                        ps.setString(1, record.fileName());
                        ps.setInt(2, record.canary() ? 1 : 0);
                        ps.setLong(3, record.sizeBytes());
                        ps.setString(4, record.initialSha256());
                        ps.setDouble(5, record.initialEntropy());
                        ps.addBatch();
                    }
                    ps.executeBatch();
                }
                conn.commit();
            } catch (SQLException e) {
                conn.rollback();
                throw e;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to save file baselines in SQLite", e);
        }
    }

    public synchronized Map<String, FileBaselineRecord> loadBaselines() {
        String sql = """
                SELECT file_name, is_canary, size_bytes, initial_sha256, initial_entropy
                FROM file_baselines
                ORDER BY file_name ASC
                """;
        Map<String, FileBaselineRecord> result = new LinkedHashMap<>();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                FileBaselineRecord record = new FileBaselineRecord(
                        rs.getString("file_name"),
                        rs.getInt("is_canary") != 0,
                        rs.getLong("size_bytes"),
                        rs.getString("initial_sha256"),
                        rs.getDouble("initial_entropy")
                );
                result.put(record.fileName(), record);
            }
            return Collections.unmodifiableMap(result);
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to load file baselines from SQLite", e);
        }
    }

    public synchronized void saveRsaKeyPair(RsaKeyPairPem keyPair) {
        Objects.requireNonNull(keyPair, "keyPair must not be null");
        String sql = """
                INSERT OR REPLACE INTO rsa_keys (key_id, public_key_pem, private_key_pem, created_at)
                VALUES (?, ?, ?, ?)
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, keyPair.keyId());
            ps.setString(2, keyPair.publicKeyPem());
            ps.setString(3, keyPair.privateKeyPem());
            ps.setString(4, Instant.now().toString());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to save RSA key pair in SQLite", e);
        }
    }

    public synchronized Optional<RsaKeyPairPem> findLatestRsaKeyPair() {
        String sql = """
                SELECT key_id, public_key_pem, private_key_pem
                FROM rsa_keys
                ORDER BY id DESC
                LIMIT 1
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            if (rs.next()) {
                return Optional.of(new RsaKeyPairPem(
                        rs.getString("key_id"),
                        rs.getString("public_key_pem"),
                        rs.getString("private_key_pem")
                ));
            }
            return Optional.empty();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to load latest RSA key pair from SQLite", e);
        }
    }

    public synchronized Optional<RsaKeyPairPem> findRsaKeyPairById(String keyId) {
        if (keyId == null || keyId.isBlank()) {
            return Optional.empty();
        }
        String sql = """
                SELECT key_id, public_key_pem, private_key_pem
                FROM rsa_keys
                WHERE key_id = ?
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, keyId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(new RsaKeyPairPem(
                            rs.getString("key_id"),
                            rs.getString("public_key_pem"),
                            rs.getString("private_key_pem")
                    ));
                }
                return Optional.empty();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to find RSA key pair by ID in SQLite: " + keyId, e);
        }
    }

    public synchronized long insertSimulationRun(
            boolean honeypotEnabled,
            int totalFiles,
            String keyId,
            String wrappedAesKeyBase64
    ) {
        String sql = """
                INSERT INTO simulation_runs (
                    started_at, honeypot_enabled, status, total_files, encrypted_files, saved_files, key_id, wrapped_aes_key_base64
                ) VALUES (?, ?, ?, ?, 0, 0, ?, ?)
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setString(1, Instant.now().toString());
            ps.setInt(2, honeypotEnabled ? 1 : 0);
            ps.setString(3, "RUNNING");
            ps.setInt(4, totalFiles);
            ps.setString(5, keyId);
            ps.setString(6, wrappedAesKeyBase64);
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (keys.next()) {
                    return keys.getLong(1);
                }
                throw new IllegalStateException("SQLite did not return a generated key for simulation_runs");
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to insert simulation run in SQLite", e);
        }
    }

    public synchronized void completeSimulationRun(
            long runId,
            String status,
            int encryptedFiles,
            int savedFiles,
            Long reactionTimeMs
    ) {
        String sql = """
                UPDATE simulation_runs
                SET status = ?, encrypted_files = ?, saved_files = ?, reaction_time_ms = ?
                WHERE id = ?
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, status);
            ps.setInt(2, encryptedFiles);
            ps.setInt(3, savedFiles);
            if (reactionTimeMs == null) {
                ps.setNull(4, Types.INTEGER);
            } else {
                ps.setLong(4, reactionTimeMs);
            }
            ps.setLong(5, runId);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to complete simulation run in SQLite: " + runId, e);
        }
    }

    public synchronized void updateRunStatus(long runId, String status) {
        String sql = "UPDATE simulation_runs SET status = ? WHERE id = ?";
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, status);
            ps.setLong(2, runId);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to update simulation run status in SQLite: " + runId, e);
        }
    }

    public synchronized Optional<SimulationRunRecord> findLatestRun() {
        String sql = """
                SELECT id, started_at, honeypot_enabled, status, total_files, encrypted_files, saved_files,
                       reaction_time_ms, key_id, wrapped_aes_key_base64
                FROM simulation_runs
                ORDER BY id DESC
                LIMIT 1
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            if (rs.next()) {
                return Optional.of(mapSimulationRun(rs));
            }
            return Optional.empty();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to find latest simulation run in SQLite", e);
        }
    }

    public synchronized Optional<SimulationRunRecord> findRunById(long runId) {
        String sql = """
                SELECT id, started_at, honeypot_enabled, status, total_files, encrypted_files, saved_files,
                       reaction_time_ms, key_id, wrapped_aes_key_base64
                FROM simulation_runs
                WHERE id = ?
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, runId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapSimulationRun(rs));
                }
                return Optional.empty();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to find simulation run by ID in SQLite: " + runId, e);
        }
    }

    public synchronized List<SimulationRunRecord> listRecentRuns(int limit) {
        if (limit <= 0) {
            return List.of();
        }
        String sql = """
                SELECT id, started_at, honeypot_enabled, status, total_files, encrypted_files, saved_files,
                       reaction_time_ms, key_id, wrapped_aes_key_base64
                FROM simulation_runs
                ORDER BY id DESC
                LIMIT ?
                """;
        List<SimulationRunRecord> runs = new ArrayList<>();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, limit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    runs.add(mapSimulationRun(rs));
                }
            }
            return Collections.unmodifiableList(runs);
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to list recent simulation runs from SQLite", e);
        }
    }

    public synchronized HoneypotAlertRecord insertAlert(
            Long runId,
            String fileName,
            String severity,
            String eventType,
            double measuredEntropy,
            String message
    ) {
        String triggeredAt = Instant.now().toString();
        String sql = """
                INSERT INTO honeypot_alerts (
                    run_id, triggered_at, file_name, severity, event_type, measured_entropy, message
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            if (runId == null) {
                ps.setNull(1, Types.INTEGER);
            } else {
                ps.setLong(1, runId);
            }
            ps.setString(2, triggeredAt);
            ps.setString(3, fileName);
            ps.setString(4, severity);
            ps.setString(5, eventType);
            ps.setDouble(6, measuredEntropy);
            ps.setString(7, message);
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (keys.next()) {
                    long id = keys.getLong(1);
                    return new HoneypotAlertRecord(
                            id,
                            runId,
                            triggeredAt,
                            fileName,
                            severity,
                            eventType,
                            measuredEntropy,
                            message
                    );
                }
                throw new IllegalStateException("SQLite did not return a generated key for honeypot_alerts");
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to insert honeypot alert in SQLite", e);
        }
    }

    public synchronized List<HoneypotAlertRecord> listRecentAlerts(int limit) {
        if (limit <= 0) {
            return List.of();
        }
        String sql = """
                SELECT id, run_id, triggered_at, file_name, severity, event_type, measured_entropy, message
                FROM honeypot_alerts
                ORDER BY id DESC
                LIMIT ?
                """;
        List<HoneypotAlertRecord> alerts = new ArrayList<>();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, limit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    alerts.add(mapAlert(rs));
                }
            }
            return Collections.unmodifiableList(alerts);
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to list recent honeypot alerts from SQLite", e);
        }
    }

    private Connection openConnection() throws SQLException {
        Connection conn = DriverManager.getConnection(jdbcUrl);
        try (Statement pragma = conn.createStatement()) {
            pragma.execute("PRAGMA busy_timeout = 5000");
        }
        return conn;
    }

    private static SimulationRunRecord mapSimulationRun(ResultSet rs) throws SQLException {
        long rt = rs.getLong("reaction_time_ms");
        Long reactionTimeMs = rs.wasNull() ? null : rt;
        return new SimulationRunRecord(
                rs.getLong("id"),
                rs.getString("started_at"),
                rs.getInt("honeypot_enabled") != 0,
                rs.getString("status"),
                rs.getInt("total_files"),
                rs.getInt("encrypted_files"),
                rs.getInt("saved_files"),
                reactionTimeMs,
                rs.getString("key_id"),
                rs.getString("wrapped_aes_key_base64")
        );
    }

    private static HoneypotAlertRecord mapAlert(ResultSet rs) throws SQLException {
        long rid = rs.getLong("run_id");
        Long runId = rs.wasNull() ? null : rid;
        return new HoneypotAlertRecord(
                rs.getLong("id"),
                runId,
                rs.getString("triggered_at"),
                rs.getString("file_name"),
                rs.getString("severity"),
                rs.getString("event_type"),
                rs.getDouble("measured_entropy"),
                rs.getString("message")
        );
    }
}
