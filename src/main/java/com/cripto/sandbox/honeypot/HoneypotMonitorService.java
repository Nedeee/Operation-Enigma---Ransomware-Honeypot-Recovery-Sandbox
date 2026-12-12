package com.cripto.sandbox.honeypot;

import com.cripto.sandbox.crypto.CryptoService;
import com.cripto.sandbox.crypto.EntropyAnalyzer;
import com.cripto.sandbox.storage.FileBaselineRecord;
import com.cripto.sandbox.storage.SqliteDatabase;
import com.cripto.sandbox.workspace.CanaryManager;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.ClosedWatchServiceException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardWatchEventKinds;
import java.nio.file.WatchEvent;
import java.nio.file.WatchKey;
import java.nio.file.WatchService;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.IntConsumer;

@Service
public class HoneypotMonitorService {

    static final double ENTROPY_CRITICAL_THRESHOLD = 7.50;
    static final double ENTROPY_JUMP_THRESHOLD = 2.00;
    static final int DEFAULT_READ_ATTEMPTS = 5;
    static final long DEFAULT_READ_RETRY_DELAY_MS = 20L;
    private static final Logger log = LoggerFactory.getLogger(HoneypotMonitorService.class);

    private final CanaryManager canaryManager;
    private final EntropyAnalyzer entropyAnalyzer;
    private final CryptoService cryptoService;
    private final SqliteDatabase sqliteDatabase;
    private final KillSwitch killSwitch;
    private final SseEventHub eventHub;
    private final int readAttempts;
    private final long readRetryDelayMs;
    private final IntConsumer onRetryHook;

    private final Object lifecycleLock = new Object();
    private volatile WatchService watchService;
    private Thread monitorThread;
    private volatile boolean monitoring;
    private volatile Map<String, FileBaselineRecord> baselines;

    @Autowired
    public HoneypotMonitorService(
            CanaryManager canaryManager,
            EntropyAnalyzer entropyAnalyzer,
            CryptoService cryptoService,
            SqliteDatabase sqliteDatabase,
            KillSwitch killSwitch,
            SseEventHub eventHub
    ) {
        this(canaryManager, entropyAnalyzer, cryptoService, sqliteDatabase, killSwitch, eventHub,
                DEFAULT_READ_ATTEMPTS, DEFAULT_READ_RETRY_DELAY_MS, null);
    }

    HoneypotMonitorService(
            CanaryManager canaryManager,
            EntropyAnalyzer entropyAnalyzer,
            CryptoService cryptoService,
            SqliteDatabase sqliteDatabase,
            KillSwitch killSwitch,
            SseEventHub eventHub,
            int readAttempts,
            long readRetryDelayMs,
            IntConsumer onRetryHook
    ) {
        if (readAttempts < 1) {
            throw new IllegalArgumentException("readAttempts must be >= 1");
        }
        if (readRetryDelayMs < 0) {
            throw new IllegalArgumentException("readRetryDelayMs must be >= 0");
        }
        this.canaryManager = Objects.requireNonNull(canaryManager);
        this.entropyAnalyzer = Objects.requireNonNull(entropyAnalyzer);
        this.cryptoService = Objects.requireNonNull(cryptoService);
        this.sqliteDatabase = Objects.requireNonNull(sqliteDatabase);
        this.killSwitch = Objects.requireNonNull(killSwitch);
        this.eventHub = Objects.requireNonNull(eventHub);
        this.readAttempts = readAttempts;
        this.readRetryDelayMs = readRetryDelayMs;
        this.onRetryHook = onRetryHook;
    }

    /** Registers the watch before returning, so no mutation after this call can be missed. */
    public void startMonitoring(Path sandboxDir, Long activeRunId) {
        Objects.requireNonNull(sandboxDir, "sandboxDir must not be null");
        synchronized (lifecycleLock) {
            stopMonitoring();
            WatchService ws = null;
            try {
                ws = FileSystems.getDefault().newWatchService();
                sandboxDir.register(ws,
                        StandardWatchEventKinds.ENTRY_MODIFY,
                        StandardWatchEventKinds.ENTRY_CREATE,
                        StandardWatchEventKinds.ENTRY_DELETE);
            } catch (IOException e) {
                closeQuietly(ws);
                throw new IllegalStateException("Failed to start honeypot monitoring on: " + sandboxDir, e);
            }
            final WatchService service = ws;
            this.watchService = service;
            this.baselines = loadBaselinesSafely();
            this.monitoring = true;
            Thread t = new Thread(() -> runLoop(service, sandboxDir, activeRunId), "honeypot-monitor");
            t.setDaemon(true);
            this.monitorThread = t;
            t.start();
        }
    }

    public void stopMonitoring() {
        Thread t;
        WatchService ws;
        synchronized (lifecycleLock) {
            monitoring = false;
            t = monitorThread;
            ws = watchService;
            monitorThread = null;
            watchService = null;
            baselines = null;
        }
        closeQuietly(ws);
        if (t != null && t != Thread.currentThread()) {
            t.interrupt();
            try {
                t.join(1000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /** Rescans every baseline-tracked canary in the watched dir (used after OVERFLOW). */
    void rescanCanaries(Path dir, Long runId) {
        if (killSwitch.isTripped()) {
            return;
        }
        Map<String, FileBaselineRecord> baselineMap = baselines();
        List<String> trackedCanaries = baselineMap.values().stream()
                .filter(record -> record.canary() || canaryManager.isCanaryFileName(record.fileName()))
                .map(FileBaselineRecord::fileName)
                .toList();
        List<String> canariesToScan = trackedCanaries.isEmpty() ? CanaryManager.CANARY_NAMES : trackedCanaries;

        for (String name : canariesToScan) {
            if (killSwitch.isTripped()) {
                return;
            }
            Path file = dir.resolve(name);
            try {
                evaluateCanaryFile(file, name, runId, true);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (RuntimeException e) {
                log.warn("Canary rescan error on {}", name, e);
            }
        }
    }

    public boolean isMonitoring() {
        return monitoring;
    }

    private void runLoop(WatchService service, Path dir, Long runId) {
        try {
            while (monitoring && this.watchService == service && !Thread.currentThread().isInterrupted()) {
                WatchKey key = service.take();
                for (WatchEvent<?> event : key.pollEvents()) {
                    if (event.kind() == StandardWatchEventKinds.OVERFLOW) {
                        log.warn("WatchService OVERFLOW detected on {}; rescanning canary files", dir);
                        rescanCanaries(dir, runId);
                        continue;
                    }
                    Object ctx = event.context();
                    if (!(ctx instanceof Path rel)) {
                        continue;
                    }
                    String fileName = rel.getFileName().toString();
                    if (!canaryManager.isCanaryFileName(fileName)) {
                        continue;
                    }
                    try {
                        handleCanaryEvent(dir.resolve(fileName), fileName, runId);
                    } catch (RuntimeException e) {
                        log.warn("Error handling canary event for {}", fileName, e);
                    }
                }
                if (!key.reset()) {
                    log.warn("Watch key invalid (directory removed?); honeypot monitor stopping for {}", dir);
                    break;
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (ClosedWatchServiceException e) {
            log.debug("WatchService closed; stopping honeypot monitor for {}", dir);
        } catch (RuntimeException e) {
            log.error("Unexpected error in honeypot monitor loop for {}", dir, e);
        } finally {
            closeQuietly(service);
            synchronized (lifecycleLock) {
                if (this.watchService == service && this.monitorThread == Thread.currentThread()) {
                    this.monitoring = false;
                    this.watchService = null;
                    this.monitorThread = null;
                }
            }
            log.info("Honeypot monitor loop exited for {}", dir);
        }
    }

    void handleCanaryEvent(Path file, String fileName, Long runId) throws InterruptedException {
        evaluateCanaryFile(file, fileName, runId, false);
    }

    private void evaluateCanaryFile(Path file, String fileName, Long runId, boolean requireBaselineDiffForWarning)
            throws InterruptedException {
        if (killSwitch.isTripped()) {
            return;
        }
        byte[] bytes = readBytesWithWindowsRetry(file);
        if (bytes == null) {
            if (!Files.exists(file)) {
                raiseCritical(fileName, 8.0, "CRITICAL_CANARY_DELETED", "CANARY_DELETED", runId,
                        "Canary file " + fileName + " was deleted - ransomware activity suspected.");
            }
            return;
        }
        if (bytes.length == 0) {
            return;
        }

        double entropy = entropyAnalyzer.calculateEntropy(bytes);
        boolean encryptedHeader = bytes.length >= 4
                && bytes[0] == 'C' && bytes[1] == 'S' && bytes[2] == 'I' && bytes[3] == 'M';
        FileBaselineRecord baseline = baselines().get(fileName);
        double baselineEntropy = baseline != null ? baseline.initialEntropy() : 0.0;

        if (entropy >= ENTROPY_CRITICAL_THRESHOLD
                || (encryptedHeader && entropy - baselineEntropy >= ENTROPY_JUMP_THRESHOLD)) {
            raiseCritical(fileName, entropy, "CRITICAL_ENCRYPTION_DETECTED", "ENCRYPTION_DETECTED", runId,
                    String.format("Canary file %s was encrypted (entropy %.2f bits/byte vs baseline %.2f). "
                            + "Kill-switch tripped.", fileName, entropy, baselineEntropy));
            return;
        }
        if (requireBaselineDiffForWarning) {
            if (baseline == null) {
                return;
            }
            boolean modified = bytes.length != baseline.sizeBytes()
                    || (baseline.initialSha256() != null
                        && !baseline.initialSha256().equalsIgnoreCase(cryptoService.sha256Hex(bytes)));
            if (!modified) {
                return;
            }
        }
        if (!killSwitch.isTripped()) {
            String message = String.format(
                    "Canary file %s was edited with normal plaintext content (entropy %.2f bits/byte).",
                    fileName, entropy);
            try {
                sqliteDatabase.insertAlert(runId, fileName, "WARNING", "NORMAL_EDIT_DETECTED", entropy, message);
            } catch (RuntimeException e) {
                log.error("Failed to persist WARNING alert for {}", fileName, e);
            } finally {
                eventHub.publish(buildEvent("HONEYPOT_WARNING", fileName, entropy, message, "WARNING"));
            }
        }
    }

    private Map<String, FileBaselineRecord> baselines() {
        Map<String, FileBaselineRecord> cached = baselines;
        if (cached == null) {
            cached = loadBaselinesSafely();
            baselines = cached;
        }
        return cached;
    }

    private Map<String, FileBaselineRecord> loadBaselinesSafely() {
        try {
            Map<String, FileBaselineRecord> loaded = sqliteDatabase.loadBaselines();
            return loaded != null ? loaded : Map.of();
        } catch (RuntimeException e) {
            log.warn("Failed to load file baselines from SQLite; falling back to empty baselines", e);
            return Map.of();
        }
    }

    private void raiseCritical(String fileName, double entropy, String reason, String eventType,
                               Long runId, String message) {
        if (!killSwitch.trip(fileName, entropy, reason)) {
            return;
        }
        try {
            sqliteDatabase.insertAlert(runId, fileName, "CRITICAL", eventType, entropy, message);
        } catch (RuntimeException e) {
            log.error("Failed to persist CRITICAL alert for {}", fileName, e);
        } finally {
            eventHub.publish(buildEvent("HONEYPOT_ALERT", fileName, entropy, message, "CRITICAL"));
        }
    }

    private SimulationEvent buildEvent(String type, String fileName, double entropy, String message, String severity) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("severity", severity);
        return new SimulationEvent(type, Instant.now().toString(), fileName, entropy, message, payload);
    }

    /**
     * Windows may transiently expose a 0-byte file (or a sharing violation) while a writer truncates and rewrites.
     * Returns null if the file does not exist; may return an empty array if it stays empty after all attempts.
     */
    private byte[] readBytesWithWindowsRetry(Path file) throws InterruptedException {
        byte[] last = null;
        for (int attempt = 1; attempt <= readAttempts; attempt++) {
            boolean retry;
            try {
                if (!Files.exists(file)) {
                    return null;
                }
                last = Files.readAllBytes(file);
                retry = last.length == 0;
            } catch (IOException e) {
                retry = true;
            }
            if (!retry || attempt >= readAttempts) {
                break;
            }
            if (onRetryHook != null) {
                onRetryHook.accept(attempt);
            }
            Thread.sleep(readRetryDelayMs);
        }
        return last;
    }

    private static void closeQuietly(WatchService ws) {
        if (ws != null) {
            try {
                ws.close();
            } catch (IOException ignored) {
                // nothing to do
            }
        }
    }
}
