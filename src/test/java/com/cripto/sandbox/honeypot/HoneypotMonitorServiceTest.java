package com.cripto.sandbox.honeypot;

import com.cripto.sandbox.crypto.CryptoService;
import com.cripto.sandbox.crypto.EntropyAnalyzer;
import com.cripto.sandbox.storage.FileBaselineRecord;
import com.cripto.sandbox.storage.HoneypotAlertRecord;
import com.cripto.sandbox.storage.SqliteDatabase;
import com.cripto.sandbox.workspace.CanaryManager;
import com.cripto.sandbox.workspace.SandboxGuard;
import com.cripto.sandbox.workspace.SandboxWorkspaceService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.function.IntConsumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HoneypotMonitorServiceTest {

    private static final String CANARY = "!00_admin_keys.txt";

    private HoneypotMonitorService monitor;
    private KillSwitch killSwitch;
    private SseEventHub hub;
    private SqliteDatabase db;
    private CryptoService crypto;
    private EntropyAnalyzer entropy;
    private CanaryManager canaryManager;
    private Path sandboxDir;
    private final List<SimulationEvent> events = new CopyOnWriteArrayList<>();

    private volatile boolean failInsertAlert;
    private final AtomicInteger loadBaselinesCalls = new AtomicInteger(0);

    private void setUp(Path tempDir) {
        setUp(tempDir, true);
    }

    private void setUp(Path tempDir, boolean start) {
        loadBaselinesCalls.set(0);
        failInsertAlert = false;
        events.clear();
        db = new SqliteDatabase(tempDir.resolve("data/monitor.db").toString()) {
            @Override
            public synchronized Map<String, FileBaselineRecord> loadBaselines() {
                loadBaselinesCalls.incrementAndGet();
                return super.loadBaselines();
            }

            @Override
            public synchronized HoneypotAlertRecord insertAlert(Long runId, String fileName, String severity,
                                                                String eventType, double measuredEntropy, String message) {
                if (failInsertAlert) {
                    throw new IllegalStateException("simulated db failure");
                }
                return super.insertAlert(runId, fileName, severity, eventType, measuredEntropy, message);
            }
        };
        crypto = new CryptoService();
        canaryManager = new CanaryManager();
        entropy = new EntropyAnalyzer();
        SandboxWorkspaceService ws = new SandboxWorkspaceService(
                tempDir.resolve("sandbox_vault").toString(),
                tempDir.toString(),
                new SandboxGuard(),
                canaryManager,
                crypto,
                entropy,
                db);
        ws.resetAndSeedDemoSandbox(true);
        sandboxDir = ws.getSandboxDir();
        killSwitch = new KillSwitch();
        hub = new SseEventHub();
        hub.addListener(events::add);
        monitor = new HoneypotMonitorService(canaryManager, entropy, crypto, db, killSwitch, hub);
        loadBaselinesCalls.set(0);
        if (start) {
            monitor.startMonitoring(sandboxDir, null);
        }
    }

    private static byte[] encryptedLookingPayload() {
        byte[] payload = new byte[9 * 1024];
        new SecureRandom().nextBytes(payload);
        payload[0] = 'C';
        payload[1] = 'S';
        payload[2] = 'I';
        payload[3] = 'M';
        return payload;
    }

    @AfterEach
    void tearDown() {
        if (monitor != null) {
            monitor.stopMonitoring();
        }
    }

    private static boolean waitFor(BooleanSupplier condition, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (condition.getAsBoolean()) {
                return true;
            }
            Thread.sleep(10);
        }
        return condition.getAsBoolean();
    }

    private boolean hasEvent(String type) {
        return events.stream().anyMatch(e -> type.equals(e.type()));
    }

    @Test
    void normalPlaintextEditOnCanaryEmitsWarningWithoutTrippingKillSwitch(@TempDir Path tempDir) throws Exception {
        setUp(tempDir);
        assertTrue(monitor.isMonitoring());
        int baselineLoadsAfterStart = loadBaselinesCalls.get();
        assertEquals(1, baselineLoadsAfterStart, "baselines should be loaded once at startMonitoring");

        canaryManager.simulateNormalEdit(sandboxDir);

        assertTrue(waitFor(() -> hasEvent("HONEYPOT_WARNING"), 3000), "expected HONEYPOT_WARNING");
        // Let any trailing duplicate MODIFY events be processed before asserting the negative.
        Thread.sleep(200);
        assertFalse(killSwitch.isTripped());
        assertFalse(hasEvent("HONEYPOT_ALERT"));
        SimulationEvent warning = events.stream().filter(e -> "HONEYPOT_WARNING".equals(e.type())).findFirst().orElseThrow();
        assertEquals(CANARY, warning.fileName());
        assertNotNull(warning.entropy());
        assertTrue(warning.entropy() < 7.50);
        assertTrue(db.listRecentAlerts(20).stream().anyMatch(a -> "WARNING".equals(a.severity())));
        assertTrue(db.listRecentAlerts(20).stream().noneMatch(a -> "CRITICAL".equals(a.severity())));
        assertEquals(baselineLoadsAfterStart, loadBaselinesCalls.get(),
                "baselines must be cached and not re-queried on file events");
    }

    @Test
    void encryptingCanaryFileTripsKillSwitchAndInterruptsWorkerThread(@TempDir Path tempDir) throws Exception {
        setUp(tempDir);
        AtomicBoolean interrupted = new AtomicBoolean(false);
        Thread worker = new Thread(() -> {
            try {
                Thread.sleep(30_000);
            } catch (InterruptedException e) {
                interrupted.set(true);
            }
        }, "test-worker");
        worker.setDaemon(true);
        worker.start();
        killSwitch.attachWorker(worker);

        crypto.encryptFileInPlace(sandboxDir.resolve(CANARY), crypto.generateAes256Key());

        assertTrue(waitFor(killSwitch::isTripped, 3000), "kill-switch should trip");
        assertTrue(killSwitch.getMeasuredEntropy() > 7.50, "entropy was " + killSwitch.getMeasuredEntropy());
        assertEquals(CANARY, killSwitch.getTriggeredFile());
        assertEquals("CRITICAL_ENCRYPTION_DETECTED", killSwitch.getReason());
        assertTrue(waitFor(interrupted::get, 2000), "worker should be interrupted");
        assertTrue(waitFor(() -> hasEvent("HONEYPOT_ALERT"), 2000));
        assertTrue(waitFor(() -> db.listRecentAlerts(20).stream()
                .anyMatch(a -> "CRITICAL".equals(a.severity()) && CANARY.equals(a.fileName())), 2000));
        assertTrue(killSwitch.computeReactionMs(System.currentTimeMillis() - 100) >= 0);
    }

    @Test
    void transientZeroByteTruncationBeforeEncryptedWriteStillTripsKillSwitch(@TempDir Path tempDir) throws Exception {
        setUp(tempDir);
        Path canary = sandboxDir.resolve(CANARY);
        Files.write(canary, new byte[0], StandardOpenOption.TRUNCATE_EXISTING);
        Thread.sleep(25);
        Files.write(canary, encryptedLookingPayload());

        assertTrue(waitFor(killSwitch::isTripped, 3000), "kill-switch should trip after transient truncation");
        assertTrue(killSwitch.getMeasuredEntropy() > 7.50);
        assertTrue(db.listRecentAlerts(20).stream().anyMatch(a -> "CRITICAL".equals(a.severity())));
    }

    @Test
    void readRetryIsRequiredToCatchDelayedEncryptedWriteAfterZeroByteTruncation(@TempDir Path tempDir) throws Exception {
        setUp(tempDir, false);
        Path canary = sandboxDir.resolve(CANARY);
        byte[] payload = encryptedLookingPayload();

        // Truncate canary to 0 bytes; payload will only arrive after attempt 2 reads 0 bytes.
        Files.write(canary, new byte[0], StandardOpenOption.TRUNCATE_EXISTING);
        AtomicInteger retryCount = new AtomicInteger(0);
        IntConsumer delayedWriteOnSecondRetry = attempt -> {
            retryCount.incrementAndGet();
            if (attempt == 2) {
                try {
                    Files.write(canary, payload);
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
        };

        // 1-attempt variant cannot retry after seeing the initial 0-byte read, so it misses the delayed write.
        HoneypotMonitorService singleAttemptMonitor = new HoneypotMonitorService(
                canaryManager, entropy, crypto, db, killSwitch, hub,
                1, HoneypotMonitorService.DEFAULT_READ_RETRY_DELAY_MS, delayedWriteOnSecondRetry);
        singleAttemptMonitor.handleCanaryEvent(canary, CANARY, null);
        assertFalse(killSwitch.isTripped(), "1-attempt monitor must not trip on initial 0-byte read");
        assertEquals(0, retryCount.get(), "1-attempt monitor must not retry");

        // Default 5 x 20ms monitor retries across the transient 0-byte window and catches the encrypted payload.
        HoneypotMonitorService retryingMonitor = new HoneypotMonitorService(
                canaryManager, entropy, crypto, db, killSwitch, hub,
                HoneypotMonitorService.DEFAULT_READ_ATTEMPTS,
                HoneypotMonitorService.DEFAULT_READ_RETRY_DELAY_MS,
                delayedWriteOnSecondRetry);
        retryingMonitor.handleCanaryEvent(canary, CANARY, null);
        assertTrue(killSwitch.isTripped(), "5-attempt retry monitor must trip once delayed encrypted write lands");
        assertTrue(killSwitch.getMeasuredEntropy() > 7.50);
        assertEquals(CANARY, killSwitch.getTriggeredFile());
        assertEquals(2, retryCount.get(), "should have retried twice before attempt 3 observed the payload");
    }

    @Test
    void monitoringFlagBecomesFalseWhenWatchedDirectoryIsDeletedAndCanRestart(@TempDir Path tempDir) throws Exception {
        setUp(tempDir);
        assertTrue(monitor.isMonitoring());
        try (var walk = Files.walk(sandboxDir)) {
            for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) {
                Files.delete(p);
            }
        }
        assertTrue(waitFor(() -> !monitor.isMonitoring(), 2000), "isMonitoring must become false");

        killSwitch.reset();
        Files.createDirectories(sandboxDir);
        canaryManager.plantCanaries(sandboxDir);
        monitor.startMonitoring(sandboxDir, null);
        assertTrue(monitor.isMonitoring());

        crypto.encryptFileInPlace(sandboxDir.resolve(CANARY), crypto.generateAes256Key());
        assertTrue(waitFor(killSwitch::isTripped, 3000), "restarted monitor must detect encryption on recreated dir");
    }

    @Test
    void rescanCanariesDetectsEncryptionWithoutAnyWatchEvent(@TempDir Path tempDir) throws Exception {
        setUp(tempDir, false);
        crypto.encryptFileInPlace(sandboxDir.resolve(CANARY), crypto.generateAes256Key());
        assertFalse(killSwitch.isTripped());
        monitor.rescanCanaries(sandboxDir, null);
        assertTrue(killSwitch.isTripped());
        assertEquals(CANARY, killSwitch.getTriggeredFile());
        assertEquals("CRITICAL_ENCRYPTION_DETECTED", killSwitch.getReason());
        assertTrue(hasEvent("HONEYPOT_ALERT"));
        assertFalse(hasEvent("HONEYPOT_WARNING"), "Untouched canaries must not emit false warnings during rescan");
    }

    @Test
    void rescanCanariesHandlesUntouchedDeletedAndEncryptedCanariesAccurately(@TempDir Path tempDir) throws Exception {
        // (a) Untouched plaintext canaries must produce zero warnings and not trip kill-switch
        setUp(tempDir, false);
        monitor.rescanCanaries(sandboxDir, null);
        assertFalse(killSwitch.isTripped(), "Untouched canaries must not trip kill-switch");
        assertFalse(hasEvent("HONEYPOT_WARNING"), "Untouched canaries must emit zero HONEYPOT_WARNING events");
        assertFalse(hasEvent("HONEYPOT_ALERT"), "Untouched canaries must emit zero HONEYPOT_ALERT events");
        assertTrue(db.listRecentAlerts(20).isEmpty(), "Untouched canaries must persist zero alerts");

        // (b) Deleted canary must be detected as CRITICAL_CANARY_DELETED
        Files.delete(sandboxDir.resolve(CANARY));
        monitor.rescanCanaries(sandboxDir, null);
        assertTrue(killSwitch.isTripped(), "Deleted canary must trip kill-switch during rescan");
        assertEquals(CANARY, killSwitch.getTriggeredFile());
        assertEquals("CRITICAL_CANARY_DELETED", killSwitch.getReason());
        assertTrue(hasEvent("HONEYPOT_ALERT"), "Deleted canary must emit HONEYPOT_ALERT");
        assertFalse(hasEvent("HONEYPOT_WARNING"), "Remaining untouched canaries must not emit warnings");

        // (c) Encrypted canary (after restoring canaries & resetting kill-switch) must be detected as CRITICAL_ENCRYPTION_DETECTED
        killSwitch.reset();
        events.clear();
        canaryManager.plantCanaries(sandboxDir);
        crypto.encryptFileInPlace(sandboxDir.resolve("00_buget.xlsx"), crypto.generateAes256Key());
        monitor.rescanCanaries(sandboxDir, null);
        assertTrue(killSwitch.isTripped(), "Encrypted canary must trip kill-switch during rescan");
        assertEquals("00_buget.xlsx", killSwitch.getTriggeredFile());
        assertEquals("CRITICAL_ENCRYPTION_DETECTED", killSwitch.getReason());
        assertTrue(hasEvent("HONEYPOT_ALERT"), "Encrypted canary must emit HONEYPOT_ALERT");
        assertFalse(hasEvent("HONEYPOT_WARNING"), "Untouched first canary must not emit false warning before hitting encrypted second canary");
    }

    @Test
    void alertEventIsPublishedEvenIfPersistingTheAlertFails(@TempDir Path tempDir) throws Exception {
        setUp(tempDir);
        failInsertAlert = true;
        crypto.encryptFileInPlace(sandboxDir.resolve(CANARY), crypto.generateAes256Key());
        assertTrue(waitFor(() -> hasEvent("HONEYPOT_ALERT"), 3000), "alert must be published despite db failure");
        assertTrue(killSwitch.isTripped());
        assertTrue(monitor.isMonitoring(), "loop must survive");
    }

    @Test
    void deletingCanaryTripsKillSwitch(@TempDir Path tempDir) throws Exception {
        setUp(tempDir);
        Files.delete(sandboxDir.resolve(CANARY));

        assertTrue(waitFor(killSwitch::isTripped, 3000));
        assertEquals("CRITICAL_CANARY_DELETED", killSwitch.getReason());
        assertEquals(8.0, killSwitch.getMeasuredEntropy(), 0.0001);
    }
}
