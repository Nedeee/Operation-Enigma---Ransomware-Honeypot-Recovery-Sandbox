package com.cripto.sandbox.simulation;

import com.cripto.sandbox.crypto.CryptoException;
import com.cripto.sandbox.crypto.CryptoService;
import com.cripto.sandbox.crypto.EntropyAnalyzer;
import com.cripto.sandbox.crypto.RsaKeyPairPem;
import com.cripto.sandbox.honeypot.HoneypotMonitorService;
import com.cripto.sandbox.honeypot.KillSwitch;
import com.cripto.sandbox.honeypot.SimulationEvent;
import com.cripto.sandbox.honeypot.SseEventHub;
import com.cripto.sandbox.storage.SimulationRunRecord;
import com.cripto.sandbox.storage.SqliteDatabase;
import com.cripto.sandbox.workspace.CanaryManager;
import com.cripto.sandbox.workspace.SandboxGuard;
import com.cripto.sandbox.workspace.SandboxWorkspaceService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AttackAndRecoveryIntegrationTest {

    private HoneypotMonitorService honeypotMonitor;
    private AttackSimulatorService attackSimulatorService;

    private record TestHarness(
            CryptoService cryptoService,
            EntropyAnalyzer entropyAnalyzer,
            CanaryManager canaryManager,
            SqliteDatabase sqliteDatabase,
            SandboxWorkspaceService workspaceService,
            KillSwitch killSwitch,
            SseEventHub eventHub,
            HoneypotMonitorService honeypotMonitor,
            AttackSimulatorService attackSimulatorService,
            RecoveryService recoveryService,
            List<SimulationEvent> events
    ) {
    }

    private TestHarness createHarness(Path tempDir) {
        CryptoService cryptoService = new CryptoService();
        EntropyAnalyzer entropyAnalyzer = new EntropyAnalyzer();
        CanaryManager canaryManager = new CanaryManager();
        SqliteDatabase sqliteDatabase = new SqliteDatabase(tempDir.resolve("data/sandbox.db").toString());
        SandboxWorkspaceService workspaceService = new SandboxWorkspaceService(
                tempDir.resolve("sandbox_vault").toString(),
                tempDir.toString(),
                new SandboxGuard(),
                canaryManager,
                cryptoService,
                entropyAnalyzer,
                sqliteDatabase
        );
        KillSwitch killSwitch = new KillSwitch();
        SseEventHub eventHub = new SseEventHub();
        List<SimulationEvent> events = new CopyOnWriteArrayList<>();
        eventHub.addListener(events::add);

        HoneypotMonitorService monitor = new HoneypotMonitorService(
                canaryManager,
                entropyAnalyzer,
                cryptoService,
                sqliteDatabase,
                killSwitch,
                eventHub
        );
        this.honeypotMonitor = monitor;

        AttackSimulatorService simulator = new AttackSimulatorService(
                cryptoService,
                entropyAnalyzer,
                workspaceService,
                canaryManager,
                sqliteDatabase,
                monitor,
                killSwitch,
                eventHub
        );
        this.attackSimulatorService = simulator;

        RecoveryService recoveryService = new RecoveryService(
                cryptoService,
                entropyAnalyzer,
                workspaceService,
                canaryManager,
                sqliteDatabase,
                monitor,
                killSwitch,
                eventHub,
                simulator
        );

        return new TestHarness(
                cryptoService,
                entropyAnalyzer,
                canaryManager,
                sqliteDatabase,
                workspaceService,
                killSwitch,
                eventHub,
                monitor,
                simulator,
                recoveryService,
                events
        );
    }

    @AfterEach
    void tearDown() {
        if (honeypotMonitor != null) {
            honeypotMonitor.stopMonitoring();
        }
        if (attackSimulatorService != null) {
            attackSimulatorService.shutdown();
        }
    }

    private static boolean waitFor(BooleanSupplier condition, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (condition.getAsBoolean()) {
                return true;
            }
            Thread.sleep(15);
        }
        return condition.getAsBoolean();
    }

    @Test
    void unprotectedAttackEncryptsAllNineRealFilesGeneratesRansomNoteAndRecovers100PercentSha256(@TempDir Path tempDir) {
        TestHarness h = createHarness(tempDir);
        h.workspaceService().resetAndSeedDemoSandbox(false);
        assertEquals(9, h.workspaceService().listTargetFilesAlphabetical().size());

        AttackResult result = h.attackSimulatorService().runSimulationSync(false);

        assertEquals("ENCRYPTED_COMPLETE", result.status());
        assertFalse(result.honeypotEnabled());
        assertEquals(9, result.totalFiles());
        assertEquals(9, result.encryptedFiles());
        assertEquals(0, result.savedFiles());
        assertNull(result.reactionTimeMs());
        assertNotNull(result.keyId());
        assertFalse(h.attackSimulatorService().isRunning());
        assertFalse(h.honeypotMonitor().isMonitoring(), "Monitor must stay stopped when honeypot is disabled");
        assertTrue(h.workspaceService().readRansomNote().isPresent(), "Ransom note should exist after encryption");
        assertTrue(h.workspaceService().readRansomNote().orElseThrow().contains("WRAPPED_AES_KEY_BASE64:"));

        // All 9 files must carry the CSIM header
        for (Path target : h.workspaceService().listTargetFilesAlphabetical()) {
            assertTrue(h.cryptoService().isEncrypted(target), "Expected encrypted file: " + target.getFileName());
        }

        // Attempting a second attack while files are already encrypted must fail cleanly (Review Focus #2)
        assertThrows(IllegalStateException.class, () -> h.attackSimulatorService().runSimulationSync(false));
        assertFalse(h.attackSimulatorService().isRunning());

        // Verify SSE lifecycle events for unprotected attack
        assertTrue(h.events().stream().anyMatch(e -> "ATTACK_STARTED".equals(e.type())));
        assertEquals(9, h.events().stream().filter(e -> "FILE_ENCRYPTED".equals(e.type())).count());
        assertTrue(h.events().stream().anyMatch(e -> "SIMULATION_COMPLETED".equals(e.type())));

        // Recover with the escrowed RSA private key from SQLite
        RsaKeyPairPem keyPair = h.sqliteDatabase().findRsaKeyPairById(result.keyId()).orElseThrow();
        RecoveryReport report = h.recoveryService().recoverAll(keyPair.privateKeyPem());

        assertEquals(9, report.decryptedFiles());
        assertEquals(9, report.verifiedIntactFiles());
        assertTrue(report.allIntact());
        assertEquals(9, report.files().size());
        assertTrue(report.files().stream().allMatch(RecoveryFileOutcome::sha256Match));
        assertTrue(h.workspaceService().readRansomNote().isEmpty(), "Ransom note should be deleted after recovery");

        SimulationRunRecord updatedRun = h.sqliteDatabase().findRunById(result.runId()).orElseThrow();
        assertEquals("RECOVERED", updatedRun.status());
        assertTrue(h.events().stream().anyMatch(e -> "RECOVERY_COMPLETED".equals(e.type())));
    }

    @Test
    void honeypotActiveBlocksAttackOnFirstCanarySavingAllRealUserFiles(@TempDir Path tempDir) throws Exception {
        TestHarness h = createHarness(tempDir);
        h.workspaceService().resetAndSeedDemoSandbox(true);
        assertEquals(12, h.workspaceService().listTargetFilesAlphabetical().size());

        AttackResult result = h.attackSimulatorService().runSimulationSync(true);

        assertEquals("BLOCKED_BY_HONEYPOT", result.status());
        assertTrue(result.honeypotEnabled());
        assertEquals(12, result.totalFiles());
        assertTrue(result.encryptedFiles() >= 1 && result.encryptedFiles() < 3,
                "Expected 1 or 2 canary files encrypted before kill-switch, got: " + result.encryptedFiles());
        assertTrue(result.savedFiles() >= 9,
                "Expected at least 9 files saved, got: " + result.savedFiles());
        assertEquals(12, result.encryptedFiles() + result.savedFiles());
        assertNotNull(result.reactionTimeMs(), "Reaction time should be recorded when honeypot trips");
        assertTrue(result.reactionTimeMs() >= 0L);
        assertFalse(h.attackSimulatorService().isRunning());
        assertTrue(h.honeypotMonitor().isMonitoring(),
                "Passive honeypot monitor must be re-armed automatically after honeypot-active run");

        // Verify ALL 9 non-canary user files remain completely unencrypted
        List<Path> nonCanaryFiles = h.workspaceService().listTargetFilesAlphabetical().stream()
                .filter(p -> !h.canaryManager().isCanaryFileName(p.getFileName().toString()))
                .toList();
        assertEquals(9, nonCanaryFiles.size());
        for (Path userFile : nonCanaryFiles) {
            assertFalse(h.cryptoService().isEncrypted(userFile),
                    "Real user file must remain unencrypted when honeypot is active: " + userFile.getFileName());
        }

        // Verify honeypot alert & stop events
        assertTrue(h.events().stream().anyMatch(e -> "HONEYPOT_ALERT".equals(e.type())));
        assertTrue(h.events().stream().anyMatch(e -> "SIMULATION_STOPPED".equals(e.type())));
        assertFalse(h.events().stream().anyMatch(e -> "HONEYPOT_WARNING".equals(e.type())),
                "No spurious HONEYPOT_WARNING events should be emitted during attack");

        // Recover locked canary file(s) with escrowed RSA private key and verify 100% SHA-256 integrity
        h.events().clear();
        RsaKeyPairPem keyPair = h.sqliteDatabase().findRsaKeyPairById(result.keyId()).orElseThrow();
        RecoveryReport report = h.recoveryService().recoverAll(keyPair.privateKeyPem());

        assertEquals(result.encryptedFiles(), report.decryptedFiles());
        assertEquals(12, report.verifiedIntactFiles());
        assertTrue(report.allIntact());
        assertTrue(report.files().stream().allMatch(RecoveryFileOutcome::sha256Match));
        assertTrue(h.workspaceService().readRansomNote().isEmpty());
        assertTrue(h.honeypotMonitor().isMonitoring(),
                "Passive honeypot monitor must remain active after recovery");
        assertFalse(h.killSwitch().isTripped(), "Kill-switch must be reset after recovery");
        assertFalse(h.events().stream().anyMatch(e -> "HONEYPOT_WARNING".equals(e.type())),
                "Decrypting canary files during recovery must not emit spurious HONEYPOT_WARNING events");
        assertFalse(h.events().stream().anyMatch(e -> "HONEYPOT_ALERT".equals(e.type())),
                "Decrypting canary files during recovery must not emit spurious HONEYPOT_ALERT events");

        SimulationRunRecord updatedRun = h.sqliteDatabase().findRunById(result.runId()).orElseThrow();
        assertEquals("RECOVERED", updatedRun.status());

        // Verify the re-armed passive monitor still detects a normal plaintext edit on !00_admin_keys.txt
        h.events().clear();
        h.canaryManager().simulateNormalEdit(h.workspaceService().getSandboxDir());
        assertTrue(waitFor(() -> h.events().stream().anyMatch(e -> "HONEYPOT_WARNING".equals(e.type())), 3000),
                "Re-armed passive monitor should emit HONEYPOT_WARNING on normal canary edit");
        assertFalse(h.killSwitch().isTripped(), "Normal plaintext canary edit must not trip kill-switch");
    }

    @Test
    void recoveryWithWrongPrivateKeyFailsCleanlyLeavingEncryptedFilesRecoverable(@TempDir Path tempDir) {
        TestHarness h = createHarness(tempDir);
        h.workspaceService().resetAndSeedDemoSandbox(false);

        AttackResult result = h.attackSimulatorService().runSimulationSync(false);
        assertEquals("ENCRYPTED_COMPLETE", result.status());
        assertEquals(9, result.encryptedFiles());

        // Malformed PEM must fail cleanly with CryptoException
        assertThrows(CryptoException.class, () -> h.recoveryService().recoverAll("not-a-valid-pem"));

        // Generate an unrelated RSA keypair and attempt recovery
        RsaKeyPairPem wrongKeyPair = h.cryptoService().generateRsaKeyPair();
        assertThrows(CryptoException.class, () -> h.recoveryService().recoverAll(wrongKeyPair.privateKeyPem()));

        // All 9 files must remain untouched/encrypted and ransom note intact
        for (Path target : h.workspaceService().listTargetFilesAlphabetical()) {
            assertTrue(h.cryptoService().isEncrypted(target),
                    "Encrypted file must remain untouched after failed recovery: " + target.getFileName());
        }
        assertTrue(h.workspaceService().readRansomNote().isPresent(),
                "Ransom note must remain intact after failed recovery");

        // Now recover with the real escrowed private key
        RsaKeyPairPem realKeyPair = h.sqliteDatabase().findRsaKeyPairById(result.keyId()).orElseThrow();
        RecoveryReport report = h.recoveryService().recoverAll(realKeyPair.privateKeyPem());

        assertEquals(9, report.decryptedFiles());
        assertEquals(9, report.verifiedIntactFiles());
        assertTrue(report.allIntact());
        assertTrue(h.workspaceService().readRansomNote().isEmpty());
    }

    @Test
    void recoveryRejectsCleanSandboxEvenWhenPriorRunExistsInSqlite(@TempDir Path tempDir) {
        TestHarness h = createHarness(tempDir);
        h.workspaceService().resetAndSeedDemoSandbox(false);

        AttackResult result = h.attackSimulatorService().runSimulationSync(false);
        assertEquals("ENCRYPTED_COMPLETE", result.status());
        RsaKeyPairPem realKeyPair = h.sqliteDatabase().findRsaKeyPairById(result.keyId()).orElseThrow();

        // Reset sandbox to clean files while leaving the prior simulation run in SQLite
        h.workspaceService().resetAndSeedDemoSandbox(true);

        assertThrows(IllegalStateException.class, () -> h.recoveryService().recoverAll(realKeyPair.privateKeyPem()));

        SimulationRunRecord priorRun = h.sqliteDatabase().findRunById(result.runId()).orElseThrow();
        assertEquals("ENCRYPTED_COMPLETE", priorRun.status(),
                "Prior simulation run status must not be overwritten when sandbox has no encrypted files");
    }

    @Test
    void attackAndRecoveryAreMutuallyExclusiveViaSharedOperationLock(@TempDir Path tempDir) {
        TestHarness h = createHarness(tempDir);
        h.workspaceService().resetAndSeedDemoSandbox(true);
        RsaKeyPairPem unusedKey = h.cryptoService().generateRsaKeyPair();

        assertTrue(h.attackSimulatorService().tryAcquireOperationLock());
        try {
            assertThrows(IllegalStateException.class, () -> h.attackSimulatorService().runSimulationSync(true));
            assertThrows(IllegalStateException.class, () -> h.attackSimulatorService().startSimulationAsync(true));
            assertThrows(IllegalStateException.class, () -> h.recoveryService().recoverAll(unusedKey.privateKeyPem()));
        } finally {
            h.attackSimulatorService().releaseOperationLock();
        }

        // Once released, simulation succeeds normally
        AttackResult result = h.attackSimulatorService().runSimulationSync(true);
        assertEquals("BLOCKED_BY_HONEYPOT", result.status());
        assertFalse(h.attackSimulatorService().isRunning());
    }

    @Test
    void asyncSimulationAndCleanSandboxRecoveryGuardWorkCorrectly(@TempDir Path tempDir) throws Exception {
        TestHarness h = createHarness(tempDir);
        h.workspaceService().resetAndSeedDemoSandbox(true);

        h.attackSimulatorService().setHoneypotEnabled(false);
        assertFalse(h.attackSimulatorService().isHoneypotEnabled());
        h.attackSimulatorService().setHoneypotEnabled(true);
        assertTrue(h.attackSimulatorService().isHoneypotEnabled());

        // Recovery on a clean sandbox with no encrypted files and no prior run must throw IllegalStateException
        RsaKeyPairPem unusedKey = h.cryptoService().generateRsaKeyPair();
        assertThrows(IllegalStateException.class, () -> h.recoveryService().recoverAll(unusedKey.privateKeyPem()));

        AttackResult result = h.attackSimulatorService()
                .startSimulationAsync(true)
                .get(15, TimeUnit.SECONDS);

        assertEquals("BLOCKED_BY_HONEYPOT", result.status());
        assertTrue(result.encryptedFiles() >= 1 && result.encryptedFiles() < 3);
        assertTrue(result.savedFiles() >= 9);
        assertNotNull(result.reactionTimeMs());
        assertFalse(h.attackSimulatorService().isRunning());
        assertTrue(h.honeypotMonitor().isMonitoring());

        RsaKeyPairPem realKey = h.sqliteDatabase().findRsaKeyPairById(result.keyId()).orElseThrow();
        RecoveryReport report = h.recoveryService().recoverAll(realKey.privateKeyPem());
        assertTrue(report.allIntact());
    }

    @Test
    void postRestartRecoveryRearmsPassiveMonitorWhenHoneypotEnabled(@TempDir Path tempDir) {
        TestHarness h = createHarness(tempDir);
        h.workspaceService().resetAndSeedDemoSandbox(true);

        AttackResult result = h.attackSimulatorService().runSimulationSync(true);
        assertEquals("BLOCKED_BY_HONEYPOT", result.status());
        assertTrue(h.attackSimulatorService().isHoneypotEnabled());

        // Simulate app restart while encrypted files exist: passive monitor is not running yet, killSwitch may be tripped
        h.honeypotMonitor().stopMonitoring();
        assertFalse(h.honeypotMonitor().isMonitoring());

        RsaKeyPairPem keyPair = h.sqliteDatabase().findRsaKeyPairById(result.keyId()).orElseThrow();
        RecoveryReport report = h.recoveryService().recoverAll(keyPair.privateKeyPem());

        assertTrue(report.allIntact());
        assertFalse(h.killSwitch().isTripped(), "Kill-switch must be reset after post-restart recovery");
        assertTrue(h.honeypotMonitor().isMonitoring(),
                "Passive honeypot monitor must be re-armed after post-restart recovery when honeypot is enabled");
    }
}
