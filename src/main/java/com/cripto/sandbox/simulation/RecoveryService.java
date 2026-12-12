package com.cripto.sandbox.simulation;

import com.cripto.sandbox.crypto.CryptoException;
import com.cripto.sandbox.crypto.CryptoService;
import com.cripto.sandbox.crypto.EntropyAnalyzer;
import com.cripto.sandbox.honeypot.HoneypotMonitorService;
import com.cripto.sandbox.honeypot.KillSwitch;
import com.cripto.sandbox.honeypot.SimulationEvent;
import com.cripto.sandbox.honeypot.SseEventHub;
import com.cripto.sandbox.storage.FileBaselineRecord;
import com.cripto.sandbox.storage.SimulationRunRecord;
import com.cripto.sandbox.storage.SqliteDatabase;
import com.cripto.sandbox.workspace.CanaryManager;
import com.cripto.sandbox.workspace.SandboxWorkspaceService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

@Service
public class RecoveryService {

    public static final String STATUS_RECOVERED = "RECOVERED";
    private static final String WRAPPED_KEY_PREFIX = "WRAPPED_AES_KEY_BASE64:";

    private final CryptoService cryptoService;
    private final EntropyAnalyzer entropyAnalyzer;
    private final SandboxWorkspaceService workspaceService;
    private final CanaryManager canaryManager;
    private final SqliteDatabase sqliteDatabase;
    private final HoneypotMonitorService honeypotMonitor;
    private final KillSwitch killSwitch;
    private final SseEventHub eventHub;
    private final AttackSimulatorService attackSimulatorService;

    private final AtomicBoolean localOperationLock = new AtomicBoolean(false);

    @Autowired
    public RecoveryService(
            CryptoService cryptoService,
            EntropyAnalyzer entropyAnalyzer,
            SandboxWorkspaceService workspaceService,
            CanaryManager canaryManager,
            SqliteDatabase sqliteDatabase,
            HoneypotMonitorService honeypotMonitor,
            KillSwitch killSwitch,
            SseEventHub eventHub,
            AttackSimulatorService attackSimulatorService
    ) {
        this.cryptoService = Objects.requireNonNull(cryptoService, "cryptoService must not be null");
        this.entropyAnalyzer = Objects.requireNonNull(entropyAnalyzer, "entropyAnalyzer must not be null");
        this.workspaceService = Objects.requireNonNull(workspaceService, "workspaceService must not be null");
        this.canaryManager = Objects.requireNonNull(canaryManager, "canaryManager must not be null");
        this.sqliteDatabase = Objects.requireNonNull(sqliteDatabase, "sqliteDatabase must not be null");
        this.honeypotMonitor = Objects.requireNonNull(honeypotMonitor, "honeypotMonitor must not be null");
        this.killSwitch = Objects.requireNonNull(killSwitch, "killSwitch must not be null");
        this.eventHub = Objects.requireNonNull(eventHub, "eventHub must not be null");
        this.attackSimulatorService = attackSimulatorService;
    }

    public RecoveryService(
            CryptoService cryptoService,
            EntropyAnalyzer entropyAnalyzer,
            SandboxWorkspaceService workspaceService,
            CanaryManager canaryManager,
            SqliteDatabase sqliteDatabase,
            HoneypotMonitorService honeypotMonitor,
            KillSwitch killSwitch,
            SseEventHub eventHub
    ) {
        this(cryptoService, entropyAnalyzer, workspaceService, canaryManager,
                sqliteDatabase, honeypotMonitor, killSwitch, eventHub, null);
    }

    public RecoveryReport recoverAll(String privateKeyPem) {
        if (!tryAcquireOperationLock()) {
            throw new IllegalStateException("Cannot run recovery while another sandbox operation is in progress.");
        }
        try {
            List<Path> initialTargets = workspaceService.listTargetFilesAlphabetical();
            List<Path> encryptedTargets = initialTargets.stream()
                    .filter(cryptoService::isEncrypted)
                    .toList();

            if (encryptedTargets.isEmpty()) {
                throw new IllegalStateException("No encrypted files found in sandbox to recover.");
            }

            Optional<SimulationRunRecord> latestRunOpt = sqliteDatabase.findLatestRun();
            String wrappedAesKeyBase64 = latestRunOpt
                    .map(SimulationRunRecord::wrappedAesKeyBase64)
                    .filter(value -> value != null && !value.isBlank())
                    .orElseGet(() -> parseWrappedKeyFromNote(workspaceService.readRansomNote()).orElse(null));

            if (wrappedAesKeyBase64 == null) {
                throw new IllegalStateException("Wrapped AES key metadata is missing; unable to recover encrypted files.");
            }

            byte[] wrappedBytes;
            try {
                wrappedBytes = Base64.getDecoder().decode(wrappedAesKeyBase64.trim());
            } catch (IllegalArgumentException e) {
                throw new CryptoException("Wrapped AES key is not valid Base64", e);
            }

            // Unwrap BEFORE pausing the monitor or touching any file on disk so an invalid/wrong key leaves all files intact.
            byte[] aesKey = cryptoService.unwrapAesKey(wrappedBytes, privateKeyPem);
            boolean wasMonitoring = false;
            boolean recoverySucceeded = false;

            try {
                wasMonitoring = honeypotMonitor.isMonitoring();
                if (wasMonitoring) {
                    honeypotMonitor.stopMonitoring();
                }

                int decryptedCount = 0;
                for (Path target : encryptedTargets) {
                    cryptoService.decryptFileInPlace(target, aesKey);
                    decryptedCount++;

                    String fileName = target.getFileName().toString();
                    double restoredEntropy = entropyAnalyzer.calculateEntropy(target);
                    boolean canary = canaryManager.isCanaryFileName(fileName);

                    Map<String, Object> filePayload = new LinkedHashMap<>();
                    filePayload.put("canary", canary);
                    filePayload.put("decryptedFiles", decryptedCount);
                    filePayload.put("totalEncrypted", encryptedTargets.size());
                    publishEvent(
                            "FILE_RECOVERED",
                            fileName,
                            restoredEntropy,
                            String.format("Decrypted and restored %s (entropy %.2f bits/byte).", fileName, restoredEntropy),
                            filePayload
                    );
                }

                workspaceService.deleteRansomNote();

                Map<String, FileBaselineRecord> baselines = sqliteDatabase.loadBaselines();
                List<Path> currentTargets = workspaceService.listTargetFilesAlphabetical();
                List<RecoveryFileOutcome> outcomes = new ArrayList<>(currentTargets.size());
                int verifiedIntact = 0;
                boolean hasRemainingEncrypted = false;

                for (Path file : currentTargets) {
                    String fileName = file.getFileName().toString();
                    FileBaselineRecord baseline = baselines.get(fileName);
                    boolean canary = baseline != null ? baseline.canary() : canaryManager.isCanaryFileName(fileName);
                    String expectedSha256 = baseline != null ? baseline.initialSha256() : null;
                    String actualSha256 = cryptoService.sha256Hex(file);
                    boolean stillEncrypted = cryptoService.isEncrypted(file);
                    if (stillEncrypted) {
                        hasRemainingEncrypted = true;
                    }
                    boolean sha256Match = !stillEncrypted
                            && expectedSha256 != null
                            && expectedSha256.equalsIgnoreCase(actualSha256);
                    if (sha256Match) {
                        verifiedIntact++;
                    }
                    outcomes.add(new RecoveryFileOutcome(fileName, canary, expectedSha256, actualSha256, sha256Match));
                }

                recoverySucceeded = !hasRemainingEncrypted;
                boolean allIntact = !outcomes.isEmpty() && verifiedIntact == outcomes.size();
                if (allIntact && latestRunOpt.isPresent()) {
                    sqliteDatabase.updateRunStatus(latestRunOpt.get().id(), STATUS_RECOVERED);
                }

                Map<String, Object> summaryPayload = new LinkedHashMap<>();
                summaryPayload.put("decryptedFiles", decryptedCount);
                summaryPayload.put("verifiedIntactFiles", verifiedIntact);
                summaryPayload.put("totalFiles", outcomes.size());
                summaryPayload.put("allIntact", allIntact);
                publishEvent(
                        "RECOVERY_COMPLETED",
                        null,
                        null,
                        String.format(
                                "Recovery completed: %d file(s) decrypted, %d/%d verified SHA-256 intact.",
                                decryptedCount,
                                verifiedIntact,
                                outcomes.size()
                        ),
                        summaryPayload
                );

                return new RecoveryReport(decryptedCount, verifiedIntact, allIntact, List.copyOf(outcomes));
            } finally {
                cryptoService.zeroize(aesKey);
                if (recoverySucceeded
                        && (wasMonitoring || (attackSimulatorService != null && attackSimulatorService.isHoneypotEnabled()))) {
                    killSwitch.reset();
                    honeypotMonitor.startMonitoring(workspaceService.getSandboxDir(), null);
                } else if (wasMonitoring) {
                    honeypotMonitor.startMonitoring(workspaceService.getSandboxDir(), null);
                }
            }
        } finally {
            releaseOperationLock();
        }
    }

    private boolean tryAcquireOperationLock() {
        return attackSimulatorService != null
                ? attackSimulatorService.tryAcquireOperationLock()
                : localOperationLock.compareAndSet(false, true);
    }

    private void releaseOperationLock() {
        if (attackSimulatorService != null) {
            attackSimulatorService.releaseOperationLock();
        } else {
            localOperationLock.set(false);
        }
    }

    private static Optional<String> parseWrappedKeyFromNote(Optional<String> noteOpt) {
        if (noteOpt.isEmpty()) {
            return Optional.empty();
        }
        String note = noteOpt.get();
        for (String line : note.split("\\R")) {
            String trimmed = line.trim();
            if (trimmed.startsWith(WRAPPED_KEY_PREFIX)) {
                String value = trimmed.substring(WRAPPED_KEY_PREFIX.length()).trim();
                if (!value.isBlank()) {
                    return Optional.of(value);
                }
            }
        }
        return Optional.empty();
    }

    private void publishEvent(
            String type,
            String fileName,
            Double entropy,
            String message,
            Map<String, Object> payload
    ) {
        eventHub.publish(new SimulationEvent(
                type,
                Instant.now().toString(),
                fileName,
                entropy,
                message,
                payload
        ));
    }
}
