package com.cripto.sandbox.simulation;

import com.cripto.sandbox.crypto.CryptoService;
import com.cripto.sandbox.crypto.EntropyAnalyzer;
import com.cripto.sandbox.crypto.RsaKeyPairPem;
import com.cripto.sandbox.honeypot.HoneypotMonitorService;
import com.cripto.sandbox.honeypot.KillSwitch;
import com.cripto.sandbox.honeypot.SimulationEvent;
import com.cripto.sandbox.honeypot.SseEventHub;
import com.cripto.sandbox.storage.FileBaselineRecord;
import com.cripto.sandbox.storage.SqliteDatabase;
import com.cripto.sandbox.workspace.CanaryManager;
import com.cripto.sandbox.workspace.SandboxWorkspaceService;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InterruptedIOException;
import java.io.UncheckedIOException;
import java.nio.channels.ClosedByInterruptException;
import java.nio.channels.ClosedChannelException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

@Service
public class AttackSimulatorService {

    public static final String STATUS_ENCRYPTED_COMPLETE = "ENCRYPTED_COMPLETE";
    public static final String STATUS_BLOCKED_BY_HONEYPOT = "BLOCKED_BY_HONEYPOT";

    private static final long ENCRYPTION_STEP_YIELD_MS = 45L;
    private static final Logger log = LoggerFactory.getLogger(AttackSimulatorService.class);

    private final CryptoService cryptoService;
    private final EntropyAnalyzer entropyAnalyzer;
    private final SandboxWorkspaceService workspaceService;
    private final CanaryManager canaryManager;
    private final SqliteDatabase sqliteDatabase;
    private final HoneypotMonitorService honeypotMonitor;
    private final KillSwitch killSwitch;
    private final SseEventHub eventHub;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean operationLock = new AtomicBoolean(false);
    private final AtomicBoolean honeypotEnabled = new AtomicBoolean(true);
    private final ExecutorService simulationExecutor = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "attack-simulator-worker");
        thread.setDaemon(true);
        return thread;
    });

    @Autowired
    public AttackSimulatorService(
            CryptoService cryptoService,
            EntropyAnalyzer entropyAnalyzer,
            SandboxWorkspaceService workspaceService,
            CanaryManager canaryManager,
            SqliteDatabase sqliteDatabase,
            HoneypotMonitorService honeypotMonitor,
            KillSwitch killSwitch,
            SseEventHub eventHub
    ) {
        this.cryptoService = Objects.requireNonNull(cryptoService, "cryptoService must not be null");
        this.entropyAnalyzer = Objects.requireNonNull(entropyAnalyzer, "entropyAnalyzer must not be null");
        this.workspaceService = Objects.requireNonNull(workspaceService, "workspaceService must not be null");
        this.canaryManager = Objects.requireNonNull(canaryManager, "canaryManager must not be null");
        this.sqliteDatabase = Objects.requireNonNull(sqliteDatabase, "sqliteDatabase must not be null");
        this.honeypotMonitor = Objects.requireNonNull(honeypotMonitor, "honeypotMonitor must not be null");
        this.killSwitch = Objects.requireNonNull(killSwitch, "killSwitch must not be null");
        this.eventHub = Objects.requireNonNull(eventHub, "eventHub must not be null");
    }

    public boolean isRunning() {
        return running.get();
    }

    boolean tryAcquireOperationLock() {
        return operationLock.compareAndSet(false, true);
    }

    void releaseOperationLock() {
        operationLock.set(false);
    }

    public boolean isHoneypotEnabled() {
        return honeypotEnabled.get();
    }

    public void setHoneypotEnabled(boolean enabled) {
        this.honeypotEnabled.set(enabled);
    }

    public AttackResult runSimulationSync(boolean honeypotActive) {
        acquireRunLockAndValidatePreconditions();
        return executeLockedSimulation(honeypotActive);
    }

    public CompletableFuture<AttackResult> startSimulationAsync(boolean honeypotActive) {
        acquireRunLockAndValidatePreconditions();
        CompletableFuture<AttackResult> future = new CompletableFuture<>();
        try {
            simulationExecutor.execute(() -> {
                try {
                    future.complete(executeLockedSimulation(honeypotActive));
                } catch (Throwable t) {
                    future.completeExceptionally(t);
                }
            });
        } catch (RuntimeException e) {
            running.set(false);
            releaseOperationLock();
            throw e;
        }
        return future;
    }

    @PreDestroy
    public void shutdown() {
        simulationExecutor.shutdownNow();
    }

    private void acquireRunLockAndValidatePreconditions() {
        if (!tryAcquireOperationLock()) {
            throw new IllegalStateException("Another sandbox operation (simulation or recovery) is already in progress.");
        }
        running.set(true);
        try {
            List<Path> existingTargets = workspaceService.listTargetFilesAlphabetical();
            for (Path file : existingTargets) {
                if (cryptoService.isEncrypted(file)) {
                    throw new IllegalStateException(
                            "Sandbox already contains encrypted file '" + file.getFileName()
                                    + "'. Recover or reset the sandbox before running another attack."
                    );
                }
            }
        } catch (RuntimeException | Error e) {
            running.set(false);
            releaseOperationLock();
            throw e;
        }
    }

    private AttackResult executeLockedSimulation(boolean honeypotActive) {
        byte[] aesKey = null;
        long runId = -1L;
        boolean runCompleted = false;

        try {
            this.honeypotEnabled.set(honeypotActive);

            // Stop any active monitor before planting/removing canaries to avoid stray watcher events.
            honeypotMonitor.stopMonitoring();
            workspaceService.syncCanaries(honeypotActive);

            List<Path> targets = workspaceService.listTargetFilesAlphabetical();
            if (targets.isEmpty()) {
                throw new IllegalStateException("Sandbox contains no target files to encrypt.");
            }
            ensureBaselinesExist(targets);

            RsaKeyPairPem rsaKeyPair = cryptoService.generateRsaKeyPair();
            sqliteDatabase.saveRsaKeyPair(rsaKeyPair);

            aesKey = cryptoService.generateAes256Key();
            byte[] wrappedAesKey = cryptoService.wrapAesKey(aesKey, rsaKeyPair.publicKeyPem());
            String wrappedAesKeyBase64 = Base64.getEncoder().encodeToString(wrappedAesKey);

            runId = sqliteDatabase.insertSimulationRun(
                    honeypotActive,
                    targets.size(),
                    rsaKeyPair.keyId(),
                    wrappedAesKeyBase64
            );

            killSwitch.reset();
            killSwitch.attachWorker(Thread.currentThread());
            if (honeypotActive) {
                honeypotMonitor.startMonitoring(workspaceService.getSandboxDir(), runId);
            }

            Map<String, Object> startPayload = new LinkedHashMap<>();
            startPayload.put("runId", runId);
            startPayload.put("honeypotEnabled", honeypotActive);
            startPayload.put("totalFiles", targets.size());
            startPayload.put("keyId", rsaKeyPair.keyId());
            publishEvent(
                    "ATTACK_STARTED",
                    null,
                    null,
                    String.format(
                            "Ransomware simulation #%d started (%s defense, %d target file(s)).",
                            runId,
                            honeypotActive ? "honeypot active" : "unprotected",
                            targets.size()
                    ),
                    startPayload
            );

            long attackStartedAtEpochMs = System.currentTimeMillis();
            int encryptedCount = 0;

            try {
                for (Path target : targets) {
                    if (killSwitch.isTripped() || Thread.currentThread().isInterrupted()) {
                        break;
                    }

                    boolean encryptedThisFile = false;
                    try {
                        cryptoService.encryptFileInPlace(target, aesKey);
                        encryptedThisFile = true;
                    } catch (UncheckedIOException e) {
                        if (killSwitch.isTripped() && isInterruptIoException(e)) {
                            Thread.interrupted();
                            if (cryptoService.isEncrypted(target)) {
                                encryptedThisFile = true;
                            } else {
                                break;
                            }
                        } else {
                            throw e;
                        }
                    }

                    if (encryptedThisFile) {
                        encryptedCount++;
                        String fileName = target.getFileName().toString();
                        double postEntropy;
                        try {
                            postEntropy = entropyAnalyzer.calculateEntropy(target);
                        } catch (UncheckedIOException e) {
                            if (killSwitch.isTripped() && isInterruptIoException(e)) {
                                Thread.interrupted();
                                postEntropy = entropyAnalyzer.calculateEntropy(target);
                            } else {
                                throw e;
                            }
                        }

                        Map<String, Object> filePayload = new LinkedHashMap<>();
                        filePayload.put("runId", runId);
                        filePayload.put("canary", canaryManager.isCanaryFileName(fileName));
                        filePayload.put("encryptedFiles", encryptedCount);
                        filePayload.put("totalFiles", targets.size());
                        publishEvent(
                                "FILE_ENCRYPTED",
                                fileName,
                                postEntropy,
                                String.format("Encrypted %s with AES-256-GCM (entropy %.2f bits/byte).", fileName, postEntropy),
                                filePayload
                        );
                    }

                    if (killSwitch.isTripped() || Thread.currentThread().isInterrupted()) {
                        break;
                    }

                    try {
                        Thread.sleep(ENCRYPTION_STEP_YIELD_MS);
                    } catch (InterruptedException e) {
                        if (killSwitch.isTripped()) {
                            break;
                        }
                        Thread.currentThread().interrupt();
                        break;
                    }

                    if (killSwitch.isTripped()) {
                        break;
                    }
                }
            } finally {
                // Detach worker first so no late kill-switch trip can re-interrupt this thread,
                // then clear interrupt status before joining the monitor thread and performing post-loop I/O.
                killSwitch.attachWorker(null);
                Thread.interrupted();
                honeypotMonitor.stopMonitoring();
                cryptoService.zeroize(aesKey);
            }

            boolean stoppedByHoneypot = killSwitch.isTripped();
            Long reactionTimeMs = stoppedByHoneypot ? killSwitch.computeReactionMs(attackStartedAtEpochMs) : null;
            int savedFiles = Math.max(0, targets.size() - encryptedCount);
            String status = stoppedByHoneypot ? STATUS_BLOCKED_BY_HONEYPOT : STATUS_ENCRYPTED_COMPLETE;

            if (encryptedCount > 0) {
                workspaceService.writeRansomNote(
                        runId,
                        rsaKeyPair.keyId(),
                        wrappedAesKeyBase64,
                        encryptedCount,
                        stoppedByHoneypot
                );
            }

            sqliteDatabase.completeSimulationRun(runId, status, encryptedCount, savedFiles, reactionTimeMs);
            runCompleted = true;

            Map<String, Object> endPayload = new LinkedHashMap<>();
            endPayload.put("runId", runId);
            endPayload.put("status", status);
            endPayload.put("honeypotEnabled", honeypotActive);
            endPayload.put("totalFiles", targets.size());
            endPayload.put("encryptedFiles", encryptedCount);
            endPayload.put("savedFiles", savedFiles);
            endPayload.put("reactionTimeMs", reactionTimeMs);
            endPayload.put("keyId", rsaKeyPair.keyId());

            if (stoppedByHoneypot) {
                publishEvent(
                        "SIMULATION_STOPPED",
                        killSwitch.getTriggeredFile(),
                        killSwitch.getMeasuredEntropy(),
                        String.format(
                                "Simulation #%d stopped by honeypot kill-switch after %d ms (%d encrypted, %d saved).",
                                runId,
                                reactionTimeMs != null ? reactionTimeMs : 0L,
                                encryptedCount,
                                savedFiles
                        ),
                        endPayload
                );
            } else {
                publishEvent(
                        "SIMULATION_COMPLETED",
                        null,
                        null,
                        String.format(
                                "Simulation #%d completed without honeypot intervention (%d/%d files encrypted).",
                                runId,
                                encryptedCount,
                                targets.size()
                        ),
                        endPayload
                );
            }

            return new AttackResult(
                    runId,
                    status,
                    honeypotActive,
                    targets.size(),
                    encryptedCount,
                    savedFiles,
                    reactionTimeMs,
                    rsaKeyPair.keyId()
            );
        } catch (RuntimeException | Error e) {
            if (runId > 0L && !runCompleted) {
                try {
                    sqliteDatabase.updateRunStatus(runId, "FAILED");
                } catch (RuntimeException dbError) {
                    log.warn("Failed to mark simulation run {} as FAILED", runId, dbError);
                }
            }
            throw e;
        } finally {
            killSwitch.attachWorker(null);
            Thread.interrupted();
            cryptoService.zeroize(aesKey);
            try {
                if (honeypotActive) {
                    honeypotMonitor.startMonitoring(workspaceService.getSandboxDir(), null);
                } else {
                    honeypotMonitor.stopMonitoring();
                }
            } catch (RuntimeException e) {
                log.warn("Failed to finalize honeypot monitor state after simulation", e);
            } finally {
                running.set(false);
                releaseOperationLock();
            }
        }
    }

    private void ensureBaselinesExist(List<Path> targets) {
        Map<String, FileBaselineRecord> existing = sqliteDatabase.loadBaselines();
        boolean missing = false;
        for (Path target : targets) {
            if (!existing.containsKey(target.getFileName().toString())) {
                missing = true;
                break;
            }
        }
        if (!missing) {
            return;
        }
        Map<String, FileBaselineRecord> merged = new LinkedHashMap<>(existing);
        for (Path target : targets) {
            String fileName = target.getFileName().toString();
            if (!merged.containsKey(fileName)) {
                try {
                    long sizeBytes = Files.size(target);
                    String sha256 = cryptoService.sha256Hex(target);
                    double entropy = entropyAnalyzer.calculateEntropy(target);
                    boolean canary = canaryManager.isCanaryFileName(fileName);
                    merged.put(fileName, new FileBaselineRecord(fileName, canary, sizeBytes, sha256, entropy));
                } catch (IOException e) {
                    throw new UncheckedIOException("Failed to compute baseline for target file: " + target, e);
                }
            }
        }
        List<FileBaselineRecord> sorted = merged.values().stream()
                .sorted(Comparator.comparing(FileBaselineRecord::fileName))
                .toList();
        sqliteDatabase.saveBaselines(sorted);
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

    private static boolean isInterruptIoException(UncheckedIOException e) {
        Throwable cause = e.getCause();
        return cause instanceof ClosedByInterruptException
                || cause instanceof ClosedChannelException
                || cause instanceof InterruptedIOException;
    }
}
