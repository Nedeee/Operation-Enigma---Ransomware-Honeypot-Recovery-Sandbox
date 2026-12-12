package com.cripto.sandbox.web;

import com.cripto.sandbox.crypto.CryptoService;
import com.cripto.sandbox.crypto.EntropyAnalyzer;
import com.cripto.sandbox.crypto.RsaKeyPairPem;
import com.cripto.sandbox.honeypot.HoneypotMonitorService;
import com.cripto.sandbox.honeypot.KillSwitch;
import com.cripto.sandbox.honeypot.SimulationEvent;
import com.cripto.sandbox.honeypot.SseEventHub;
import com.cripto.sandbox.simulation.AttackResult;
import com.cripto.sandbox.simulation.AttackSimulatorService;
import com.cripto.sandbox.simulation.RecoveryReport;
import com.cripto.sandbox.simulation.RecoveryService;
import com.cripto.sandbox.storage.FileBaselineRecord;
import com.cripto.sandbox.storage.HoneypotAlertRecord;
import com.cripto.sandbox.storage.SimulationRunRecord;
import com.cripto.sandbox.storage.SqliteDatabase;
import com.cripto.sandbox.workspace.CanaryManager;
import com.cripto.sandbox.workspace.FileStatus;
import com.cripto.sandbox.workspace.SandboxFileEntry;
import com.cripto.sandbox.workspace.SandboxGuard;
import com.cripto.sandbox.workspace.SandboxWorkspaceService;
import jakarta.annotation.PreDestroy;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;

@RestController
@RequestMapping("/api/sandbox")
public class SandboxApiController {

    private static final int STATE_RECENT_ALERTS_LIMIT = 20;
    private static final int HISTORY_RUNS_LIMIT = 25;
    private static final int HISTORY_ALERTS_LIMIT = 50;

    private final SandboxWorkspaceService workspaceService;
    private final CanaryManager canaryManager;
    private final AttackSimulatorService attackSimulatorService;
    private final RecoveryService recoveryService;
    private final HoneypotMonitorService honeypotMonitor;
    private final KillSwitch killSwitch;
    private final SqliteDatabase sqliteDatabase;
    private final EntropyAnalyzer entropyAnalyzer;
    private final CryptoService cryptoService;
    private final SseEventHub sseEventHub;
    private final Path projectRoot;

    private final Object workspaceControlLock = new Object();
    private final AtomicBoolean recoveryRunning = new AtomicBoolean(false);
    private volatile boolean resetSinceLastRun = false;

    public SandboxApiController(
            SandboxWorkspaceService workspaceService,
            CanaryManager canaryManager,
            AttackSimulatorService attackSimulatorService,
            RecoveryService recoveryService,
            HoneypotMonitorService honeypotMonitor,
            KillSwitch killSwitch,
            SqliteDatabase sqliteDatabase,
            EntropyAnalyzer entropyAnalyzer,
            CryptoService cryptoService,
            SseEventHub sseEventHub,
            @Value("${sandbox.project.root:.}") String projectRootPath
    ) {
        this.workspaceService = Objects.requireNonNull(workspaceService, "workspaceService must not be null");
        this.canaryManager = Objects.requireNonNull(canaryManager, "canaryManager must not be null");
        this.attackSimulatorService = Objects.requireNonNull(attackSimulatorService, "attackSimulatorService must not be null");
        this.recoveryService = Objects.requireNonNull(recoveryService, "recoveryService must not be null");
        this.honeypotMonitor = Objects.requireNonNull(honeypotMonitor, "honeypotMonitor must not be null");
        this.killSwitch = Objects.requireNonNull(killSwitch, "killSwitch must not be null");
        this.sqliteDatabase = Objects.requireNonNull(sqliteDatabase, "sqliteDatabase must not be null");
        this.entropyAnalyzer = Objects.requireNonNull(entropyAnalyzer, "entropyAnalyzer must not be null");
        this.cryptoService = Objects.requireNonNull(cryptoService, "cryptoService must not be null");
        this.sseEventHub = Objects.requireNonNull(sseEventHub, "sseEventHub must not be null");
        this.projectRoot = Path.of(Objects.requireNonNull(projectRootPath, "projectRootPath must not be null"))
                .toAbsolutePath()
                .normalize();
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onApplicationReady() {
        synchronized (workspaceControlLock) {
            Path sandboxDir = workspaceService.getSandboxDir();
            boolean sentinelMissing = !Files.isRegularFile(sandboxDir.resolve(SandboxGuard.SENTINEL_FILE));
            if (sentinelMissing || workspaceService.listTargetFilesAlphabetical().isEmpty()) {
                workspaceService.resetAndSeedDemoSandbox(true);
                attackSimulatorService.setHoneypotEnabled(true);
                resetSinceLastRun = true;
            }
            if (attackSimulatorService.isHoneypotEnabled() && !hasEncryptedFiles()) {
                killSwitch.reset();
                honeypotMonitor.startMonitoring(workspaceService.getSandboxDir(), null);
            }
        }
    }

    @PreDestroy
    public void onShutdown() {
        honeypotMonitor.stopMonitoring();
    }

    @GetMapping("/state")
    public SandboxStateResponse getState() {
        return buildState();
    }

    @PostMapping("/select-folder")
    public SandboxStateResponse selectFolder(@RequestBody(required = false) SelectFolderRequest request) {
        if (request == null || request.path() == null || request.path().isBlank()) {
            throw new IllegalArgumentException("Sandbox folder path must not be blank.");
        }
        synchronized (workspaceControlLock) {
            assertIdle("change sandbox folder");
            if (hasEncryptedFiles()) {
                throw new IllegalStateException(
                        "Cannot change sandbox folder while encrypted files exist. Recover or reset the sandbox first."
                );
            }

            Path requestedPath = Path.of(request.path().trim());
            Path targetPath = requestedPath.isAbsolute() ? requestedPath : projectRoot.resolve(requestedPath);
            boolean seedDemo = Boolean.TRUE.equals(request.seedDemoFiles());
            boolean enabled = attackSimulatorService.isHoneypotEnabled();
            boolean wasMonitoring = honeypotMonitor.isMonitoring();

            honeypotMonitor.stopMonitoring();
            try {
                workspaceService.selectSandboxFolder(targetPath, seedDemo, enabled);
            } catch (RuntimeException e) {
                if (enabled && wasMonitoring && !hasEncryptedFiles()) {
                    honeypotMonitor.startMonitoring(workspaceService.getSandboxDir(), null);
                }
                throw e;
            }

            killSwitch.reset();
            if (enabled) {
                honeypotMonitor.startMonitoring(workspaceService.getSandboxDir(), null);
            }
            resetSinceLastRun = true;
            publishResetEvent(
                    "Selected sandbox folder: " + workspaceService.getSandboxDir(),
                    enabled
            );
            return buildState();
        }
    }

    @PostMapping("/reset")
    public SandboxStateResponse resetSandbox(@RequestBody(required = false) ResetRequest request) {
        synchronized (workspaceControlLock) {
            assertIdle("reset sandbox");
            boolean previousEnabled = attackSimulatorService.isHoneypotEnabled();
            boolean enabled = (request != null && request.honeypotEnabled() != null)
                    ? request.honeypotEnabled()
                    : previousEnabled;
            boolean wasMonitoring = honeypotMonitor.isMonitoring();

            honeypotMonitor.stopMonitoring();
            try {
                workspaceService.resetAndSeedDemoSandbox(enabled);
            } catch (RuntimeException e) {
                if (previousEnabled && wasMonitoring && !hasEncryptedFiles()) {
                    honeypotMonitor.startMonitoring(workspaceService.getSandboxDir(), null);
                }
                throw e;
            }
            attackSimulatorService.setHoneypotEnabled(enabled);
            killSwitch.reset();
            if (enabled) {
                honeypotMonitor.startMonitoring(workspaceService.getSandboxDir(), null);
            }
            resetSinceLastRun = true;
            publishResetEvent(
                    "Sandbox reset and seeded with fresh demo files.",
                    enabled
            );
            return buildState();
        }
    }

    @PostMapping("/honeypot")
    public SandboxStateResponse toggleHoneypot(@RequestBody(required = false) HoneypotToggleRequest request) {
        if (request == null || request.enabled() == null) {
            throw new IllegalArgumentException("Field 'enabled' is required.");
        }
        synchronized (workspaceControlLock) {
            assertIdle("toggle honeypot defense");
            if (hasEncryptedFiles()) {
                throw new IllegalStateException(
                        "Cannot toggle honeypot defense while encrypted files exist. Recover or reset the sandbox first."
                );
            }

            boolean enabled = request.enabled();
            honeypotMonitor.stopMonitoring();
            workspaceService.syncCanaries(enabled);
            attackSimulatorService.setHoneypotEnabled(enabled);
            killSwitch.reset();
            if (enabled) {
                honeypotMonitor.startMonitoring(workspaceService.getSandboxDir(), null);
            }
            return buildState();
        }
    }

    @PostMapping("/simulate-attack")
    public ResponseEntity<?> simulateAttack(@RequestBody(required = false) SimulateAttackRequest request) {
        boolean runAsync = (request == null || request.async() == null) || request.async();
        boolean enabled;
        CompletableFuture<AttackResult> future;

        synchronized (workspaceControlLock) {
            assertIdle("start attack simulation");
            enabled = (request != null && request.honeypotEnabled() != null)
                    ? request.honeypotEnabled()
                    : attackSimulatorService.isHoneypotEnabled();
            future = attackSimulatorService.startSimulationAsync(enabled);
            resetSinceLastRun = false;
        }

        if (runAsync) {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("started", true);
            body.put("honeypotEnabled", enabled);
            return ResponseEntity.accepted().body(body);
        }

        try {
            AttackResult result = future.get();
            return ResponseEntity.ok(result);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while waiting for attack simulation to complete.", e);
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (cause instanceof RuntimeException runtimeException) {
                throw runtimeException;
            }
            if (cause instanceof Error error) {
                throw error;
            }
            throw new IllegalStateException("Attack simulation failed.", cause);
        }
    }

    @PostMapping("/simulate-normal-edit")
    public Map<String, Object> simulateNormalEdit() {
        synchronized (workspaceControlLock) {
            assertIdle("simulate a normal canary edit");
            if (!attackSimulatorService.isHoneypotEnabled()) {
                throw new IllegalStateException(
                        "Honeypot defense is disabled. Enable honeypot defense before simulating a normal canary edit."
                );
            }
            if (hasEncryptedFiles()) {
                throw new IllegalStateException(
                        "Sandbox contains encrypted files. Recover or reset before simulating a normal canary edit."
                );
            }

            killSwitch.reset();
            if (!honeypotMonitor.isMonitoring()) {
                honeypotMonitor.startMonitoring(workspaceService.getSandboxDir(), null);
            }

            Path editedPath = canaryManager.simulateNormalEdit(workspaceService.getSandboxDir());
            double currentEntropy = entropyAnalyzer.calculateEntropy(editedPath);

            Map<String, Object> response = new LinkedHashMap<>();
            response.put("editedFile", editedPath.getFileName().toString());
            response.put("currentEntropy", currentEntropy);
            return response;
        }
    }

    @GetMapping("/files/{fileName}/histogram")
    public FileHistogramResponse getFileHistogram(@PathVariable("fileName") String fileName) {
        Path file = resolveValidatedSandboxFile(fileName);

        byte[] content;
        try {
            content = Files.readAllBytes(file);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to read file for histogram analysis: " + fileName, e);
        }

        boolean encrypted = cryptoService.isEncrypted(file);
        double currentEntropy = entropyAnalyzer.calculateEntropy(content);
        int[] histogram = entropyAnalyzer.byteHistogram(content);

        FileBaselineRecord baseline = sqliteDatabase.loadBaselines().get(fileName);
        double initialEntropy = baseline != null ? baseline.initialEntropy() : currentEntropy;

        return new FileHistogramResponse(
                fileName,
                encrypted,
                initialEntropy,
                currentEntropy,
                histogram
        );
    }

    @GetMapping("/keys/latest")
    public RsaKeyPairPem getLatestRsaKeyPair() {
        return sqliteDatabase.findLatestRsaKeyPair()
                .orElseThrow(() -> new NoSuchElementException("No RSA keypair generated yet."));
    }

    @PostMapping("/recover")
    public RecoveryReport recover(@RequestBody(required = false) RecoverRequest request) {
        if (request == null || request.privateKeyPem() == null || request.privateKeyPem().isBlank()) {
            throw new IllegalArgumentException("RSA private key PEM must not be blank.");
        }

        synchronized (workspaceControlLock) {
            assertIdle("run recovery");
            recoveryRunning.set(true);
        }

        try {
            RecoveryReport report = recoveryService.recoverAll(request.privateKeyPem());
            resetSinceLastRun = false;
            return report;
        } finally {
            recoveryRunning.set(false);
        }
    }

    @GetMapping("/history")
    public Map<String, Object> getHistory() {
        Map<String, Object> history = new LinkedHashMap<>();
        history.put("runs", sqliteDatabase.listRecentRuns(HISTORY_RUNS_LIMIT));
        history.put("alerts", sqliteDatabase.listRecentAlerts(HISTORY_ALERTS_LIMIT));
        return history;
    }

    @GetMapping(value = "/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter streamEvents() {
        return sseEventHub.subscribe();
    }

    private SandboxStateResponse buildState() {
        SimulationRunRecord latestRun = sqliteDatabase.findLatestRun().orElse(null);
        String effectiveStatus = (!resetSinceLastRun && latestRun != null) ? latestRun.status() : null;

        List<SandboxFileEntry> files = workspaceService.inspectFiles(effectiveStatus);
        int cleanFiles = 0;
        int canaryFiles = 0;
        int encryptedFiles = 0;
        int savedFiles = 0;
        int recoveredFiles = 0;

        for (SandboxFileEntry entry : files) {
            if (entry.canary()) {
                canaryFiles++;
            }
            if (entry.encrypted()) {
                encryptedFiles++;
            }
            if (entry.status() == FileStatus.CLEAN) {
                cleanFiles++;
            } else if (entry.status() == FileStatus.SAVED) {
                savedFiles++;
            } else if (entry.status() == FileStatus.RECOVERED) {
                recoveredFiles++;
            }
        }

        String ransomNote = workspaceService.readRansomNote().orElse(null);
        List<HoneypotAlertRecord> recentAlerts = sqliteDatabase.listRecentAlerts(STATE_RECENT_ALERTS_LIMIT);

        return new SandboxStateResponse(
                workspaceService.getSandboxDir().toString(),
                attackSimulatorService.isHoneypotEnabled(),
                attackSimulatorService.isRunning(),
                honeypotMonitor.isMonitoring(),
                files.size(),
                cleanFiles,
                canaryFiles,
                encryptedFiles,
                savedFiles,
                recoveredFiles,
                ransomNote,
                latestRun,
                files,
                recentAlerts
        );
    }

    private void assertIdle(String action) {
        if (attackSimulatorService.isRunning() || recoveryRunning.get()) {
            throw new IllegalStateException(
                    "Cannot " + action + " while another sandbox simulation or recovery is in progress."
            );
        }
    }

    private boolean hasEncryptedFiles() {
        for (Path file : workspaceService.listTargetFilesAlphabetical()) {
            if (cryptoService.isEncrypted(file)) {
                return true;
            }
        }
        return false;
    }

    private Path resolveValidatedSandboxFile(String fileName) {
        if (fileName == null
                || fileName.isBlank()
                || fileName.contains("/")
                || fileName.contains("\\")
                || fileName.contains("..")
                || fileName.indexOf('\0') >= 0
                || SandboxGuard.SENTINEL_FILE.equals(fileName)
                || SandboxWorkspaceService.RANSOM_NOTE_FILE.equals(fileName)) {
            throw new IllegalArgumentException("Invalid file name: " + fileName);
        }

        Path sandboxDir = workspaceService.getSandboxDir().toAbsolutePath().normalize();
        Path resolved = sandboxDir.resolve(fileName).normalize();
        if (resolved.getParent() == null || !resolved.getParent().equals(sandboxDir)) {
            throw new IllegalArgumentException("File path escapes active sandbox directory: " + fileName);
        }
        if (Files.isSymbolicLink(resolved)) {
            throw new IllegalArgumentException("Symbolic links are not permitted in sandbox histogram inspection: " + fileName);
        }
        if (!Files.isRegularFile(resolved)) {
            throw new NoSuchElementException("File not found in sandbox: " + fileName);
        }
        try {
            Path realSandbox = sandboxDir.toRealPath();
            Path realFile = resolved.toRealPath();
            if (!realFile.startsWith(realSandbox) || realFile.equals(realSandbox)) {
                throw new IllegalArgumentException("Resolved file path escapes active sandbox directory: " + fileName);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to verify canonical file path: " + fileName, e);
        }
        return resolved;
    }

    private void publishResetEvent(String message, boolean honeypotEnabled) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("sandboxPath", workspaceService.getSandboxDir().toString());
        payload.put("honeypotEnabled", honeypotEnabled);
        sseEventHub.publish(new SimulationEvent(
                "SANDBOX_RESET",
                Instant.now().toString(),
                null,
                null,
                message,
                payload
        ));
    }

    public record SelectFolderRequest(String path, Boolean seedDemoFiles) {
    }

    public record ResetRequest(Boolean honeypotEnabled) {
    }

    public record HoneypotToggleRequest(Boolean enabled) {
    }

    public record SimulateAttackRequest(Boolean honeypotEnabled, Boolean async) {
    }

    public record RecoverRequest(String privateKeyPem) {
    }
}
