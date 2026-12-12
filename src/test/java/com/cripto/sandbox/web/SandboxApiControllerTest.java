package com.cripto.sandbox.web;

import com.cripto.sandbox.crypto.CryptoService;
import com.cripto.sandbox.crypto.EntropyAnalyzer;
import com.cripto.sandbox.honeypot.HoneypotMonitorService;
import com.cripto.sandbox.honeypot.KillSwitch;
import com.cripto.sandbox.honeypot.SseEventHub;
import com.cripto.sandbox.simulation.AttackSimulatorService;
import com.cripto.sandbox.simulation.RecoveryReport;
import com.cripto.sandbox.simulation.RecoveryService;
import com.cripto.sandbox.storage.SqliteDatabase;
import com.cripto.sandbox.workspace.CanaryManager;
import com.cripto.sandbox.workspace.SandboxWorkspaceService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.lessThan;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.request;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class SandboxApiControllerTest {

    @TempDir
    static Path tempDir;

    private static HoneypotMonitorService monitorRef;

    @DynamicPropertySource
    static void overrideSandboxProperties(DynamicPropertyRegistry registry) {
        Path projectDir = tempDir.resolve("project").toAbsolutePath().normalize();
        registry.add("sandbox.project.root", projectDir::toString);
        registry.add("sandbox.root.path", () -> projectDir.resolve("sandbox_vault").toString());
        registry.add("sandbox.db.path", () -> tempDir.resolve("data").resolve("test_sandbox.db").toString());
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    void captureMonitor(HoneypotMonitorService honeypotMonitorService) {
        monitorRef = honeypotMonitorService;
    }

    @AfterAll
    static void stopMonitorBeforeTempDirCleanup() {
        if (monitorRef != null) {
            monitorRef.stopMonitoring();
        }
    }

    @Test
    @Order(1)
    void startupAutoSeedsAndArmsMonitorThenResetAndSelectFolderEnforceGuard() throws Exception {
        // Verify onApplicationReady auto-seeded 12 files and armed passive monitor before any POST /reset
        mockMvc.perform(get("/api/sandbox/state"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.honeypotEnabled", is(true)))
                .andExpect(jsonPath("$.monitorActive", is(true)))
                .andExpect(jsonPath("$.totalFiles", is(12)))
                .andExpect(jsonPath("$.canaryFiles", is(3)))
                .andExpect(jsonPath("$.cleanFiles", is(9)))
                .andExpect(jsonPath("$.encryptedFiles", is(0)))
                .andExpect(jsonPath("$.files[0].fileName", is("!00_admin_keys.txt")))
                .andExpect(jsonPath("$.files[0].status", is("CANARY")))
                .andExpect(jsonPath("$.files[3].status", is("CLEAN")));

        // Verify latest key endpoint returns 404 before any simulation has run
        mockMvc.perform(get("/api/sandbox/keys/latest"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error", notNullValue()));

        // Reset demo sandbox with honeypot enabled
        mockMvc.perform(post("/api/sandbox/reset")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.honeypotEnabled", is(true)))
                .andExpect(jsonPath("$.monitorActive", is(true)))
                .andExpect(jsonPath("$.totalFiles", is(12)))
                .andExpect(jsonPath("$.canaryFiles", is(3)))
                .andExpect(jsonPath("$.cleanFiles", is(9)))
                .andExpect(jsonPath("$.encryptedFiles", is(0)))
                .andExpect(jsonPath("$.files", hasSize(12)));

        // GET /api/sandbox/state reflects seeded files and canaries
        mockMvc.perform(get("/api/sandbox/state"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalFiles", is(12)))
                .andExpect(jsonPath("$.canaryFiles", is(3)))
                .andExpect(jsonPath("$.cleanFiles", is(9)))
                .andExpect(jsonPath("$.files[0].fileName", is("!00_admin_keys.txt")))
                .andExpect(jsonPath("$.files[0].status", is("CANARY")))
                .andExpect(jsonPath("$.files[3].status", is("CLEAN")));

        // Forbidden OS path must be rejected with 400
        mockMvc.perform(post("/api/sandbox/select-folder")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "path", "C:\\Windows\\System32",
                                "seedDemoFiles", true
                        ))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", notNullValue()));

        // Safe relative path inside sandbox project root succeeds
        MvcResult customResult = mockMvc.perform(post("/api/sandbox/select-folder")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "path", "./sandboxes/custom_demo",
                                "seedDemoFiles", true
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalFiles", is(12)))
                .andExpect(jsonPath("$.canaryFiles", is(3)))
                .andExpect(jsonPath("$.sandboxPath", containsString("custom_demo")))
                .andReturn();

        JsonNode customJson = objectMapper.readTree(customResult.getResponse().getContentAsString());
        Path resolvedCustom = Path.of(customJson.get("sandboxPath").asText()).toAbsolutePath().normalize();
        assertTrue(resolvedCustom.startsWith(tempDir.toAbsolutePath().normalize()),
                "Custom demo folder should stay isolated inside test tempDir: " + resolvedCustom);
    }

    @Test
    @Order(2)
    void fileHistogramReturns256BucketsAndRejectsPathTraversal() throws Exception {
        mockMvc.perform(post("/api/sandbox/reset")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": true}"))
                .andExpect(status().isOk());

        MvcResult histResult = mockMvc.perform(get("/api/sandbox/files/{fileName}/histogram", "!00_admin_keys.txt"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.fileName", is("!00_admin_keys.txt")))
                .andExpect(jsonPath("$.encrypted", is(false)))
                .andExpect(jsonPath("$.histogram", hasSize(256)))
                .andReturn();

        FileHistogramResponse histogramResponse = objectMapper.readValue(
                histResult.getResponse().getContentAsString(),
                FileHistogramResponse.class
        );
        assertEquals(256, histogramResponse.histogram().length);
        assertFalse(histogramResponse.encrypted());
        assertTrue(histogramResponse.currentEntropy() > 3.0 && histogramResponse.currentEntropy() < 6.0);

        // Encoded slash traversal (raw URI and template string) and Windows backslash traversal must return 400
        mockMvc.perform(get(URI.create("/api/sandbox/files/..%2Fpom.xml/histogram")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", notNullValue()));

        mockMvc.perform(get("/api/sandbox/files/..%2Fpom.xml/histogram"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", notNullValue()));

        mockMvc.perform(get("/api/sandbox/files/{fileName}/histogram", "sub\\file.txt"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", notNullValue()));

        mockMvc.perform(get("/api/sandbox/files/{fileName}/histogram", ".."))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", notNullValue()));

        // Missing file inside sandbox returns 404
        mockMvc.perform(get("/api/sandbox/files/{fileName}/histogram", "missing_file.txt"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error", notNullValue()));
    }

    @Test
    @Order(3)
    void unprotectedAttackRecoveryAndResetClearStaleStatuses() throws Exception {
        mockMvc.perform(post("/api/sandbox/reset")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalFiles", is(9)))
                .andExpect(jsonPath("$.canaryFiles", is(0)));

        // Simulate unprotected attack synchronously
        mockMvc.perform(post("/api/sandbox/simulate-attack")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": false, \"async\": false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", is("ENCRYPTED_COMPLETE")))
                .andExpect(jsonPath("$.encryptedFiles", is(9)))
                .andExpect(jsonPath("$.savedFiles", is(0)));

        // Invalid and blank PEM must return 400
        mockMvc.perform(post("/api/sandbox/recover")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("privateKeyPem", "INVALID-PEM-DATA"))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", notNullValue()));

        mockMvc.perform(post("/api/sandbox/recover")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("privateKeyPem", "   "))))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error", notNullValue()));

        // Fetch latest RSA keypair and recover all files
        MvcResult keyResult = mockMvc.perform(get("/api/sandbox/keys/latest"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keyId", notNullValue()))
                .andExpect(jsonPath("$.privateKeyPem", containsString("BEGIN PRIVATE KEY")))
                .andReturn();

        JsonNode keyJson = objectMapper.readTree(keyResult.getResponse().getContentAsString());
        String privateKeyPem = keyJson.get("privateKeyPem").asText();

        mockMvc.perform(post("/api/sandbox/recover")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("privateKeyPem", privateKeyPem))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.allIntact", is(true)))
                .andExpect(jsonPath("$.decryptedFiles", is(9)))
                .andExpect(jsonPath("$.verifiedIntactFiles", is(9)));

        // State reflects recovered files
        mockMvc.perform(get("/api/sandbox/state"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.encryptedFiles", is(0)))
                .andExpect(jsonPath("$.recoveredFiles", is(9)))
                .andExpect(jsonPath("$.ransomNote", nullValue()));

        // Resetting afterwards must clear stale RECOVERED statuses back to CLEAN/CANARY
        mockMvc.perform(post("/api/sandbox/reset")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.cleanFiles", is(9)))
                .andExpect(jsonPath("$.canaryFiles", is(3)))
                .andExpect(jsonPath("$.recoveredFiles", is(0)))
                .andExpect(jsonPath("$.files[3].status", is("CLEAN")));
    }

    @Test
    @Order(4)
    void honeypotToggleNormalEditProtectedAttackHistoryAndSseStream() throws Exception {
        mockMvc.perform(post("/api/sandbox/reset")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": true}"))
                .andExpect(status().isOk());

        // Disable honeypot removes canaries and stops monitor
        mockMvc.perform(post("/api/sandbox/honeypot")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\": false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.honeypotEnabled", is(false)))
                .andExpect(jsonPath("$.monitorActive", is(false)))
                .andExpect(jsonPath("$.canaryFiles", is(0)))
                .andExpect(jsonPath("$.totalFiles", is(9)));

        // Normal edit rejected with 409 when honeypot is disabled
        mockMvc.perform(post("/api/sandbox/simulate-normal-edit"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error", notNullValue()));

        // Re-enable honeypot restores canaries and passive monitor
        mockMvc.perform(post("/api/sandbox/honeypot")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\": true}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.honeypotEnabled", is(true)))
                .andExpect(jsonPath("$.monitorActive", is(true)))
                .andExpect(jsonPath("$.canaryFiles", is(3)))
                .andExpect(jsonPath("$.totalFiles", is(12)));

        // Simulate normal plaintext edit on canary and confirm passive WatchService records WARNING alert
        mockMvc.perform(post("/api/sandbox/simulate-normal-edit"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.editedFile", is("!00_admin_keys.txt")))
                .andExpect(jsonPath("$.currentEntropy", greaterThan(3.0)))
                .andExpect(jsonPath("$.currentEntropy", lessThan(6.5)));

        boolean sawWarningAlert = false;
        long warningDeadline = System.currentTimeMillis() + 3000L;
        while (System.currentTimeMillis() < warningDeadline) {
            MvcResult histCheck = mockMvc.perform(get("/api/sandbox/history"))
                    .andExpect(status().isOk())
                    .andReturn();
            JsonNode alerts = objectMapper.readTree(histCheck.getResponse().getContentAsString()).get("alerts");
            for (JsonNode alert : alerts) {
                if ("WARNING".equals(alert.path("severity").asText())
                        && "NORMAL_EDIT_DETECTED".equals(alert.path("eventType").asText())) {
                    sawWarningAlert = true;
                    break;
                }
            }
            if (sawWarningAlert) {
                break;
            }
            Thread.sleep(50L);
        }
        assertTrue(sawWarningAlert, "Passive WatchService should persist a NORMAL_EDIT_DETECTED WARNING alert");

        // Reset cleanly before protected attack simulation
        mockMvc.perform(post("/api/sandbox/reset")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": true}"))
                .andExpect(status().isOk());

        // Run protected attack synchronously -> stopped by honeypot kill-switch
        mockMvc.perform(post("/api/sandbox/simulate-attack")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": true, \"async\": false}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", is("BLOCKED_BY_HONEYPOT")))
                .andExpect(jsonPath("$.honeypotEnabled", is(true)))
                .andExpect(jsonPath("$.encryptedFiles", greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.encryptedFiles", lessThan(12)))
                .andExpect(jsonPath("$.savedFiles", greaterThanOrEqualTo(1)));

        // Toggling honeypot or changing folder while encrypted files exist returns 409
        mockMvc.perform(post("/api/sandbox/honeypot")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"enabled\": false}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error", notNullValue()));

        mockMvc.perform(post("/api/sandbox/select-folder")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of(
                                "path", "./sandboxes/blocked_switch",
                                "seedDemoFiles", true
                        ))))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error", notNullValue()));

        // History returns persisted runs and alerts
        mockMvc.perform(get("/api/sandbox/history"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.runs.length()", greaterThanOrEqualTo(2)))
                .andExpect(jsonPath("$.alerts.length()", greaterThanOrEqualTo(1)));

        // SSE endpoint starts async stream cleanly
        mockMvc.perform(get("/api/sandbox/events"))
                .andExpect(request().asyncStarted());

        // Reset and verify async attack returns 202 Accepted and subsequent attack returns 409 Conflict
        mockMvc.perform(post("/api/sandbox/reset")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": true}"))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/sandbox/simulate-attack")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": true, \"async\": true}"))
                .andExpect(status().isAccepted())
                .andExpect(jsonPath("$.started", is(true)))
                .andExpect(jsonPath("$.honeypotEnabled", is(true)));

        // Wait for async simulation to complete
        long simDeadline = System.currentTimeMillis() + 5000L;
        boolean finished = false;
        while (System.currentTimeMillis() < simDeadline) {
            MvcResult stateResult = mockMvc.perform(get("/api/sandbox/state"))
                    .andExpect(status().isOk())
                    .andReturn();
            JsonNode stateJson = objectMapper.readTree(stateResult.getResponse().getContentAsString());
            if (!stateJson.path("simulationRunning").asBoolean()
                    && stateJson.path("encryptedFiles").asInt() > 0) {
                finished = true;
                break;
            }
            Thread.sleep(50L);
        }
        assertTrue(finished, "Async simulation should finish and leave encrypted file(s)");

        // Attempting another attack while files are already encrypted must immediately return 409 Conflict
        mockMvc.perform(post("/api/sandbox/simulate-attack")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": true, \"async\": true}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error", notNullValue()));
    }

    @Test
    @Order(5)
    void overlappingOperationsAreRejectedWithConflictDuringAttackAndRecovery() throws Exception {
        // 1. Overlapping HTTP calls while an unprotected async simulation is running return 409 Conflict
        mockMvc.perform(post("/api/sandbox/reset")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": false}"))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/sandbox/simulate-attack")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": false, \"async\": true}"))
                .andExpect(status().isAccepted());

        mockMvc.perform(post("/api/sandbox/reset")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": false}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error", notNullValue()));

        mockMvc.perform(post("/api/sandbox/simulate-attack")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"honeypotEnabled\": false, \"async\": true}"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error", notNullValue()));

        mockMvc.perform(post("/api/sandbox/recover")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(Map.of("privateKeyPem", "DUMMY-PEM"))))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error", notNullValue()));

        long deadline = System.currentTimeMillis() + 5000L;
        while (System.currentTimeMillis() < deadline) {
            MvcResult stateResult = mockMvc.perform(get("/api/sandbox/state"))
                    .andExpect(status().isOk())
                    .andReturn();
            if (!objectMapper.readTree(stateResult.getResponse().getContentAsString())
                    .path("simulationRunning").asBoolean()) {
                break;
            }
            Thread.sleep(50L);
        }

        // 2. Overlapping reset/attack/recover while recovery is running are deterministically rejected with IllegalStateException (409)
        SandboxWorkspaceService wsMock = mock(SandboxWorkspaceService.class);
        CanaryManager canaryMock = mock(CanaryManager.class);
        AttackSimulatorService attackMock = mock(AttackSimulatorService.class);
        RecoveryService recoveryMock = mock(RecoveryService.class);
        HoneypotMonitorService monitorMock = mock(HoneypotMonitorService.class);
        KillSwitch killSwitchMock = mock(KillSwitch.class);
        SqliteDatabase dbMock = mock(SqliteDatabase.class);
        EntropyAnalyzer entropyMock = mock(EntropyAnalyzer.class);
        CryptoService cryptoMock = mock(CryptoService.class);
        SseEventHub eventHubMock = mock(SseEventHub.class);

        when(attackMock.isRunning()).thenReturn(false);

        CountDownLatch inRecovery = new CountDownLatch(1);
        CountDownLatch releaseRecovery = new CountDownLatch(1);
        when(recoveryMock.recoverAll(anyString())).thenAnswer(invocation -> {
            inRecovery.countDown();
            assertTrue(releaseRecovery.await(5, TimeUnit.SECONDS), "Recovery latch timed out");
            return new RecoveryReport(1, 1, true, List.of());
        });

        SandboxApiController isolatedController = new SandboxApiController(
                wsMock,
                canaryMock,
                attackMock,
                recoveryMock,
                monitorMock,
                killSwitchMock,
                dbMock,
                entropyMock,
                cryptoMock,
                eventHubMock,
                tempDir.toString()
        );

        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<RecoveryReport> recoverFuture = pool.submit(
                    () -> isolatedController.recover(new SandboxApiController.RecoverRequest("VALID-PEM"))
            );
            assertTrue(inRecovery.await(3, TimeUnit.SECONDS), "Recovery did not start");

            assertThrows(IllegalStateException.class, () -> isolatedController.resetSandbox(null));
            assertThrows(IllegalStateException.class, () -> isolatedController.selectFolder(
                    new SandboxApiController.SelectFolderRequest("./sandboxes/other", true)));
            assertThrows(IllegalStateException.class, () -> isolatedController.toggleHoneypot(
                    new SandboxApiController.HoneypotToggleRequest(false)));
            assertThrows(IllegalStateException.class, isolatedController::simulateNormalEdit);
            assertThrows(IllegalStateException.class, () -> isolatedController.simulateAttack(
                    new SandboxApiController.SimulateAttackRequest(true, true)));
            assertThrows(IllegalStateException.class, () -> isolatedController.recover(
                    new SandboxApiController.RecoverRequest("VALID-PEM")));

            releaseRecovery.countDown();
            RecoveryReport report = recoverFuture.get(5, TimeUnit.SECONDS);
            assertTrue(report.allIntact());
        } finally {
            releaseRecovery.countDown();
            pool.shutdownNow();
        }
    }
}
