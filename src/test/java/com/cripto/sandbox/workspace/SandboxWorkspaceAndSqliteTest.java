package com.cripto.sandbox.workspace;

import com.cripto.sandbox.crypto.CryptoService;
import com.cripto.sandbox.crypto.EntropyAnalyzer;
import com.cripto.sandbox.crypto.RsaKeyPairPem;
import com.cripto.sandbox.storage.HoneypotAlertRecord;
import com.cripto.sandbox.storage.SimulationRunRecord;
import com.cripto.sandbox.storage.SqliteDatabase;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SandboxWorkspaceAndSqliteTest {

    @Test
    void guardRejectsTraversalDriveRootsOutsideAllowedParentAndMissingSentinel(@TempDir Path tempDir) throws Exception {
        SandboxGuard guard = new SandboxGuard();
        Path allowedRoot = tempDir.resolve("workspace");
        Files.createDirectories(allowedRoot);

        assertThrows(SecurityException.class, () -> guard.validateForInit(Path.of("C:\\"), allowedRoot));
        assertThrows(SecurityException.class, () -> guard.validateForInit(Path.of("C:\\SingleLevel"), allowedRoot));
        assertThrows(SecurityException.class, () -> guard.validateForInit(Path.of("C:\\Windows\\Temp"), allowedRoot));
        assertThrows(SecurityException.class, () -> guard.validateForInit(Path.of("C:\\Users\\test\\Desktop\\box"), allowedRoot));
        assertThrows(SecurityException.class, () -> guard.validateForInit(Path.of("C:\\Program Files\\Sandbox"), allowedRoot));
        assertThrows(SecurityException.class, () -> guard.validateForInit(allowedRoot.resolve(".git"), allowedRoot));
        assertThrows(SecurityException.class, () -> guard.validateForInit(allowedRoot.resolve("..\\escaped_box"), allowedRoot));

        Files.writeString(allowedRoot.resolve("pom.xml"), "<project/>");
        assertThrows(SecurityException.class, () -> guard.validateForInit(allowedRoot, allowedRoot));

        Path dirWithPom = tempDir.resolve("nested_project");
        Files.createDirectories(dirWithPom);
        Files.writeString(dirWithPom.resolve("pom.xml"), "<project/>");
        assertThrows(SecurityException.class, () -> guard.validateForInit(dirWithPom, allowedRoot));

        Path crowdedDir = allowedRoot.resolve("too_many_files");
        Files.createDirectories(crowdedDir);
        for (int i = 0; i < 51; i++) {
            Files.writeString(crowdedDir.resolve("file_" + i + ".txt"), "content " + i);
        }
        assertThrows(SecurityException.class, () -> guard.validateForInit(crowdedDir, allowedRoot));

        Path validBox = allowedRoot.resolve("sandbox_vault");
        Path normalized = guard.validateForInit(validBox, allowedRoot);
        Files.createDirectories(normalized);
        assertThrows(SecurityException.class, () -> guard.validateActiveSandbox(normalized, allowedRoot));

        Files.writeString(normalized.resolve(SandboxGuard.SENTINEL_FILE), "SANDBOX");
        assertEquals(normalized, guard.validateActiveSandbox(normalized, allowedRoot));
    }

    @Test
    void seedingCreatesSentinelThreeAlphabeticalFirstCanariesAndNineDemoFilesAtLeast8Kb(@TempDir Path tempDir) {
        SqliteDatabase db = new SqliteDatabase(tempDir.resolve("data/test.db").toString());
        CryptoService crypto = new CryptoService();
        EntropyAnalyzer entropy = new EntropyAnalyzer();
        SandboxWorkspaceService ws = new SandboxWorkspaceService(
                tempDir.resolve("sandbox_vault").toString(),
                tempDir.toString(),
                new SandboxGuard(),
                new CanaryManager(),
                crypto,
                entropy,
                db
        );

        List<SandboxFileEntry> entries = ws.resetAndSeedDemoSandbox(true);
        assertTrue(Files.isRegularFile(ws.getSandboxDir().resolve(SandboxGuard.SENTINEL_FILE)));
        assertEquals(12, entries.size());
        assertTrue(entries.get(0).canary());
        assertTrue(entries.get(1).canary());
        assertTrue(entries.get(2).canary());
        assertEquals("!00_admin_keys.txt", entries.get(0).fileName());
        assertEquals("00_buget.xlsx", entries.get(1).fileName());
        assertEquals("_parole_banca.txt", entries.get(2).fileName());
        assertEquals(FileStatus.CANARY, entries.get(0).status());

        List<String> expectedUserFiles = List.of(
                "cod_sursa_modul.java",
                "configurare_server.json",
                "contract_clienti_2026.txt",
                "diagrama_arhitectura.svg",
                "factura_furnizori_q4.csv",
                "imagine_sigla.bmp",
                "plan_proiect_echipa.md",
                "raport_financiar.html",
                "registru_audit.log"
        );
        for (int i = 0; i < expectedUserFiles.size(); i++) {
            SandboxFileEntry userEntry = entries.get(i + 3);
            assertEquals(expectedUserFiles.get(i), userEntry.fileName());
            assertFalse(userEntry.canary());
            assertEquals(FileStatus.CLEAN, userEntry.status());
        }

        for (SandboxFileEntry entry : entries) {
            assertTrue(entry.sizeBytes() >= 8500 && entry.sizeBytes() <= 14336,
                    "File size outside expected 8.5KB-14KB band for " + entry.fileName() + ": " + entry.sizeBytes());
            assertTrue(entry.initialEntropy() >= 3.5 && entry.initialEntropy() <= 5.6,
                    "Baseline entropy out of expected plaintext band for " + entry.fileName() + ": " + entry.initialEntropy());
            assertTrue(entry.sha256Match());
            assertFalse(entry.encrypted());
        }
        assertEquals(12, db.loadBaselines().size());
    }

    @Test
    void selectSandboxFolderSupportsCustomFoldersPreservesExistingFilesAndSeedsOptionally(@TempDir Path tempDir) throws Exception {
        Path projectRoot = tempDir.resolve("project_root");
        Files.createDirectories(projectRoot);
        SqliteDatabase db = new SqliteDatabase(tempDir.resolve("data/custom.db").toString());
        SandboxWorkspaceService ws = new SandboxWorkspaceService(
                projectRoot.resolve("sandbox_vault").toString(),
                projectRoot.toString(),
                new SandboxGuard(),
                new CanaryManager(),
                new CryptoService(),
                new EntropyAnalyzer(),
                db
        );

        Path customExisting = tempDir.resolve("custom_existing_vault");
        Files.createDirectories(customExisting);
        Files.writeString(customExisting.resolve("alpha_report.txt"), "Alpha corporate summary\n".repeat(400));
        Files.writeString(customExisting.resolve("zeta_ledger.csv"), "id,account,amount\n101,RO49AAAA,1520.50\n".repeat(260));

        List<SandboxFileEntry> preserved = ws.selectSandboxFolder(customExisting, false, true);
        assertEquals(customExisting.toAbsolutePath().normalize(), ws.getSandboxDir());
        assertTrue(Files.isRegularFile(customExisting.resolve(SandboxGuard.SENTINEL_FILE)));
        assertEquals(5, preserved.size());
        assertEquals("!00_admin_keys.txt", preserved.get(0).fileName());
        assertEquals("00_buget.xlsx", preserved.get(1).fileName());
        assertEquals("_parole_banca.txt", preserved.get(2).fileName());
        assertEquals("alpha_report.txt", preserved.get(3).fileName());
        assertEquals("zeta_ledger.csv", preserved.get(4).fileName());
        assertEquals(5, db.loadBaselines().size());

        assertThrows(SecurityException.class,
                () -> ws.selectSandboxFolder(Path.of("C:\\Windows\\Temp"), true, true));
        assertEquals(customExisting.toAbsolutePath().normalize(), ws.getSandboxDir());

        Path customSeeded = tempDir.resolve("custom_seeded_vault");
        List<SandboxFileEntry> seededNoCanaries = ws.selectSandboxFolder(customSeeded, true, false);
        assertEquals(customSeeded.toAbsolutePath().normalize(), ws.getSandboxDir());
        assertEquals(9, seededNoCanaries.size());
        assertTrue(seededNoCanaries.stream().noneMatch(SandboxFileEntry::canary));
        assertEquals(9, db.loadBaselines().size());
    }

    @Test
    void syncCanariesTogglesCanariesAndNormalEditPreservesCanaryStatus(@TempDir Path tempDir) {
        SqliteDatabase db = new SqliteDatabase(tempDir.resolve("data/sync.db").toString());
        CanaryManager canaryManager = new CanaryManager();
        SandboxWorkspaceService ws = new SandboxWorkspaceService(
                tempDir.resolve("sandbox_vault").toString(),
                tempDir.toString(),
                new SandboxGuard(),
                canaryManager,
                new CryptoService(),
                new EntropyAnalyzer(),
                db
        );

        List<SandboxFileEntry> withoutCanaries = ws.resetAndSeedDemoSandbox(false);
        assertEquals(9, withoutCanaries.size());
        assertEquals(9, db.loadBaselines().size());

        ws.syncCanaries(true);
        List<SandboxFileEntry> withCanaries = ws.inspectFiles(null);
        assertEquals(12, withCanaries.size());
        assertEquals(12, db.loadBaselines().size());
        assertEquals("!00_admin_keys.txt", withCanaries.get(0).fileName());
        long originalCanarySize = withCanaries.get(0).sizeBytes();

        Path editedCanary = canaryManager.simulateNormalEdit(ws.getSandboxDir());
        assertEquals("!00_admin_keys.txt", editedCanary.getFileName().toString());

        List<SandboxFileEntry> afterNormalEdit = ws.inspectFiles(null);
        SandboxFileEntry editedEntry = afterNormalEdit.get(0);
        assertTrue(editedEntry.sizeBytes() > originalCanarySize);
        assertFalse(editedEntry.sha256Match());
        assertFalse(editedEntry.encrypted());
        assertTrue(editedEntry.currentEntropy() < 5.8);
        assertEquals(FileStatus.CANARY, editedEntry.status());

        ws.syncCanaries(false);
        List<SandboxFileEntry> removedAgain = ws.inspectFiles(null);
        assertEquals(9, removedAgain.size());
        assertEquals(9, db.loadBaselines().size());
        assertTrue(removedAgain.stream().noneMatch(SandboxFileEntry::canary));
    }

    @Test
    void inspectFilesStatusesAndRansomNoteLifecycleReflectAttackContainmentAndRecovery(@TempDir Path tempDir) throws Exception {
        SqliteDatabase db = new SqliteDatabase(tempDir.resolve("data/lifecycle.db").toString());
        CryptoService crypto = new CryptoService();
        SandboxWorkspaceService ws = new SandboxWorkspaceService(
                tempDir.resolve("sandbox_vault").toString(),
                tempDir.toString(),
                new SandboxGuard(),
                new CanaryManager(),
                crypto,
                new EntropyAnalyzer(),
                db
        );

        ws.resetAndSeedDemoSandbox(true);
        List<Path> targets = ws.listTargetFilesAlphabetical();
        assertEquals(12, targets.size());

        byte[] aesKey = crypto.generateAes256Key();
        crypto.encryptFileInPlace(targets.get(0), aesKey);

        Path ransomNote = ws.writeRansomNote(42L, "key-abc-123", "d3JhcHBlZEFlc0tleQ==", 1, true);
        assertTrue(Files.isRegularFile(ransomNote));
        Optional<String> noteText = ws.readRansomNote();
        assertTrue(noteText.isPresent());
        assertTrue(noteText.get().contains("RUN_ID: 42"));
        assertTrue(noteText.get().contains("KEY_ID: key-abc-123"));
        assertTrue(noteText.get().contains("WRAPPED_AES_KEY_BASE64: d3JhcHBlZEFlc0tleQ=="));

        assertEquals(12, ws.listTargetFilesAlphabetical().size());
        List<SandboxFileEntry> blockedView = ws.inspectFiles("BLOCKED_BY_HONEYPOT");
        assertEquals(12, blockedView.size());
        assertEquals(FileStatus.CANARY_TRIGGERED, blockedView.get(0).status());
        assertTrue(blockedView.get(0).encrypted());
        assertEquals(FileStatus.CANARY, blockedView.get(1).status());
        assertEquals(FileStatus.CANARY, blockedView.get(2).status());
        for (int i = 3; i < blockedView.size(); i++) {
            assertEquals(FileStatus.SAVED, blockedView.get(i).status());
        }

        crypto.decryptFileInPlace(targets.get(0), aesKey);
        ws.deleteRansomNote();
        assertTrue(ws.readRansomNote().isEmpty());

        List<SandboxFileEntry> recoveredView = ws.inspectFiles("RECOVERED");
        for (SandboxFileEntry entry : recoveredView) {
            assertEquals(FileStatus.RECOVERED, entry.status());
            assertTrue(entry.sha256Match());
        }

        Files.writeString(targets.get(3), "corrupted content after recovery");
        List<SandboxFileEntry> corruptedView = ws.inspectFiles("RECOVERED");
        assertEquals(FileStatus.INTEGRITY_FAILED, corruptedView.get(3).status());
    }

    @Test
    void resetPreservesUserFilesInCustomFolder(@TempDir Path tempDir) throws Exception {
        Path projectRoot = tempDir.resolve("project_root");
        Files.createDirectories(projectRoot);
        SandboxWorkspaceService ws = new SandboxWorkspaceService(
                projectRoot.resolve("sandbox_vault").toString(), projectRoot.toString(),
                new SandboxGuard(), new CanaryManager(), new CryptoService(), new EntropyAnalyzer(),
                new SqliteDatabase(tempDir.resolve("data/preserve.db").toString()));
        Path custom = tempDir.resolve("custom_mine");
        Files.createDirectories(custom);
        Files.writeString(custom.resolve("mine.txt"), "my precious data");
        ws.selectSandboxFolder(custom, false, false);

        ws.resetAndSeedDemoSandbox(true);

        assertEquals("my precious data", Files.readString(custom.resolve("mine.txt")));
    }

    @Test
    void guardRejectsSymlinkedParentPointingAtForbiddenLocation(@TempDir Path tempDir) throws Exception {
        Path root = tempDir.resolve("workspace");
        Files.createDirectories(root);
        Path forbidden = tempDir.resolve("Documents");
        Files.createDirectories(forbidden);
        Path link = tempDir.resolve("innocent_link");
        try {
            Files.createSymbolicLink(link, forbidden);
        } catch (Exception | Error e) {
            try {
                Process p = new ProcessBuilder("cmd", "/c", "mklink", "/J", link.toString(), forbidden.toString())
                        .redirectErrorStream(true).start();
                p.getInputStream().readAllBytes();
                Assumptions.assumeTrue(p.waitFor() == 0 && Files.exists(link), "cannot create link");
            } catch (Exception ex) {
                Assumptions.assumeTrue(false, "cannot create link");
            }
        }
        try {
            SandboxGuard guard = new SandboxGuard();
            assertThrows(SecurityException.class, () -> guard.validateForInit(link.resolve("box"), root));
        } finally {
            try {
                if (!Files.deleteIfExists(link) && Files.exists(link, LinkOption.NOFOLLOW_LINKS)) {
                    Process p = new ProcessBuilder("cmd", "/c", "rmdir", link.toString())
                            .redirectErrorStream(true).start();
                    p.getInputStream().readAllBytes();
                    p.waitFor();
                }
            } catch (Exception e) {
                try {
                    Process p = new ProcessBuilder("cmd", "/c", "rmdir", link.toString())
                            .redirectErrorStream(true).start();
                    p.getInputStream().readAllBytes();
                    p.waitFor();
                } catch (Exception ignored) {
                    // best effort junction cleanup before JUnit @TempDir teardown
                }
            }
        }
    }

    @Test
    void guardRejectsProjectInternalDirectories(@TempDir Path tempDir) throws Exception {
        SandboxGuard guard = new SandboxGuard();
        Path projectRoot = tempDir.resolve("project_root");
        Files.createDirectories(projectRoot);

        assertThrows(SecurityException.class, () -> guard.validateForInit(projectRoot.resolve("src"), projectRoot));
        assertThrows(SecurityException.class, () -> guard.validateForInit(projectRoot.resolve("src/main"), projectRoot));
        assertThrows(SecurityException.class, () -> guard.validateForInit(projectRoot.resolve("SRC/test"), projectRoot));
        assertThrows(SecurityException.class, () -> guard.validateForInit(projectRoot.resolve("target/classes"), projectRoot));
        assertThrows(SecurityException.class, () -> guard.validateForInit(projectRoot.resolve(".mvn"), projectRoot));
        assertThrows(SecurityException.class, () -> guard.validateForInit(projectRoot.resolve(".m2/repo"), projectRoot));
        assertThrows(SecurityException.class, () -> guard.validateForInit(projectRoot.resolve("docs"), projectRoot));
        assertThrows(SecurityException.class, () -> guard.validateForInit(projectRoot.resolve("data"), projectRoot));
    }

    @Test
    void resetRejectsWhenEncryptedCustomUserFileRemainsAndPreservesBaseline(@TempDir Path tempDir) throws Exception {
        Path projectRoot = tempDir.resolve("project_root");
        Files.createDirectories(projectRoot);
        SqliteDatabase db = new SqliteDatabase(tempDir.resolve("data/custom_encrypted_reset.db").toString());
        CryptoService crypto = new CryptoService();
        SandboxWorkspaceService ws = new SandboxWorkspaceService(
                projectRoot.resolve("sandbox_vault").toString(),
                projectRoot.toString(),
                new SandboxGuard(),
                new CanaryManager(),
                crypto,
                new EntropyAnalyzer(),
                db
        );

        Path customDir = tempDir.resolve("custom_encrypted_vault");
        Files.createDirectories(customDir);
        Path customFile = customDir.resolve("custom_secret.txt");
        Files.writeString(customFile, "Confidential custom user data.\n".repeat(300));

        ws.selectSandboxFolder(customDir, false, true);
        String originalSha = db.loadBaselines().get("custom_secret.txt").initialSha256();
        double originalEntropy = db.loadBaselines().get("custom_secret.txt").initialEntropy();

        byte[] aesKey = crypto.generateAes256Key();
        crypto.encryptFileInPlace(customFile, aesKey);
        assertTrue(crypto.isEncrypted(customFile));

        IllegalStateException ex = assertThrows(IllegalStateException.class, () -> ws.resetAndSeedDemoSandbox(true));
        assertTrue(ex.getMessage().contains("encrypted custom user files"));

        var preservedBaseline = db.loadBaselines().get("custom_secret.txt");
        assertEquals(originalSha, preservedBaseline.initialSha256());
        assertEquals(originalEntropy, preservedBaseline.initialEntropy(), 0.0001);
        assertTrue(crypto.isEncrypted(customFile));
    }

    @Test
    void guardRejectsUserHomeRoot() {
        SandboxGuard guard = new SandboxGuard();
        Path home = Path.of(System.getProperty("user.home"));
        Path project = Path.of("").toAbsolutePath();
        assertThrows(SecurityException.class, () -> guard.validateForInit(home, project));
    }

    @Test
    void sqlitePersistsRunsAlertsAndRsaKeys(@TempDir Path tempDir) {
        SqliteDatabase db = new SqliteDatabase(tempDir.resolve("audit.db").toString());
        CryptoService crypto = new CryptoService();
        RsaKeyPairPem kp1 = crypto.generateRsaKeyPair();
        RsaKeyPairPem kp2 = crypto.generateRsaKeyPair();
        db.saveRsaKeyPair(kp1);
        db.saveRsaKeyPair(kp2);
        assertTrue(db.findRsaKeyPairById(kp1.keyId()).isPresent());
        assertEquals(kp2.keyId(), db.findLatestRsaKeyPair().orElseThrow().keyId());

        long runId = db.insertSimulationRun(true, 12, kp2.keyId(), "d3JhcHBlZA==");
        HoneypotAlertRecord alert1 = db.insertAlert(
                runId,
                "!00_admin_keys.txt",
                "CRITICAL",
                "ENCRYPTION_DETECTED",
                7.98,
                "Ransomware encryption blocked"
        );
        HoneypotAlertRecord alert2 = db.insertAlert(
                null,
                "!00_admin_keys.txt",
                "WARNING",
                "BENIGN_CANARY_EDIT",
                4.52,
                "Low-entropy canary edit observed"
        );
        assertEquals(runId, alert1.runId());
        assertNull(alert2.runId());

        db.completeSimulationRun(runId, "BLOCKED_BY_HONEYPOT", 1, 11, 24L);

        SimulationRunRecord saved = db.findRunById(runId).orElseThrow();
        assertEquals("BLOCKED_BY_HONEYPOT", saved.status());
        assertEquals(1, saved.encryptedFiles());
        assertEquals(11, saved.savedFiles());
        assertEquals(24L, saved.reactionTimeMs());
        assertEquals(kp2.keyId(), saved.keyId());
        assertEquals("d3JhcHBlZA==", saved.wrappedAesKeyBase64());

        db.updateRunStatus(runId, "RECOVERED");
        assertEquals("RECOVERED", db.findLatestRun().orElseThrow().status());
        assertEquals(1, db.listRecentRuns(10).size());

        List<HoneypotAlertRecord> alerts = db.listRecentAlerts(10);
        assertEquals(2, alerts.size());
        assertNull(alerts.get(0).runId());
        assertEquals(runId, alerts.get(1).runId());
    }
}
