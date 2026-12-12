package com.cripto.sandbox.workspace;

import com.cripto.sandbox.crypto.CryptoService;
import com.cripto.sandbox.crypto.EntropyAnalyzer;
import com.cripto.sandbox.storage.FileBaselineRecord;
import com.cripto.sandbox.storage.SqliteDatabase;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Stream;

@Service
public class SandboxWorkspaceService {

    public static final String RANSOM_NOTE_FILE = "README_RANSOM_NOTE.txt";

    private static final List<String> DEMO_FILE_NAMES = List.of(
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

    private static final String SENTINEL_CONTENT = "OPERATION_ENIGMA_SANDBOX_VAULT_V1\n";

    private final Path projectRoot;
    private final SandboxGuard sandboxGuard;
    private final CanaryManager canaryManager;
    private final CryptoService cryptoService;
    private final EntropyAnalyzer entropyAnalyzer;
    private final SqliteDatabase sqliteDatabase;

    private volatile Path activeSandboxDir;

    @Autowired
    public SandboxWorkspaceService(
            @Value("${sandbox.root.path:./sandbox_vault}") String defaultSandboxPath,
            @Value("${sandbox.project.root:.}") String projectRootPath,
            SandboxGuard sandboxGuard,
            CanaryManager canaryManager,
            CryptoService cryptoService,
            EntropyAnalyzer entropyAnalyzer,
            SqliteDatabase sqliteDatabase
    ) {
        this.projectRoot = Path.of(Objects.requireNonNull(projectRootPath, "projectRootPath must not be null"))
                .toAbsolutePath()
                .normalize();
        this.sandboxGuard = Objects.requireNonNull(sandboxGuard, "sandboxGuard must not be null");
        this.canaryManager = Objects.requireNonNull(canaryManager, "canaryManager must not be null");
        this.cryptoService = Objects.requireNonNull(cryptoService, "cryptoService must not be null");
        this.entropyAnalyzer = Objects.requireNonNull(entropyAnalyzer, "entropyAnalyzer must not be null");
        this.sqliteDatabase = Objects.requireNonNull(sqliteDatabase, "sqliteDatabase must not be null");

        Path validatedDefault = this.sandboxGuard.validateForInit(Path.of(defaultSandboxPath), this.projectRoot);
        initializeDirectoryAndSentinel(validatedDefault);
        this.activeSandboxDir = validatedDefault;
    }

    public Path getSandboxDir() {
        return activeSandboxDir;
    }

    public synchronized List<SandboxFileEntry> selectSandboxFolder(
            Path folder,
            boolean seedDemoFiles,
            boolean includeCanaries
    ) {
        Path validated = sandboxGuard.validateForInit(folder, projectRoot);
        initializeDirectoryAndSentinel(validated);

        try {
            if (seedDemoFiles) {
                Files.deleteIfExists(validated.resolve(RANSOM_NOTE_FILE));
                writeDemoFiles(validated);
            }
            if (includeCanaries) {
                canaryManager.plantCanaries(validated);
            } else {
                canaryManager.removeCanaries(validated);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to prepare selected sandbox folder: " + validated, e);
        }

        this.activeSandboxDir = validated;
        recordFreshBaselines(validated);
        return inspectFiles(null);
    }

    public synchronized List<SandboxFileEntry> resetAndSeedDemoSandbox(boolean includeCanaries) {
        Path validated = sandboxGuard.validateForInit(activeSandboxDir, projectRoot);
        initializeDirectoryAndSentinel(validated);
        sandboxGuard.validateActiveSandbox(validated, projectRoot);

        for (Path existing : listTargetFilesInDirectory(validated)) {
            String fileName = existing.getFileName().toString();
            boolean isDemoOrCanary = DEMO_FILE_NAMES.contains(fileName) || canaryManager.isCanaryFileName(fileName);
            if (!isDemoOrCanary && cryptoService.isEncrypted(existing)) {
                throw new IllegalStateException(
                        "Cannot reset sandbox while encrypted custom user files remain. Recover them first.");
            }
        }

        deleteKnownDemoArtifacts(validated);
        writeDemoFiles(validated);
        if (includeCanaries) {
            canaryManager.plantCanaries(validated);
        } else {
            canaryManager.removeCanaries(validated);
        }

        this.activeSandboxDir = validated;
        recordFreshBaselines(validated);
        return inspectFiles(null);
    }

    public synchronized void syncCanaries(boolean includeCanaries) {
        Path dir = sandboxGuard.validateActiveSandbox(activeSandboxDir, projectRoot);
        Map<String, FileBaselineRecord> baselines = new LinkedHashMap<>(sqliteDatabase.loadBaselines());

        if (includeCanaries) {
            boolean needsPlanting = false;
            for (String canaryName : CanaryManager.CANARY_NAMES) {
                if (!Files.isRegularFile(dir.resolve(canaryName)) || !baselines.containsKey(canaryName)) {
                    needsPlanting = true;
                    break;
                }
            }
            if (needsPlanting) {
                List<Path> planted = canaryManager.plantCanaries(dir);
                for (Path canaryFile : planted) {
                    FileBaselineRecord record = computeBaselineRecord(canaryFile);
                    baselines.put(record.fileName(), record);
                }
                saveSortedBaselines(baselines);
            }
        } else {
            canaryManager.removeCanaries(dir);
            baselines.entrySet().removeIf(entry ->
                    entry.getValue().canary() || canaryManager.isCanaryFileName(entry.getKey()));
            saveSortedBaselines(baselines);
        }
    }

    public List<Path> listTargetFilesAlphabetical() {
        Path dir = sandboxGuard.validateActiveSandbox(activeSandboxDir, projectRoot);
        return listTargetFilesInDirectory(dir);
    }

    public List<SandboxFileEntry> inspectFiles(String lastRunStatus) {
        List<Path> files = listTargetFilesAlphabetical();
        Map<String, FileBaselineRecord> baselines = sqliteDatabase.loadBaselines();
        List<SandboxFileEntry> entries = new ArrayList<>(files.size());

        for (Path file : files) {
            String fileName = file.getFileName().toString();
            FileBaselineRecord baseline = baselines.get(fileName);
            boolean canary = baseline != null ? baseline.canary() : canaryManager.isCanaryFileName(fileName);

            long sizeBytes;
            try {
                sizeBytes = Files.size(file);
            } catch (IOException e) {
                throw new UncheckedIOException("Failed to read file size: " + file, e);
            }

            double currentEntropy = entropyAnalyzer.calculateEntropy(file);
            String currentSha256 = cryptoService.sha256Hex(file);
            boolean encrypted = cryptoService.isEncrypted(file);

            double initialEntropy = baseline != null ? baseline.initialEntropy() : currentEntropy;
            String initialSha256 = baseline != null ? baseline.initialSha256() : currentSha256;
            boolean sha256Match = baseline != null
                    ? initialSha256 != null && initialSha256.equalsIgnoreCase(currentSha256)
                    : !encrypted;

            FileStatus status;
            if (encrypted) {
                status = canary ? FileStatus.CANARY_TRIGGERED : FileStatus.ENCRYPTED;
            } else if ("RECOVERED".equals(lastRunStatus)) {
                status = sha256Match ? FileStatus.RECOVERED : FileStatus.INTEGRITY_FAILED;
            } else if ("BLOCKED_BY_HONEYPOT".equals(lastRunStatus)) {
                status = canary ? FileStatus.CANARY : FileStatus.SAVED;
            } else {
                status = canary ? FileStatus.CANARY : (sha256Match ? FileStatus.CLEAN : FileStatus.INTEGRITY_FAILED);
            }

            entries.add(new SandboxFileEntry(
                    fileName,
                    canary,
                    sizeBytes,
                    initialEntropy,
                    currentEntropy,
                    initialSha256,
                    currentSha256,
                    encrypted,
                    sha256Match,
                    status
            ));
        }

        return List.copyOf(entries);
    }

    public Path writeRansomNote(
            long runId,
            String keyId,
            String wrappedAesBase64,
            int encryptedCount,
            boolean stoppedByHoneypot
    ) {
        Path dir = sandboxGuard.validateActiveSandbox(activeSandboxDir, projectRoot);
        Path notePath = dir.resolve(RANSOM_NOTE_FILE);
        String outcome = stoppedByHoneypot
                ? "CONTAINED BY HONEYPOT DEFENSE (EARLY KILL-SWITCH TRIGGERED)"
                : "FULL ENCRYPTION COMPLETED (HONEYPOT DEFENSE WAS DISABLED)";

        String content = String.format("""
                ========================================================================
                   OPERATION ENIGMA - EDUCATIONAL RANSOMWARE SIMULATION NOTICE
                ========================================================================
                THIS IS A SAFE, ISOLATED ACADEMIC CRYPTOGRAPHY SIMULATION.
                ONLY FILES INSIDE THIS VALIDATED SANDBOX VAULT WERE PROCESSED.

                Simulation Outcome : %s
                Encrypted Files    : %d
                Timestamp (UTC)    : %s

                --- Hybrid Cryptographic Recovery Metadata ---
                RUN_ID: %d
                KEY_ID: %s
                WRAPPED_AES_KEY_BASE64: %s

                Recovery Instructions:
                1. Open the Operation Enigma Recovery Panel in the web dashboard.
                2. Unwrap the ephemeral AES-256 session key using RSA-2048 OAEP (SHA-256)
                   and the archived private key matching KEY_ID above.
                3. Decrypt each CSIM-enveloped file with AES-256-GCM and verify SHA-256
                   integrity against the pre-incident baseline stored in SQLite.
                ========================================================================
                """,
                outcome,
                encryptedCount,
                Instant.now().toString(),
                runId,
                keyId,
                wrappedAesBase64
        );

        try {
            Files.writeString(notePath, content, StandardCharsets.UTF_8);
            return notePath;
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to write educational ransom note: " + notePath, e);
        }
    }

    public void deleteRansomNote() {
        Path dir = sandboxGuard.validateActiveSandbox(activeSandboxDir, projectRoot);
        try {
            Files.deleteIfExists(dir.resolve(RANSOM_NOTE_FILE));
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to delete educational ransom note in: " + dir, e);
        }
    }

    public Optional<String> readRansomNote() {
        Path dir = sandboxGuard.validateActiveSandbox(activeSandboxDir, projectRoot);
        Path notePath = dir.resolve(RANSOM_NOTE_FILE);
        if (!Files.isRegularFile(notePath)) {
            return Optional.empty();
        }
        try {
            return Optional.of(Files.readString(notePath, StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to read educational ransom note: " + notePath, e);
        }
    }

    private void initializeDirectoryAndSentinel(Path dir) {
        try {
            Files.createDirectories(dir);
            Path sentinel = dir.resolve(SandboxGuard.SENTINEL_FILE);
            if (!Files.isRegularFile(sentinel)) {
                Files.writeString(sentinel, SENTINEL_CONTENT, StandardCharsets.UTF_8);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to initialize sandbox directory and sentinel: " + dir, e);
        }
    }

    private void deleteKnownDemoArtifacts(Path dir) {
        List<String> names = new ArrayList<>(DEMO_FILE_NAMES);
        names.addAll(CanaryManager.CANARY_NAMES);
        names.add(RANSOM_NOTE_FILE);
        try {
            for (String name : names) {
                Files.deleteIfExists(dir.resolve(name));
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to remove demo files from sandbox directory: " + dir, e);
        }
    }

    private List<Path> listTargetFilesInDirectory(Path dir) {
        try (Stream<Path> stream = Files.list(dir)) {
            return stream
                    .filter(p -> !Files.isSymbolicLink(p) && Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS))
                    .filter(p -> {
                        String name = p.getFileName().toString();
                        return !SandboxGuard.SENTINEL_FILE.equals(name) && !RANSOM_NOTE_FILE.equals(name);
                    })
                    .sorted(Comparator.comparing(p -> p.getFileName().toString()))
                    .toList();
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to list target files in sandbox directory: " + dir, e);
        }
    }

    private void recordFreshBaselines(Path dir) {
        List<Path> targetFiles = listTargetFilesInDirectory(dir);
        List<FileBaselineRecord> records = new ArrayList<>(targetFiles.size());
        for (Path file : targetFiles) {
            records.add(computeBaselineRecord(file));
        }
        sqliteDatabase.saveBaselines(records);
    }

    private FileBaselineRecord computeBaselineRecord(Path file) {
        String fileName = file.getFileName().toString();
        try {
            long sizeBytes = Files.size(file);
            String sha256 = cryptoService.sha256Hex(file);
            double entropy = entropyAnalyzer.calculateEntropy(file);
            boolean canary = canaryManager.isCanaryFileName(fileName);
            return new FileBaselineRecord(fileName, canary, sizeBytes, sha256, entropy);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to compute baseline for file: " + file, e);
        }
    }

    private void saveSortedBaselines(Map<String, FileBaselineRecord> baselines) {
        List<FileBaselineRecord> ordered = baselines.values().stream()
                .sorted(Comparator.comparing(FileBaselineRecord::fileName))
                .toList();
        sqliteDatabase.saveBaselines(ordered);
    }

    private void writeDemoFiles(Path dir) {
        try {
            Files.writeString(dir.resolve("cod_sursa_modul.java"), buildJavaModuleContent(), StandardCharsets.UTF_8);
            Files.writeString(dir.resolve("configurare_server.json"), buildServerConfigJson(), StandardCharsets.UTF_8);
            Files.writeString(dir.resolve("contract_clienti_2026.txt"), buildContractTextContent(), StandardCharsets.UTF_8);
            Files.writeString(dir.resolve("diagrama_arhitectura.svg"), buildArchitectureSvgContent(), StandardCharsets.UTF_8);
            Files.writeString(dir.resolve("factura_furnizori_q4.csv"), buildInvoicesCsvContent(), StandardCharsets.UTF_8);
            Files.write(dir.resolve("imagine_sigla.bmp"), buildGeometricLogoBmpBytes());
            Files.writeString(dir.resolve("plan_proiect_echipa.md"), buildProjectPlanMarkdown(), StandardCharsets.UTF_8);
            Files.writeString(dir.resolve("raport_financiar.html"), buildFinancialReportHtml(), StandardCharsets.UTF_8);
            Files.writeString(dir.resolve("registru_audit.log"), buildAuditLogContent(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to seed demo files in sandbox directory: " + dir, e);
        }
    }

    private static String buildJavaModuleContent() {
        StringBuilder sb = new StringBuilder(11000);
        sb.append("package ro.companie.trezorerie.reconciliere;\n\n");
        sb.append("import java.math.BigDecimal;\n");
        sb.append("import java.time.LocalDate;\n");
        sb.append("import java.util.ArrayList;\n");
        sb.append("import java.util.List;\n");
        sb.append("import java.util.Objects;\n\n");
        sb.append("/**\n");
        sb.append(" * Modul intern pentru reconcilierea platilor comerciale si verificarea jurnalelor contabile.\n");
        sb.append(" */\n");
        sb.append("public final class ReconciliereTrezorerieService {\n\n");
        sb.append("    public record TranzactieDecontare(String referinta, LocalDate data, BigDecimal sumaRon, String partener) {}\n\n");

        for (int i = 1; i <= 16; i++) {
            sb.append(String.format("    public BigDecimal calculeazaSoldCentruCost%02d(List<TranzactieDecontare> intrari, BigDecimal plafonMaxim) {%n", i));
            sb.append("        Objects.requireNonNull(intrari, \"Lista de intrari nu poate fi nula\");\n");
            sb.append("        Objects.requireNonNull(plafonMaxim, \"Plafonul maxim trebuie specificat\");\n");
            sb.append("        BigDecimal totalAcumulat = BigDecimal.ZERO;\n");
            sb.append("        for (TranzactieDecontare item : intrari) {\n");
            sb.append("            if (item.sumaRon() != null && item.sumaRon().signum() > 0) {\n");
            sb.append("                totalAcumulat = totalAcumulat.add(item.sumaRon());\n");
            sb.append("            }\n");
            sb.append("        }\n");
            sb.append(String.format("        if (totalAcumulat.compareTo(plafonMaxim) > 0) {%n"));
            sb.append(String.format("            throw new IllegalStateException(\"Depasire plafon centru cost CC-%02d: \" + totalAcumulat);%n", i));
            sb.append("        }\n");
            sb.append("        return totalAcumulat;\n");
            sb.append("    }\n\n");
        }
        sb.append("}\n");
        return sb.toString();
    }

    private static String buildServerConfigJson() {
        StringBuilder sb = new StringBuilder(10500);
        sb.append("{\n");
        sb.append("  \"platformName\": \"Enigma-Enterprise-Core\",\n");
        sb.append("  \"environment\": \"production-eu-central\",\n");
        sb.append("  \"schemaVersion\": \"2026.4.0\",\n");
        sb.append("  \"securityPolicy\": {\n");
        sb.append("    \"tlsMinimumVersion\": \"TLSv1.3\",\n");
        sb.append("    \"cipherSuites\": [\"TLS_AES_256_GCM_SHA384\", \"TLS_CHACHA20_POLY1305_SHA256\"],\n");
        sb.append("    \"sessionTimeoutSeconds\": 1800,\n");
        sb.append("    \"mfaEnforcement\": \"REQUIRED_FOR_ALL_OPERATORS\"\n");
        sb.append("  },\n");
        sb.append("  \"serviceNodes\": [\n");

        for (int i = 1; i <= 32; i++) {
            sb.append("    {\n");
            sb.append(String.format("      \"nodeId\": \"srv-app-eu-%02d\",%n", i));
            sb.append(String.format("      \"hostname\": \"app-%02d.prod.companie-exemplu.ro\",%n", i));
            sb.append(String.format("      \"internalAddress\": \"10.44.%d.%d\",%n", (i / 10) + 1, 20 + i));
            sb.append(String.format("      \"port\": %d,%n", 8400 + i));
            sb.append(String.format("      \"role\": \"%s\",%n", (i % 3 == 0) ? "ledger-worker" : "api-gateway"));
            sb.append("      \"healthCheckPath\": \"/actuator/health/readiness\",\n");
            sb.append(String.format("      \"maxConnections\": %d,%n", 250 + (i * 10)));
            sb.append("      \"backupReplicationEnabled\": true\n");
            sb.append(i < 32 ? "    },\n" : "    }\n");
        }

        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    private static String buildContractTextContent() {
        StringBuilder sb = new StringBuilder(11500);
        sb.append("CONTRACT CADRU DE PRESTARI SERVICII INFORMATICE SI SECURITATE OPERATIONALA NR. 2026/408\n");
        sb.append("Incheiat astazi, 15 Ianuarie 2026, intre Partile Contractante inregistrate in Registrul Comertului.\n\n");

        for (int article = 1; article <= 18; article++) {
            sb.append(String.format("ARTICOLUL %02d - OBLIGATII PRIVIND CONTINUITATEA SI INTEGRITATEA DATELOR (SECTIUNEA %02d)%n", article, article));
            sb.append("  (1) Furnizorul garanteaza disponibilitatea infrastructurii critice la un nivel SLA de minimum 99.95% lunar,\n");
            sb.append("      masurat prin sonde automate de telemetrie si rapoarte criptografice semnate cu algoritmul SHA-256.\n");
            sb.append("  (2) Beneficiarul are obligatia de a mentine copiile de siguranta izolate si de a verifica periodic\n");
            sb.append("      procedurile de restaurare a bazelor de date financiare si a documentelor comerciale aferente.\n");
            sb.append(String.format("  (3) Timpul maxim de raspuns pentru incidente de severitate ridicata in lotul operational L-%02d este de 15 minute.%n%n", article));
        }
        return sb.toString();
    }

    private static String buildArchitectureSvgContent() {
        StringBuilder sb = new StringBuilder(10800);
        sb.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        sb.append("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"1280\" height=\"920\" viewBox=\"0 0 1280 920\">\n");
        sb.append("  <title>Diagrama Arhitectura Sistem Protectie si Monitorizare Criptografica</title>\n");
        sb.append("  <defs>\n");
        sb.append("    <style>\n");
        sb.append("      .node-box { fill: #102542; stroke: #3b82f6; stroke-width: 2; rx: 8; }\n");
        sb.append("      .node-title { fill: #f8fafc; font-family: Arial, sans-serif; font-size: 14px; font-weight: bold; }\n");
        sb.append("      .node-sub { fill: #94a3b8; font-family: Arial, sans-serif; font-size: 12px; }\n");
        sb.append("      .flow-line { stroke: #38bdf8; stroke-width: 2; stroke-dasharray: 6 4; }\n");
        sb.append("    </style>\n");
        sb.append("  </defs>\n");
        sb.append("  <rect x=\"0\" y=\"0\" width=\"1280\" height=\"920\" fill=\"#0b1120\"/>\n");

        for (int i = 0; i < 26; i++) {
            int col = i % 4;
            int row = i / 4;
            int x = 40 + col * 305;
            int y = 40 + row * 120;
            sb.append(String.format("  <g id=\"subsystem-node-%02d\" transform=\"translate(%d,%d)\">%n", i + 1, x, y));
            sb.append("    <rect class=\"node-box\" x=\"0\" y=\"0\" width=\"270\" height=\"88\"/>\n");
            sb.append(String.format("    <text class=\"node-title\" x=\"16\" y=\"32\">Modul Infrastructura #%02d</text>%n", i + 1));
            sb.append(String.format("    <text class=\"node-sub\" x=\"16\" y=\"56\">Canal Telemetrie TLS 1.3 | Zona EU-%02d</text>%n", (i % 6) + 1));
            sb.append(String.format("    <text class=\"node-sub\" x=\"16\" y=\"74\">Integritate Verificata SHA-256</text>%n"));
            sb.append("  </g>\n");
            if (col < 3) {
                sb.append(String.format("  <line class=\"flow-line\" x1=\"%d\" y1=\"%d\" x2=\"%d\" y2=\"%d\"/>%n",
                        x + 270, y + 44, x + 305, y + 44));
            }
        }
        sb.append("</svg>\n");
        return sb.toString();
    }

    private static String buildInvoicesCsvContent() {
        StringBuilder sb = new StringBuilder(10800);
        sb.append("invoice_id,issue_date,due_date,supplier_name,fiscal_code,expense_category,net_amount_ron,vat_amount_ron,total_amount_ron,payment_status,settlement_iban\n");

        String[] suppliers = {
                "SC Tehnologie Cloud Romania SRL",
                "SC Retele Fibra Optica SA",
                "SC Echipamente Datacenter Nord SRL",
                "SC Consultanta Securitate Industriala SRL",
                "SC Licente Software Enterprise SA"
        };
        String[] categories = {
                "Infrastructura Servere",
                "Conectivitate Redundanta",
                "Mentenanta Stocare SAN",
                "Servicii Securitate SOC",
                "Subscriptii Platforma"
        };

        for (int i = 1; i <= 58; i++) {
            String supplier = suppliers[i % suppliers.length];
            String category = categories[i % categories.length];
            int net = 2400 + (i * 315);
            double vat = net * 0.19;
            double total = net + vat;
            String status = (i % 5 == 0) ? "PENDING_APPROVAL" : "SETTLED_BANK_TRANSFER";
            sb.append(String.format(
                    "INV-2026-Q4-%04d,2026-10-%02d,2026-11-%02d,\"%s\",RO1845%04d,\"%s\",%d.00,%.2f,%.2f,%s,RO64TREZ7005069XXX00%04d%n",
                    i,
                    (i % 28) + 1,
                    (i % 28) + 1,
                    supplier,
                    2000 + i,
                    category,
                    net,
                    vat,
                    total,
                    status,
                    1000 + i
            ));
        }
        return sb.toString();
    }

    private static byte[] buildGeometricLogoBmpBytes() {
        int width = 64;
        int height = 48;
        int rowBytes = width * 3; // 192 is divisible by 4, so 0 row padding bytes
        int pixelDataSize = rowBytes * height; // 9216 bytes
        int headerSize = 54;
        int fileSize = headerSize + pixelDataSize; // 9270 bytes

        // 8 structured emblem colors using 24 distinct (B, G, R) channel intensities -> baseline entropy ~4.58 bits/byte
        byte[][] paletteBgr = new byte[][]{
                {(byte) 24, (byte) 16, (byte) 12},    // Deep navy
                {(byte) 60, (byte) 44, (byte) 32},    // Dark slate
                {(byte) 104, (byte) 76, (byte) 52},   // Steel blue
                {(byte) 144, (byte) 112, (byte) 68},  // Teal accent
                {(byte) 184, (byte) 148, (byte) 92},  // Cyan highlight
                {(byte) 96, (byte) 164, (byte) 204},  // Warm gold
                {(byte) 128, (byte) 188, (byte) 224}, // Amber crest
                {(byte) 212, (byte) 220, (byte) 232}  // Soft ivory
        };

        ByteBuffer buffer = ByteBuffer.allocate(fileSize).order(ByteOrder.LITTLE_ENDIAN);
        // BITMAPFILEHEADER (14 bytes)
        buffer.put((byte) 'B');
        buffer.put((byte) 'M');
        buffer.putInt(fileSize);
        buffer.putShort((short) 0);
        buffer.putShort((short) 0);
        buffer.putInt(headerSize);

        // BITMAPINFOHEADER (40 bytes)
        buffer.putInt(40);
        buffer.putInt(width);
        buffer.putInt(height);
        buffer.putShort((short) 1);
        buffer.putShort((short) 24);
        buffer.putInt(0);
        buffer.putInt(pixelDataSize);
        buffer.putInt(2835);
        buffer.putInt(2835);
        buffer.putInt(0);
        buffer.putInt(0);

        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                boolean border = x < 4 || x >= width - 4 || y < 4 || y >= height - 4;
                int colorIndex;
                if (border) {
                    colorIndex = (x + y) % 2;
                } else {
                    colorIndex = ((x / 4) + (y / 3)) % paletteBgr.length;
                }
                byte[] bgr = paletteBgr[colorIndex];
                buffer.put(bgr[0]);
                buffer.put(bgr[1]);
                buffer.put(bgr[2]);
            }
        }
        return buffer.array();
    }

    private static String buildProjectPlanMarkdown() {
        StringBuilder sb = new StringBuilder(10600);
        sb.append("# Plan Director Proiect: Modernizare Platforma Securitate & Reconciliere 2026\n\n");
        sb.append("## Obiective Strategice\n");
        sb.append("- Izolarea mediilor de procesare documente fata de infrastructura critica.\n");
        sb.append("- Monitorizarea entropiei Shannon si a semnaturilor SHA-256 pentru detectia timpurie a anomaliilor.\n");
        sb.append("- Automatizarea procedurilor de recuperare criptografica verificabila.\n\n");
        sb.append("## Planificare Etape si Livrabile Echipa\n\n");

        for (int sprint = 1; sprint <= 20; sprint++) {
            sb.append(String.format("### Sprint %02d - Livrabil Tehnic si Verificare Conformitate%n", sprint));
            sb.append(String.format("- **Responsabil Modul:** Echipa Inginerie Sistem & Criptografie Aplicata (Lot %02d)%n", sprint));
            sb.append("- **Activitati Planificate:**\n");
            sb.append("  1. Validarea politicilor de control acces si izolarea directoarelor de lucru.\n");
            sb.append("  2. Rularea testelor automate de integritate si masurarea timpului de reactie la incidente.\n");
            sb.append("  3. Actualizarea documentatiei operationale si arhivarea rapoartelor de audit.\n");
            sb.append(String.format("- **Criteriu Acceptanta:** 100%% teste verzi si verificare SHA-256 completa pentru pachetul S-%02d.%n%n", sprint));
        }
        return sb.toString();
    }

    private static String buildFinancialReportHtml() {
        StringBuilder sb = new StringBuilder(11400);
        sb.append("<!DOCTYPE html>\n");
        sb.append("<html lang=\"ro\">\n");
        sb.append("<head>\n");
        sb.append("  <meta charset=\"UTF-8\">\n");
        sb.append("  <title>Raport Financiar Consolidat - Anul Fiscal 2026</title>\n");
        sb.append("  <style>\n");
        sb.append("    body { font-family: Segoe UI, Arial, sans-serif; margin: 32px; color: #1e293b; }\n");
        sb.append("    table { width: 100%; border-collapse: collapse; margin-top: 18px; }\n");
        sb.append("    th, td { border: 1px solid #cbd5e1; padding: 8px 12px; text-align: left; }\n");
        sb.append("    th { background-color: #0f172a; color: #f8fafc; }\n");
        sb.append("  </style>\n");
        sb.append("</head>\n");
        sb.append("<body>\n");
        sb.append("  <h1>Raport Financiar Consolidat si Executie Bugetara 2026</h1>\n");
        sb.append("  <p>Document intern generat pentru analiza performantei trimestriale pe linii operationale.</p>\n");
        sb.append("  <table>\n");
        sb.append("    <thead>\n");
        sb.append("      <tr><th>Cod Linie</th><th>Divizie Operationala</th><th>Venituri RON</th><th>Cheltuieli RON</th><th>Marja Neta</th><th>Status Audit</th></tr>\n");
        sb.append("    </thead>\n");
        sb.append("    <tbody>\n");

        String[] divisions = {
                "Servicii Cloud Enterprise",
                "Solutii Securitate Cibernetica",
                "Integrare Sisteme Bancare",
                "Consultanta Infrastructura Critica"
        };

        for (int i = 1; i <= 68; i++) {
            String div = divisions[i % divisions.length];
            int revenue = 185000 + (i * 6400);
            int expense = 112000 + (i * 3900);
            int net = revenue - expense;
            sb.append("      <tr>");
            sb.append(String.format("<td>FIN-2026-%03d</td>", i));
            sb.append(String.format("<td>%s</td>", div));
            sb.append(String.format("<td>%d.00</td>", revenue));
            sb.append(String.format("<td>%d.00</td>", expense));
            sb.append(String.format("<td>%d.00</td>", net));
            sb.append("<td>VERIFICAT_CONFORM</td>");
            sb.append("</tr>\n");
        }

        sb.append("    </tbody>\n");
        sb.append("  </table>\n");
        sb.append("</body>\n");
        sb.append("</html>\n");
        return sb.toString();
    }

    private static String buildAuditLogContent() {
        StringBuilder sb = new StringBuilder(11000);
        String[] components = {"AuthGateway", "LedgerEngine", "BackupVerifier", "PolicyGuard", "VaultConnector"};
        String[] actions = {
                "SESSION_TOKEN_VALIDATED",
                "BATCH_CHECKSUM_VERIFIED",
                "REPLICA_SYNC_COMPLETED",
                "ACCESS_POLICY_ENFORCED",
                "KEY_METADATA_HEARTBEAT"
        };

        for (int i = 1; i <= 74; i++) {
            String component = components[i % components.length];
            String action = actions[i % actions.length];
            sb.append(String.format(
                    "2026-04-10T08:%02d:%02d.%03dZ | INFO  | [%s] event=%s traceId=trc-20260410-%04d operator=system.svc.%02d latencyMs=%d outcome=SUCCESS%n",
                    (i / 60) % 60,
                    i % 60,
                    (i * 13) % 1000,
                    component,
                    action,
                    1000 + i,
                    (i % 12) + 1,
                    4 + (i % 29)
            ));
        }
        return sb.toString();
    }
}
