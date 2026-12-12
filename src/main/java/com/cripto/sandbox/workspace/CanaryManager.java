package com.cripto.sandbox.workspace;

import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

@Component
public class CanaryManager {

    public static final List<String> CANARY_NAMES = List.of(
            "!00_admin_keys.txt",
            "00_buget.xlsx",
            "_parole_banca.txt"
    );

    public boolean isCanaryFileName(String fileName) {
        return fileName != null && CANARY_NAMES.contains(fileName);
    }

    public List<Path> plantCanaries(Path sandboxDir) {
        Objects.requireNonNull(sandboxDir, "sandboxDir must not be null");
        try {
            Files.createDirectories(sandboxDir);
            List<Path> planted = new ArrayList<>(CANARY_NAMES.size());

            Path adminKeys = sandboxDir.resolve(CANARY_NAMES.get(0));
            Files.writeString(adminKeys, buildAdminKeysDecoyContent(), StandardCharsets.UTF_8);
            planted.add(adminKeys);

            Path budgetSheet = sandboxDir.resolve(CANARY_NAMES.get(1));
            Files.writeString(budgetSheet, buildBudgetSpreadsheetXmlContent(), StandardCharsets.UTF_8);
            planted.add(budgetSheet);

            Path bankPasswords = sandboxDir.resolve(CANARY_NAMES.get(2));
            Files.writeString(bankPasswords, buildBankVaultDecoyContent(), StandardCharsets.UTF_8);
            planted.add(bankPasswords);

            return List.copyOf(planted);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to plant honeypot canary files in: " + sandboxDir, e);
        }
    }

    public void removeCanaries(Path sandboxDir) {
        Objects.requireNonNull(sandboxDir, "sandboxDir must not be null");
        try {
            for (String canaryName : CANARY_NAMES) {
                Files.deleteIfExists(sandboxDir.resolve(canaryName));
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to remove honeypot canary files from: " + sandboxDir, e);
        }
    }

    public Path simulateNormalEdit(Path sandboxDir) {
        Objects.requireNonNull(sandboxDir, "sandboxDir must not be null");
        Path primaryCanary = sandboxDir.resolve(CANARY_NAMES.get(0));
        try {
            Files.createDirectories(sandboxDir);
            if (!Files.exists(primaryCanary)) {
                Files.writeString(primaryCanary, buildAdminKeysDecoyContent(), StandardCharsets.UTF_8);
            }
            String timestamp = Instant.now().toString();
            StringBuilder auditBlock = new StringBuilder(900);
            auditBlock.append("\n# --- AUTHORIZED ADMINISTRATIVE KEY AUDIT APPEND ---\n");
            for (int i = 1; i <= 10; i++) {
                auditBlock.append(String.format(
                        "[%s] AUDIT_LINE_%02d | operator=secops.maintainer | check=KEY_ROTATION_VERIFIED | cluster=prod-eu-central-%02d | status=OK%n",
                        timestamp,
                        i,
                        (i % 4) + 1
                ));
            }
            Files.writeString(primaryCanary, auditBlock.toString(), StandardCharsets.UTF_8, StandardOpenOption.APPEND);
            return primaryCanary;
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to simulate normal plaintext edit on canary: " + primaryCanary, e);
        }
    }

    private static String buildAdminKeysDecoyContent() {
        StringBuilder sb = new StringBuilder(10240);
        sb.append("================================================================================\n");
        sb.append("  DECOY INFRASTRUCTURE PRIVILEGED ACCESS & SSH/API KEY INVENTORY (HONEYPOT)     \n");
        sb.append("  Classification: INTERNAL SECURITY CANARY - DO NOT MODIFY UNAUTHORIZED         \n");
        sb.append("================================================================================\n\n");

        String[] environments = {"prod-core", "prod-payments", "staging-gateway", "dr-backup-eu", "audit-archive"};
        String[] roles = {"cluster-admin", "db-migrator", "vault-operator", "backup-signer", "siem-collector"};

        for (int i = 1; i <= 30; i++) {
            String env = environments[i % environments.length];
            String role = roles[i % roles.length];
            sb.append(String.format("[ENTRY-%03d] ServiceAccount : svc-%s-%s-%02d%n", i, env, role, i));
            sb.append(String.format("  HostTarget     : node-%02d.%s.internal.enigma-lab.local:22%n", (i % 16) + 1, env));
            sb.append(String.format("  KeyFingerprint : SHA256:de%02dc0%02d9a4f8b12c3e701a5b9d4c8e2f%04d%n", i, i * 2 % 99, 1000 + i * 17));
            sb.append(String.format("  AccessTokenRef : decoy_tok_%s_%04d_readonly_canary_guard%n", env.replace('-', '_'), 202600 + i));
            sb.append(String.format("  RotationPolicy : Every 30 days | LastRotated: 2026-03-%02d | MFA: HARDWARE_FIDO2%n%n", (i % 28) + 1));
        }
        return sb.toString();
    }

    private static String buildBudgetSpreadsheetXmlContent() {
        StringBuilder sb = new StringBuilder(11200);
        sb.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        sb.append("<?mso-application progid=\"Excel.Sheet\"?>\n");
        sb.append("<Workbook xmlns=\"urn:schemas-microsoft-com:office:spreadsheet\"\n");
        sb.append("          xmlns:ss=\"urn:schemas-microsoft-com:office:spreadsheet\">\n");
        sb.append("  <DocumentProperties>\n");
        sb.append("    <Title>Planificare Buget Operational Anual 2026 - Canary Decoy</Title>\n");
        sb.append("    <Author>Departament Financiar Intern</Author>\n");
        sb.append("  </DocumentProperties>\n");
        sb.append("  <Worksheet ss:Name=\"Buget_Departamente_2026\">\n");
        sb.append("    <Table>\n");
        sb.append("      <Row>\n");
        sb.append("        <Cell><Data ss:Type=\"String\">CodCentruCost</Data></Cell>\n");
        sb.append("        <Cell><Data ss:Type=\"String\">Departament</Data></Cell>\n");
        sb.append("        <Cell><Data ss:Type=\"String\">CategorieCheltuiala</Data></Cell>\n");
        sb.append("        <Cell><Data ss:Type=\"String\">Trimestru</Data></Cell>\n");
        sb.append("        <Cell><Data ss:Type=\"String\">BugetAlocatRON</Data></Cell>\n");
        sb.append("        <Cell><Data ss:Type=\"String\">ResponsabilAprobare</Data></Cell>\n");
        sb.append("      </Row>\n");

        String[] departments = {
                "Securitate Cibernetica",
                "Infrastructura Cloud",
                "Dezvoltare Platforma",
                "Operatiuni Financiare",
                "Conformitate si Audit"
        };
        String[] categories = {
                "Licente Software Enterprise",
                "Echipamente Server si Stocare",
                "Servicii Audit Extern",
                "Rezerva Continuitate Operationala"
        };

        for (int i = 1; i <= 28; i++) {
            String dept = departments[i % departments.length];
            String cat = categories[i % categories.length];
            int quarter = (i % 4) + 1;
            int budgetRon = 45000 + (i * 3750);
            sb.append("      <Row>\n");
            sb.append(String.format("        <Cell><Data ss:Type=\"String\">CC-2026-%03d</Data></Cell>%n", i));
            sb.append(String.format("        <Cell><Data ss:Type=\"String\">%s</Data></Cell>%n", dept));
            sb.append(String.format("        <Cell><Data ss:Type=\"String\">%s</Data></Cell>%n", cat));
            sb.append(String.format("        <Cell><Data ss:Type=\"String\">Q%d-2026</Data></Cell>%n", quarter));
            sb.append(String.format("        <Cell><Data ss:Type=\"Number\">%d.00</Data></Cell>%n", budgetRon));
            sb.append(String.format("        <Cell><Data ss:Type=\"String\">director.buget.%02d@enigma-sandbox.local</Data></Cell>%n", (i % 9) + 1));
            sb.append("      </Row>\n");
        }

        sb.append("    </Table>\n");
        sb.append("  </Worksheet>\n");
        sb.append("</Workbook>\n");
        return sb.toString();
    }

    private static String buildBankVaultDecoyContent() {
        StringBuilder sb = new StringBuilder(10240);
        sb.append("================================================================================\n");
        sb.append("  REGISTRU TREZORERIE SI CREDENTIALE CONTURI BANCARE (FISIER CANARY HONEYPOT)   \n");
        sb.append("  ATENTIE: DATE SINTETICE DE MONITORIZARE PENTRU DETECTIA RANSOMWARE            \n");
        sb.append("================================================================================\n\n");

        String[] banks = {
                "Banca Comerciala Sandbox",
                "Banca Transilvania DemoLab",
                "BRD Corporate Simulare",
                "Raiffeisen Trezorerie Test"
        };
        String[] purposes = {
                "Plati Furnizori Interni",
                "Cont Decontare Salarii",
                "Rezerva Garantii Contractuale",
                "Operatiuni Valutare EUR"
        };

        for (int i = 1; i <= 28; i++) {
            String bank = banks[i % banks.length];
            String purpose = purposes[i % purposes.length];
            sb.append(String.format("CONT_TREZORERIE_%03d | Institutie: %s%n", i, bank));
            sb.append(String.format("  ScopOperational  : %s%n", purpose));
            sb.append(String.format("  CodIBAN_Sintetic : RO%02dENIG000099990000%04d%n", 10 + (i % 80), 1200 + i));
            sb.append(String.format("  UtilizatorPortal : trezorerie.op%02d@companie-simulare.ro%n", i));
            sb.append(String.format("  ParolaDecoyVault : DecoyBank#2026!Cont%03d_VerificareToken%n", i));
            sb.append(String.format("  PoliticaSemnare  : Dubla aprobare obligatorie + Token Hardware OTP (%02d min timeout)%n%n", 5 + (i % 10)));
        }
        return sb.toString();
    }
}
