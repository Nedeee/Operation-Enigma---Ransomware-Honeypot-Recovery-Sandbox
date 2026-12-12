package com.cripto.sandbox.web;

import com.cripto.sandbox.storage.HoneypotAlertRecord;
import com.cripto.sandbox.storage.SimulationRunRecord;
import com.cripto.sandbox.workspace.SandboxFileEntry;

import java.util.List;

public record SandboxStateResponse(
        String sandboxPath,
        boolean honeypotEnabled,
        boolean simulationRunning,
        boolean monitorActive,
        int totalFiles,
        int cleanFiles,
        int canaryFiles,
        int encryptedFiles,
        int savedFiles,
        int recoveredFiles,
        String ransomNote,
        SimulationRunRecord latestRun,
        List<SandboxFileEntry> files,
        List<HoneypotAlertRecord> recentAlerts
) {
}
