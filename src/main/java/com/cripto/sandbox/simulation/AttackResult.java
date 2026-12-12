package com.cripto.sandbox.simulation;

public record AttackResult(
        long runId,
        String status,
        boolean honeypotEnabled,
        int totalFiles,
        int encryptedFiles,
        int savedFiles,
        Long reactionTimeMs,
        String keyId
) {
}
