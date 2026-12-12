package com.cripto.sandbox.storage;

public record SimulationRunRecord(
        long id,
        String startedAt,
        boolean honeypotEnabled,
        String status,
        int totalFiles,
        int encryptedFiles,
        int savedFiles,
        Long reactionTimeMs,
        String keyId,
        String wrappedAesKeyBase64
) {
}
