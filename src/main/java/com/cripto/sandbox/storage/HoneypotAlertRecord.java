package com.cripto.sandbox.storage;

public record HoneypotAlertRecord(
        long id,
        Long runId,
        String triggeredAt,
        String fileName,
        String severity,
        String eventType,
        double measuredEntropy,
        String message
) {
}
