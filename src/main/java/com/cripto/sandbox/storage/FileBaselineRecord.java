package com.cripto.sandbox.storage;

public record FileBaselineRecord(
        String fileName,
        boolean canary,
        long sizeBytes,
        String initialSha256,
        double initialEntropy
) {
}
