package com.cripto.sandbox.workspace;

public record SandboxFileEntry(
        String fileName,
        boolean canary,
        long sizeBytes,
        double initialEntropy,
        double currentEntropy,
        String initialSha256,
        String currentSha256,
        boolean encrypted,
        boolean sha256Match,
        FileStatus status
) {
}
