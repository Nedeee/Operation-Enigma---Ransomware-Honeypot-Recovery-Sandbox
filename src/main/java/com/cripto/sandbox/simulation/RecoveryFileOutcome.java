package com.cripto.sandbox.simulation;

public record RecoveryFileOutcome(
        String fileName,
        boolean canary,
        String expectedSha256,
        String actualSha256,
        boolean sha256Match
) {
}
