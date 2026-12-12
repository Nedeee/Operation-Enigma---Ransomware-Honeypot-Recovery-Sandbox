package com.cripto.sandbox.simulation;

import java.util.List;

public record RecoveryReport(
        int decryptedFiles,
        int verifiedIntactFiles,
        boolean allIntact,
        List<RecoveryFileOutcome> files
) {
}
