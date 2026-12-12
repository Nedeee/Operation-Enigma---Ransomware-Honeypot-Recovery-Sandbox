package com.cripto.sandbox.crypto;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EntropyAnalyzerTest {

    @Test
    void emptyAndSingleValueArraysHaveZeroEntropy() {
        EntropyAnalyzer analyzer = new EntropyAnalyzer();
        assertEquals(0.0, analyzer.calculateEntropy(new byte[0]), 1e-9);
        byte[] zeros = new byte[4096];
        assertEquals(0.0, analyzer.calculateEntropy(zeros), 1e-9);
    }

    @Test
    void perfectlyUniformBytesHaveExactMaxEntropyOfEight() {
        EntropyAnalyzer analyzer = new EntropyAnalyzer();
        byte[] uniform = new byte[256 * 32];
        for (int i = 0; i < uniform.length; i++) {
            uniform[i] = (byte) (i & 0xFF);
        }
        assertEquals(8.0, analyzer.calculateEntropy(uniform), 1e-9);
        int[] hist = analyzer.byteHistogram(uniform);
        assertEquals(256, hist.length);
        for (int count : hist) {
            assertEquals(32, count);
        }
    }

    @Test
    void structuredTextHasLowEntropyWhileRandom8KbExceedsThreshold() throws Exception {
        EntropyAnalyzer analyzer = new EntropyAnalyzer();
        byte[] text = " Raport financiar trimestrial 2026 - buget aprobat.\n".repeat(200).getBytes(StandardCharsets.UTF_8);
        double textEntropy = analyzer.calculateEntropy(text);
        assertTrue(textEntropy > 3.5 && textEntropy < 5.2, "Unexpected text entropy: " + textEntropy);

        byte[] random = new byte[8192];
        new SecureRandom().nextBytes(random);
        Path tempFile = Files.createTempFile("entropy-test", ".bin");
        try {
            Files.write(tempFile, random);
            assertTrue(analyzer.calculateEntropy(tempFile) > 7.90);
            int[] fileHist = analyzer.byteHistogram(tempFile);
            assertEquals(256, fileHist.length);
            assertEquals(8192, Arrays.stream(fileHist).sum());
        } finally {
            Files.deleteIfExists(tempFile);
        }
    }
}
