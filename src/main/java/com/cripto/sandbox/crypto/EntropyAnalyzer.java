package com.cripto.sandbox.crypto;

import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Objects;

@Component
public class EntropyAnalyzer {

    private static final int BYTE_BUCKETS = 256;
    private static final double LOG_2 = Math.log(2.0);

    public double calculateEntropy(byte[] data) {
        if (data == null || data.length == 0) {
            return 0.0;
        }
        int[] counts = byteHistogram(data);
        double total = data.length;
        double entropy = 0.0;
        for (int count : counts) {
            if (count > 0) {
                double p = count / total;
                entropy -= p * (Math.log(p) / LOG_2);
            }
        }
        return entropy == 0.0 ? 0.0 : entropy;
    }

    public double calculateEntropy(Path file) {
        return calculateEntropy(readFileBytes(file));
    }

    public int[] byteHistogram(byte[] data) {
        int[] counts = new int[BYTE_BUCKETS];
        if (data == null) {
            return counts;
        }
        for (byte b : data) {
            counts[b & 0xFF]++;
        }
        return counts;
    }

    public int[] byteHistogram(Path file) {
        return byteHistogram(readFileBytes(file));
    }

    private byte[] readFileBytes(Path file) {
        Objects.requireNonNull(file, "file must not be null");
        try {
            return Files.readAllBytes(file);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to read file for entropy analysis: " + file, e);
        }
    }
}
