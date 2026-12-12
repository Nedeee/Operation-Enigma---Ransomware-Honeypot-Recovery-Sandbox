package com.cripto.sandbox.web;

public record FileHistogramResponse(
        String fileName,
        boolean encrypted,
        double initialEntropy,
        double currentEntropy,
        int[] histogram
) {
}
