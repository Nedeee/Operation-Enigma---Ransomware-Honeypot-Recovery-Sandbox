package com.cripto.sandbox.honeypot;

import java.util.Map;

public record SimulationEvent(
        String type,
        String timestamp,
        String fileName,
        Double entropy,
        String message,
        Map<String, Object> payload
) {
}
