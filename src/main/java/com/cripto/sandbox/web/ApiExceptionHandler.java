package com.cripto.sandbox.web;

import com.cripto.sandbox.crypto.CryptoException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;
import java.util.NoSuchElementException;

@RestControllerAdvice
public class ApiExceptionHandler {

    @ExceptionHandler({CryptoException.class, SecurityException.class, IllegalArgumentException.class})
    public ResponseEntity<Map<String, String>> handleBadRequest(RuntimeException ex) {
        return errorResponse(HttpStatus.BAD_REQUEST, ex.getMessage(), "Invalid request.");
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, String>> handleUnreadableMessage(HttpMessageNotReadableException ex) {
        return errorResponse(HttpStatus.BAD_REQUEST, "Malformed JSON request payload.", "Malformed JSON request payload.");
    }

    @ExceptionHandler(IllegalStateException.class)
    public ResponseEntity<Map<String, String>> handleConflict(IllegalStateException ex) {
        return errorResponse(HttpStatus.CONFLICT, ex.getMessage(), "Operation conflicts with current sandbox state.");
    }

    @ExceptionHandler(NoSuchElementException.class)
    public ResponseEntity<Map<String, String>> handleNotFound(NoSuchElementException ex) {
        return errorResponse(HttpStatus.NOT_FOUND, ex.getMessage(), "Requested resource was not found.");
    }

    private static ResponseEntity<Map<String, String>> errorResponse(HttpStatus status, String message, String fallback) {
        String safeMessage = (message != null && !message.isBlank()) ? message : fallback;
        return ResponseEntity.status(status).body(Map.of("error", safeMessage));
    }
}
