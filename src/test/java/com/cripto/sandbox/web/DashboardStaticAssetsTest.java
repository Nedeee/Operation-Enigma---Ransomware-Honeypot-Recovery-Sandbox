package com.cripto.sandbox.web;

import com.cripto.sandbox.honeypot.HoneypotMonitorService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class DashboardStaticAssetsTest {

    @TempDir
    static Path tempDir;

    private static HoneypotMonitorService monitorRef;

    @DynamicPropertySource
    static void overrideSandboxProperties(DynamicPropertyRegistry registry) {
        Path projectDir = tempDir.resolve("project").toAbsolutePath().normalize();
        registry.add("sandbox.project.root", projectDir::toString);
        registry.add("sandbox.root.path", () -> projectDir.resolve("sandbox_vault").toString());
        registry.add("sandbox.db.path", () -> tempDir.resolve("data").resolve("dashboard_test.db").toString());
    }

    @Autowired
    private TestRestTemplate restTemplate;

    @Autowired
    void captureMonitor(HoneypotMonitorService honeypotMonitorService) {
        monitorRef = honeypotMonitorService;
    }

    @AfterAll
    static void stopMonitorBeforeTempDirCleanup() {
        if (monitorRef != null) {
            monitorRef.stopMonitoring();
        }
    }

    @Test
    void indexHtmlServesOfflineSocDashboardWithNativeDialogs() {
        ResponseEntity<String> response = restTemplate.getForEntity("/", String.class);

        assertEquals(HttpStatus.OK, response.getStatusCode());
        String html = response.getBody();
        assertNotNull(html);
        assertTrue(html.contains("Ransomware"), "Dashboard HTML should mention Ransomware");
        assertTrue(html.contains("Honeypot"), "Dashboard HTML should mention Honeypot");
        assertTrue(html.contains("Shannon Entropy"), "Dashboard HTML should mention Shannon Entropy");
        assertTrue(html.contains("Recovery"), "Dashboard HTML should mention Recovery");
        assertTrue(html.contains("<dialog"), "Dashboard HTML should use native <dialog> modals");
        assertFalse(html.contains("https://cdn"), "Dashboard HTML must not reference external CDN scripts");
        assertFalse(html.contains("fonts.googleapis.com"), "Dashboard HTML must not reference Google Fonts");
        assertFalse(html.contains("https://unpkg.com"), "Dashboard HTML must not reference external unpkg CDN");
        assertFalse(html.contains("https://cdnjs.cloudflare.com"), "Dashboard HTML must not reference cdnjs");
    }

    @Test
    void staticCssAndJsAssetsReturnOk() {
        ResponseEntity<String> cssResponse = restTemplate.getForEntity("/css/dashboard.css", String.class);
        assertEquals(HttpStatus.OK, cssResponse.getStatusCode());
        assertNotNull(cssResponse.getBody());
        assertTrue(cssResponse.getBody().contains("color-scheme"), "CSS should configure dark color-scheme");
        assertTrue(cssResponse.getBody().contains("overscroll-behavior"), "CSS should contain modal scroll chaining");

        ResponseEntity<String> chartsResponse = restTemplate.getForEntity("/js/charts.js", String.class);
        assertEquals(HttpStatus.OK, chartsResponse.getStatusCode());
        assertNotNull(chartsResponse.getBody());
        assertFalse(chartsResponse.getBody().isBlank(), "charts.js should not be blank");

        ResponseEntity<String> appResponse = restTemplate.getForEntity("/js/app.js", String.class);
        assertEquals(HttpStatus.OK, appResponse.getStatusCode());
        assertNotNull(appResponse.getBody());
        assertFalse(appResponse.getBody().isBlank(), "app.js should not be blank");
    }
}
