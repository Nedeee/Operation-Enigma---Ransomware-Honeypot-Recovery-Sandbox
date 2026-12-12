package com.cripto.sandbox.workspace;

import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Stream;

@Component
public class SandboxGuard {

    public static final String SENTINEL_FILE = ".cryptosandbox";

    private static final int MAX_EXISTING_REGULAR_FILES = 50;

    private static final Set<String> FORBIDDEN_SEGMENTS = Set.of(
            "windows",
            "system32",
            "program files",
            "program files (x86)",
            "programdata",
            "appdata",
            "desktop",
            "documents",
            "downloads",
            "onedrive",
            ".git"
    );

    private static final Set<String> CRITICAL_OS_SEGMENTS = Set.of(
            "windows",
            "system32",
            "program files",
            "program files (x86)",
            "programdata",
            ".git"
    );

    private static final Set<String> PROJECT_INTERNAL_SEGMENTS = Set.of(
            "src",
            "target",
            ".mvn",
            ".git",
            ".m2",
            "docs",
            "data"
    );

    public Path validateForInit(Path candidate, Path projectRoot) {
        if (candidate == null || projectRoot == null) {
            throw new SecurityException("Sandbox candidate path and project root must not be null");
        }

        for (Path part : candidate) {
            if ("..".equals(part.toString())) {
                throw new SecurityException("Path traversal segment '..' is forbidden in sandbox path: " + candidate);
            }
        }

        Path lexicalCandidate = candidate.toAbsolutePath().normalize();
        Path normalizedCandidate = canonicalize(lexicalCandidate);
        Path normalizedProjectRoot = canonicalize(projectRoot.toAbsolutePath().normalize());

        if (lexicalCandidate.getParent() == null || lexicalCandidate.getNameCount() < 2
                || normalizedCandidate.getParent() == null || normalizedCandidate.getNameCount() < 2) {
            throw new SecurityException("Sandbox path cannot be a drive root or top-level directory: " + normalizedCandidate);
        }

        if (normalizedCandidate.equals(normalizedProjectRoot) || normalizedProjectRoot.startsWith(normalizedCandidate)) {
            throw new SecurityException("Sandbox path cannot be the project root or an ancestor of it: " + normalizedCandidate);
        }

        if (normalizedCandidate.startsWith(normalizedProjectRoot)) {
            Path relativeToProject = normalizedProjectRoot.relativize(normalizedCandidate);
            if (relativeToProject.getNameCount() > 0) {
                String firstSegment = relativeToProject.getName(0).toString().toLowerCase(Locale.ROOT);
                if (PROJECT_INTERNAL_SEGMENTS.contains(firstSegment)) {
                    throw new SecurityException("Sandbox path cannot target protected project directory '"
                            + relativeToProject.getName(0) + "': " + normalizedCandidate);
                }
            }
        }

        String userHome = System.getProperty("user.home");
        if (userHome != null && !userHome.isBlank()) {
            Path home = canonicalize(Path.of(userHome).toAbsolutePath().normalize());
            if (normalizedCandidate.equals(home) || home.startsWith(normalizedCandidate)) {
                throw new SecurityException("Sandbox path cannot be the user home directory or an ancestor of it: "
                        + normalizedCandidate);
            }
        }

        Path segmentsToInspect = resolveSegmentsToInspect(normalizedCandidate, normalizedProjectRoot);
        for (Path segment : segmentsToInspect) {
            String lower = segment.toString().toLowerCase(Locale.ROOT);
            if (FORBIDDEN_SEGMENTS.contains(lower)) {
                throw new SecurityException("Sandbox path contains protected directory segment '"
                        + segment + "': " + normalizedCandidate);
            }
        }

        if (Files.exists(normalizedCandidate.resolve("pom.xml"))) {
            throw new SecurityException("Sandbox path cannot point to a Maven project directory: " + normalizedCandidate);
        }

        if (Files.isSymbolicLink(lexicalCandidate) || Files.isSymbolicLink(normalizedCandidate)) {
            throw new SecurityException("Sandbox path cannot be a symbolic link: " + normalizedCandidate);
        }

        if (Files.exists(normalizedCandidate) && !Files.isDirectory(normalizedCandidate)) {
            throw new SecurityException("Sandbox path points to an existing non-directory file: " + normalizedCandidate);
        }

        if (Files.isDirectory(normalizedCandidate)) {
            try (Stream<Path> walk = Files.walk(normalizedCandidate)) {
                long regularFiles = walk
                        .filter(Files::isRegularFile)
                        .limit(MAX_EXISTING_REGULAR_FILES + 1L)
                        .count();
                if (regularFiles > MAX_EXISTING_REGULAR_FILES) {
                    throw new SecurityException("Directory contains more than " + MAX_EXISTING_REGULAR_FILES
                            + " regular files and is rejected for safety: " + normalizedCandidate);
                }
            } catch (IOException | java.io.UncheckedIOException e) {
                throw new SecurityException("Failed to inspect directory file count for sandbox validation: "
                        + normalizedCandidate, e);
            }
        }

        return normalizedCandidate;
    }

    public Path validateActiveSandbox(Path candidate, Path projectRoot) {
        Path normalized = validateForInit(candidate, projectRoot);
        Path sentinel = normalized.resolve(SENTINEL_FILE);
        if (!Files.isDirectory(normalized) || !Files.isRegularFile(sentinel)) {
            throw new SecurityException("Directory is missing active sandbox sentinel file '"
                    + SENTINEL_FILE + "': " + normalized);
        }
        return normalized;
    }

    private static Path resolveSegmentsToInspect(Path normalizedCandidate, Path normalizedProjectRoot) {
        if (normalizedCandidate.startsWith(normalizedProjectRoot) && !containsCriticalOsSegment(normalizedProjectRoot)) {
            return normalizedProjectRoot.relativize(normalizedCandidate);
        }

        Path safeTempRoot = resolveSafeSystemTempRoot();
        if (safeTempRoot != null) {
            safeTempRoot = canonicalize(safeTempRoot);
        }
        if (safeTempRoot != null && normalizedCandidate.startsWith(safeTempRoot)) {
            if (normalizedCandidate.equals(safeTempRoot)) {
                throw new SecurityException("Cannot use system temporary directory root directly as a sandbox: "
                        + normalizedCandidate);
            }
            return safeTempRoot.relativize(normalizedCandidate);
        }

        return normalizedCandidate;
    }

    /** Resolves the real path of the deepest existing ancestor and re-appends the non-existent remainder. */
    private static Path canonicalize(Path absoluteNormalized) {
        Path existing = absoluteNormalized;
        while (existing != null && !Files.exists(existing)) {
            existing = existing.getParent();
        }
        if (existing == null) {
            return absoluteNormalized;
        }
        try {
            Path real = existing.toRealPath();
            Path remainder = existing.relativize(absoluteNormalized);
            return real.resolve(remainder).normalize();
        } catch (IOException e) {
            throw new SecurityException("Failed to canonicalize sandbox path: " + absoluteNormalized, e);
        }
    }

    private static Path resolveSafeSystemTempRoot() {
        String tmpDir = System.getProperty("java.io.tmpdir");
        if (tmpDir == null || tmpDir.isBlank()) {
            return null;
        }
        Path normalizedTmp = Path.of(tmpDir).toAbsolutePath().normalize();
        if (containsCriticalOsSegment(normalizedTmp)) {
            return null;
        }
        return normalizedTmp;
    }

    private static boolean containsCriticalOsSegment(Path path) {
        for (Path segment : path) {
            if (CRITICAL_OS_SEGMENTS.contains(segment.toString().toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }
}
