package com.cripto.sandbox.crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CryptoServiceTest {

    @Test
    void rsaOaepWrapsAndUnwrapsAes256KeyAndZeroizeClearsMemory() {
        CryptoService crypto = new CryptoService();
        RsaKeyPairPem rsa = crypto.generateRsaKeyPair();
        assertEquals(12, rsa.keyId().length());
        assertTrue(rsa.keyId().matches("[0-9a-f]{12}"));
        assertTrue(rsa.publicKeyPem().contains("-----BEGIN PUBLIC KEY-----"));
        assertTrue(rsa.privateKeyPem().contains("-----BEGIN PRIVATE KEY-----"));

        byte[] aesKey = crypto.generateAes256Key();
        assertEquals(32, aesKey.length);
        byte[] copy = aesKey.clone();
        byte[] wrapped = crypto.wrapAesKey(aesKey, rsa.publicKeyPem());
        crypto.zeroize(aesKey);
        assertArrayEquals(new byte[32], aesKey);
        assertDoesNotThrow(() -> crypto.zeroize(null));

        byte[] unwrapped = crypto.unwrapAesKey(wrapped, rsa.privateKeyPem());
        assertArrayEquals(copy, unwrapped);
    }

    @Test
    void encryptAndDecrypt10KbFileRestoresExactSha256AndRaisesEntropyNearEight(@TempDir Path tempDir) throws Exception {
        CryptoService crypto = new CryptoService();
        EntropyAnalyzer entropy = new EntropyAnalyzer();
        Path sample = tempDir.resolve("document.txt");
        Files.writeString(sample, "Date confidentiale proiect criptografie 2026.\n".repeat(240));

        String initialHash = crypto.sha256Hex(sample);
        byte[] aesKey = crypto.generateAes256Key();

        assertFalse(crypto.isEncrypted(sample));
        crypto.encryptFileInPlace(sample, aesKey);
        assertTrue(crypto.isEncrypted(sample));
        assertNotEquals(initialHash, crypto.sha256Hex(sample));
        assertTrue(entropy.calculateEntropy(sample) > 7.90);

        crypto.decryptFileInPlace(sample, aesKey);
        assertFalse(crypto.isEncrypted(sample));
        assertEquals(initialHash, crypto.sha256Hex(sample));
    }

    @Test
    void tinyFileStillDetectedAsEncryptedViaCsimMagicHeader(@TempDir Path tempDir) throws Exception {
        CryptoService crypto = new CryptoService();
        Path tiny = tempDir.resolve("tiny.txt");
        Files.writeString(tiny, "scurt");
        byte[] aesKey = crypto.generateAes256Key();

        crypto.encryptFileInPlace(tiny, aesKey);
        assertTrue(crypto.isEncrypted(tiny));
        crypto.decryptFileInPlace(tiny, aesKey);
        assertEquals("scurt", Files.readString(tiny));
    }

    @Test
    void doubleEncryptionIsRejected(@TempDir Path tempDir) throws Exception {
        CryptoService crypto = new CryptoService();
        Path file = tempDir.resolve("once.txt");
        Files.writeString(file, "continut".repeat(100));
        byte[] aesKey = crypto.generateAes256Key();

        crypto.encryptFileInPlace(file, aesKey);
        assertThrows(IllegalStateException.class, () -> crypto.encryptFileInPlace(file, aesKey));
    }

    @Test
    void wrongKeysOrTamperedCiphertextThrowCryptoExceptionWithoutCorruptingLockedFile(@TempDir Path tempDir) throws Exception {
        CryptoService crypto = new CryptoService();
        RsaKeyPairPem rightRsa = crypto.generateRsaKeyPair();
        RsaKeyPairPem wrongRsa = crypto.generateRsaKeyPair();
        byte[] aesKey = crypto.generateAes256Key();
        byte[] wrapped = crypto.wrapAesKey(aesKey, rightRsa.publicKeyPem());

        assertThrows(CryptoException.class, () -> crypto.unwrapAesKey(wrapped, wrongRsa.privateKeyPem()));
        assertThrows(CryptoException.class, () -> crypto.unwrapAesKey(wrapped, "not-a-valid-pem"));
        assertThrows(CryptoException.class,
                () -> crypto.unwrapAesKey(wrapped, "-----BEGIN PRIVATE KEY-----END PRIVATE KEY-----"));

        Path file = tempDir.resolve("locked.txt");
        Files.writeString(file, "date critice ".repeat(500));
        String originalSha = crypto.sha256Hex(file);
        crypto.encryptFileInPlace(file, aesKey);
        byte[] lockedSnapshot = Files.readAllBytes(file);

        byte[] wrongAes = crypto.generateAes256Key();
        assertThrows(CryptoException.class, () -> crypto.decryptFileInPlace(file, wrongAes));
        assertArrayEquals(lockedSnapshot, Files.readAllBytes(file));

        crypto.decryptFileInPlace(file, aesKey);
        assertEquals(originalSha, crypto.sha256Hex(file));
    }

    @Test
    void tamperedEnvelopeInvalidHeadersInvalidKeySizesAndEmptyFilesAreHandledSafely(@TempDir Path tempDir) throws Exception {
        CryptoService crypto = new CryptoService();
        RsaKeyPairPem rsa = crypto.generateRsaKeyPair();
        byte[] aesKey = crypto.generateAes256Key();

        // Invalid key length and invalid public PEM
        assertThrows(CryptoException.class, () -> crypto.wrapAesKey(new byte[16], rsa.publicKeyPem()));
        assertThrows(CryptoException.class, () -> crypto.wrapAesKey(aesKey, "invalid-public-pem"));

        // Plaintext file passed to decryptFileInPlace must fail without modifying file
        Path plainFile = tempDir.resolve("plain.txt");
        Files.writeString(plainFile, "necriptat");
        byte[] plainSnapshot = Files.readAllBytes(plainFile);
        assertThrows(CryptoException.class, () -> crypto.decryptFileInPlace(plainFile, aesKey));
        assertArrayEquals(plainSnapshot, Files.readAllBytes(plainFile));

        // Tampered ciphertext byte must fail authentication without corrupting file on disk
        Path locked = tempDir.resolve("tamper.txt");
        Files.writeString(locked, "integritate GCM");
        crypto.encryptFileInPlace(locked, aesKey);
        byte[] originalLocked = Files.readAllBytes(locked);
        byte[] tampered = originalLocked.clone();
        tampered[tampered.length - 1] ^= 0x01;
        Files.write(locked, tampered);

        assertThrows(CryptoException.class, () -> crypto.decryptFileInPlace(locked, aesKey));
        assertArrayEquals(tampered, Files.readAllBytes(locked));

        // Unsupported CSIM format version must fail with CryptoException
        byte[] badVersion = originalLocked.clone();
        badVersion[4] = 0x02;
        Files.write(locked, badVersion);
        assertThrows(CryptoException.class, () -> crypto.decryptFileInPlace(locked, aesKey));
        assertArrayEquals(badVersion, Files.readAllBytes(locked));

        // Empty 0-byte file round-trip
        Path empty = tempDir.resolve("empty.bin");
        Files.write(empty, new byte[0]);
        assertFalse(crypto.isEncrypted(empty));
        crypto.encryptFileInPlace(empty, aesKey);
        assertTrue(crypto.isEncrypted(empty));
        assertEquals(33L, Files.size(empty));
        crypto.decryptFileInPlace(empty, aesKey);
        assertFalse(crypto.isEncrypted(empty));
        assertEquals(0L, Files.size(empty));
    }
}
