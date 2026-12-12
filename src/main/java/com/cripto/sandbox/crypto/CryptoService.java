package com.cripto.sandbox.crypto;

import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;

@Service
public class CryptoService {

    public static final byte[] MAGIC_HEADER = new byte[]{'C', 'S', 'I', 'M'};
    public static final byte FORMAT_VERSION = 0x01;
    public static final int GCM_IV_BYTES = 12;
    public static final int GCM_TAG_BITS = 128;

    private static final byte[] EXPECTED_MAGIC = new byte[]{'C', 'S', 'I', 'M'};
    private static final int RSA_KEY_BITS = 2048;
    private static final int AES_KEY_BITS = 256;
    private static final int AES_KEY_BYTES = 32;
    private static final int GCM_TAG_BYTES = GCM_TAG_BITS / 8;
    private static final int ENVELOPE_HEADER_BYTES = EXPECTED_MAGIC.length + 1 + GCM_IV_BYTES;
    private static final int MIN_ENVELOPE_BYTES = ENVELOPE_HEADER_BYTES + GCM_TAG_BYTES;

    private static final String RSA_OAEP_TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final String AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final OAEPParameterSpec OAEP_SHA256_SPEC = new OAEPParameterSpec(
            "SHA-256",
            "MGF1",
            MGF1ParameterSpec.SHA256,
            PSource.PSpecified.DEFAULT
    );

    private static final String PUBLIC_KEY_HEADER = "-----BEGIN PUBLIC KEY-----";
    private static final String PUBLIC_KEY_FOOTER = "-----END PUBLIC KEY-----";
    private static final String PRIVATE_KEY_HEADER = "-----BEGIN PRIVATE KEY-----";
    private static final String PRIVATE_KEY_FOOTER = "-----END PRIVATE KEY-----";

    private final SecureRandom secureRandom = new SecureRandom();

    public RsaKeyPairPem generateRsaKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(RSA_KEY_BITS, secureRandom);
            KeyPair keyPair = generator.generateKeyPair();

            byte[] publicDer = keyPair.getPublic().getEncoded();
            byte[] privateDer = keyPair.getPrivate().getEncoded();
            try {
                String keyId = sha256Hex(publicDer).substring(0, 12);
                String publicPem = toPem("PUBLIC KEY", publicDer);
                String privatePem = toPem("PRIVATE KEY", privateDer);
                return new RsaKeyPairPem(keyId, publicPem, privatePem);
            } finally {
                zeroize(privateDer);
            }
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Failed to generate RSA-2048 key pair", e);
        }
    }

    public byte[] generateAes256Key() {
        try {
            KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
            keyGenerator.init(AES_KEY_BITS, secureRandom);
            return keyGenerator.generateKey().getEncoded();
        } catch (NoSuchAlgorithmException e) {
            throw new CryptoException("AES KeyGenerator unavailable", e);
        }
    }

    public byte[] wrapAesKey(byte[] aesKey, String publicKeyPem) {
        validateAesKey(aesKey);
        PublicKey publicKey = parsePublicKey(publicKeyPem);
        try {
            Cipher cipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, publicKey, OAEP_SHA256_SPEC);
            return cipher.doFinal(aesKey);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Failed to wrap AES-256 key with RSA-OAEP", e);
        }
    }

    public byte[] unwrapAesKey(byte[] wrappedKey, String privateKeyPem) {
        if (wrappedKey == null || wrappedKey.length == 0) {
            throw new CryptoException("Wrapped AES key must not be null or empty");
        }
        PrivateKey privateKey = parsePrivateKey(privateKeyPem);
        try {
            Cipher cipher = Cipher.getInstance(RSA_OAEP_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, privateKey, OAEP_SHA256_SPEC);
            byte[] unwrapped = cipher.doFinal(wrappedKey);
            if (unwrapped.length != AES_KEY_BYTES) {
                zeroize(unwrapped);
                throw new CryptoException("Unwrapped AES key has unexpected length: " + unwrapped.length);
            }
            return unwrapped;
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Failed to unwrap AES-256 key with RSA-OAEP", e);
        }
    }

    public void zeroize(byte[] sensitive) {
        if (sensitive != null) {
            Arrays.fill(sensitive, (byte) 0);
        }
    }

    public void encryptFileInPlace(Path file, byte[] aesKey) {
        Objects.requireNonNull(file, "file must not be null");
        validateAesKey(aesKey);
        if (isEncrypted(file)) {
            throw new IllegalStateException("File is already encrypted with CSIM header: " + file);
        }

        byte[] plaintext;
        try {
            plaintext = Files.readAllBytes(file);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to read file for encryption: " + file, e);
        }

        if (hasMagicHeader(plaintext)) {
            zeroize(plaintext);
            throw new IllegalStateException("File is already encrypted with CSIM header: " + file);
        }

        byte[] iv = new byte[GCM_IV_BYTES];
        secureRandom.nextBytes(iv);

        byte[] ciphertextWithTag;
        try {
            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            cipher.init(
                    Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(aesKey, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, iv)
            );
            ciphertextWithTag = cipher.doFinal(plaintext);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Failed to encrypt file with AES-256-GCM: " + file, e);
        } finally {
            zeroize(plaintext);
        }

        ByteBuffer envelope = ByteBuffer.allocate(ENVELOPE_HEADER_BYTES + ciphertextWithTag.length);
        envelope.put(EXPECTED_MAGIC);
        envelope.put(FORMAT_VERSION);
        envelope.put(iv);
        envelope.put(ciphertextWithTag);
        envelope.flip();

        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.WRITE)) {
            long position = 0;
            while (envelope.hasRemaining()) {
                position += channel.write(envelope, position);
            }
            channel.truncate(position);
            channel.force(true);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to write encrypted CSIM envelope to file: " + file, e);
        }
    }

    public void decryptFileInPlace(Path file, byte[] aesKey) {
        Objects.requireNonNull(file, "file must not be null");
        validateAesKey(aesKey);

        byte[] envelope;
        try {
            envelope = Files.readAllBytes(file);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to read encrypted file: " + file, e);
        }

        if (!hasMagicHeader(envelope)) {
            throw new CryptoException("File does not have a valid CSIM magic header: " + file);
        }
        if (envelope.length < EXPECTED_MAGIC.length + 1 || envelope[EXPECTED_MAGIC.length] != FORMAT_VERSION) {
            byte actualVersion = envelope.length > EXPECTED_MAGIC.length ? envelope[EXPECTED_MAGIC.length] : 0;
            throw new CryptoException(
                    String.format("Unsupported CSIM format version 0x%02x in file: %s", actualVersion, file)
            );
        }
        if (envelope.length < MIN_ENVELOPE_BYTES) {
            throw new CryptoException("Truncated CSIM envelope (" + envelope.length + " bytes) in file: " + file);
        }

        byte[] iv = Arrays.copyOfRange(envelope, EXPECTED_MAGIC.length + 1, ENVELOPE_HEADER_BYTES);
        byte[] plaintext;
        try {
            Cipher cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION);
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(aesKey, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, iv)
            );
            plaintext = cipher.doFinal(envelope, ENVELOPE_HEADER_BYTES, envelope.length - ENVELOPE_HEADER_BYTES);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AES-256-GCM authentication or decryption failed for file: " + file, e);
        }

        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.WRITE)) {
            ByteBuffer buffer = ByteBuffer.wrap(plaintext);
            long position = 0;
            while (buffer.hasRemaining()) {
                position += channel.write(buffer, position);
            }
            channel.truncate(plaintext.length);
            channel.force(true);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to write decrypted plaintext to file: " + file, e);
        } finally {
            zeroize(plaintext);
        }
    }

    public boolean isEncrypted(Path file) {
        Objects.requireNonNull(file, "file must not be null");
        try (InputStream in = Files.newInputStream(file)) {
            byte[] header = in.readNBytes(EXPECTED_MAGIC.length);
            return Arrays.equals(header, EXPECTED_MAGIC);
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to inspect header of file: " + file, e);
        }
    }

    public String sha256Hex(Path file) {
        Objects.requireNonNull(file, "file must not be null");
        try (InputStream in = Files.newInputStream(file)) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (IOException e) {
            throw new UncheckedIOException("Failed to compute SHA-256 for file: " + file, e);
        } catch (NoSuchAlgorithmException e) {
            throw new CryptoException("SHA-256 MessageDigest unavailable", e);
        }
    }

    private static void validateAesKey(byte[] aesKey) {
        if (aesKey == null || aesKey.length != AES_KEY_BYTES) {
            throw new CryptoException("AES-256 key must be exactly " + AES_KEY_BYTES + " bytes");
        }
    }

    private static boolean hasMagicHeader(byte[] data) {
        if (data == null || data.length < EXPECTED_MAGIC.length) {
            return false;
        }
        for (int i = 0; i < EXPECTED_MAGIC.length; i++) {
            if (data[i] != EXPECTED_MAGIC[i]) {
                return false;
            }
        }
        return true;
    }

    public String sha256Hex(byte[] data) {
        Objects.requireNonNull(data, "data must not be null");
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new CryptoException("SHA-256 MessageDigest unavailable", e);
        }
    }

    private static String toPem(String type, byte[] derBytes) {
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(derBytes);
        return "-----BEGIN " + type + "-----\n" + base64 + "\n-----END " + type + "-----\n";
    }

    private static PublicKey parsePublicKey(String publicKeyPem) {
        byte[] der = decodePemBody(publicKeyPem, PUBLIC_KEY_HEADER, PUBLIC_KEY_FOOTER, "RSA public key");
        try {
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            return keyFactory.generatePublic(new X509EncodedKeySpec(der));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Invalid RSA public key structure", e);
        }
    }

    private PrivateKey parsePrivateKey(String privateKeyPem) {
        byte[] der = decodePemBody(privateKeyPem, PRIVATE_KEY_HEADER, PRIVATE_KEY_FOOTER, "RSA private key");
        try {
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            return keyFactory.generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Invalid RSA private key structure", e);
        } finally {
            zeroize(der);
        }
    }

    private static byte[] decodePemBody(String pem, String expectedHeader, String expectedFooter, String label) {
        if (pem == null || pem.isBlank()) {
            throw new CryptoException("Invalid " + label + " PEM: input is blank");
        }
        int start = pem.indexOf(expectedHeader);
        if (start < 0) {
            throw new CryptoException("Invalid " + label + " PEM: missing expected PEM headers");
        }
        int bodyStart = start + expectedHeader.length();
        int end = pem.indexOf(expectedFooter, bodyStart);
        if (end < 0) {
            throw new CryptoException("Invalid " + label + " PEM: missing expected PEM headers");
        }
        if (!pem.substring(0, start).isBlank() || !pem.substring(end + expectedFooter.length()).isBlank()) {
            throw new CryptoException("Invalid " + label + " PEM: unexpected content outside PEM boundaries");
        }
        String base64Body = pem.substring(bodyStart, end).replaceAll("\\s+", "");
        if (base64Body.isEmpty()) {
            throw new CryptoException("Invalid " + label + " PEM: empty Base64 payload");
        }
        try {
            return Base64.getDecoder().decode(base64Body);
        } catch (IllegalArgumentException e) {
            throw new CryptoException("Invalid " + label + " PEM: malformed Base64 payload", e);
        }
    }
}
