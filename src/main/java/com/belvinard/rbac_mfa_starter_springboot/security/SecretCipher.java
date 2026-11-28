package com.belvinard.rbac_mfa_starter_springboot.security;

import jakarta.annotation.PostConstruct;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

/**
 * Protects what MFA stores in the database. TOTP secrets must be readable again, so they are encrypted
 * (AES-256-GCM). Backup codes are only compared, so they are hashed with a keyed hash (HMAC-SHA256):
 * a copy of the database alone gives neither.
 */
@Component
public class SecretCipher {

    private static final String PREFIX = "v1:";
    private static final int KEY_BYTES = 32;
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final SecureRandom RANDOM = new SecureRandom();

    @Value("${app.mfa.encryption-key}")
    private String encodedKey;

    private byte[] key;

    /** A missing or malformed key stops the application at startup. */
    @PostConstruct
    void loadKey() {
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(encodedKey == null ? "" : encodedKey.strip());
        } catch (IllegalArgumentException notBase64) {
            decoded = new byte[0];
        }
        if (decoded.length != KEY_BYTES) {
            throw new IllegalStateException(
                    "MFA_ENCRYPTION_KEY is missing or invalid: it must be " + KEY_BYTES + " bytes in base64 (openssl rand -base64 32)");
        }
        this.key = decoded;
    }

    /** The owner is authenticated with the value: a secret copied to another account cannot be decrypted. */
    public String encrypt(String plain, Long ownerId) {
        byte[] iv = new byte[IV_BYTES];
        RANDOM.nextBytes(iv);
        try {
            byte[] encrypted = cipher(Cipher.ENCRYPT_MODE, iv, ownerId).doFinal(plain.getBytes(StandardCharsets.UTF_8));
            byte[] all = ByteBuffer.allocate(IV_BYTES + encrypted.length).put(iv).put(encrypted).array();
            return PREFIX + Base64.getEncoder().encodeToString(all);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not encrypt the MFA secret", e);
        }
    }

    public String decrypt(String stored, Long ownerId) {
        if (stored == null || !stored.startsWith(PREFIX)) {
            throw new IllegalStateException("Unknown format for a stored MFA secret");
        }
        byte[] all = Base64.getDecoder().decode(stored.substring(PREFIX.length()));
        byte[] iv = new byte[IV_BYTES];
        System.arraycopy(all, 0, iv, 0, IV_BYTES);
        try {
            byte[] plain = cipher(Cipher.DECRYPT_MODE, iv, ownerId).doFinal(all, IV_BYTES, all.length - IV_BYTES);
            return new String(plain, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not decrypt the MFA secret: was MFA_ENCRYPTION_KEY changed?", e);
        }
    }

    public String keyedHash(String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(value.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 not available", e);
        }
    }

    private Cipher cipher(int mode, byte[] iv, Long ownerId) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, iv));
        cipher.updateAAD(("user:" + ownerId).getBytes(StandardCharsets.UTF_8));
        return cipher;
    }
}
