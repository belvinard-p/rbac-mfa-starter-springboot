package com.belvinard.rbac_mfa_starter_springboot.security;

import dev.samstevens.totp.code.CodeGenerator;
import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.samstevens.totp.code.HashingAlgorithm;
import dev.samstevens.totp.exceptions.CodeGenerationException;
import dev.samstevens.totp.exceptions.QrGenerationException;
import dev.samstevens.totp.qr.QrData;
import dev.samstevens.totp.qr.QrGenerator;
import dev.samstevens.totp.qr.ZxingPngQrGenerator;
import dev.samstevens.totp.secret.DefaultSecretGenerator;
import dev.samstevens.totp.secret.SecretGenerator;
import dev.samstevens.totp.util.Utils;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.OptionalLong;

/**
 * TOTP as authenticator apps expect it (RFC 6238): SHA-1, 6 digits, 30 seconds. One step before and after
 * the current one is accepted, to forgive a phone clock that is slightly off.
 */
@Service
@RequiredArgsConstructor
public class TotpService {

    private static final int DIGITS = 6;
    private static final int PERIOD_SECONDS = 30;
    private static final int WINDOW_STEPS = 1;

    private final SecretGenerator secretGenerator = new DefaultSecretGenerator(32);
    private final CodeGenerator codeGenerator = new DefaultCodeGenerator(HashingAlgorithm.SHA1, DIGITS);
    private final QrGenerator qrGenerator = new ZxingPngQrGenerator();

    private final Clock clock;

    @Value("${app.mfa.issuer}")
    private String issuer;

    public String newSecret() {
        return secretGenerator.generate();
    }

    public String otpauthUri(String secret, String accountName) {
        return qrData(secret, accountName).getUri();
    }

    /** The same link as an image, ready for an {@code <img src="...">}. */
    public String qrCodeDataUri(String secret, String accountName) {
        try {
            byte[] image = qrGenerator.generate(qrData(secret, accountName));
            return Utils.getDataUriForImage(image, qrGenerator.getImageMimeType());
        } catch (QrGenerationException e) {
            throw new IllegalStateException("Could not draw the QR code", e);
        }
    }

    /**
     * Returns the time step the code belongs to, if it is valid <em>and newer than the last step already used</em>.
     * The caller stores that step, so a code seen once (over a shoulder, in a log) cannot be used a second time.
     */
    public OptionalLong matchingStep(String secret, String code, Long lastUsedStep) {
        long current = clock.instant().getEpochSecond() / PERIOD_SECONDS;
        for (long step = current - WINDOW_STEPS; step <= current + WINDOW_STEPS; step++) {
            if ((lastUsedStep == null || step > lastUsedStep) && sameCode(codeFor(secret, step), code)) {
                return OptionalLong.of(step);
            }
        }
        return OptionalLong.empty();
    }

    private String codeFor(String secret, long step) {
        try {
            return codeGenerator.generate(secret, step);
        } catch (CodeGenerationException e) {
            throw new IllegalStateException("Could not compute a TOTP code", e);
        }
    }

    private static boolean sameCode(String expected, String given) {
        return MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), given.getBytes(StandardCharsets.UTF_8));
    }

    private QrData qrData(String secret, String accountName) {
        return new QrData.Builder()
                .label(accountName)
                .secret(secret)
                .issuer(issuer)
                .algorithm(HashingAlgorithm.SHA1)
                .digits(DIGITS)
                .period(PERIOD_SECONDS)
                .build();
    }
}
