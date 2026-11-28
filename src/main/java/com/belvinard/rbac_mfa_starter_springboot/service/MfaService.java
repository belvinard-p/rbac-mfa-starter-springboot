package com.belvinard.rbac_mfa_starter_springboot.service;

import com.belvinard.rbac_mfa_starter_springboot.dto.BackupCodesResponse;
import com.belvinard.rbac_mfa_starter_springboot.dto.MfaSetupResponse;
import com.belvinard.rbac_mfa_starter_springboot.dto.MfaStatusResponse;
import com.belvinard.rbac_mfa_starter_springboot.dto.UserResponse;
import com.belvinard.rbac_mfa_starter_springboot.exception.ConflictException;
import com.belvinard.rbac_mfa_starter_springboot.exception.MfaException;
import com.belvinard.rbac_mfa_starter_springboot.exception.NotFoundException;
import com.belvinard.rbac_mfa_starter_springboot.model.BackupCode;
import com.belvinard.rbac_mfa_starter_springboot.model.MfaChallenge;
import com.belvinard.rbac_mfa_starter_springboot.model.User;
import com.belvinard.rbac_mfa_starter_springboot.repository.BackupCodeRepository;
import com.belvinard.rbac_mfa_starter_springboot.repository.MfaChallengeRepository;
import com.belvinard.rbac_mfa_starter_springboot.repository.RefreshTokenRepository;
import com.belvinard.rbac_mfa_starter_springboot.repository.UserRepository;
import com.belvinard.rbac_mfa_starter_springboot.security.AccountPolicy;
import com.belvinard.rbac_mfa_starter_springboot.security.SecretCipher;
import com.belvinard.rbac_mfa_starter_springboot.security.TotpService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.OptionalLong;

/**
 * Two-factor authentication: enrolment, the second step of the login, backup codes and recovery.
 *
 * <p>Every check locks the user row first, so parallel requests cannot reuse a code or skip the attempt
 * counter. Methods that count failures use {@code noRollbackFor}: the counter must be saved even though the
 * request ends with an exception.</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class MfaService {

    private static final int BACKUP_CODE_COUNT = 10;
    private static final int BACKUP_CODE_LENGTH = 10;
    /** No 0/o, 1/l/i: the codes are often copied by hand. */
    private static final String BACKUP_CODE_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789";
    private static final String INVALID_CODE = "Invalid code";
    private static final SecureRandom RANDOM = new SecureRandom();

    private final UserRepository userRepository;
    private final BackupCodeRepository backupCodeRepository;
    private final MfaChallengeRepository challengeRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final SecretCipher secretCipher;
    private final TotpService totpService;
    private final AccountPolicy accountPolicy;
    private final Clock clock;

    @Value("${app.mfa.challenge-ttl-ms}")
    private long challengeTtlMs;

    @Value("${app.mfa.max-attempts}")
    private int maxAttempts;

    @Value("${app.mfa.lock-duration-ms}")
    private long lockDurationMs;

    @Transactional(readOnly = true)
    public MfaStatusResponse status(Long userId) {
        User user = userRepository.findById(userId).orElseThrow(() -> new NotFoundException("User not found"));
        return new MfaStatusResponse(user.isMfaEnabled(),
                user.isMfaEnabled() ? backupCodeRepository.countByUserAndUsedAtIsNull(user) : 0);
    }

    /**
     * First half of the enrolment: a new secret, not active until a code proves the app has it. The password is
     * asked again so that a stolen access token cannot attach a stranger's phone to the account.
     */
    @Transactional(noRollbackFor = MfaException.class)
    public MfaSetupResponse setup(Long userId, String password) {
        User user = lock(userId);
        accountPolicy.checkTwoFactorSetup(user);
        if (user.isMfaEnabled()) {
            throw new ConflictException("Two-factor authentication is already enabled");
        }
        requirePassword(user, password);

        String secret = totpService.newSecret();
        user.setMfaSecret(secretCipher.encrypt(secret, user.getId()));
        user.setMfaLastStep(null);
        return new MfaSetupResponse(secret, totpService.otpauthUri(secret, user.getUsername()),
                totpService.qrCodeDataUri(secret, user.getUsername()));
    }

    /** Second half of the enrolment. Closes every session: from now on, each login needs the second factor. */
    @Transactional(noRollbackFor = MfaException.class)
    public BackupCodesResponse enable(Long userId, String code) {
        User user = lock(userId);
        if (user.isMfaEnabled()) {
            throw new ConflictException("Two-factor authentication is already enabled");
        }
        if (user.getMfaSecret() == null) {
            throw new ConflictException("Call the setup endpoint first");
        }
        requireNotLocked(user);
        if (!consumeTotp(user, normalize(code))) {
            throw failedAttempt(user, HttpStatus.BAD_REQUEST, INVALID_CODE);
        }
        resetAttempts(user);
        user.setMfaEnabled(true);
        refreshTokenRepository.deleteByUser(user);
        log.info("Two-factor authentication enabled for user {}", user.getUsername());
        return new BackupCodesResponse(replaceBackupCodes(user));
    }

    /** Needs both factors: the password, and a code from the app (or a backup code). */
    @Transactional(noRollbackFor = MfaException.class)
    public void disable(Long userId, String password, String code) {
        User user = lock(userId);
        requireEnabled(user);
        requirePassword(user, password);
        if (!consumeSecondFactor(user, code)) {
            throw failedAttempt(user, HttpStatus.BAD_REQUEST, INVALID_CODE);
        }
        remove(user);
        log.info("Two-factor authentication disabled for user {}", user.getUsername());
    }

    /** New backup codes; the old ones stop working. Only a code from the app is accepted here. */
    @Transactional(noRollbackFor = MfaException.class)
    public BackupCodesResponse regenerateBackupCodes(Long userId, String code) {
        User user = lock(userId);
        requireEnabled(user);
        requireNotLocked(user);
        if (!consumeTotp(user, normalize(code))) {
            throw failedAttempt(user, HttpStatus.BAD_REQUEST, INVALID_CODE);
        }
        resetAttempts(user);
        return new BackupCodesResponse(replaceBackupCodes(user));
    }

    /** For a user who lost both the phone and the backup codes. Their sessions are closed too. */
    @Transactional
    public UserResponse resetByAdmin(Long userId) {
        User user = lock(userId);
        remove(user);
        refreshTokenRepository.deleteByUser(user);
        log.warn("Two-factor authentication reset by an administrator for user {}", user.getUsername());
        return UserResponse.from(user);
    }

    /** Called once the password has been checked: returns the token to send back with the code. */
    @Transactional
    public String startChallenge(User user) {
        Instant now = clock.instant();
        challengeRepository.deleteExpired(now);

        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        challengeRepository.save(MfaChallenge.builder()
                .tokenHash(sha256(rawToken))
                .user(user)
                .expiresAt(now.plusMillis(challengeTtlMs))
                .build());
        return rawToken;
    }

    public long getChallengeTtlMs() {
        return challengeTtlMs;
    }

    /** Second step of the login: returns the user once the challenge and the code are both valid. */
    @Transactional(noRollbackFor = MfaException.class)
    public User completeChallenge(String rawToken, String code) {
        MfaChallenge challenge = challengeRepository.findByTokenHash(sha256(rawToken))
                .filter(found -> found.getExpiresAt().isAfter(clock.instant()))
                .orElseThrow(MfaService::expiredChallenge);
        User user = lock(challenge.getUser().getId());
        if (!user.isEnabled() || !user.isMfaEnabled()) {
            throw expiredChallenge();
        }
        if (!consumeSecondFactor(user, code)) {
            throw failedAttempt(user, HttpStatus.UNAUTHORIZED, INVALID_CODE);
        }
        challengeRepository.delete(challenge);
        return user;
    }

    // ------------------------------------------------------------------ checks

    private User lock(Long userId) {
        return userRepository.findForUpdate(userId).orElseThrow(() -> new NotFoundException("User not found"));
    }

    private static void requireEnabled(User user) {
        if (!user.isMfaEnabled()) {
            throw new ConflictException("Two-factor authentication is not enabled");
        }
    }

    private void requirePassword(User user, String password) {
        requireNotLocked(user);
        if (!passwordEncoder.matches(password, user.getPassword())) {
            throw failedAttempt(user, HttpStatus.BAD_REQUEST, "Wrong password");
        }
    }

    private void requireNotLocked(User user) {
        Instant lockedUntil = user.getMfaLockedUntil();
        if (lockedUntil == null) {
            return;
        }
        if (lockedUntil.isAfter(clock.instant())) {
            throw locked(Duration.between(clock.instant(), lockedUntil));
        }
        resetAttempts(user);
    }

    /** Counts a wrong password or code. A 6-digit code is only safe if guessing is limited. */
    private MfaException failedAttempt(User user, HttpStatus status, String message) {
        user.setMfaFailedAttempts(user.getMfaFailedAttempts() + 1);
        if (user.getMfaFailedAttempts() < maxAttempts) {
            return new MfaException(status, message);
        }
        Duration duration = Duration.ofMillis(lockDurationMs);
        user.setMfaLockedUntil(clock.instant().plus(duration));
        log.warn("Too many wrong two-factor attempts for user {}", user.getUsername());
        return locked(duration);
    }

    private static void resetAttempts(User user) {
        user.setMfaFailedAttempts(0);
        user.setMfaLockedUntil(null);
    }

    /** A 6-digit value is a code from the app; anything else is tried as a backup code. Both work once. */
    private boolean consumeSecondFactor(User user, String code) {
        requireNotLocked(user);
        String normalized = normalize(code);
        boolean accepted = normalized.matches("\\d{6}") ? consumeTotp(user, normalized) : consumeBackupCode(user, normalized);
        if (accepted) {
            resetAttempts(user);
        }
        return accepted;
    }

    private boolean consumeTotp(User user, String code) {
        String secret = secretCipher.decrypt(user.getMfaSecret(), user.getId());
        OptionalLong step = totpService.matchingStep(secret, code, user.getMfaLastStep());
        step.ifPresent(user::setMfaLastStep);
        return step.isPresent();
    }

    private boolean consumeBackupCode(User user, String code) {
        return backupCodeRepository.findByUserAndCodeHashAndUsedAtIsNull(user, secretCipher.keyedHash(code))
                .map(found -> {
                    found.setUsedAt(clock.instant());
                    return true;
                })
                .orElse(false);
    }

    // ------------------------------------------------------------------ helpers

    private void remove(User user) {
        user.setMfaEnabled(false);
        user.setMfaSecret(null);
        user.setMfaLastStep(null);
        resetAttempts(user);
        backupCodeRepository.deleteByUser(user);
        challengeRepository.deleteByUser(user);
    }

    /** The raw codes are returned here once and never stored. */
    private List<String> replaceBackupCodes(User user) {
        backupCodeRepository.deleteByUser(user);
        List<String> codes = new ArrayList<>(BACKUP_CODE_COUNT);
        for (int i = 0; i < BACKUP_CODE_COUNT; i++) {
            StringBuilder code = new StringBuilder(BACKUP_CODE_LENGTH);
            for (int j = 0; j < BACKUP_CODE_LENGTH; j++) {
                code.append(BACKUP_CODE_ALPHABET.charAt(RANDOM.nextInt(BACKUP_CODE_ALPHABET.length())));
            }
            backupCodeRepository.save(BackupCode.builder()
                    .user(user)
                    .codeHash(secretCipher.keyedHash(code.toString()))
                    .build());
            codes.add(code.substring(0, 5) + "-" + code.substring(5));
        }
        return codes;
    }

    /** "123 456" and "ABCDE-FGHJK" are accepted as typed. */
    private static String normalize(String code) {
        return code.replaceAll("[\\s-]", "").toLowerCase(Locale.ROOT);
    }

    private static MfaException expiredChallenge() {
        return new MfaException(HttpStatus.UNAUTHORIZED, "Invalid or expired login attempt, please log in again");
    }

    private static MfaException locked(Duration remaining) {
        long minutes = Math.max(1, (remaining.toSeconds() + 59) / 60);
        return new MfaException(HttpStatus.TOO_MANY_REQUESTS, "Too many wrong attempts, try again in " + minutes + " minute(s)");
    }

    private static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
