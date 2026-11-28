package com.belvinard.rbac_mfa_starter_springboot.service;

import com.belvinard.rbac_mfa_starter_springboot.model.User;
import com.belvinard.rbac_mfa_starter_springboot.repository.UserRepository;
import com.belvinard.rbac_mfa_starter_springboot.security.AccountPolicy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.LockedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;


@Slf4j
@Service
@RequiredArgsConstructor
public class LoginAttemptService {

    private final UserRepository userRepository;
    private final Clock clock;
    private final AccountPolicy accountPolicy;

    @Value("${app.security.login.max-attempts}")
    private int maxAttempts;

    @Value("${app.security.login.lock-duration-ms}")
    private long lockDurationMs;

    @Transactional
    public void recordFailure(String username) {
        userRepository.findForUpdateByUsername(username).ifPresent(user -> {
            Instant now = clock.instant();
            if (user.isLoginLocked(now) || !accountPolicy.canBeLocked(user)) {
                return;
            }
            user.setLoginFailedAttempts(user.getLoginFailedAttempts() + 1);
            if (user.getLoginFailedAttempts() >= maxAttempts) {
                user.setLoginFailedAttempts(0);
                user.setLoginLockedUntil(now.plusMillis(lockDurationMs));
                log.warn("Too many wrong passwords: account {} locked", user.getUsername());
            }
        });
    }

    /** Called when the password was right. Refuses if the account got locked while it was being checked. */
    @Transactional
    public User recordSuccess(String username) {
        User user = userRepository.findForUpdateByUsername(username)
                .orElseThrow(() -> new BadCredentialsException("Unknown account"));
        if (user.isLoginLocked(clock.instant())) {
            throw new LockedException("Account locked");
        }
        user.setLoginFailedAttempts(0);
        user.setLoginLockedUntil(null);
        return user;
    }
}
