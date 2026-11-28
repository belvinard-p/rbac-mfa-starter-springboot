package com.belvinard.rbac_mfa_starter_springboot.config;

import com.belvinard.rbac_mfa_starter_springboot.model.Role;
import com.belvinard.rbac_mfa_starter_springboot.model.User;
import com.belvinard.rbac_mfa_starter_springboot.repository.RefreshTokenRepository;
import com.belvinard.rbac_mfa_starter_springboot.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/** The fictional accounts of the demo. */
@Component
@RequiredArgsConstructor
@ConditionalOnProperty(name = "app.demo.enabled", havingValue = "true")
public class DemoAccounts {

    public static final String PASSWORD = "Demo-password-2026";

    public record Account(String username, Role role, boolean enabled) {
    }

    public static final List<Account> ALL = List.of(
            new Account("alice", Role.ADMIN, true),
            new Account("manu", Role.MANAGER, true),
            new Account("vera", Role.VIEWER, true),
            new Account("sam", Role.VIEWER, false));

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;

    public static boolean isDemoAccount(String username) {
        return ALL.stream().anyMatch(account -> account.username().equalsIgnoreCase(username));
    }

    /** Creates the accounts that do not exist yet. */
    @Transactional
    public void createMissing() {
        for (Account account : ALL) {
            if (!userRepository.existsByUsername(account.username())) {
                userRepository.save(User.builder()
                        .username(account.username())
                        .email(account.username() + "@example.com")
                        .password(passwordEncoder.encode(PASSWORD))
                        .role(account.role())
                        .enabled(account.enabled())
                        .build());
            }
        }
    }

    /** Removes every account and session, then starts again. Two-factor data follows its account. */
    @Transactional
    public void reset() {
        refreshTokenRepository.deleteAllInBatch();
        userRepository.deleteAllInBatch();
        createMissing();
    }
}
