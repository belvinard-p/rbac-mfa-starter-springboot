package com.belvinard.rbac_mfa_starter_springboot.config;

import com.belvinard.rbac_mfa_starter_springboot.dto.RegisterRequest;
import com.belvinard.rbac_mfa_starter_springboot.exception.ConflictException;
import com.belvinard.rbac_mfa_starter_springboot.model.User;
import com.belvinard.rbac_mfa_starter_springboot.repository.UserRepository;
import com.belvinard.rbac_mfa_starter_springboot.security.AccountPolicy;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * For a demo open to strangers ({@code DEMO_PUBLIC=true}): the shared accounts cannot be spoiled for the next
 * visitor, no real email address is collected, and everything is reset on a schedule.
 */
@Slf4j
@Configuration
@EnableScheduling
@ConditionalOnProperty(name = {"app.demo.enabled", "app.demo.public"}, havingValue = "true")
public class PublicDemoConfig {

    static final int MAX_ACCOUNTS = 100;
    private static final Pattern USERNAME = Pattern.compile("^[A-Za-z0-9._-]{3,20}$");
    private static final String SHARED_ACCOUNT = "Shared demo accounts are protected. Create your own account to try this.";

    private final DemoAccounts accounts;

    @Value("${spring.h2.console.enabled:false}")
    private boolean h2ConsoleEnabled;

    public PublicDemoConfig(DemoAccounts accounts) {
        this.accounts = accounts;
    }

    @PostConstruct
    void refuseUnsafeSettings() {
        if (h2ConsoleEnabled) {
            throw new IllegalStateException("DEMO_PUBLIC cannot run with the database console: remove H2_CONSOLE_ENABLED");
        }
    }

    @Scheduled(initialDelayString = "${app.demo.reset-interval-ms}", fixedDelayString = "${app.demo.reset-interval-ms}")
    void resetData() {
        accounts.reset();
        log.info("Public demo data reset");
    }

    @Bean
    @Primary
    AccountPolicy publicDemoPolicy(UserRepository userRepository) {
        return new AccountPolicy() {
            @Override
            public void checkSignUp(RegisterRequest request) {
                if (!USERNAME.matcher(request.getUsername()).matches()) {
                    throw new ConflictException("Public demo: use 3 to 20 letters, digits, dots, dashes or underscores");
                }
                if (!request.getEmail().toLowerCase(Locale.ROOT).endsWith("@example.com")) {
                    throw new ConflictException("Public demo: use a fictional address ending in @example.com");
                }
                if (userRepository.count() >= MAX_ACCOUNTS) {
                    throw new ConflictException("The demo is full. It is reset regularly: try again later");
                }
            }

            @Override
            public void checkAdminChange(User target) {
                protect(target);
            }

            @Override
            public void checkTwoFactorSetup(User user) {
                protect(user);
            }

            @Override
            public boolean canBeLocked(User user) {
                return !DemoAccounts.isDemoAccount(user.getUsername());
            }

            private void protect(User user) {
                if (DemoAccounts.isDemoAccount(user.getUsername())) {
                    throw new ConflictException(SHARED_ACCOUNT);
                }
            }
        };
    }
}
