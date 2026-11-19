package com.belvinard.rbac_mfa_starter_springboot;

import com.belvinard.rbac_mfa_starter_springboot.config.AdminBootstrap;
import com.belvinard.rbac_mfa_starter_springboot.model.Role;
import com.belvinard.rbac_mfa_starter_springboot.repository.UserRepository;
import com.belvinard.rbac_mfa_starter_springboot.security.JwtService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** The checks that stop the application from starting in an unsafe state. */
@SpringBootTest(properties = {
        "app.bootstrap-admin.username=root",
        "app.bootstrap-admin.email=root@example.com",
        "app.bootstrap-admin.password=a-very-long-password"
})
@ActiveProfiles("test")
class StartupRulesTest {

    @Autowired
    private UserRepository users;

    @Test
    void theFirstAdministratorIsCreatedFromTheEnvironment() {
        var admin = users.findByUsername("root").orElseThrow();

        assertThat(admin.getRole()).isEqualTo(Role.ADMIN);
        assertThat(admin.isEnabled()).isTrue();
        assertThat(admin.getPassword()).startsWith("$2").doesNotContain("a-very-long-password");
    }

    @Test
    void aShortOrMissingSecretStopsTheApplication() {
        JwtService service = new JwtService();
        ReflectionTestUtils.setField(service, "secret", "too-short");

        assertThatThrownBy(() -> ReflectionTestUtils.invokeMethod(service, "checkSecret"))
                .hasMessageContaining("JWT_SECRET");
    }

    @Test
    void aWeakBootstrapPasswordStopsTheApplication() {
        AdminBootstrap bootstrap = new AdminBootstrap(mock(UserRepository.class), new BCryptPasswordEncoder(4),
                "root", "root@example.com", "short");

        assertThatThrownBy(() -> bootstrap.run(null)).hasMessageContaining("ADMIN_PASSWORD");
    }

    @Test
    void theBootstrapDoesNothingWhenNoUsernameIsSet() {
        UserRepository repository = mock(UserRepository.class);

        new AdminBootstrap(repository, new BCryptPasswordEncoder(4), "", "", "").run(null);

        verifyNoInteractions(repository);
    }

    @Test
    void theBootstrapDoesNotTouchAnExistingAccount() {
        UserRepository repository = mock(UserRepository.class);
        when(repository.existsByUsername("root")).thenReturn(true);

        new AdminBootstrap(repository, new BCryptPasswordEncoder(4), "root", "root@example.com", "a-very-long-password").run(null);

        verify(repository).existsByUsername("root");
    }
}
