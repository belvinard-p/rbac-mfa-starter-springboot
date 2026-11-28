package com.belvinard.rbac_mfa_starter_springboot;

import com.belvinard.rbac_mfa_starter_springboot.model.Role;
import com.belvinard.rbac_mfa_starter_springboot.model.User;
import com.belvinard.rbac_mfa_starter_springboot.repository.RefreshTokenRepository;
import com.belvinard.rbac_mfa_starter_springboot.repository.UserRepository;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.time.Duration;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Account lockout, input limits and what is exposed by default. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(MovableTime.class)
class HardeningTest {

    private static final String PASSWORD = "a-solid-password-42";

    @Autowired
    private MockMvc mvc;
    @Autowired
    private UserRepository users;
    @Autowired
    private RefreshTokenRepository refreshTokens;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private MovableTime.MovableClock clock;

    @BeforeEach
    void emptyEverything() {
        refreshTokens.deleteAll();
        users.deleteAll();
    }

    // ------------------------------------------------------------------ account lockout

    @Test
    void fiveWrongPasswordsLockTheAccountForFifteenMinutes() throws Exception {
        newUser("vera", Role.VIEWER);
        failLogin("vera", 5);

        // Same answer as a wrong password: a stranger cannot tell that the account exists or is locked.
        login("vera", PASSWORD).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Invalid username or password"));

        clock.advance(Duration.ofMinutes(16));
        login("vera", PASSWORD).andExpect(status().isOk());
    }

    @Test
    void aSuccessfulLoginResetsTheCounter() throws Exception {
        newUser("vera", Role.VIEWER);
        failLogin("vera", 4);
        login("vera", PASSWORD).andExpect(status().isOk());
        failLogin("vera", 4);

        login("vera", PASSWORD).andExpect(status().isOk());
    }

    @Test
    void aLockDoesNotCloseASessionAlreadyOpen() throws Exception {
        newUser("vera", Role.VIEWER);
        String token = tokenOf("vera");

        failLogin("vera", 5);

        mvc.perform(get("/api/reports").header("Authorization", "Bearer " + token)).andExpect(status().isOk());
    }

    @Test
    void anAdministratorCanUnlockAnAccount() throws Exception {
        newUser("vera", Role.VIEWER);
        newUser("manu", Role.MANAGER);
        newUser("alice", Role.ADMIN);
        Long veraId = users.findByUsername("vera").orElseThrow().getId();
        failLogin("vera", 5);

        mvc.perform(post("/api/admin/users/" + veraId + "/unlock").header("Authorization", "Bearer " + tokenOf("manu")))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/admin/users/" + veraId + "/unlock").header("Authorization", "Bearer " + tokenOf("alice")))
                .andExpect(status().isOk());

        login("vera", PASSWORD).andExpect(status().isOk());
    }

    @Test
    void anUnknownUsernameGetsTheSameAnswer() throws Exception {
        login("nobody", PASSWORD).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Invalid username or password"));
    }

    // ------------------------------------------------------------------ input and tokens

    @Test
    void aTakenUsernameOrEmailIsAConflict() throws Exception {
        register("vera", "vera@example.com", PASSWORD).andExpect(status().isCreated());

        register("vera", "other@example.com", PASSWORD).andExpect(status().isConflict());
        register("other", "vera@example.com", PASSWORD).andExpect(status().isConflict());
    }

    @Test
    void aPasswordLongerThanBcryptCanReadIsRefused() throws Exception {
        register("vera", "vera@example.com", "a".repeat(73)).andExpect(status().isBadRequest());
        // 37 two-byte characters are 74 bytes.
        register("vera", "vera@example.com", "é".repeat(37)).andExpect(status().isBadRequest());
        register("vera", "vera@example.com", "a".repeat(72)).andExpect(status().isCreated());

        login("vera", "a".repeat(200)).andExpect(status().isUnauthorized());
    }

    @Test
    void theTokenOfADeletedAccountIsRefused() throws Exception {
        newUser("vera", Role.VIEWER);
        String token = tokenOf("vera");
        refreshTokens.deleteAll();
        users.deleteAll();

        mvc.perform(get("/api/reports").header("Authorization", "Bearer " + token)).andExpect(status().isUnauthorized());
    }

    // ------------------------------------------------------------------ what is exposed

    @Test
    void theDatabaseConsoleIsClosedByDefault() throws Exception {
        mvc.perform(get("/h2-console/")).andExpect(status().isUnauthorized());
    }

    @Test
    void theApiDescriptionDeclaresTheBearerTokenExceptOnPublicRoutes() throws Exception {
        mvc.perform(get("/v3/api-docs")).andExpect(status().isOk())
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.scheme").value("bearer"))
                .andExpect(jsonPath("$.security[0].bearerAuth").exists())
                .andExpect(jsonPath("$.paths['/auth/login'].post.security").isEmpty())
                .andExpect(jsonPath("$.components.schemas.RegisterRequest.properties.passwordShortEnough").doesNotExist());
    }

    // ------------------------------------------------------------------ helpers

    private void newUser(String username, Role role) {
        users.save(User.builder().username(username).email(username + "@example.com")
                .password(passwordEncoder.encode(PASSWORD)).role(role).build());
    }

    private void failLogin(String username, int times) throws Exception {
        for (int attempt = 0; attempt < times; attempt++) {
            login(username, "not-the-password").andExpect(status().isUnauthorized());
        }
    }

    private ResultActions login(String username, String password) throws Exception {
        return mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}"));
    }

    private String tokenOf(String username) throws Exception {
        return JsonPath.read(login(username, PASSWORD).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(), "$.token");
    }

    private ResultActions register(String username, String email, String password) throws Exception {
        return mvc.perform(post("/auth/register").contentType(MediaType.APPLICATION_JSON).characterEncoding("UTF-8")
                .content("{\"username\":\"" + username + "\",\"email\":\"" + email + "\",\"password\":\"" + password + "\"}"));
    }
}
