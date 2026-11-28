package com.belvinard.rbac_mfa_starter_springboot;

import com.belvinard.rbac_mfa_starter_springboot.model.Role;
import com.belvinard.rbac_mfa_starter_springboot.model.User;
import com.belvinard.rbac_mfa_starter_springboot.repository.BackupCodeRepository;
import com.belvinard.rbac_mfa_starter_springboot.repository.RefreshTokenRepository;
import com.belvinard.rbac_mfa_starter_springboot.repository.UserRepository;
import com.jayway.jsonpath.JsonPath;
import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.samstevens.totp.code.HashingAlgorithm;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The whole two-factor flow through the real filter chain. Time only moves when a test moves it. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(TwoFactorAuthenticationTest.MovableTime.class)
class TwoFactorAuthenticationTest {

    private static final String PASSWORD = "a-solid-password-42";

    @Autowired
    private MockMvc mvc;
    @Autowired
    private UserRepository users;
    @Autowired
    private RefreshTokenRepository refreshTokens;
    @Autowired
    private BackupCodeRepository backupCodes;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private MovableClock clock;

    @BeforeEach
    void emptyEverything() {
        refreshTokens.deleteAll();
        users.deleteAll();
    }

    // ------------------------------------------------------------------ enrolment

    @Test
    void setupAsksForThePasswordAndStoresTheSecretEncrypted() throws Exception {
        String token = tokenOf(newUser("vera", Role.VIEWER));

        call("/api/mfa/setup", token, "{\"password\":\"wrong\"}").andExpect(status().isBadRequest());

        String body = call("/api/mfa/setup", token, "{\"password\":\"" + PASSWORD + "\"}")
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.otpauthUri", startsWith("otpauth://totp/")))
                .andExpect(jsonPath("$.qrCodeDataUri", startsWith("data:image/png;base64,")))
                .andReturn().getResponse().getContentAsString();
        String secret = JsonPath.read(body, "$.secret");

        User stored = users.findByUsername("vera").orElseThrow();
        assertThat(stored.getMfaSecret()).startsWith("v1:").doesNotContain(secret);
        // Not active yet: the login still gives tokens until a code proves the app has the secret.
        assertThat(stored.isMfaEnabled()).isFalse();
        login("vera").andExpect(jsonPath("$.mfaRequired").value(false)).andExpect(jsonPath("$.token").exists());
    }

    @Test
    void aWrongCodeDoesNotEnableAnything() throws Exception {
        String token = tokenOf(newUser("vera", Role.VIEWER));
        String secret = setup(token);

        call("/api/mfa/enable", token, codeJson(wrongCode(secret))).andExpect(status().isBadRequest());

        assertThat(users.findByUsername("vera").orElseThrow().isMfaEnabled()).isFalse();
    }

    @Test
    void enablingGivesTenBackupCodesAndClosesTheOldSessions() throws Exception {
        newUser("vera", Role.VIEWER);
        String session = body(login("vera"));
        String accessToken = JsonPath.read(session, "$.token");
        String refreshToken = JsonPath.read(session, "$.refreshToken");
        String secret = setup(accessToken);

        call("/api/mfa/enable", accessToken, codeJson(code(secret)))
                .andExpect(status().isOk()).andExpect(jsonPath("$.backupCodes", hasSize(10)));

        mvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON).content("{\"refreshToken\":\"" + refreshToken + "\"}"))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/mfa").header("Authorization", "Bearer " + accessToken))
                .andExpect(jsonPath("$.enabled").value(true)).andExpect(jsonPath("$.backupCodesRemaining").value(10));
        assertThat(backupCodes.findAll()).allSatisfy(stored -> assertThat(stored.getCodeHash()).hasSize(64));
        call("/api/mfa/setup", accessToken, "{\"password\":\"" + PASSWORD + "\"}").andExpect(status().isConflict());
    }

    // ------------------------------------------------------------------ the two-step login

    @Test
    void thePasswordAloneOpensNoSession() throws Exception {
        enrol("vera");

        String body = body(login("vera").andExpect(jsonPath("$.mfaRequired").value(true))
                .andExpect(jsonPath("$.token").doesNotExist()).andExpect(jsonPath("$.refreshToken").doesNotExist()));
        String mfaToken = JsonPath.read(body, "$.mfaToken");

        // The intermediate token is not an access token.
        mvc.perform(get("/api/reports").header("Authorization", "Bearer " + mfaToken)).andExpect(status().isUnauthorized());
    }

    @Test
    void aValidCodeCompletesTheLoginOnce() throws Exception {
        Enrolment vera = enrol("vera");
        String mfaToken = challenge("vera");

        String session = body(verify(mfaToken, code(vera.secret())).andExpect(status().isOk()));
        String accessToken = JsonPath.read(session, "$.token");
        mvc.perform(get("/api/reports").header("Authorization", "Bearer " + accessToken)).andExpect(status().isOk());

        clock.advance(Duration.ofSeconds(30));
        verify(mfaToken, code(vera.secret())).andExpect(status().isUnauthorized());
    }

    @Test
    void aCodeCannotBeUsedTwice() throws Exception {
        Enrolment vera = enrol("vera");
        String code = code(vera.secret());
        verify(challenge("vera"), code).andExpect(status().isOk());

        verify(challenge("vera"), code).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("Invalid code"));
    }

    @Test
    void anUnknownOrExpiredAttemptIsRefused() throws Exception {
        Enrolment vera = enrol("vera");
        verify("made-up", code(vera.secret())).andExpect(status().isUnauthorized());
        String mfaToken = challenge("vera");

        clock.advance(Duration.ofMinutes(6));

        verify(mfaToken, code(vera.secret())).andExpect(status().isUnauthorized());
    }

    @Test
    void fiveWrongCodesLockTheSecondStepForFifteenMinutes() throws Exception {
        Enrolment vera = enrol("vera");
        String mfaToken = challenge("vera");
        for (int attempt = 1; attempt <= 4; attempt++) {
            verify(mfaToken, wrongCode(vera.secret())).andExpect(status().isUnauthorized());
        }
        verify(mfaToken, wrongCode(vera.secret())).andExpect(status().isTooManyRequests());

        // Even the right code is refused, and logging in again does not reset the counter.
        verify(challenge("vera"), code(vera.secret())).andExpect(status().isTooManyRequests());

        clock.advance(Duration.ofMinutes(16));
        verify(challenge("vera"), code(vera.secret())).andExpect(status().isOk());
    }

    @Test
    void aDisabledAccountCannotFinishItsLogin() throws Exception {
        Enrolment vera = enrol("vera");
        String mfaToken = challenge("vera");
        User stored = users.findByUsername("vera").orElseThrow();
        stored.setEnabled(false);
        users.save(stored);

        verify(mfaToken, code(vera.secret())).andExpect(status().isUnauthorized());
    }

    // ------------------------------------------------------------------ backup codes

    @Test
    void aBackupCodeWorksOnlyOnceHoweverItIsTyped() throws Exception {
        Enrolment vera = enrol("vera");
        String backup = vera.backupCodes().getFirst();

        String session = body(verify(challenge("vera"), backup.toUpperCase().replace("-", " ")).andExpect(status().isOk()));
        verify(challenge("vera"), backup).andExpect(status().isUnauthorized());

        String accessToken = JsonPath.read(session, "$.token");
        mvc.perform(get("/api/mfa").header("Authorization", "Bearer " + accessToken))
                .andExpect(jsonPath("$.backupCodesRemaining").value(9));
    }

    @Test
    void newBackupCodesReplaceTheOldOnes() throws Exception {
        Enrolment vera = enrol("vera");
        String old = vera.backupCodes().getFirst();

        call("/api/mfa/backup-codes", vera.accessToken(), codeJson(code(vera.secret())))
                .andExpect(status().isOk()).andExpect(jsonPath("$.backupCodes", hasSize(10)));

        verify(challenge("vera"), old).andExpect(status().isUnauthorized());
    }

    // ------------------------------------------------------------------ turning it off

    @Test
    void disablingNeedsThePasswordAndACode() throws Exception {
        Enrolment vera = enrol("vera");

        call("/api/mfa/disable", vera.accessToken(), disableJson("wrong", code(vera.secret()))).andExpect(status().isBadRequest());
        call("/api/mfa/disable", vera.accessToken(), disableJson(PASSWORD, wrongCode(vera.secret()))).andExpect(status().isBadRequest());
        call("/api/mfa/disable", vera.accessToken(), disableJson(PASSWORD, code(vera.secret()))).andExpect(status().isNoContent());

        User stored = users.findByUsername("vera").orElseThrow();
        assertThat(stored.isMfaEnabled()).isFalse();
        assertThat(stored.getMfaSecret()).isNull();
        assertThat(backupCodes.findAll()).isEmpty();
        login("vera").andExpect(jsonPath("$.token").exists());
    }

    @Test
    void onlyAnAdministratorCanResetSomeoneElse() throws Exception {
        Enrolment vera = enrol("vera");
        Long veraId = users.findByUsername("vera").orElseThrow().getId();
        String manager = tokenOf(newUser("manu", Role.MANAGER));
        String admin = tokenOf(newUser("alice", Role.ADMIN));

        mvc.perform(delete("/api/admin/users/" + veraId + "/mfa").header("Authorization", "Bearer " + manager))
                .andExpect(status().isForbidden());
        mvc.perform(delete("/api/admin/users/" + veraId + "/mfa").header("Authorization", "Bearer " + admin))
                .andExpect(status().isOk()).andExpect(jsonPath("$.mfaEnabled").value(false))
                .andExpect(jsonPath("$.mfaSecret").doesNotExist());

        login(vera.username()).andExpect(jsonPath("$.token").exists());
    }

    @Test
    void theTwoFactorRoutesNeedALogin() throws Exception {
        mvc.perform(get("/api/mfa")).andExpect(status().isUnauthorized());
        mvc.perform(post("/api/mfa/setup").contentType(MediaType.APPLICATION_JSON).content("{\"password\":\"x\"}"))
                .andExpect(status().isUnauthorized());
    }

    // ------------------------------------------------------------------ helpers

    private record Enrolment(String username, String secret, String accessToken, List<String> backupCodes) {
    }

    /** Creates an account and enables two-factor authentication, then moves to the next time step. */
    private Enrolment enrol(String username) throws Exception {
        String token = tokenOf(newUser(username, Role.VIEWER));
        String secret = setup(token);
        String body = body(call("/api/mfa/enable", token, codeJson(code(secret))).andExpect(status().isOk()));
        clock.advance(Duration.ofSeconds(30));
        return new Enrolment(username, secret, token, JsonPath.read(body, "$.backupCodes"));
    }

    private String newUser(String username, Role role) {
        users.save(User.builder().username(username).email(username + "@example.com")
                .password(passwordEncoder.encode(PASSWORD)).role(role).build());
        return username;
    }

    private String tokenOf(String username) throws Exception {
        return JsonPath.read(body(login(username)), "$.token");
    }

    private ResultActions login(String username) throws Exception {
        return mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"" + username + "\",\"password\":\"" + PASSWORD + "\"}")).andExpect(status().isOk());
    }

    private String challenge(String username) throws Exception {
        return JsonPath.read(body(login(username)), "$.mfaToken");
    }

    private ResultActions verify(String mfaToken, String code) throws Exception {
        return mvc.perform(post("/auth/mfa/verify").contentType(MediaType.APPLICATION_JSON)
                .content("{\"mfaToken\":\"" + mfaToken + "\",\"code\":\"" + code + "\"}"));
    }

    private String setup(String accessToken) throws Exception {
        return JsonPath.read(body(call("/api/mfa/setup", accessToken, "{\"password\":\"" + PASSWORD + "\"}")
                .andExpect(status().isOk())), "$.secret");
    }

    private ResultActions call(String path, String accessToken, String json) throws Exception {
        return mvc.perform(post(path).header("Authorization", "Bearer " + accessToken)
                .contentType(MediaType.APPLICATION_JSON).content(json));
    }

    private static String body(ResultActions result) throws Exception {
        return result.andReturn().getResponse().getContentAsString();
    }

    private static String codeJson(String code) {
        return "{\"code\":\"" + code + "\"}";
    }

    private static String disableJson(String password, String code) {
        return "{\"password\":\"" + password + "\",\"code\":\"" + code + "\"}";
    }

    /** What the authenticator app would show now. */
    private String code(String secret) throws Exception {
        return codeAt(secret, clock.instant().getEpochSecond() / 30);
    }

    /** Six digits that are none of the three currently accepted codes. */
    private String wrongCode(String secret) throws Exception {
        long step = clock.instant().getEpochSecond() / 30;
        List<String> accepted = List.of(codeAt(secret, step - 1), codeAt(secret, step), codeAt(secret, step + 1));
        return List.of("000000", "111111", "222222", "333333").stream()
                .filter(candidate -> !accepted.contains(candidate)).findFirst().orElseThrow();
    }

    private static String codeAt(String secret, long step) throws Exception {
        return new DefaultCodeGenerator(HashingAlgorithm.SHA1, 6).generate(secret, step);
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class MovableTime {

        @Bean
        @Primary
        MovableClock movableClock() {
            return new MovableClock();
        }
    }

    static class MovableClock extends Clock {

        private Instant now = Instant.now();

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    }
}
