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
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Who can call what, through the real filter chain, with real tokens. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class RoleBasedAccessTest {

    private static final String PASSWORD = "a-solid-password-42";

    @Autowired
    private MockMvc mvc;
    @Autowired
    private UserRepository users;
    @Autowired
    private RefreshTokenRepository refreshTokens;
    @Autowired
    private PasswordEncoder passwordEncoder;

    @BeforeEach
    void emptyEverything() {
        refreshTokens.deleteAll();
        users.deleteAll();
    }

    // ------------------------------------------------------------------ not logged in

    @Test
    void anonymousCallsGetA401WithAJsonBody() throws Exception {
        mvc.perform(get("/api/reports")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("Authentication required"));
        mvc.perform(get("/api/admin/users")).andExpect(status().isUnauthorized());
    }

    @Test
    void aGarbageTokenIsTreatedAsNotLoggedIn() throws Exception {
        mvc.perform(get("/api/reports").header("Authorization", "Bearer not-a-token")).andExpect(status().isUnauthorized());
    }

    // ------------------------------------------------------------------ sign-up

    @Test
    void signUpAlwaysCreatesAViewerEvenWhenTheClientAsksForAdmin() throws Exception {
        String body = mvc.perform(post("/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"sneaky\",\"email\":\"sneaky@example.com\",\"password\":\"" + PASSWORD + "\",\"role\":\"ADMIN\"}"))
                .andExpect(status().isCreated()).andExpect(jsonPath("$.role").value("VIEWER")).andReturn().getResponse().getContentAsString();
        String token = JsonPath.read(body, "$.token");

        mvc.perform(get("/api/me").header("Authorization", "Bearer " + token)).andExpect(jsonPath("$.role").value("VIEWER"));
        mvc.perform(get("/api/admin/users").header("Authorization", "Bearer " + token)).andExpect(status().isForbidden());
    }

    // ------------------------------------------------------------------ the role matrix

    @Test
    void aViewerReadsReportsButNothingAbove() throws Exception {
        String token = tokenOf("vera", Role.VIEWER);

        mvc.perform(get("/api/reports").header("Authorization", "Bearer " + token)).andExpect(status().isOk());
        mvc.perform(get("/api/manager/dashboard").header("Authorization", "Bearer " + token)).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("You do not have permission to do this"));
        mvc.perform(get("/api/admin/users").header("Authorization", "Bearer " + token)).andExpect(status().isForbidden());
    }

    @Test
    void aManagerInheritsTheViewerRoutesButNotTheAdminOnes() throws Exception {
        String token = tokenOf("manu", Role.MANAGER);

        mvc.perform(get("/api/reports").header("Authorization", "Bearer " + token)).andExpect(status().isOk());
        mvc.perform(get("/api/manager/dashboard").header("Authorization", "Bearer " + token)).andExpect(status().isOk());
        mvc.perform(get("/api/admin/users").header("Authorization", "Bearer " + token)).andExpect(status().isForbidden());
    }

    @Test
    void anAdminInheritsEverything() throws Exception {
        String token = tokenOf("alice", Role.ADMIN);

        mvc.perform(get("/api/reports").header("Authorization", "Bearer " + token)).andExpect(status().isOk());
        mvc.perform(get("/api/manager/dashboard").header("Authorization", "Bearer " + token)).andExpect(status().isOk());
        mvc.perform(get("/api/admin/users").header("Authorization", "Bearer " + token)).andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(1)))
                // The list never exposes secrets.
                .andExpect(jsonPath("$[0].password").doesNotExist()).andExpect(jsonPath("$[0].mfaSecret").doesNotExist());
    }

    // ------------------------------------------------------------------ changing a role

    @Test
    void aRoleChangeAppliesToTheNextRequestWithTheSameToken() throws Exception {
        String admin = tokenOf("alice", Role.ADMIN);
        String viewerToken = tokenOf("vera", Role.VIEWER);
        Long viewerId = users.findByUsername("vera").orElseThrow().getId();
        mvc.perform(get("/api/manager/dashboard").header("Authorization", "Bearer " + viewerToken)).andExpect(status().isForbidden());

        mvc.perform(put("/api/admin/users/" + viewerId + "/role").header("Authorization", "Bearer " + admin)
                        .contentType(MediaType.APPLICATION_JSON).content("{\"role\":\"MANAGER\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.role").value("MANAGER"));

        mvc.perform(get("/api/manager/dashboard").header("Authorization", "Bearer " + viewerToken)).andExpect(status().isOk());
    }

    @Test
    void aDemotionTakesEffectWithoutWaitingForTheTokenToExpire() throws Exception {
        String admin = tokenOf("alice", Role.ADMIN);
        String managerToken = tokenOf("manu", Role.MANAGER);
        Long managerId = users.findByUsername("manu").orElseThrow().getId();
        mvc.perform(get("/api/manager/dashboard").header("Authorization", "Bearer " + managerToken)).andExpect(status().isOk());

        mvc.perform(put("/api/admin/users/" + managerId + "/role").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"role\":\"VIEWER\"}")).andExpect(status().isOk());

        mvc.perform(get("/api/manager/dashboard").header("Authorization", "Bearer " + managerToken)).andExpect(status().isForbidden());
    }

    @Test
    void aNonAdminCannotChangeARole() throws Exception {
        String managerToken = tokenOf("manu", Role.MANAGER);
        Long managerId = users.findByUsername("manu").orElseThrow().getId();

        mvc.perform(put("/api/admin/users/" + managerId + "/role").header("Authorization", "Bearer " + managerToken)
                .contentType(MediaType.APPLICATION_JSON).content("{\"role\":\"ADMIN\"}")).andExpect(status().isForbidden());
        org.junit.jupiter.api.Assertions.assertEquals(Role.MANAGER, users.findByUsername("manu").orElseThrow().getRole());
    }

    @Test
    void anUnknownRoleOrAnUnknownUserIsRefused() throws Exception {
        String admin = tokenOf("alice", Role.ADMIN);
        Long id = users.findByUsername("alice").orElseThrow().getId();

        mvc.perform(put("/api/admin/users/" + id + "/role").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"role\":\"SUPERUSER\"}")).andExpect(status().isBadRequest());
        mvc.perform(put("/api/admin/users/" + id + "/role").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{}")).andExpect(status().isBadRequest());
        mvc.perform(put("/api/admin/users/999999/role").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"role\":\"VIEWER\"}")).andExpect(status().isNotFound());
    }

    // ------------------------------------------------------------------ the last administrator

    @Test
    void theLastActiveAdminCannotBeDemotedNorDisabled() throws Exception {
        String admin = tokenOf("alice", Role.ADMIN);
        Long id = users.findByUsername("alice").orElseThrow().getId();

        mvc.perform(put("/api/admin/users/" + id + "/role").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"role\":\"VIEWER\"}")).andExpect(status().isConflict());
        mvc.perform(put("/api/admin/users/" + id + "/enabled").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":false}")).andExpect(status().isConflict());
        org.junit.jupiter.api.Assertions.assertEquals(Role.ADMIN, users.findByUsername("alice").orElseThrow().getRole());
    }

    @Test
    void anAdminCanBeDemotedOnceAnotherActiveAdminExists() throws Exception {
        String alice = tokenOf("alice", Role.ADMIN);
        tokenOf("bob", Role.ADMIN);
        Long bobId = users.findByUsername("bob").orElseThrow().getId();

        mvc.perform(put("/api/admin/users/" + bobId + "/role").header("Authorization", "Bearer " + alice)
                .contentType(MediaType.APPLICATION_JSON).content("{\"role\":\"MANAGER\"}")).andExpect(status().isOk());
    }

    // ------------------------------------------------------------------ disabling an account

    @Test
    void aDisabledAccountLosesItsSessionsAndCannotLogInAgain() throws Exception {
        String admin = tokenOf("alice", Role.ADMIN);
        users.save(User.builder().username("vera").email("vera@example.com").password(passwordEncoder.encode(PASSWORD)).role(Role.VIEWER).build());
        String loginBody = login("vera");
        String accessToken = JsonPath.read(loginBody, "$.token");
        String refreshToken = JsonPath.read(loginBody, "$.refreshToken");
        Long id = users.findByUsername("vera").orElseThrow().getId();
        mvc.perform(get("/api/reports").header("Authorization", "Bearer " + accessToken)).andExpect(status().isOk());

        mvc.perform(put("/api/admin/users/" + id + "/enabled").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":false}")).andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false));

        // The access token is refused at once, the refresh token no longer works, and a new login fails.
        mvc.perform(get("/api/reports").header("Authorization", "Bearer " + accessToken)).andExpect(status().isUnauthorized());
        mvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON).content("{\"refreshToken\":\"" + refreshToken + "\"}"))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON).content(loginJson("vera")))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error").value("Invalid username or password"));
    }

    @Test
    void anAccountThatIsEnabledAgainCanLogInAgain() throws Exception {
        String admin = tokenOf("alice", Role.ADMIN);
        tokenOf("vera", Role.VIEWER);
        Long id = users.findByUsername("vera").orElseThrow().getId();
        mvc.perform(put("/api/admin/users/" + id + "/enabled").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":false}")).andExpect(status().isOk());

        mvc.perform(put("/api/admin/users/" + id + "/enabled").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":true}")).andExpect(status().isOk());

        mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON).content(loginJson("vera"))).andExpect(status().isOk());
    }

    // ------------------------------------------------------------------ helpers

    /** Creates the account straight in the database (sign-up only gives VIEWER), then logs in for a real token. */
    private String tokenOf(String username, Role role) throws Exception {
        users.save(User.builder().username(username).email(username + "@example.com")
                .password(passwordEncoder.encode(PASSWORD)).role(role).build());
        return JsonPath.read(login(username), "$.token");
    }

    private String login(String username) throws Exception {
        return mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON).content(loginJson(username)))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
    }

    private static String loginJson(String username) {
        return "{\"username\":\"" + username + "\",\"password\":\"" + PASSWORD + "\"}";
    }
}
