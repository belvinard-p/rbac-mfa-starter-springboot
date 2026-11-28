package com.belvinard.rbac_mfa_starter_springboot;

import com.belvinard.rbac_mfa_starter_springboot.config.DemoAccounts;
import com.belvinard.rbac_mfa_starter_springboot.model.Role;
import com.belvinard.rbac_mfa_starter_springboot.repository.UserRepository;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** What a stranger can and cannot do on the online demo. Its own database. */
@SpringBootTest(properties = {"app.demo.enabled=true", "app.demo.public=true",
        "spring.datasource.url=jdbc:h2:mem:publicdemodb"})
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PublicDemoTest {

    @Autowired
    private MockMvc mvc;
    @Autowired
    private UserRepository users;
    @Autowired
    private DemoAccounts accounts;

    @BeforeEach
    void startAgain() {
        accounts.reset();
    }

    @Test
    void theVisitorIsOfferedTheSharedAccounts() throws Exception {
        mvc.perform(get("/")).andExpect(redirectedUrl("/demo/index.html"));
        mvc.perform(get("/demo/info")).andExpect(status().isOk())
                .andExpect(jsonPath("$.publicDemo").value(true))
                .andExpect(jsonPath("$.password").value(DemoAccounts.PASSWORD))
                .andExpect(jsonPath("$.accounts", hasSize(3)));
    }

    @Test
    void sharedAccountsCannotBeSpoiledByTheSharedAdmin() throws Exception {
        String admin = tokenOf("alice");
        Long veraId = users.findByUsername("vera").orElseThrow().getId();

        mvc.perform(put("/api/admin/users/" + veraId + "/role").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"role\":\"ADMIN\"}")).andExpect(status().isConflict());
        mvc.perform(put("/api/admin/users/" + veraId + "/enabled").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"enabled\":false}")).andExpect(status().isConflict());
        call("/api/mfa/setup", admin, "{\"password\":\"" + DemoAccounts.PASSWORD + "\"}").andExpect(status().isConflict());
    }

    @Test
    void sharedAccountsCannotBeLocked() throws Exception {
        for (int attempt = 0; attempt < 8; attempt++) {
            login("alice", "wrong-password").andExpect(status().isUnauthorized());
        }

        login("alice", DemoAccounts.PASSWORD).andExpect(status().isOk());
    }

    @Test
    void aVisitorCanTryEverythingOnTheirOwnAccount() throws Exception {
        String token = JsonPath.read(register("nina", "nina@example.com").andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString(), "$.token");
        Long ninaId = users.findByUsername("nina").orElseThrow().getId();

        call("/api/mfa/setup", token, "{\"password\":\"" + DemoAccounts.PASSWORD + "\"}").andExpect(status().isOk());
        mvc.perform(put("/api/admin/users/" + ninaId + "/role").header("Authorization", "Bearer " + tokenOf("alice"))
                .contentType(MediaType.APPLICATION_JSON).content("{\"role\":\"MANAGER\"}")).andExpect(status().isOk());
        for (int attempt = 0; attempt < 5; attempt++) {
            login("nina", "wrong-password").andExpect(status().isUnauthorized());
        }
        login("nina", DemoAccounts.PASSWORD).andExpect(status().isUnauthorized());
    }

    @Test
    void noRealEmailAddressOrOddUsernameIsAccepted() throws Exception {
        register("nina", "nina@gmail.com").andExpect(status().isConflict());
        register("a name with spaces", "x@example.com").andExpect(status().isConflict());
    }

    @Test
    void theResetBringsBackTheStartingState() throws Exception {
        register("nina", "nina@example.com").andExpect(status().isCreated());

        accounts.reset();

        assertThat(users.count()).isEqualTo(4);
        assertThat(users.findByUsername("alice").orElseThrow().getRole()).isEqualTo(Role.ADMIN);
        assertThat(users.findByUsername("sam").orElseThrow().isEnabled()).isFalse();
        login("vera", DemoAccounts.PASSWORD).andExpect(status().isOk());
    }

    private ResultActions login(String username, String password) throws Exception {
        return mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}"));
    }

    private String tokenOf(String username) throws Exception {
        return JsonPath.read(login(username, DemoAccounts.PASSWORD).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(), "$.token");
    }

    private ResultActions register(String username, String email) throws Exception {
        return mvc.perform(post("/auth/register").contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\":\"" + username + "\",\"email\":\"" + email + "\",\"password\":\""
                        + DemoAccounts.PASSWORD + "\"}"));
    }

    private ResultActions call(String path, String accessToken, String json) throws Exception {
        return mvc.perform(post(path).header("Authorization", "Bearer " + accessToken)
                .contentType(MediaType.APPLICATION_JSON).content(json));
    }
}
