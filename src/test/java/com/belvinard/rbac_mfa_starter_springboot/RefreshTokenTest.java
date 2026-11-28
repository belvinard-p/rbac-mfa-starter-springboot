package com.belvinard.rbac_mfa_starter_springboot;

import com.belvinard.rbac_mfa_starter_springboot.repository.RefreshTokenRepository;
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

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Rotation, reuse detection and logout. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class RefreshTokenTest {

    @Autowired
    private MockMvc mvc;
    @Autowired
    private UserRepository users;
    @Autowired
    private RefreshTokenRepository refreshTokens;

    @BeforeEach
    void emptyEverything() {
        refreshTokens.deleteAll();
        users.deleteAll();
    }

    @Test
    void aRefreshGivesANewTokenEachTime() throws Exception {
        String first = signUp();

        String second = JsonPath.read(refresh(first).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(), "$.refreshToken");

        assertThat(second).isNotEqualTo(first);
        refresh(second).andExpect(status().isOk());
    }

    @Test
    void presentingAUsedTokenAgainClosesEverySession() throws Exception {
        String stolen = signUp();
        String current = JsonPath.read(refresh(stolen).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString(), "$.refreshToken");

        refresh(stolen).andExpect(status().isUnauthorized());

        refresh(current).andExpect(status().isUnauthorized());
    }

    @Test
    void aLoggedOutTokenIsRefused() throws Exception {
        String token = signUp();

        mvc.perform(post("/auth/logout").contentType(MediaType.APPLICATION_JSON).content(json(token)))
                .andExpect(status().isNoContent());

        refresh(token).andExpect(status().isUnauthorized());
    }

    @Test
    void anUnknownTokenIsRefused() throws Exception {
        refresh("made-up").andExpect(status().isUnauthorized());
    }

    @Test
    void ofSimultaneousRefreshesWithOneTokenOnlyOneSucceeds() throws Exception {
        String token = signUp();
        int callers = 8;
        CountDownLatch start = new CountDownLatch(1);
        List<Integer> statuses = new ArrayList<>();

        try (ExecutorService pool = Executors.newFixedThreadPool(callers)) {
            List<Future<Integer>> calls = new ArrayList<>();
            for (int i = 0; i < callers; i++) {
                calls.add(pool.submit(() -> {
                    start.await();
                    return refresh(token).andReturn().getResponse().getStatus();
                }));
            }
            start.countDown();
            for (Future<Integer> call : calls) {
                statuses.add(call.get());
            }
        }

        assertThat(statuses).filteredOn(code -> code == 200).hasSize(1);
        assertThat(statuses).filteredOn(code -> code == 401).hasSize(callers - 1);
    }

    private String signUp() throws Exception {
        return JsonPath.read(mvc.perform(post("/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"vera\",\"email\":\"vera@example.com\",\"password\":\"a-solid-password-42\"}"))
                .andExpect(status().isCreated()).andReturn().getResponse().getContentAsString(), "$.refreshToken");
    }

    private ResultActions refresh(String token) throws Exception {
        return mvc.perform(post("/auth/refresh").contentType(MediaType.APPLICATION_JSON).content(json(token)));
    }

    private static String json(String refreshToken) {
        return "{\"refreshToken\":\"" + refreshToken + "\"}";
    }
}
