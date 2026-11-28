package com.belvinard.rbac_mfa_starter_springboot;

import com.belvinard.rbac_mfa_starter_springboot.config.DemoAccounts;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The demo pages exist only when asked for. */
class DemoUiTest {

    @Nested
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    class ByDefault {

        @Autowired
        private MockMvc mvc;

        @Test
        void thePagesAreClosed() throws Exception {
            mvc.perform(get("/demo/index.html")).andExpect(status().isUnauthorized());
            mvc.perform(get("/demo")).andExpect(status().isUnauthorized());
        }
    }

    // Its own database, so the demo accounts never show up in the other tests.
    @Nested
    @SpringBootTest(properties = {"app.demo.enabled=true", "spring.datasource.url=jdbc:h2:mem:demodb"})
    @AutoConfigureMockMvc
    @ActiveProfiles("test")
    class WhenEnabled {

        @Autowired
        private MockMvc mvc;

        @Test
        void thePagesAreServedWithoutAToken() throws Exception {
            mvc.perform(get("/demo")).andExpect(redirectedUrl("/demo/index.html"));
            mvc.perform(get("/demo/index.html")).andExpect(status().isOk());
            mvc.perform(get("/demo/app.js")).andExpect(status().isOk());
            // The waiting page (docs/index.html) loads this image to know that the application is up.
            mvc.perform(get("/demo/ready.svg")).andExpect(status().isOk())
                    .andExpect(content().contentType("image/svg+xml"));
        }

        @Test
        void theFictionalAccountsCanLogInButTheApiStaysProtected() throws Exception {
            mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
                            .content("{\"username\":\"alice\",\"password\":\"" + DemoAccounts.PASSWORD + "\"}"))
                    .andExpect(status().isOk());
            mvc.perform(get("/api/admin/users")).andExpect(status().isUnauthorized());
        }
    }
}
