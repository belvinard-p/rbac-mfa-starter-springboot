package com.belvinard.rbac_mfa_starter_springboot.config;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.ViewControllerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Demo pages under {@code /demo}, off unless {@code DEMO_UI_ENABLED=true}. It creates fictional accounts with a
 * published password, so it refuses to run on anything but the in-memory database. To put the demo online, also
 * set {@code DEMO_PUBLIC=true} (see {@link PublicDemoConfig}).
 */
@Slf4j
@Configuration
@ConditionalOnProperty(name = "app.demo.enabled", havingValue = "true")
public class DemoUiConfig implements WebMvcConfigurer {

    private static final String PAGE = "/demo/index.html";

    @Override
    public void addViewControllers(ViewControllerRegistry registry) {
        registry.addRedirectViewController("/", PAGE);
        registry.addRedirectViewController("/demo", PAGE);
        registry.addRedirectViewController("/demo/", PAGE);
    }

    @Bean
    ApplicationRunner createDemoAccounts(DemoAccounts accounts, @Value("${spring.datasource.url}") String databaseUrl) {
        return args -> {
            if (!databaseUrl.startsWith("jdbc:h2:mem:")) {
                throw new IllegalStateException("DEMO_UI_ENABLED is for the in-memory database only: turn it off");
            }
            accounts.createMissing();
            log.warn("Demo pages are on at /demo, with fictional accounts. Never enable this next to real data.");
        };
    }
}
