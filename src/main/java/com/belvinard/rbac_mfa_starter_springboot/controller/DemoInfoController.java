package com.belvinard.rbac_mfa_starter_springboot.controller;

import com.belvinard.rbac_mfa_starter_springboot.config.DemoAccounts;
import io.swagger.v3.oas.annotations.Hidden;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/** Tells the demo page whether it is public. Only then are the shared accounts offered to the visitor. */
@Hidden
@RestController
@ConditionalOnProperty(name = "app.demo.enabled", havingValue = "true")
public class DemoInfoController {

    public record DemoInfo(boolean publicDemo, String password, List<DemoAccounts.Account> accounts) {
    }

    @Value("${app.demo.public:false}")
    private boolean publicDemo;

    @GetMapping("/demo/info")
    public DemoInfo info() {
        if (!publicDemo) {
            return new DemoInfo(false, null, List.of());
        }
        return new DemoInfo(true, DemoAccounts.PASSWORD,
                DemoAccounts.ALL.stream().filter(DemoAccounts.Account::enabled).toList());
    }
}
