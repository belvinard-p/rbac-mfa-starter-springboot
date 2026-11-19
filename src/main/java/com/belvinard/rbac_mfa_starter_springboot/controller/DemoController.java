package com.belvinard.rbac_mfa_starter_springboot.controller;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Two routes that exist only to show the role rules. Replace them with your own endpoints and keep the
 * annotations. Roles are hierarchical: an ADMIN can do what a MANAGER can, and a MANAGER what a VIEWER can.
 */
@RestController
@RequestMapping("/api")
public class DemoController {

    @PreAuthorize("hasRole('VIEWER')")
    @GetMapping("/reports")
    public Map<String, String> reports() {
        return Map.of("message", "Reports", "allowedFor", "VIEWER, MANAGER, ADMIN");
    }

    @PreAuthorize("hasRole('MANAGER')")
    @GetMapping("/manager/dashboard")
    public Map<String, String> managerDashboard() {
        return Map.of("message", "Manager dashboard", "allowedFor", "MANAGER, ADMIN");
    }
}
