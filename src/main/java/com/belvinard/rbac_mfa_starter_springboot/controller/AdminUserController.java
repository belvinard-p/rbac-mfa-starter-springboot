package com.belvinard.rbac_mfa_starter_springboot.controller;

import com.belvinard.rbac_mfa_starter_springboot.dto.EnabledChangeRequest;
import com.belvinard.rbac_mfa_starter_springboot.dto.RoleChangeRequest;
import com.belvinard.rbac_mfa_starter_springboot.dto.UserResponse;
import com.belvinard.rbac_mfa_starter_springboot.service.MfaService;
import com.belvinard.rbac_mfa_starter_springboot.service.UserAdminService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/** Account management. The rule is written twice on purpose: here, and as a URL rule in SecurityConfig. */
@RestController
@RequestMapping("/api/admin/users")
@RequiredArgsConstructor
@PreAuthorize("hasRole('ADMIN')")
public class AdminUserController {

    private final UserAdminService userAdminService;
    private final MfaService mfaService;

    @GetMapping
    public List<UserResponse> list() {
        return userAdminService.list();
    }

    @PutMapping("/{id}/role")
    public UserResponse changeRole(@PathVariable Long id, @Valid @RequestBody RoleChangeRequest request) {
        return userAdminService.changeRole(id, request.getRole());
    }

    @PutMapping("/{id}/enabled")
    public UserResponse setEnabled(@PathVariable Long id, @Valid @RequestBody EnabledChangeRequest request) {
        return userAdminService.setEnabled(id, request.getEnabled());
    }

    @PostMapping("/{id}/unlock")
    public UserResponse unlock(@PathVariable Long id) {
        return userAdminService.unlock(id);
    }

    /** Recovery for a user who lost the phone and the backup codes. */
    @DeleteMapping("/{id}/mfa")
    public UserResponse resetMfa(@PathVariable Long id) {
        return mfaService.resetByAdmin(id);
    }
}
