package com.belvinard.rbac_mfa_starter_springboot.dto;

import com.belvinard.rbac_mfa_starter_springboot.model.Role;
import com.belvinard.rbac_mfa_starter_springboot.model.User;

import java.time.Instant;

/** What an administrator sees about an account. Never contains the password hash or the MFA secret. */
public record UserResponse(Long id, String username, String email, Role role, boolean enabled, boolean mfaEnabled,
                           Instant loginLockedUntil) {

    public static UserResponse from(User user) {
        return new UserResponse(user.getId(), user.getUsername(), user.getEmail(), user.getRole(), user.isEnabled(),
                user.isMfaEnabled(), user.getLoginLockedUntil());
    }
}
