package com.belvinard.rbac_mfa_starter_springboot.service;

import com.belvinard.rbac_mfa_starter_springboot.dto.UserResponse;
import com.belvinard.rbac_mfa_starter_springboot.exception.ConflictException;
import com.belvinard.rbac_mfa_starter_springboot.exception.NotFoundException;
import com.belvinard.rbac_mfa_starter_springboot.model.Role;
import com.belvinard.rbac_mfa_starter_springboot.model.User;
import com.belvinard.rbac_mfa_starter_springboot.repository.RefreshTokenRepository;
import com.belvinard.rbac_mfa_starter_springboot.repository.UserRepository;
import com.belvinard.rbac_mfa_starter_springboot.security.AccountPolicy;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/** Account management reserved to administrators: list accounts, change a role, enable, disable or unlock. */
@Service
@RequiredArgsConstructor
public class UserAdminService {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final AccountPolicy accountPolicy;

    @Transactional(readOnly = true)
    public List<UserResponse> list() {
        return userRepository.findAll().stream().map(UserResponse::from).toList();
    }

    /**
     * Changes the role. It applies on the very next request: the role is read from the database on each call,
     * not from the token, so an old access token cannot keep a removed privilege.
     */
    @Transactional
    public UserResponse changeRole(Long userId, Role newRole) {
        User user = find(userId);
        accountPolicy.checkAdminChange(user);
        if (user.getRole() == Role.ADMIN && newRole != Role.ADMIN) {
            ensureAnotherActiveAdmin(user);
        }
        user.setRole(newRole);
        return UserResponse.from(user);
    }

    /** Disabling closes every session of the account: its refresh tokens are revoked at once. */
    @Transactional
    public UserResponse setEnabled(Long userId, boolean enabled) {
        User user = find(userId);
        accountPolicy.checkAdminChange(user);
        if (!enabled) {
            if (user.getRole() == Role.ADMIN) {
                ensureAnotherActiveAdmin(user);
            }
            refreshTokenRepository.revokeAllByUser(user);
        }
        user.setEnabled(enabled);
        return UserResponse.from(user);
    }

    /** Lifts both locks (password and two-factor) without waiting for them to expire. */
    @Transactional
    public UserResponse unlock(Long userId) {
        User user = find(userId);
        user.setLoginFailedAttempts(0);
        user.setLoginLockedUntil(null);
        user.setMfaFailedAttempts(0);
        user.setMfaLockedUntil(null);
        return UserResponse.from(user);
    }

    private User find(Long userId) {
        return userRepository.findById(userId).orElseThrow(() -> new NotFoundException("User not found"));
    }

    private void ensureAnotherActiveAdmin(User user) {
        if (user.isEnabled() && userRepository.countByRoleAndEnabledTrue(Role.ADMIN) <= 1) {
            throw new ConflictException("At least one active ADMIN account must remain");
        }
    }
}
