package com.belvinard.rbac_mfa_starter_springboot.security;

import com.belvinard.rbac_mfa_starter_springboot.dto.RegisterRequest;
import com.belvinard.rbac_mfa_starter_springboot.model.User;

/**
 * Extra limits on what can be done to accounts. The normal application sets none (see
 * {@link DefaultAccountPolicy}); the public demo adds its own.
 */
public interface AccountPolicy {

    /** Throws if this sign-up is not allowed. */
    default void checkSignUp(RegisterRequest request) {
    }

    /** Throws if the role or the enabled state of this account must not change. */
    default void checkAdminChange(User target) {
    }

    /** Throws if two-factor authentication must not be set up on this account. */
    default void checkTwoFactorSetup(User user) {
    }

    /** Whether wrong passwords may lock this account. */
    default boolean canBeLocked(User user) {
        return true;
    }
}
