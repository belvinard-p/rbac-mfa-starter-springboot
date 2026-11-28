package com.belvinard.rbac_mfa_starter_springboot.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.Builder;
import lombok.Getter;

/**
 * Answer to a login. Either the tokens, or, when the account uses two-factor authentication,
 * {@code mfaRequired} with the {@code mfaToken} to send to {@code /auth/mfa/verify}.
 */
@Getter
@Builder
@JsonInclude(JsonInclude.Include.NON_NULL)
public class AuthResponse {

    private boolean mfaRequired;
    private String mfaToken;
    private String token;
    private String refreshToken;
    private String username;
    private String role;
    /** Lifetime of the access token, or of the {@code mfaToken} when {@code mfaRequired} is true. */
    private long expiresInMs;
}
