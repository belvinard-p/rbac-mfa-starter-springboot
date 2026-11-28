package com.belvinard.rbac_mfa_starter_springboot.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;

@Entity
@Table(name = "users")
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true)
    private String username;

    @Column(nullable = false, unique = true)
    private String email;

    @Column(nullable = false)
    private String password;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private Role role;

    /** A disabled account cannot log in, refresh a session or use an existing access token. */
    @Column(nullable = false)
    @Builder.Default
    private boolean enabled = true;

    @Column(name = "mfa_enabled", nullable = false)
    @Builder.Default
    private boolean mfaEnabled = false;

    /** Encrypted (see SecretCipher). Present but inactive between the setup and the first valid code. */
    @Column(name = "mfa_secret")
    private String mfaSecret;

    /** Time step of the last accepted TOTP code: the same code cannot be used twice. */
    @Column(name = "mfa_last_step")
    private Long mfaLastStep;

    @Column(name = "mfa_failed_attempts", nullable = false)
    @Builder.Default
    private int mfaFailedAttempts = 0;

    @Column(name = "mfa_locked_until")
    private Instant mfaLockedUntil;

    /** Wrong passwords at login since the last success or the last lock. */
    @Column(name = "login_failed_attempts", nullable = false)
    @Builder.Default
    private int loginFailedAttempts = 0;

    @Column(name = "login_locked_until")
    private Instant loginLockedUntil;

    public boolean isLoginLocked(Instant now) {
        return loginLockedUntil != null && loginLockedUntil.isAfter(now);
    }
}
