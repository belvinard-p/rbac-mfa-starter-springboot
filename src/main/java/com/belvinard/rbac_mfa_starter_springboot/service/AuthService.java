package com.belvinard.rbac_mfa_starter_springboot.service;

import com.belvinard.rbac_mfa_starter_springboot.dto.AuthResponse;
import com.belvinard.rbac_mfa_starter_springboot.dto.LoginRequest;
import com.belvinard.rbac_mfa_starter_springboot.dto.RegisterRequest;
import com.belvinard.rbac_mfa_starter_springboot.exception.ConflictException;
import com.belvinard.rbac_mfa_starter_springboot.model.Role;
import com.belvinard.rbac_mfa_starter_springboot.model.User;
import com.belvinard.rbac_mfa_starter_springboot.repository.UserRepository;
import com.belvinard.rbac_mfa_starter_springboot.security.AccountPolicy;
import com.belvinard.rbac_mfa_starter_springboot.security.JwtService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;

@Service
@RequiredArgsConstructor
public class AuthService {

    /** Sign-up always creates a VIEWER. Only an administrator can give a higher role. */
    private static final Role DEFAULT_ROLE = Role.VIEWER;
    private static final int BCRYPT_MAX_BYTES = 72;

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final MfaService mfaService;
    private final LoginAttemptService loginAttemptService;
    private final AccountPolicy accountPolicy;

    public AuthResponse register(RegisterRequest request) {
        accountPolicy.checkSignUp(request);
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new ConflictException("Username already taken");
        }
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new ConflictException("Email already registered");
        }

        User user = User.builder()
                .username(request.getUsername())
                .email(request.getEmail())
                .password(passwordEncoder.encode(request.getPassword()))
                .role(DEFAULT_ROLE)
                .build();
        userRepository.save(user);

        return buildAuthResponse(user);
    }

    public AuthResponse login(LoginRequest request) {
        try {
            // BCrypt would ignore what follows the 72nd byte and accept a password that only starts like the real one.
            if (request.getPassword().getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_BYTES) {
                throw new BadCredentialsException("Password too long");
            }
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword()));
        } catch (BadCredentialsException wrongPassword) {
            loginAttemptService.recordFailure(request.getUsername());
            throw wrongPassword;
        }

        User user = loginAttemptService.recordSuccess(request.getUsername());

        if (user.isMfaEnabled()) {
            // The password alone opens no session.
            return AuthResponse.builder()
                    .mfaRequired(true)
                    .mfaToken(mfaService.startChallenge(user))
                    .expiresInMs(mfaService.getChallengeTtlMs())
                    .build();
        }
        return buildAuthResponse(user);
    }

    public AuthResponse verifyMfa(String mfaToken, String code) {
        return buildAuthResponse(mfaService.completeChallenge(mfaToken, code));
    }

    public AuthResponse refresh(String rawRefreshToken) {
        RefreshTokenService.RotationResult rotation = refreshTokenService.rotate(rawRefreshToken);
        User user = rotation.user();

        return AuthResponse.builder()
                .token(jwtService.generateToken(user))
                .refreshToken(rotation.rawToken())
                .username(user.getUsername())
                .role(user.getRole().name())
                .expiresInMs(jwtService.getExpirationMs())
                .build();
    }

    public void logout(String rawRefreshToken) {
        refreshTokenService.revoke(rawRefreshToken);
    }

    private AuthResponse buildAuthResponse(User user) {
        return AuthResponse.builder()
                .token(jwtService.generateToken(user))
                .refreshToken(refreshTokenService.create(user))
                .username(user.getUsername())
                .role(user.getRole().name())
                .expiresInMs(jwtService.getExpirationMs())
                .build();
    }
}
