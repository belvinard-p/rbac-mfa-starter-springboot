package com.belvinard.rbac_mfa_starter_springboot.dto;

/** Shown once during enrolment: scan the QR code, or type the secret in the authenticator app. */
public record MfaSetupResponse(String secret, String otpauthUri, String qrCodeDataUri) {
}
