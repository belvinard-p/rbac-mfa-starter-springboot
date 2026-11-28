package com.belvinard.rbac_mfa_starter_springboot.dto;

public record MfaStatusResponse(boolean enabled, long backupCodesRemaining) {
}
