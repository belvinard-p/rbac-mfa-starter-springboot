package com.belvinard.rbac_mfa_starter_springboot.dto;

import java.util.List;

/** The backup codes, returned only when they are created. */
public record BackupCodesResponse(List<String> backupCodes) {
}
