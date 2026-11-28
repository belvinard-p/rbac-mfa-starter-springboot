package com.belvinard.rbac_mfa_starter_springboot.controller;

import com.belvinard.rbac_mfa_starter_springboot.dto.BackupCodesResponse;
import com.belvinard.rbac_mfa_starter_springboot.dto.MfaCodeRequest;
import com.belvinard.rbac_mfa_starter_springboot.dto.MfaDisableRequest;
import com.belvinard.rbac_mfa_starter_springboot.dto.MfaPasswordRequest;
import com.belvinard.rbac_mfa_starter_springboot.dto.MfaSetupResponse;
import com.belvinard.rbac_mfa_starter_springboot.dto.MfaStatusResponse;
import com.belvinard.rbac_mfa_starter_springboot.security.UserPrincipal;
import com.belvinard.rbac_mfa_starter_springboot.service.MfaService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** A signed-in user manages their own two-factor authentication. The account always comes from the token. */
@RestController
@RequestMapping("/api/mfa")
@RequiredArgsConstructor
public class MfaController {

    private final MfaService mfaService;

    @GetMapping
    public MfaStatusResponse status(@AuthenticationPrincipal UserPrincipal principal) {
        return mfaService.status(principal.getUser().getId());
    }

    @PostMapping("/setup")
    public MfaSetupResponse setup(@AuthenticationPrincipal UserPrincipal principal,
                                  @Valid @RequestBody MfaPasswordRequest request) {
        return mfaService.setup(principal.getUser().getId(), request.getPassword());
    }

    @PostMapping("/enable")
    public BackupCodesResponse enable(@AuthenticationPrincipal UserPrincipal principal,
                                      @Valid @RequestBody MfaCodeRequest request) {
        return mfaService.enable(principal.getUser().getId(), request.getCode());
    }

    @ResponseStatus(HttpStatus.NO_CONTENT)
    @PostMapping("/disable")
    public void disable(@AuthenticationPrincipal UserPrincipal principal,
                        @Valid @RequestBody MfaDisableRequest request) {
        mfaService.disable(principal.getUser().getId(), request.getPassword(), request.getCode());
    }

    @PostMapping("/backup-codes")
    public BackupCodesResponse regenerateBackupCodes(@AuthenticationPrincipal UserPrincipal principal,
                                                     @Valid @RequestBody MfaCodeRequest request) {
        return mfaService.regenerateBackupCodes(principal.getUser().getId(), request.getCode());
    }
}
