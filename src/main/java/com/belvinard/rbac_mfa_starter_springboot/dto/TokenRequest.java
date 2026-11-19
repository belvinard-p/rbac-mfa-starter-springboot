package com.belvinard.rbac_mfa_starter_springboot.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.Getter;
import lombok.Setter;


@Getter
@Setter
public class TokenRequest {

    @NotBlank
    private String refreshToken;
}
