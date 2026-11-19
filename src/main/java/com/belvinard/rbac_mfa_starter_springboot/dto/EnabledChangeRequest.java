package com.belvinard.rbac_mfa_starter_springboot.dto;

import jakarta.validation.constraints.NotNull;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class EnabledChangeRequest {

    @NotNull
    private Boolean enabled;
}
