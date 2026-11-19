package com.belvinard.rbac_mfa_starter_springboot.dto;

import com.belvinard.rbac_mfa_starter_springboot.model.Role;
import jakarta.validation.constraints.NotNull;
import lombok.Getter;
import lombok.Setter;

@Getter
@Setter
public class RoleChangeRequest {

    @NotNull
    private Role role;
}
