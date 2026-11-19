package com.belvinard.rbac_mfa_starter_springboot.exception;

public class NotFoundException extends RuntimeException {

    public NotFoundException(String message) {
        super(message);
    }
}
