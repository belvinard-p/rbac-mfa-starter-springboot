package com.belvinard.rbac_mfa_starter_springboot.exception;

/** The request is valid but conflicts with a rule of the system (for example, removing the last administrator). */
public class ConflictException extends RuntimeException {

    public ConflictException(String message) {
        super(message);
    }
}
