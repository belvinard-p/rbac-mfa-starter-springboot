package com.belvinard.rbac_mfa_starter_springboot.exception;

import lombok.Getter;
import org.springframework.http.HttpStatus;

/** A refused two-factor operation, with the HTTP status the client must receive. */
@Getter
public class MfaException extends RuntimeException {

    private final HttpStatus status;

    public MfaException(HttpStatus status, String message) {
        super(message);
        this.status = status;
    }
}
