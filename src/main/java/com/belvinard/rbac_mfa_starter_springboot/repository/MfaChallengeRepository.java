package com.belvinard.rbac_mfa_starter_springboot.repository;

import com.belvinard.rbac_mfa_starter_springboot.model.MfaChallenge;
import com.belvinard.rbac_mfa_starter_springboot.model.User;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;

public interface MfaChallengeRepository extends JpaRepository<MfaChallenge, Long> {

    /** Locked, so two simultaneous requests cannot both consume the same challenge. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<MfaChallenge> findByTokenHash(String tokenHash);

    @Modifying
    @Query("DELETE FROM MfaChallenge c WHERE c.user = :user")
    void deleteByUser(@Param("user") User user);

    @Modifying
    @Query("DELETE FROM MfaChallenge c WHERE c.expiresAt < :now")
    void deleteExpired(@Param("now") Instant now);
}
