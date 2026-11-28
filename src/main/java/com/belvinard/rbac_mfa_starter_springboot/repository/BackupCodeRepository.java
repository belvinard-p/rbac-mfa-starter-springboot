package com.belvinard.rbac_mfa_starter_springboot.repository;

import com.belvinard.rbac_mfa_starter_springboot.model.BackupCode;
import com.belvinard.rbac_mfa_starter_springboot.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface BackupCodeRepository extends JpaRepository<BackupCode, Long> {

    Optional<BackupCode> findByUserAndCodeHashAndUsedAtIsNull(User user, String codeHash);

    long countByUserAndUsedAtIsNull(User user);

    @Modifying
    @Query("DELETE FROM BackupCode c WHERE c.user = :user")
    void deleteByUser(@Param("user") User user);
}
