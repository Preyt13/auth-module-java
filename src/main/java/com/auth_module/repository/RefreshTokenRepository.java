package com.auth_module.repository;

import com.auth_module.entity.RefreshToken;
import com.auth_module.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, UUID> {
    Optional<RefreshToken> findByTokenHash(String tokenHash);

    //method to safely fetch token with its replacement relationship
    @Query("SELECT rt FROM RefreshToken rt LEFT JOIN FETCH rt.replacedByToken WHERE rt.tokenHash = :tokenHash")
    Optional<RefreshToken> findByTokenHashWithReplacement(@Param("tokenHash") String tokenHash);

    //finding all active tokens to revoke
    List<RefreshToken> findAllByUserAndRevokedFalse(User user);

    void deleteAllByUser(User user);
}