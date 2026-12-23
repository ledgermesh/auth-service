package com.github.ledgermesh.authservice.repository;

import com.github.ledgermesh.authservice.entity.SecurityAuditLog;
import org.springframework.data.jpa.repository.JpaRepository;

public interface SecurityAuditLogRepository extends JpaRepository<SecurityAuditLog, Long> {
}
