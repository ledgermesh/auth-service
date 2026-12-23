package com.github.ledgermesh.authservice.repository;

import com.github.ledgermesh.authservice.entity.UserRole;
import com.github.ledgermesh.authservice.entity.UserRoleId;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserRoleRepository extends JpaRepository<UserRole, UserRoleId> {
}
