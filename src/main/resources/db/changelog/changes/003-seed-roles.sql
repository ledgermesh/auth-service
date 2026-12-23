--liquibase formatted sql

--changeset auth-service:007-seed-roles
INSERT INTO roles (id, name) VALUES
    (1, 'ROLE_USER'),
    (2, 'ROLE_OPERATOR'),
    (3, 'ROLE_AUDITOR'),
    (4, 'ROLE_ADMIN');
--rollback DELETE FROM roles WHERE id IN (1, 2, 3, 4);
