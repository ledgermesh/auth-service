--liquibase formatted sql

--changeset auth-service:001-create-users
CREATE TABLE users (
    id uuid NOT NULL,
    email varchar(255) NOT NULL,
    password_hash varchar(255) NOT NULL,
    first_name varchar(100) NOT NULL,
    last_name varchar(100) NOT NULL,
    status varchar(20) NOT NULL DEFAULT 'ACTIVE',
    failed_login_attempts int NOT NULL DEFAULT 0,
    locked_until timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT users_pk PRIMARY KEY (id),
    CONSTRAINT uq_users_email UNIQUE (email),
    CONSTRAINT chk_users_status CHECK (status IN ('PENDING_VERIFICATION', 'ACTIVE', 'LOCKED', 'SUSPENDED'))
);
--rollback DROP TABLE users;

--changeset auth-service:002-create-roles
CREATE TABLE roles (
    id smallint NOT NULL,
    name varchar(50) NOT NULL,
    CONSTRAINT roles_pk PRIMARY KEY (id),
    CONSTRAINT uq_roles_name UNIQUE (name)
);
--rollback DROP TABLE roles;

--changeset auth-service:003-create-user-roles
CREATE TABLE user_roles (
    user_id uuid NOT NULL,
    role_id smallint NOT NULL,
    assigned_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT user_roles_pk PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk_user_roles_user FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_user_roles_role FOREIGN KEY (role_id)
        REFERENCES roles (id) ON DELETE RESTRICT
);
--rollback DROP TABLE user_roles;

--changeset auth-service:004-create-refresh-tokens
CREATE TABLE refresh_tokens (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    token_hash varchar(64) NOT NULL,
    family_id uuid NOT NULL,
    device_info varchar(255) NULL,
    ip_address inet NULL,
    expires_at timestamptz NOT NULL,
    revoked boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT refresh_tokens_pk PRIMARY KEY (id),
    CONSTRAINT uq_refresh_tokens_token_hash UNIQUE (token_hash),
    CONSTRAINT fk_refresh_tokens_user FOREIGN KEY (user_id)
        REFERENCES users (id) ON DELETE CASCADE
);
--rollback DROP TABLE refresh_tokens;

--changeset auth-service:005-create-security-audit-logs
CREATE TABLE security_audit_logs (
    id bigserial NOT NULL,
    user_id uuid NULL,
    email_attempted varchar(255) NOT NULL,
    event_type varchar(40) NOT NULL,
    ip_address inet NULL,
    user_agent varchar(512) NULL,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT security_audit_logs_pk PRIMARY KEY (id)
);
--rollback DROP TABLE security_audit_logs;
