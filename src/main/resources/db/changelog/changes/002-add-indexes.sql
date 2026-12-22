--liquibase formatted sql

--changeset auth-service:006-add-indexes
CREATE INDEX idx_user_roles_role_id ON user_roles (role_id);

CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens (user_id);
CREATE INDEX idx_refresh_tokens_family_id ON refresh_tokens (family_id);
CREATE INDEX idx_refresh_tokens_expires_at ON refresh_tokens (expires_at);

CREATE INDEX idx_security_audit_logs_user_id ON security_audit_logs (user_id);
CREATE INDEX idx_security_audit_logs_occurred_at ON security_audit_logs (occurred_at);
--rollback DROP INDEX idx_security_audit_logs_occurred_at;
--rollback DROP INDEX idx_security_audit_logs_user_id;
--rollback DROP INDEX idx_refresh_tokens_expires_at;
--rollback DROP INDEX idx_refresh_tokens_family_id;
--rollback DROP INDEX idx_refresh_tokens_user_id;
--rollback DROP INDEX idx_user_roles_role_id;
