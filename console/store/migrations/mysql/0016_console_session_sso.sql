-- MySQL form of ../0016_console_session_sso.sql.
ALTER TABLE console_session ADD COLUMN sso VARCHAR(64) NOT NULL DEFAULT '';

DELETE FROM console_session WHERE user_id IN (SELECT user_id FROM console_identity);
