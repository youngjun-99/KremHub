-- The single sign-on policy that let a session in, empty for a password.
-- Sessions from before do not say, so accounts with an identity sign in again.
ALTER TABLE console_session ADD COLUMN sso TEXT NOT NULL DEFAULT '';

DELETE FROM console_session WHERE user_id IN (SELECT user_id FROM console_identity);
