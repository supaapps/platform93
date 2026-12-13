-- +goose Up
CREATE TABLE daily_activity_start (started_at timestamptz NOT NULL DEFAULT now());
INSERT INTO daily_activity_start DEFAULT VALUES;
CREATE TABLE daily_user_activity (
    application_id uuid NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    day date NOT NULL,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (application_id, day, user_id)
);
CREATE INDEX daily_user_activity_cleanup ON daily_user_activity(day);
CREATE INDEX users_signup_date ON users(application_id, created_at);

-- +goose Down
DROP INDEX users_signup_date;
DROP TABLE daily_user_activity, daily_activity_start;
