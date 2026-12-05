-- Desktop alerts: what each person wants their browser to pop up while
-- Watchpost is open. Nothing is sent anywhere; the browser shows them.
ALTER TABLE users ADD COLUMN alert_prefs jsonb NOT NULL DEFAULT '{}';
