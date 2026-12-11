CREATE TABLE wappalyzer_settings (
    id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    repository TEXT NOT NULL DEFAULT 'enthec/webappanalyzer',
    branch TEXT NOT NULL DEFAULT 'main',
    github_token BYTEA,
    auto_sync_enabled BOOLEAN NOT NULL DEFAULT false,
    sync_interval_minutes INTEGER NOT NULL DEFAULT 5 CHECK (sync_interval_minutes IN (5,15,30,60,360,720,1440)),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by TEXT NOT NULL DEFAULT 'system'
);
INSERT INTO wappalyzer_settings DEFAULT VALUES;
