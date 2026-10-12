CREATE TABLE IF NOT EXISTS phishlens_quarantine_setup (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_by TEXT NOT NULL,
  provider TEXT NOT NULL DEFAULT 'google_workspace',
  criteria JSONB NOT NULL DEFAULT '{}'::jsonb,
  schedule_mode TEXT NOT NULL DEFAULT 'manual' CHECK (schedule_mode IN ('manual','hourly','daily')),
  automation_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  provider_connected BOOLEAN NOT NULL DEFAULT FALSE,
  notes TEXT NOT NULL DEFAULT ''
);