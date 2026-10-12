CREATE TABLE IF NOT EXISTS phishlens_mail_response_audit (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  actor TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('dry_run_preview')),
  provider TEXT NOT NULL DEFAULT 'google_workspace',
  criteria JSONB NOT NULL DEFAULT '{}'::jsonb,
  provider_connected BOOLEAN NOT NULL DEFAULT FALSE,
  matched_count INTEGER,
  outcome TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS phishlens_mail_response_audit_created_at_idx ON phishlens_mail_response_audit (created_at DESC);