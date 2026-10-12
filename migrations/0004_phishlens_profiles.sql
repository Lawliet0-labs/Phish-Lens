CREATE TABLE IF NOT EXISTS phishlens_profiles (
  user_id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 60),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);