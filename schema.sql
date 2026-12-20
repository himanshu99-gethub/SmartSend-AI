-- SmartSend AI (sendAutoMail) Cloudflare D1 Schema

CREATE TABLE IF NOT EXISTS users (
  uid TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  display_name TEXT,
  password_hash TEXT,
  provider TEXT DEFAULT 'password',
  plan TEXT DEFAULT 'free',
  daily_cap INTEGER DEFAULT 450,
  created_at TEXT NOT NULL,
  last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  user_email TEXT,
  sender_email TEXT NOT NULL,
  smtp_host TEXT NOT NULL DEFAULT 'smtp.gmail.com',
  smtp_port INTEGER NOT NULL DEFAULT 587,
  secure INTEGER NOT NULL DEFAULT 0,
  verified INTEGER NOT NULL DEFAULT 1,
  mode TEXT NOT NULL DEFAULT 'saved',
  app_password TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(user_id, sender_email)
);
CREATE INDEX IF NOT EXISTS idx_credentials_user ON credentials(user_id);

CREATE TABLE IF NOT EXISTS uploads (
  upload_id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  file_name TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  headers_json TEXT NOT NULL,
  total_rows INTEGER NOT NULL,
  valid_rows INTEGER NOT NULL,
  invalid_rows INTEGER NOT NULL,
  duplicate_rows INTEGER NOT NULL,
  detected_email_col TEXT,
  detected_name_col TEXT,
  detected_company_col TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_uploads_user ON uploads(user_id);

CREATE TABLE IF NOT EXISTS campaigns (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  user_email TEXT,
  name TEXT NOT NULL,
  sender_email TEXT NOT NULL,
  app_password TEXT NOT NULL,
  smtp_host TEXT NOT NULL DEFAULT 'smtp.gmail.com',
  smtp_port INTEGER NOT NULL DEFAULT 587,
  secure INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'running',
  total_recipients INTEGER NOT NULL,
  sent_count INTEGER NOT NULL DEFAULT 0,
  failed_count INTEGER NOT NULL DEFAULT 0,
  queued_count INTEGER NOT NULL DEFAULT 0,
  next_index INTEGER NOT NULL DEFAULT 0,
  processing_until INTEGER NOT NULL DEFAULT 0,
  rate_per_min INTEGER NOT NULL DEFAULT 30,
  include_unsubscribe INTEGER NOT NULL DEFAULT 1,
  consent_confirmed INTEGER NOT NULL DEFAULT 1,
  email_col TEXT NOT NULL,
  name_col TEXT,
  company_col TEXT,
  subject_template TEXT,
  prompt TEXT,
  tone TEXT DEFAULT 'professional',
  rows_json TEXT NOT NULL,
  attachment_json TEXT,
  started_at TEXT NOT NULL,
  completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_campaigns_user ON campaigns(user_id, started_at DESC);

CREATE TABLE IF NOT EXISTS emails (
  id TEXT PRIMARY KEY,
  campaign_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  row_number INTEGER NOT NULL,
  to_email TEXT NOT NULL,
  recipient_name TEXT,
  subject TEXT,
  status TEXT NOT NULL,
  sent_at TEXT NOT NULL,
  message_id TEXT,
  error_message TEXT
);
CREATE INDEX IF NOT EXISTS idx_emails_campaign ON emails(campaign_id, row_number DESC);
CREATE INDEX IF NOT EXISTS idx_emails_user ON emails(user_id, sent_at DESC);

CREATE TABLE IF NOT EXISTS usage (
  usage_key TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  usage_date TEXT NOT NULL,
  sent_count INTEGER NOT NULL DEFAULT 0,
  failed_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_usage_user_date ON usage(user_id, usage_date);

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL
);
