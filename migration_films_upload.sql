-- Upload video mandiri (R2 multipart): kolom baru di films + tabel sesi upload
ALTER TABLE films ADD COLUMN source TEXT NOT NULL DEFAULT 'youtube';
ALTER TABLE films ADD COLUMN r2_key TEXT;
ALTER TABLE films ADD COLUMN poster_key TEXT;
CREATE TABLE IF NOT EXISTS video_uploads (
  upload_id TEXT PRIMARY KEY,
  r2_key TEXT NOT NULL,
  filename TEXT NOT NULL,
  size INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT ''
);
