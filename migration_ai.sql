-- Hasil AI foto profil (turunan terpisah; file asli tetap utuh) + hitung generasi harian
ALTER TABLE site_profile ADD COLUMN portrait_ai_key TEXT;
ALTER TABLE site_profile ADD COLUMN portrait_ai_style TEXT;
CREATE TABLE IF NOT EXISTS ai_generations (day TEXT PRIMARY KEY, count INTEGER NOT NULL DEFAULT 0);
