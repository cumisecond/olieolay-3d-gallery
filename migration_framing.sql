-- Framing foto profil (non-destruktif): skala zoom 1-3, geser dx/dy sebagai fraksi ukuran frame
ALTER TABLE site_profile ADD COLUMN portrait_scale REAL NOT NULL DEFAULT 1;
ALTER TABLE site_profile ADD COLUMN portrait_dx REAL NOT NULL DEFAULT 0;
ALTER TABLE site_profile ADD COLUMN portrait_dy REAL NOT NULL DEFAULT 0;
