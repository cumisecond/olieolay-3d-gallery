-- Efek foto profil non-destruktif: nama efek disimpan, file asli tetap utuh
ALTER TABLE site_profile ADD COLUMN portrait_effect TEXT NOT NULL DEFAULT 'original';
