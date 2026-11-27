-- Profil & Landing (site_profile): satu baris id=1, data publik landing cover
CREATE TABLE IF NOT EXISTS site_profile (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  display_name TEXT NOT NULL DEFAULT 'OLIEOLAY',
  subtitle TEXT NOT NULL DEFAULT 'CULTURAL & EDITORIAL PHOTOGRAPHY',
  bio TEXT NOT NULL DEFAULT 'Fotografi dokumenter, budaya Nusantara, dan editorial visual — merangkai cahaya, manusia, dan tempat menjadi arsip yang hidup.',
  location_tag TEXT NOT NULL DEFAULT 'INDONESIA',
  portrait_key TEXT,
  portrait_position TEXT NOT NULL DEFAULT 'center',
  cta_label TEXT NOT NULL DEFAULT 'ENTER GALLERY',
  updated_at TEXT NOT NULL DEFAULT ''
);
INSERT OR IGNORE INTO site_profile (id, updated_at) VALUES (1, '');
