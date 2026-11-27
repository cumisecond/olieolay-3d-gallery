-- Schema Database D1 v2 (Dual-Wing: Left = Single Photos, Right = Photo Stories)
CREATE TABLE IF NOT EXISTS series (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL DEFAULT 'single', -- 'single' (Sisi Kiri) | 'story' (Sisi Kanan)
  code TEXT NOT NULL DEFAULT '01',
  title TEXT NOT NULL,
  subtitle TEXT DEFAULT '',
  location TEXT DEFAULT '',
  year TEXT DEFAULT '2026',
  description TEXT DEFAULT '',
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS photos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  series_id INTEGER NOT NULL,
  title TEXT NOT NULL,
  location TEXT DEFAULT '',
  year TEXT DEFAULT '2026',
  story TEXT DEFAULT '',
  camera TEXT DEFAULT '',
  lens TEXT DEFAULT '',
  aperture TEXT DEFAULT '',
  shutter TEXT DEFAULT '',
  iso TEXT DEFAULT '',
  r2_key TEXT NOT NULL,
  width INTEGER DEFAULT 1600,
  height INTEGER DEFAULT 1200,
  aspect_ratio REAL DEFAULT 1.333,
  print_available INTEGER NOT NULL DEFAULT 1,
  print_price TEXT DEFAULT 'Inquiry',
  sort_order INTEGER NOT NULL DEFAULT 0,
  published INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (series_id) REFERENCES series(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_photos_series ON photos(series_id, sort_order);
CREATE INDEX IF NOT EXISTS idx_series_kind_order ON series(kind, sort_order);

-- Seed Awal Sisi Kiri (Single Photos) & Sisi Kanan (Photo Stories)
INSERT OR IGNORE INTO series (slug, kind, code, title, subtitle, location, year, description, sort_order) VALUES
  ('selected-singles', 'single', '01', 'SELECTED SINGLES', 'Karya Tunggal Pilihan', 'Indonesia', '2026', 'Pilihan bingkai tunggal dari budaya, street, hingga lanskap Nusantara.', 1),
  ('monochrome-moments', 'single', '02', 'HUMAN & LIGHT', 'Cahaya & Keseharian', 'Nusantara', '2026', 'Momen tunggal yang berdiri sendiri lewat komposisi dan permainan cahaya.', 2),
  ('story-mappalette-bola', 'story', 'S1', 'MAPPALETTE BOLA', 'Gotong Royong Memindahkan Rumah', 'Maroneng, Pinrang', '2026', 'Di Maroneng, Duampanua, memindahkan rumah bukan pekerjaan tukang — melainkan perayaan kebersamaan satu kampung. Rangkaian foto ini merekam persiapan, aba-aba serempak, hingga rumah kembali berdiri utuh di tanah baru.', 1),
  ('story-paotere-dawn', 'story', 'S2', 'PAGI DI PAOTERE', 'Napas Pelabuhan Phinisi', 'Makassar, Sulsel', '2026', 'Sebelum kota benar-benar terjaga, kayu-kayu Phinisi di Paotere sudah lebih dulu sibuk. Dari muat barang hingga jeda kopi hitam di dermaga, setiap bingkai menyimpan ritme hidup para pelaut Bugis-Makassar.', 2);

-- Hardening (21 Nov 2026): rate-limit login per IP
CREATE TABLE IF NOT EXISTS login_guard (
  ip TEXT PRIMARY KEY,
  fails INTEGER NOT NULL DEFAULT 0,
  window_start INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0
);
