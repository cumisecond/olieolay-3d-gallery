-- Jalankan file ini HANYA jika database D1 sudah pernah diinisialisasi dengan schema v1
ALTER TABLE series ADD COLUMN kind TEXT NOT NULL DEFAULT 'single';
ALTER TABLE series ADD COLUMN location TEXT DEFAULT '';
ALTER TABLE series ADD COLUMN year TEXT DEFAULT '2026';
CREATE INDEX IF NOT EXISTS idx_series_kind_order ON series(kind, sort_order);

INSERT OR IGNORE INTO series (slug, kind, code, title, subtitle, location, year, description, sort_order) VALUES
  ('story-mappalette-bola', 'story', 'S1', 'MAPPALETTE BOLA', 'Gotong Royong Memindahkan Rumah', 'Maroneng, Pinrang', '2026', 'Di Maroneng, Duampanua, memindahkan rumah bukan pekerjaan tukang — melainkan perayaan kebersamaan satu kampung. Rangkaian foto ini merekam persiapan, aba-aba serempak, hingga rumah kembali berdiri utuh di tanah baru.', 1),
  ('story-paotere-dawn', 'story', 'S2', 'PAGI DI PAOTERE', 'Napas Pelabuhan Phinisi', 'Makassar, Sulsel', '2026', 'Sebelum kota benar-benar terjaga, kayu-kayu Phinisi di Paotere sudah lebih dulu sibuk. Dari muat barang hingga jeda kopi hitam di dermaga, setiap bingkai menyimpan ritme hidup para pelaut Bugis-Makassar.', 2);
