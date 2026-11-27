# OLIEOLAY — 3D Dual-Wing Photography Gallery (v2)

Arsitektur 2 sayap pameran di satu dinding melengkung 3D:
- **Center (Entrance)**: Monolit pembuka yang membagi arah `← Single Photos` dan `Photo Stories →`.
- **Sisi Kiri (`kind = 'single'`)**: Layout **Museum Putih Minimalis** — bingkai tunggal berjarak lega dengan ritme gantung galeri, klik membuka **Single Photo Split View** (cerita, EXIF, edisi print/lisensi).
- **Sisi Kanan (`kind = 'story'`)**: Layout **Editorial Story Collage (Dark Charcoal Bay)** — setiap Photo Story tampil sebagai papan pameran besar berisi 1 foto utama + 2–3 foto pendamping dalam susunan kolase asimetris. Klik membuka **Photo Story Reader** (mode esai gelap lengkap dengan *filmstrip* bingkai `01/04` dan caption unik di tiap foto).

## Deploy Cepat ke Cloudflare
1. `npm install && npx wrangler login`
2. Buat D1 & R2 (lewati jika sudah punya dari v1):
   - `npx wrangler d1 create olieolay-gallery-db`
   - `npx wrangler r2 bucket create olieolay-gallery-media`
3. Pasang `database_id` & nomor WA di `wrangler.toml`.
4. Jalankan SQL:
   - **Baru pertama kali:** `npx wrangler d1 execute olieolay-gallery-db --remote --file=./schema.sql`
   - **Upgrade dari v1:** `npx wrangler d1 execute olieolay-gallery-db --remote --file=./migration_v2.sql`
5. Pasang secret password admin: `npx wrangler secret put ADMIN_PASSWORD`
6. Deploy: `npx wrangler deploy`
