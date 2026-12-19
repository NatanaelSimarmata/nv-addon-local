# nv-addon-local — Lokal, WebDAV & SMB (Master)

Addon NovarioN untuk **berkas musik milikmu sendiri**: folder lokal, endpoint WebDAV
(NAS), dan share SMB. Ini satu-satunya jalur yang bisa membuktikan
**Extreme Hi-Res** (24-bit/48 kHz+) dan **Impossible Master** (DSD / 32-bit / ≥352 kHz)
secara sah, karena berkasnya memang master milikmu.

## Yang dilakukan addon

- Mengindeks folder/endpoint, menyimpan indeks di `index.json`, rescan berkala (`rescan_minutes`).
- **Membaca header tiap berkas lokal langsung dari disk** (FLAC STREAMINFO, WAV `fmt `,
  AIFF `COMM`, DSF `fmt `, DFF `PROP/FS  `, MP4 `mvhd`, MP3 frame sync, OGG Opus/Vorbis)
  sehingga `bits`, `rate`, `kbps`, `magic`, dan durasi adalah hasil pengukuran.
- Menyajikan berkas lewat `/file/{id}` dengan **`Range` → 206 + `Content-Range` + `Accept-Ranges`**,
  `Content-Type` audio yang benar, dan tanpa respons `text/*` (syarat validator NovarioN).
- Untuk WebDAV/SMB, berkas **diproxy oleh server addon** (kredensial tetap di komputermu),
  karena NovarioN mengambil berkas tanpa autentikasi.

## Cara pakai

1. `cp config.example.json config.json`, isi `roots` (folder lokal) dan/atau `webdav`.
2. Jalankan: `./run.sh` (Linux/Mac) atau `run.bat` (Windows). Port default **8787**.
3. Periksa: `python3 selftest.py master` lalu buka `http://127.0.0.1:8787/stats`.
4. Tempel URL yang dicetak server (`http://<ip-lan>:8787/manifest.json`) di
   **NovarioN → Pengaturan → Sumber**.

## Konfigurasi penting

| Kunci | Arti |
|---|---|
| `roots` | `[{"name": "Master", "path": "/mnt/musik/master"}]` — folder lokal yang diindeks |
| `webdav` | `[{"name": "NAS", "url": "http://ip:5006/music", "user": "", "pass": "", "verify_tls": true, "depth": 3}]` |
| `smb` | `[{"host": "192.168.1.20", "share": "music", "path": "flac", "name": "SMB"}]` — butuh `pip install smbclient` |
| `index_ext` | Ekstensi yang diindeks |
| `token` | Bila diisi, semua rute sensitif menuntut token (header `X-Addon-Token` diutamakan; `?token=` diterima demi NovarioN) |
| `public_base` | URL tetap server (mis. `http://192.168.1.5:8787`) bila IP bisa berubah atau di belakang reverse proxy |
| `rescan_minutes` | Interval rescan otomatis (0 = mati) |
| `insecure_tls` | `true` untuk NAS dengan sertifikat self-signed |

## Rute tambahan

- `GET /file/{id}` — berkas dengan dukungan Range.
- `GET /rescan` — paksa indeks ulang.
- `GET /debug/{id}` — detail satu item (termasuk hasil probe).
- `GET /selftest` — probe ulang 3 item lossless teratas sebagai bukti header.

## Batasan yang jujur

- **Jalur SMB belum diuji** di lingkungan pengembangan (pustaka `smbclient`/`smbprotocol` tidak
  tersedia di sana). Bila gagal, addon mencatat alasannya di `/stats` dan `/health`.
  Alternatif yang pasti jalan: mount share (CIFS/SMB) lalu daftarkan folder hasil mount di `roots`.
- WebDAV/SMB **tidak diprobe saat indeks** (agar indeks NAS besar tetap cepat); kelas awal diambil
  dari ekstensi, lalu **diverifikasi saat diminta** (`/stream` memprobe header lewat Range).
- NAS asli (Synology/QNAP) belum diuji; pengujian memakai server WebDAV mock.

## Keamanan (v1.1.0)

- **Bind default `127.0.0.1`.** Addon hanya menerima koneksi dari komputer yang
  menjalankannya. Untuk memakai dari HP di jaringan rumah, ubah jadi
  `"host": "0.0.0.0"` di `config.json` (sadar risiko: perangkat lain di jaringan
  yang sama juga bisa memakai addon, aktifkan `token` bila jaringan tidak
  dipercaya).
- **Rute sensitif menuntut `token`** bila `token` diisi: `/search`, `/stream/{id}`,
  `/file/`, `/dav/`, `/raw/`, `/debug/`, `/stats`, `/rescan`, `/reindex`,
  `/health`, `/selftest`. Token dibandingkan dengan `hmac.compare_digest`.
  Cara utama: header `X-Addon-Token` atau `Authorization: Bearer <token>`.
  Parameter `?token=` tetap diterima demi kompatibilitas NovarioN (protokol
  addon hanya bisa menambah parameter query); matikan dengan
  `"allow_query_token": false`.
- **URL berkas tidak memuat token tetap.** `streamURL` yang dikirim ke NovarioN
  memakai tiket sementara (`?k=<exp>.<hmac>`, masa berlaku `ticket_minutes`),
  jadi token aktif tidak pernah muncul di URL yang tercatat di log/perantara.
- **Host header tidak dipercaya mentah.** `public_base` kosong + `Host` tidak
  berbentuk host/port yang sah -> addon memakai `127.0.0.1:<port>`.
  `X-Forwarded-Host` hanya dipakai bila `"trust_forwarded_host": true`.
- **Pesan galat tidak bocor.** HTTP 500 mengirim pesan generik; rincian hanya ke log.
- **`Content-Disposition` di-escape** (tanpa CR/LF/kutip liar).
- **Cache dibatasi**: `cache_max` entri + TTL (`cache_ttl_minutes`), entri terlama dibuang.

## Hukum

Berkas milikmu sendiri. Tidak ada pihak ketiga yang dilibatkan, tidak ada kredensial yang
dikirim ke luar komputer ini.
