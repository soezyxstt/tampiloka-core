# tampiloka-core

Identitas terpusat dan paket bersama untuk seluruh ekosistem Tampiloka.

## Struktur Monorepo

- `apps/identity` (`@tampiloka/identity`) — Server autentikasi & Workspace Registry berbasis **Hono + Better Auth (OAuth 2.1 / OIDC + JWT/JWKS) + Drizzle ORM (Turso / libSQL)**, siap deploy ke Cloudflare Workers (`auth.tampiloka.site`).
- `packages/contracts` (`@tampiloka/contracts`) — Schema Zod, tipe domain (`Organization`, `Outlet`, `ServiceInstance`, `RoleAssignment`, `WorkspaceContext`), evaluasi RBAC, dan router pasca-login (`resolvePostLoginDestination`).
- `packages/auth-sdk` (`@tampiloka/auth-sdk`) — Helper PKCE OAuth 2.1, verifikasi JWT via JWKS (`jose`), pengecekan revocation via introspection, dan klien `/v1/me/workspaces`.
- `packages/ui` (`@tampiloka/ui`) — Primitif UI & token desain lintas produk (React + Tailwind).
- `packages/native-bridge` (`@tampiloka/native-bridge`) — Abstraksi seragam untuk Web, Capacitor, dan Tauri (secure storage, printer struk, notifikasi, auth browser, barcode scanner).

## Perintah Utama

```bash
pnpm install
pnpm verify          # typecheck + test + build seluruh paket
pnpm dev:identity    # jalankan server identity lokal di http://127.0.0.1:8788
```

## Konfigurasi `apps/identity`

Mode Node memakai SQLite lokal (`file:.data/identity.db`) secara default. Untuk database Turso, gunakan `infisical run` dengan project, environment, dan folder Identity Tampiloka yang sudah dikonfirmasi. Simpan nilai `DATABASE_URL`, `DATABASE_AUTH_TOKEN`, `BETTER_AUTH_SECRET`, dan `INTROSPECTION_API_KEY` di environment tersebut.

Workflow **Deploy Identity staging** dijalankan manual melalui GitHub Actions. Workflow ini memakai environment GitHub `staging` yang terhubung dengan konfigurasi Infisical, Worker `tampiloka-identity-staging`, serta origin `https://auth-staging.tampiloka.site`. Siapkan database Turso terpisah, kredensial Cloudflare untuk Worker staging, dan izin domain sebelum dispatch. Untuk mengaktifkan login Google, set `GOOGLE_SIGN_IN_ENABLED=true`, isi kedua pengaturan Google, dan daftarkan `https://auth-staging.tampiloka.site/api/auth/callback/google` di Google OAuth. Nilai `false` menonaktifkan login Google setelah deploy, termasuk ketika Cloudflare masih menyimpan kredensial Google dari versi sebelumnya.

Workflow memeriksa konfigurasi dan mencatat versi Worker staging yang aktif sebelum migrasi. Saat Worker belum ada, workflow membuat versi awal yang privat dan mengembalikan HTTP 503. Versi kandidat diunggah dan ID-nya dicatat sebelum aktivasi. Jika aktivasi, pengaitan domain, atau pemeriksaan publik gagal, workflow memulihkan versi sebelumnya selama kandidat masih aktif. Jika Cloudflare menolak rollback karena binding berubah, periksa riwayat deploy dan terapkan versi kode yang diketahui baik dengan binding yang berlaku. Rollback versi Worker tidak memulihkan database Turso atau pengaitan domain.

Perintah `pnpm --filter @tampiloka/identity run provision` menerapkan migrasi di `apps/identity/drizzle/` dan mendaftarkan tiga client first-party. Client web `tampiloka-app` memakai `PORTAL_REDIRECT_URI`. Client native `tampiloka-app-native` memakai `tampiloka://auth/callback`. Client web-admin `tampiloka-web` untuk `tampiloka.site` (`/admin` dan `/docs/internal`) memakai `WEB_ADMIN_REDIRECT_URI` bila disetel, jika tidak diturunkan dari origin `LOGIN_PAGE_URL` dengan path `/api/web-auth/callback` (production: `https://tampiloka.site/api/web-auth/callback`, staging: `https://staging.tampiloka.site/api/web-auth/callback`). Nilai pada provisioning harus sama dengan konfigurasi Worker. Perintah membutuhkan `DATABASE_URL`, `BETTER_AUTH_URL` dan `PORTAL_REDIRECT_URI`. Jalankan pada database yang sudah dikonfirmasi dan dicadangkan. Pengulangan mempertahankan akun dan pendaftaran yang cocok. Jika client atau resource yang sudah ada berbeda, provisioning menolak perubahan registrasi. Worker melayani `/health` untuk liveness dan `/ready` untuk status migrasi dan seluruh registrasi pada database.

Client publik first-party memakai S256 PKCE dan meminta resource yang sama dengan issuer Identity, misalnya `https://auth-staging.tampiloka.site`. Discovery tersedia di `/.well-known/openid-configuration`. Origin WebView yang diterima secara tepat adalah `https://localhost` untuk Capacitor Android, `capacitor://localhost` untuk Capacitor iOS, `http://tauri.localhost` untuk Tauri Windows, dan `tauri://localhost` untuk Tauri macOS dan Linux.

Staging juga mendaftarkan `tampiloka-deploy-cli` saat workflow provisioning
berjalan. Klien publik ini memakai authorization code dengan S256, callback
`http://127.0.0.1:<port>/oauth/callback`, dan scope `tampiloka:workspaces`.
Core mengeluarkan access token hingga 15 menit tanpa refresh token. Endpoint
registrasi landing memeriksa email terverifikasi, keanggotaan aktif dan peran
owner/admin tingkat organisasi pada setiap permintaan. Kunci provisioning
landing tetap diperlukan. Sediakan akun staging yang sudah memiliki akses
tersebut. Gunakan halaman masuk dan consent pada origin Identity staging.

WebView mengirim permintaan tanpa cookie ke endpoint token dan revocation OAuth, serta memakai access token Bearer untuk `/v1/me/workspaces` dan pengiriman masukan organisasi. Halaman login dan sesi berbasis cookie hanya menggunakan origin web tepercaya.

`pnpm --filter @tampiloka/identity test --testNamePattern native` menjalankan alur otorisasi, callback, pertukaran kode, refresh, CORS, dan akses workspace dengan Better Auth serta database SQLite lokal. Pembukaan aplikasi dari browser sistem dan origin WebView pada perangkat perlu diuji dengan aplikasi yang terpasang.

Untuk menjalankan PKCE dengan database SQLite dan portal lokal, gunakan host loopback yang sama untuk Identity, halaman masuk dan portal.

```bash
export DATABASE_URL=file:.data/identity.db
export BETTER_AUTH_URL=http://127.0.0.1:8788
export LOGIN_PAGE_URL=http://127.0.0.1:3000/auth/sign-in
export PORTAL_REDIRECT_URI=http://127.0.0.1:5175/auth/callback
export WEB_ADMIN_REDIRECT_URI=http://127.0.0.1:3000/api/web-auth/callback
pnpm --filter @tampiloka/identity run provision
pnpm dev:identity
```

## Email transaksional & workflow production

Email verifikasi dan atur ulang kata sandi dikirim melalui Resend HTTPS API
ketika `RESEND_API_KEY` dan `EMAIL_FROM` keduanya terisi (fail-closed dengan
kode `EMAIL_NOT_CONFIGURED` bila salah satu kosong). Tanpa konfigurasi tersebut,
verifikasi email dan permintaan reset kata sandi tetap nonaktif seperti
sebelumnya. Di production, simpan `RESEND_API_KEY` sebagai secret dan
`EMAIL_FROM` sebagai variable pada environment GitHub `production` (nilai
berasal dari Infisical; jangan pernah commit nilainya). Jalur QA mailbox
staging untuk alamat `@tampiloka.invalid` tidak berubah.

Halaman `/forgot-password` dan `/reset-password` tersedia pada origin
Identity, dengan tautan "Lupa kata sandi?" dari halaman `/sign-in`. Respons
halaman lupa kata sandi selalu generik agar email tidak dapat dienumerasi.

Workflow **Deploy Identity production** hanya berjalan manual
(`workflow_dispatch`) dari `refs/heads/main` dengan input
`confirm_production=true`, memakai environment GitHub `production`, Worker
`tampiloka-identity`, dan route `auth.tampiloka.site`. Workflow menjalankan
`pnpm verify`, menerapkan skema, men-deploy Worker, lalu memeriksa `/ready`
dan OIDC discovery secara publik. Bila smoke check gagal, workflow melakukan
rollback ke versi Worker sebelumnya (rollback tidak memulihkan database).

## Notifikasi pesanan aplikasi

Backend Cafe yang terikat ke satu organisasi, outlet, dan layanan dapat
mendaftarkan pesanan yang telah diterima melalui `POST /v1/native/orders`.
Core menyimpan satu event per pesanan, membatasi penerima pada anggota aktif
dengan peran operasional di outlet tersebut, dan memeriksa ulang akses sebelum
pengiriman. Desktop membaca antrean dengan token pengguna. Payload hanya
memberi tahu bahwa ada pesanan baru. Payload tidak berisi nama pelanggan,
detail pesanan, atau ID outlet.

Terapkan migrasi `0004_native_delivery.sql` melalui provisioning sebelum
mengaktifkan fitur pada environment yang sesuai. Untuk publisher, simpan kunci
induk `NATIVE_PUSH_PUBLISHER_KEY` hanya di Core. Credential masing-masing
backend Cafe adalah HMAC-SHA256 base64url dari string
`tampiloka-order:<orgId>:<outletId>:<serviceId>`, menggunakan kunci induk.
Gunakan Infisical pada project Tampiloka yang telah dikonfirmasi untuk
meneruskan credential sesuai scope. Jangan gunakan kunci induk pada Cafe atau
mencetak nilai credential.

| Jalur | Konfigurasi runtime |
| --- | --- |
| FCM | Set `NATIVE_FCM_PROJECT_ID`, `NATIVE_FCM_CLIENT_EMAIL`, dan `NATIVE_FCM_PRIVATE_KEY`. Worker memproses antrean setiap menit. |
| APNs | Jalankan `pnpm --filter @tampiloka/identity pump-push` setiap menit pada runtime Node dengan database Identity yang sama, `NATIVE_APNS_TEAM_ID`, `NATIVE_APNS_KEY_ID`, `NATIVE_APNS_PRIVATE_KEY`, dan `NATIVE_APNS_ENVIRONMENT=sandbox` atau `production`. Aktifkan `NATIVE_APNS_EXTERNAL_DISPATCHER=true` pada Worker setelah dispatcher berjalan. Node menggunakan koneksi HTTP/2 ke APNs. |
| Desktop | Masukkan origin WebView Desktop yang benar ke konfigurasi CORS Identity. Aplikasi meminta notifikasi sistem saat proses desktop sedang berjalan. |

Registrasi seluler kedaluwarsa setelah 24 jam dan diperbarui saat aplikasi
dibuka. Event desktop dan token kedaluwarsa dibersihkan oleh dispatcher.
Verifikasi status kirim pada perangkat fisik dan environment provider yang
sesuai sebelum mengaktifkan notifikasi bagi staf.

## Konsol administrasi internal

Konsol memakai sesi Identity dan akun dengan email terverifikasi. Peran organisasi
tetap mengatur akses produk, sedangkan izin internal diberikan melalui perintah
provisioning pada database yang dituju. Berikan hanya kemampuan yang diperlukan.

| Kemampuan | Akses |
| --- | --- |
| `directory` | Kelola bisnis, outlet, geofence, layanan, dan pendaftaran domain. |
| `staff` | Buat undangan pemilik atau staf, lihat anggota, dan kelola peran. |
| `entitlements` | Tetapkan add-on organisasi dan pengecualian per outlet. |
| `feedback` | Baca dan selesaikan masukan pengguna. |
| `forms` | Akses konsol web-admin `tampiloka.site` dan formulirnya tanpa kemampuan direktori/staf. |

`GET /v1/admin/me` adalah endpoint identitas operator untuk web-admin `tampiloka.site`. Endpoint menerima access token Bearer hasil alur PKCE client publik `tampiloka-web` (atau sesi cookie Identity) dan membalas `{ user: { id, email, name, emailVerified }, capabilities }`. Pemanggil tanpa autentikasi menerima `401`; pengguna terautentikasi tanpa grant internal-admin aktif atau dengan email belum terverifikasi menerima `403`. Respons `200` berarti pemanggil adalah operator, dan setiap grant aktif — termasuk `forms` saja — cukup untuk membuka shell web-admin dan `/docs/internal`, sedangkan kemampuan spesifik tetap membatasi rute fitur masing-masing di sisi server Identity.

Setelah migrasi diterapkan, jalankan perintah berikut dalam sesi `infisical run`
untuk lingkungan yang dituju. Daftar kemampuan menggantikan izin internal akun
tersebut. Gunakan `--revoke` sebagai pengganti daftar untuk mencabut semuanya.

```bash
pnpm --filter @tampiloka/identity run provision:admin operator@example.test directory staff
```

Tambahkan origin konsol yang disetujui ke `TRUSTED_ORIGINS` saat menyiapkan
lingkungan. Perubahan domain hanya mencatat asosiasi di Identity. Routing,
sertifikat, dan verifikasi DNS memerlukan penyiapan hosting terpisah.

Permintaan `POST /v1/organizations/:orgId/feedback` memakai sesi atau access
token Identity milik anggota aktif. Kirim `source` (`web`, `mobile`, atau
`desktop`) dan `message` sepanjang 1–2.000 karakter. Klien dapat menyertakan
`appVersion`, `device` berisi `os`, `osVersion`, dan `model`, serta
`screenshot` berisi `mimeType` dan `dataBase64`. Lampiran PNG atau JPEG
dibatasi 256 KiB dan unduhannya hanya tersedia untuk petugas masukan selama
30 hari. Identity membersihkan lampiran kedaluwarsa setiap jam, termasuk
ketika tidak ada permintaan. Gunakan `submitWorkspaceFeedback` dari SDK
untuk access token seluler atau desktop.

Introspection untuk akses aktif juga menyediakan geofence dan add-on efektif.
Produk tetap menentukan cara menggunakan informasi tersebut.

## Registrasi landing klien di staging

Deploy Identity menerapkan migrasi `0003_client_landings.sql` bersama migrasi portal.
Aktifkan registrasi dengan menetapkan `CLIENT_LANDING_DOMAIN_SUFFIXES` (daftar
suffix staging yang dikelola operator, dipisahkan koma) dan secret
`CLIENT_LANDING_PROVISIONING_KEY` (minimal 32 karakter acak). Gunakan lingkungan
Infisical Tampiloka staging dan simpan kunci hanya di runtime. Atur kedua nilai
pada target staging yang sama dengan CLI.

`GET /v1/organizations/{orgId}/client-landings/{projectId}?origin={origin}`
memeriksa target. Untuk backend POS, tambahkan `serviceType=cafe` dan
`primaryOutletSlug` pada query. `PUT` pada path yang sama menerima
`origin`, `label`, `serviceType` (`landing` atau `cafe`), dan `outlets`.
Cafe juga membutuhkan `primaryOutletSlug` dan `expectedOutletId` dari hasil
preflight. Keduanya memerlukan
access token Identity dengan scope `tampiloka:workspaces` milik owner/admin
organisasi yang aktif dengan email terverifikasi dan header `x-tampiloka-landing-key`. ID proyek berbentuk
UUID. Origin HTTPS wajib berupa subdomain dari salah satu suffix staging, tanpa
port atau path. Registrasi proyek yang ada mempertahankan organisasi dan origin
awal. Pengulangan dengan data yang sama mempertahankan ID layanan, outlet, dan
klien OAuth. Outlet yang sudah ada digunakan kembali bila slug, nama dan zona
waktunya sama. Konflik membatalkan seluruh transaksi.

Registrasi menambahkan hostname persis pada `service_domains` dan mendaftarkan
callback tepat di `/auth/callback`. Klien landing memakai authorization code
dengan PKCE dan scope `openid profile` untuk UserInfo. Tidak ada perluasan
CORS Identity atau pemberian scope admin kepada klien tersebut.
