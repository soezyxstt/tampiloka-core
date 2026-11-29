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

Salin `apps/identity/.env.example` menjadi `apps/identity/.env` untuk development lokal. Secara default mode lokal memakai SQLite lokal (`file:.data/identity.db`); untuk produksi isi `DATABASE_URL` dan `DATABASE_AUTH_TOKEN` dari **Turso**.
