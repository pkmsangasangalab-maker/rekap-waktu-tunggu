# Security Specification — Laboratorium UPTD Puskesmas Sanga-Sanga

## 1. Roles & Authentication
- All private operational data in Firestore is scoped strictly per authenticated Google account (`/users/{userId}/...`).
- Unauthenticated users (`request.auth == null`) and users without verified email (`request.auth.token.email_verified != true`) are denied all writes and all private reads.
- Owner check: `request.auth.uid == userId`, where `userId` passes `isValidId(userId)`.
- Institutional Portal Mirror (`/institution_portal/{portalDocId}`):
  - Stores **non-PII** operational wait-time summaries (`kodePemeriksaan` internal lab IDs, dates, categories, timestamps/durations, compliance status, room, active rules, and institution copy headers) so server cold-starts and the sibling PERMATA LAB portal can recover live 2026 indicators immediately after publishes/restarts.
  - Strictly excludes patient names, NIK, free-text clinical notes (`keterangan`), and deduplication hashes.
  - Collection listing (`allow list`) is strictly `false` (disabled); only explicit document `get` for `sangasanga_meta` and `sangasanga_chunk_<n>` is allowed.
  - Writes are restricted strictly to verified authenticated maintainers (`request.auth.token.email_verified == true` AND either `pkmsangasangalab@gmail.com` or verified `ownerUid`).

## 2. Collections & Access Matrix
| Path | Read (`get` / `list`) | Create | Update | Delete |
| --- | --- | --- | --- | --- |
| `/users/{userId}/lab_records/{recordId}` | Owner only | Owner only, schema + bounds + `syncedAt == request.time` + `id == recordId` + `userId == userId` | Owner only, immutable `id`/`userId`/`createdAt`/`createdBy`, bounded `affectedKeys`, `syncedAt == request.time` | Owner only |
| `/users/{userId}/lab_rules/{ruleId}` | Owner only | Owner only, schema + `standardMinutes` 1..43200 + `id == ruleId` + `userId == userId` + `updatedAt == request.time` | Owner only, immutable `id`/`userId`, bounded `affectedKeys`, `updatedAt == request.time` | Owner only |
| `/users/{userId}/lab_settings/{settingId}` | Owner only (`settingId == 'current'`) | Owner only, schema + `targetMutuPersen` 1..100 + `userId == userId` + `updatedAt == request.time` | Owner only, immutable `userId`, bounded `affectedKeys`, `updatedAt == request.time` | Denied |
| `/institution_portal/{portalDocId}` | `get`: only explicit `sangasanga_meta` or `sangasanga_chunk_<n>`; `list`: Denied | Verified maintainer (`pkmsangasangalab@gmail.com` or `ownerUid == request.auth.uid`), strict schema + bounds + `syncedAt == request.time` | Verified maintainer, immutable `portalId`/`ownerUid`(+`chunkId`/`chunkIndex`), bounded `affectedKeys`, `syncedAt == request.time` | `sangasanga_meta`: Denied; `sangasanga_chunk_<n>`: Verified maintainer only |
| `/{document=**}` | Denied | Denied | Denied | Denied |

## 3. Data Integrity & Anti-Abuse Constraints
- No `get()` / `exists()` calls inside any `allow list` rule (`allow list` on `institution_portal` is `false`).
- Strict key allowlisting (`hasAll` + `hasOnly` on create, `affectedKeys().hasOnly(...)` on update).
- Every string and list has explicit `.size()` bounds.
- Numeric ranges enforced (`durasiMenit` 0..43200 or `null`, `standarMenitSnapshot` 0..43200, `standardMinutes` 1..43200, `targetMutuPersen` 1..100, `priority` 0..1000, `totalRecords` 0..100000, `chunkIndex` 0..250).
- No serialized JSON blobs stored in string fields.
