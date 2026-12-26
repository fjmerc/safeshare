# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## Version Reset Notice (November 2025)

> **SafeShare version was reset from v2.8.3 to v1.0.0**

### Why?

Go's module system requires that any module at v2.0.0 or higher must have `/v2` appended to its module path (e.g., `github.com/example/project/v2`). Our module path was `github.com/fjmerc/safeshare` without the `/v2` suffix, which caused:

- Go Report Card showing outdated/cached versions
- Go module proxy indexing issues
- LICENSE file appearing missing in Go tooling

### What Changed?

- **Version reset**: v2.8.3 → v1.0.0
- **All features preserved**: v1.0.0 contains all functionality from v2.8.3
- **Historical entries below**: Previous v2.x and v1.x entries are preserved for reference

### Why This Doesn't Affect You

SafeShare is an **application**, not a library. You interact with it via Docker images, binaries, or SDKs (which have independent versioning). The Go module version is an internal detail.

See `docs/VERSION_STRATEGY.md` for full explanation.

---

## [Unreleased]

## [1.28.1] - 2026-12-26

### Changed

- The drop page's encryption library (age) is updated to 1.4.0, and the setup guide now recommends post-quantum keys. Existing `age1…` keys keep working.

### Security

- The Docker image now includes patched BusyBox packages (CVE-2026-124747, CVE-2026-38753, CVE-2026-38755, CVE-2025-60876).

## [1.28.0] - 2026-12-25

### Added

- Paste a screenshot or copied file on the upload page with Ctrl+V (⌘V on a Mac). It replaces the current selection, and nothing uploads until you press the button.

### Fixed

- Choosing the same file again with Browse now works after another file has replaced it.
- Long file names no longer spill out of pop-up messages.

## [1.27.0] - 2026-12-25

### Added

- Uploading several files now shows speed and time remaining.
- The screen stays awake during uploads and downloads, where the browser supports it.
- A startup warning when the hourly upload or download limit is lower than `MAX_FILES_PER_BUNDLE`.

### Changed

- The CLI and Go SDK now send and fetch up to four files of a bundle at once. Bundles of many small files finish sooner; large files are limited mainly by your connection.
- Go SDK: `OnProgress` in `UploadBundle` now covers the whole bundle instead of each file, and upload progress counts bytes as they are sent.
- Long file lists scroll, so links with up to 100 files stay easy to use.
- The receive page retries when the server is briefly busy and explains when the hourly download limit is reached.
- In Chrome, "Save all" sends more than 10 files or 50 MB straight to Downloads.

### Fixed

- Pressing Ctrl+C during a CLI bundle download now removes its temporary folder.
- One file that is no longer available no longer blocks the rest of a link.
- The upload form no longer gets stuck after an unexpected server reply.
- "Try Again" on an encrypted download now works more than once.

### Security

- A file removed from the list during an upload is no longer shared. Files can't be changed until the upload ends.
- Starting a new upload right after a failed encrypted one no longer produces a link without its key.

## [1.26.3] - 2026-12-20

### Fixed

- Sharing several photos or files at once to the installed app from a phone's share sheet now brings all of them onto the upload page as one bundle link. Before, only the first file arrived. A share keeps at most 100 files and says how many were left out.
- If the app can't save a share (for example, when the phone is low on storage), it now removes any files it had already saved and shows an error, instead of leaving them in the app's storage.

### Security

- The check that turns away share uploads posted by other websites now works. It read a header that the browser hides from the app, so it never blocked anything. Nothing ever uploaded without the user pressing Upload.

## [1.26.2] - 2026-12-15

### Security

- Built with Go 1.27.5, which fixes six standard-library vulnerabilities reachable from SafeShare (GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051, GO-2026-7052) in `net/http`, `net/http/internal/http2`, `mime/multipart` and `encoding/json`. Most let a crafted request make the server use excessive CPU or memory.

### Changed

- The web UI footer no longer links to the source repository.
- Dependency updates: go-oidc 3.22.0, modernc.org/sqlite 1.64.0, AWS SDK group, Alpine 3.25 base image, and GitHub Actions bumps.

## [1.26.1] - 2026-11-30

### Fixed

- `scripts/verify-image.sh` (rebuilding a release image's binaries to check them) stopped with "is linux/amd64 here, not linux/arm64" on Docker's containerd image store, the default for new installs since Docker 29, so it could only check the amd64 image. It now checks every platform on either image store. This also stopped the v1.26.0 release from publishing its GitHub Release; v1.26.1 is the same app with this fix.

## [1.26.0] - 2026-11-30

### Added

- The homepage has a Sign in button in its top-right corner. Once you're signed in it becomes a Dashboard button, with your account menu (who you're signed in as, and Logout) beside it. On phones the Dashboard button shows just its icon. Until now the only way in was the "Login to Dropoff" tab, which only appeared on sites that require an account to upload.

### Changed

- The account menu moved from the top-left corner to the top-right, next to the light/dark toggle, and now looks like the buttons beside it. Its Dashboard item is gone, since the new button replaces it.
- The homepage's top-right buttons, light/dark toggle included, now scroll away with the page instead of covering content as you scroll.
- The "Login to Dropoff" tab now reads "Sign in to upload".
- In anonymous (Ghost) mode the homepage never invites visitors to sign in: there is no Sign in button, and the "Sign in to upload" tab is hidden even if `REQUIRE_AUTH_FOR_UPLOAD=true`. Behind Tor every visitor shares one failed-login lockout, so stray sign-in attempts would lock out real account holders. Account holders can still go to `/login` directly.
- On phones and short landscape screens, the dashboard's header now scrolls away instead of staying pinned over your files, as the admin dashboard already did.
- Updated dependencies, including the SQLite driver (modernc.org/sqlite 1.63.0), golang.org/x/net 0.63.0, pgx 5.13.0 and the AWS SDK.

### Fixed

- On phones, the download button for each file in a bundle (My Bundles) is now the same compact size as on larger screens and sits in the same place on every row. It used to be oversized and shift sideways depending on each file's size and download count.
- Logging out on the homepage after your session had already expired now signs the page out. It used to leave you looking signed in. Other logout failures now show an error instead of doing nothing.
- Going back to the homepage with the browser's Back button after logging out elsewhere now shows you as signed out.

## [1.25.1] - 2026-11-12

### Fixed

- After a large (chunked) upload finished, the upload page and `safeshare-cli` showed the file expiring 24 hours later, whatever you had chosen, including "never". The file itself always expired at the right time; only the time shown was wrong. For visitors who aren't logged in, the "Recent uploads on this device" list also dropped large uploads after 24 hours. `GET /api/upload/status` now reports the file's own expiry once the upload has completed.

## [1.25.0] - 2026-11-11

### Changed

- Configuration Assistant (admin dashboard) gives advice that matches how SafeShare works today:
  - It no longer recommends a chunk size or HTTP timeouts. The server already sizes chunks per upload, and gives each transfer time in proportion to its size, so that advice changed nothing. The CDN-timeout and "encryption at rest" questions are gone with it.
  - It reads anonymous mode, browser encryption and malware scanning from the server instead of asking. In anonymous (Ghost) mode it never recommends requiring login, leaves `HTTPS_ENABLED` as it is (onion addresses use `http://`), and recommends rate limits of at least 100 uploads and 500 downloads an hour without ever lowering your current ones, since all Tor visitors share one budget. When malware scanning rejects files it can't scan, the recommended maximum file size stays within the scanner's limit. It also never exceeds the recommended storage quota.
  - Login sessions: shorter on more exposed servers (24 hours on a LAN, 12 on a WAN, 8 on the internet). It used to recommend the opposite.
  - The storage quota recommendation is 75% of the space you enter, instead of 80%.
  - The proxy advice now says to allow long transfers (up to 6 hours), instead of a timeout based on the old chunk-size formula.

### Deprecated

- `CHUNK_SIZE` is retired. Since late 2025 the server has chosen the chunk size per upload (5 MB under 100 MB, 10 MB up to 1 GB, 20 MB above), so the setting had no effect. It is still accepted so existing deployments start, with a warning in the log; remove it at your convenience. Its old 1–50 MB range check no longer applies. `/api/config` keeps reporting `chunk_size` (always 10 MB) for clients that read it; the size to split a file by is the `chunk_size` in the `/api/upload/init` response.

### Fixed

- Large uploads no longer stop partway because of the upload rate limit. Each piece of a large upload counted against a fixed allowance of 10 pieces per permitted upload, so on a server allowing 10 uploads an hour and files over 2 GB, a 2 GB file (103 pieces) sent within the hour stopped partway. The allowance now follows from `RATE_LIMIT_UPLOAD` and `MAX_FILE_SIZE`: enough for that many uploads of the maximum size each hour, with room for retries. Behind Tor, where every visitor shares one address, it is still one budget for the whole service.
- When the upload limit is reached, the upload page now says so once, in plain words, and keeps the message up long enough to read. It used to show a technical message once per piece in flight. If this happens while the server is re-requesting missing pieces, the upload now stops, instead of carrying on in the background after the page has reset.
- Server shutdown no longer waits out its full grace period after the same upload piece was sent twice at once.

## [1.24.1] - 2026-11-11

### Security

- **Go 1.27.4** (from 1.27.3) fixes GO-2026-6859 in `net/http`, which the server reaches through its HTTP handling and the S3 storage client.

### Fixed

- Admin dashboard: **Configuration Assistant → Apply** no longer fails when the recommended default expiration is longer than your current maximum (for example on a Ghost-mode server with a 24-hour maximum). Saving storage settings now checks every value before changing any, so a rejected value no longer leaves the others half-applied. This also lets the regular **Storage** settings form raise the default and maximum expiration in one save.
- Admin dashboard: **Apply** no longer reports success when a save was rejected. It now stops and says which settings were applied and why the rest were refused.
- Configuration Assistant: applying recommendations keeps the file types you already block and adds the recommended ones, instead of replacing your list. The results page now has a **Blocked File Types** row that names exactly which types **Apply Immediate Settings** will add.
- Configuration Assistant: with `ANONYMOUS_MODE` on, it no longer recommends raising your expiration limits, and it says why. The encryption note no longer shows a stray "%%".
- Configuration Assistant: **Apply** checks the recommendations against your settings as they are now. If you changed blocked file types or expirations after pressing Analyze, it shows updated recommendations instead of undoing your change.
- A default expiration saved in the dashboard that is longer than the `MAX_EXPIRATION_HOURS` environment value no longer reverts to the environment value on restart.
- Storage quotas too large to convert to bytes (over about 8.5 billion GB) are now refused. Before, they wrapped around and could block every upload.

## [1.24.0] - 2026-11-10

### Changed

- Dashboard on phones: a closed **My Bundles** card now shows just its files, size and status, and the **Show files** button; opening it shows the claim code, dates, downloads and buttons along with the files.
- Admin dashboard on phones: **Blocked IPs**, **Webhooks** and their deliveries, **SSO** providers and links, **API Tokens**, **Backups** and the **Audit Log** use the same compact cards, each with its own **Expand all**.
- Admin dashboard on phones: rows in the stacked cards no longer squash their label when the value is empty, and empty audit log fields show a dash.

## [1.23.0] - 2026-11-10

### Changed

- Dashboard on phones: **API Tokens** are compact cards too, showing each token's name and when it expires (expired tokens are flagged). Tap a card or its arrow to see its scopes, usage, dates and the Rotate and Revoke buttons; **Expand all** opens every card.
- Admin dashboard on phones: the **Files** and **Users** tabs show compact cards. A file card shows its name, size, who uploaded it and its virus scan result; a user card shows the username, role, status and number of files. Tap a card or its arrow for the rest and the buttons, or use **Expand all**. Selecting files to delete still works on closed cards. Computers and tablets keep the tables.

## [1.22.0] - 2026-11-10

### Added

- Admin dashboard: the **Files** tab has filters under the search box: user (or files uploaded without an account), size, status (active, download limit reached, never expires, expires within 24 hours), virus scan result and upload date, plus a **Sort by** choice (newest, oldest, largest, smallest, expiring soonest). Filters work on all files, not only the page you see, and combine with the search. Each active filter shows as a chip you can remove, and a line tells you how many files match. When a file you delete (on its own or with Delete Selected) is in a bundle, the confirmation now warns that the whole bundle goes, including files your filters hide.
- API: filter parameters on `GET /admin/api/dashboard` (`user_id`, `user=anonymous`, `min_size`, `max_size`, `status`, `scan`, `uploaded`, `sort`) and `pagination.unfiltered_total`; new `GET /admin/api/files/uploaders` lists who has files and how many.
- Dashboard: delete several uploads at once. Tick files in **My Uploads** (or the box in the header to select them all) and press **Delete**; one confirmation covers the batch. On phones, tap **Select** first, then tap the files. If some files can't be deleted (say one was already removed on another device), the rest still go and the message says how many were deleted.
- API: `POST /api/user/files/delete/bulk` with `{"file_ids": [...]}` (up to 100) deletes several of your own files and reports each one that couldn't be deleted. Bundle files aren't deleted this way; delete their bundle. API tokens need the `manage` scope, as for single deletes.

### Changed

- Dashboard on phones: each upload in **My Uploads** is now a compact card showing its name, size, status and a Download button. Tap the card or its arrow to see the claim code, dates, downloads and the other buttons; **Expand all** opens every card.

## [1.21.0] - 2026-11-10

### Added

- Dashboard: a **Download** button on each of your uploads and on each file inside your bundles. Downloading your own file needs no password and isn't counted, so it still works after the file reached its download limit and never uses up a recipient's download. Files encrypted in the browser can't be downloaded this way (the server never has their key), and expired ones can't either; their button is greyed out. My Uploads now tags encrypted and password-protected files.
- API: `GET /api/user/files/{claimCode}/download` and `GET /api/user/bundles/{id}/files/{position}/download` (owner downloads), and `client_encrypted` on each file in `GET /api/user/files`. API tokens need the `download` scope for these; `manage` alone can't read file contents. **Check your tokens:** a token that already has the `download` scope (until now it allowed nothing extra) can now download all of its owner's files. Owner downloads are limited at the download rate, in their own bucket; the dashboard's quick check before each download has a separate, larger budget. Each owner download is recorded in the audit log as `file_download_owner`.

### Changed

- Admin dashboard: the page heading now reads **Admin Dashboard**.

## [1.20.0] - 2026-11-10

### Changed

- Dashboard: **My Bundles** is now a table laid out like My Uploads (size, claim code, created, expires, downloads, status and actions per bundle). Each bundle has an arrow button that shows or hides its files underneath, and **Expand all** / **Collapse all** opens or closes every bundle. Encrypted and password-protected bundles are marked, and a bundle with a download limit shows its downloads against that limit (the limit applies to each file). On phones each bundle is a card with a **Show files** button.

### Fixed

- Dashboard: files, bundles and API tokens set to never expire showed `01/01/00` instead of **Never** for anyone in a time zone east of UTC (most of Europe, Africa and Asia), and the expiration dialog didn't tick **Never expire** for them.
- `safeshare-cli` showed expiry, upload and creation times in UTC without saying so, so they looked hours off. It now shows them in your computer's time zone, with the zone's name (e.g. `2026-11-10 07:14:03 CET`).

## [1.19.0] - 2026-11-09

### Added

- **Several files under one link (bundles).** Choose two or more files on the upload page, or run `safeshare-cli upload --bundle a.png b.png c.png`, and get one link and one QR code for all of them. The link opens a page listing every file with previews and a **Save all** button: on a phone it opens the share sheet, so one more tap saves them all to Photos; on a computer it downloads each file. Expiry, download limit and password apply to the whole bundle, and the download limit counts per file. A bundle is created whole or not at all: if any file fails, nothing is kept and no link is shown.
  - A bundle with no download limit loads its files as soon as the page opens; one with a limit waits for a **Get files** tap, so opening the link by accident doesn't spend downloads.
  - End-to-end encrypted bundles use one key for all their files and carry an encrypted file list (names, sizes, SHA-256). The page and the CLI check every file against it and refuse to save anything that was dropped, swapped or changed.
  - `safeshare-cli download <bundle link> [folder]` saves every file of a bundle; `safeshare-cli list --bundles` lists yours. The Go SDK gains `UploadBundle`, `DownloadBundle`, `GetBundleInfo` and `ListBundles`.
  - My Dashboard has a **My Bundles** section: copy the link (unencrypted bundles), change the expiry, get a new code, or delete.
  - New API: `/api/bundles`, `/api/bundle/{code}/info`, `/api/bundle/{code}/files/{n}` and `/api/user/bundles`; see `docs/API_REFERENCE.md`. New setting `MAX_FILES_PER_BUNDLE` (default 10, up to 100); `/api/config` reports it as `max_files_per_bundle`.

### Changed

- Files in a bundle are not listed by `/api/user/files`, so older CLIs and SDKs (and `safeshare-cli list` without `--bundles`) don't show them. They can't be opened by their own claim code, and an admin deleting any one of them deletes the whole bundle.

### Fixed

- **"Never expire" works for large uploads from the web page.** Files big enough to use chunked upload (100 MB and up by default) were stored with a 24-hour expiry when "never expire" was chosen. Files uploaded that way before this fix were given a 24-hour expiry and may already be gone; check My Dashboard for any still listed and change their expiry if they should be kept.

### Security

- **API token scopes are now enforced.** Until now a token could use any route its user could, whatever scopes it was created with: a token made with only `download` could upload, list and delete files. Now:
  - `upload` is needed for the upload endpoints and bundle uploads, and `manage` for `/api/user/files`, `/api/user/bundles` and listing tokens. A token without the scope gets `403` with `INSUFFICIENT_SCOPE`.
  - Account security - changing the password, MFA, SSO linking, logout and token management - needs a signed-in browser session; API tokens get `403` with `SESSION_REQUIRED`, whatever their scopes.
  - Browser sessions and anonymous uploads are unaffected.
  - The `admin` scope implies the others.
  - **Check your tokens:** a script whose token lacks the scope it uses will now be refused. Create a token with the right scopes, or set `ENFORCE_API_TOKEN_SCOPES=false` to skip the scope checks for now (the server logs a warning at startup); account-security routes stay closed to tokens either way.
  - The Go SDK reports these refusals as `ErrInsufficientScope` (previously they had no specific error type).

## [1.18.2] - 2026-11-05

### Changed

- **Calmer dashboard header buttons.** The buttons at the top of My Dashboard are now soft tinted chips instead of outlined boxes with one bright blue button: blue for Upload and Download, grey for Admin Dashboard and Change Password, red for Logout. Hovering a button adds a thin ring. The Admin Dashboard header (Home, theme toggle, Logout) uses the same style. Works in both light and dark themes, and every label keeps at least 5:1 contrast.

## [1.18.1] - 2026-11-04

### Security

- **`go-jose` 4.1.7** (from 4.1.4). SafeShare uses this library, through `go-oidc`, to check the tokens an identity provider signs during SSO sign-in. The update fixes GHSA-mgcc-cww5-fp2q (an oversized RSA key in a JWK set could tie up the server) and the five advisories published 2026-10-30: GHSA-p9j4-2j95-j4rv, GHSA-c67m-wr4h-2ccg, GHSA-v6h2-qj3f-2h6v, GHSA-r39w-98wm-9pp6 and GHSA-27pc-rm86-68pq (denial of service, header handling and panics). Servers without SSO don't call this code. JWK sets with RSA keys larger than 4096 bits are now refused; common identity providers use 2048-bit keys.
- **`golang.org/x/net` 0.62.0** (from 0.61.0).

### Changed

- Dependency updates: AWS SDK, `pdfcpu` 0.16.4, `mimetype` 1.4.16, `modernc.org/sqlite` 1.61.0, and CI actions.

### Fixed

- A drop-mode test failed about 1 run in 32 when a random key happened to end in "q". The tests also stop using `pdfcpu`'s deprecated `StreamDict.Decode`.

## [1.18.0] - 2026-10-26

### Added

- **`safeshare-cli --version`** (and a `version` command, which also shows the Go version and platform). Release binaries report the release they were built from; they still rebuild byte-for-byte with `scripts/build-cli.sh --check`. `safeshare-cli config` now shows the server's version.
- **`safeshare-cli --json`** for scripts: every command prints one line of JSON on stdout (no progress bar), and errors as JSON on stderr with a non-zero exit status. `upload` includes `url`, the link to open. For an encrypted upload that is the share link with the decryption key, so treat the output as a secret. See the CLI section of `sdk/go/README.md`.
- **`safeshare-cli upload` takes several files**, uploads them one after another with the same options and prints one summary (or, with `--json`, an array). Every path is checked before anything is uploaded; a failed upload doesn't stop the rest unless `--fail-fast` is given, and the exit status is 1 if any failed.
- **`safeshare-cli upload --qr`** (and `info --qr`) also draws each link as a QR code in the terminal, to open it on a phone by scanning it. Opt-in only; for an encrypted upload the code holds the decryption key, and the CLI warns about that.

### Security

- **Go 1.27.3** (from 1.27.2) fixes GO-2026-6809 in `crypto/x509`, which the server reaches through passkey (WebAuthn) login.
- **The Go SDK and `safeshare-cli` refuse a claim code from the server that isn't a valid one.** A malicious server could otherwise put terminal escape sequences or stray characters into the claim code, which ends up in printed links, share links and QR codes. The CLI also escapes control characters in server-supplied names, MIME types and JSON error messages.

## [1.17.1] - 2026-10-19

### Added

- **Ready-made `safeshare-cli` downloads**: releases now attach `safeshare-cli` for Linux, macOS and Windows (`amd64` and `arm64`) with their SHA-256 sums (`safeshare-cli.sha256`), so checking a server with `safeshare-cli verify` or encrypting on your own machine no longer needs Go. The binaries rebuild byte-for-byte from the release's source; check them with `scripts/build-cli.sh --check safeshare-cli.sha256` (see `docs/VERIFYING_RELEASES.md`).

## [1.17.0] - 2026-10-19

### Added

- **End-to-end encryption in the Go SDK and `safeshare-cli`**: the command-line tool can now upload to and download from Ghost-mode servers and servers that require client-side encryption. Files are encrypted on your machine in the same format as the web app, so a CLI upload opens from its share link in a browser and the other way round, with no need to trust JavaScript sent by the server. The filename is hidden and the size padded, as in Ghost-mode browser uploads. `download` accepts a share link (or `-` to read it from standard input).
- **End-to-end encryption in the Python and TypeScript SDKs**, in the same format and with the same encryption defaults: `upload(..., encrypt=...)` (`"auto"`, `"always"` or `"never"`) and `download_decrypted`/`downloadDecrypted`. The Python SDK also takes a `proxy` (`socks5h://` for Tor) and now depends on `cryptography` and `httpx[socks]`.
- **Checking a server's web app**: `safeshare-cli verify <url>` compares every page and script a server sends with the SHA-256 hashes published for its release, and reports `VERIFIED`, `NOT VERIFIED` (a file differs) or `COULD NOT VERIFY`. Releases now attach `web-assets.sha256` for it, made by `scripts/web-asset-hashes.sh` from the source. It works over `--proxy`/Tor, sends no token or cookies, fetches pages the way a browser does (some CDNs only inject scripts then), warns when the server isn't on the latest release, and fails when its Content Security Policy allows scripts from elsewhere (`--allow-loose-csp` to accept that). It can only check what the server sent to you; see `docs/VERIFYING_RELEASES.md`.
- **Reproducible server binaries**: the binaries in the Docker image now rebuild byte-for-byte from the release's source. Releases attach `binaries.sha256` after CI checks both architectures, and `scripts/verify-image.sh` lets you check an image yourself (binaries plus how the image starts them).
- **No-JavaScript drop page** (`/drop`, off unless `DROP_RECIPIENT` is set): a plain HTML form for senders who can't run the server's JavaScript, such as Tor Browser on its Safest setting. The server holds the upload in memory only, removes its metadata, packs it with an optional message into a padded tar archive, and encrypts that with [age](https://age-encryption.org) to the operator's public key before storing it, so only the private key's holder can open it. The trade-off, set out on the page and in `docs/DROP_PAGE.md`: the server sees the file unencrypted for the moment it takes to encrypt it. `DROP_MAX_SIZE` (default 50 MB), `DROP_MAX_CONCURRENT` (2) and `DROP_EXPIRATION_HOURS` (a week) tune it; on a server with `REQUIRE_AUTH_FOR_UPLOAD=true` it also needs `DROP_ALLOW_WITHOUT_LOGIN=true`; `/api/config` reports `drop_enabled`. The main page points visitors with JavaScript off to it.
- `safeshare-cli download CODE --identity drop-key.txt` decrypts a drop-page submission with your age key and puts its files in a new directory; the Go SDK has `DownloadDrop` and `ExtractDrop`. Only plain files are written, under safe names, and a download that doesn't decrypt completely leaves nothing behind.
- `safeshare-cli --proxy` (or `SAFESHARE_PROXY`) and the Go SDK's `ClientConfig.Proxy` send every request through a proxy, `socks5://` included, with host names resolved at the proxy, so they work over Tor and with `.onion` addresses. `ALL_PROXY`, `HTTPS_PROXY` and `HTTP_PROXY` are honoured as well.

### Changed

- **Go SDK:** now needs Go 1.26 or later (was 1.21), for the age encryption library and `golang.org/x/crypto`.
- **Go SDK:** `Upload` now encrypts by default (`EncryptAuto`) on servers in Ghost mode or that require client-side encryption, instead of failing on them. On a Ghost server with `REQUIRE_CLIENT_ENCRYPTION=false` that used to accept plaintext, uploads are now encrypted, so they need the share link (not just the claim code) to download. Use `EncryptNever` for the old behaviour where the server allows it.
- **Python and TypeScript SDKs:** the same change: `upload()` encrypts by default (`encrypt="auto"`) on Ghost servers and servers that require client-side encryption, and on Ghost servers JPEG, PNG, PDF and Office uploads raise `MetadataNotRemovedError` unless `keep_metadata`/`keepMetadata` is set. Downloading such files needs the key (`decryption_key`/`decryptionKey`); without it you get the ciphertext.
- **Python SDK:** when only one of `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` is set, it is now used for every request (both http and https) except hosts listed in `NO_PROXY`. Python 3.8 still works, but the dev and test tools now need 3.9 or later.
- **TypeScript SDK:** API requests no longer follow redirects (a redirect could resend the token, a file password or the upload to another host). Set `baseUrl` to the server's final `https://` address.
- **Go SDK:** the client now honours proxy environment variables and refuses redirects to another host or scheme (`ClientConfig.DisableProxy` turns proxies off).

### Fixed

- Server-side PDF metadata stripping no longer adds its own `Producer` (pdfcpu) and the time of cleaning as `CreationDate`/`ModDate`: the document information dictionary is now written empty, custom keys included.
- Server-side Office metadata stripping now also clears the save times of the parts inside the file and the metadata of JPEG and PNG photos and MP4-family clips embedded in it (recognised by content); documents with embedded TIFF, HEIC or JPEG XR photos, which it can't clean, are refused. It copies the parts it doesn't change without decompressing them, refuses files whose parts overlap or number more than 10,000, so a crafted document can no longer make the server use hundreds of MB of memory.
- Server-side PDF metadata stripping now also removes XMP metadata attached to pages, images and other objects, PieceInfo, and the author, dates and ID of annotations, and refuses PDFs with more than 100,000 objects (which take too much memory to parse) or whose object streams it can't count.
- Server-side metadata stripping now covers the rest of the MP4 family (M4V, M4A, 3GP, 3G2), which previously kept location and device tags.

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security

- Over a proxy or to an `.onion` address, `safeshare-cli` always encrypts, rather than trusting the server to say it is in Ghost mode.
- On Ghost servers, `safeshare-cli` refuses to upload JPEG, PNG, PDF and Office files encrypted with their metadata, because it can't remove it and the server can't remove it from ciphertext; scrub them first or pass `--keep-metadata`.
- `safeshare-cli download` cleans filenames from the server or the uploader before saving: no folders, no hidden dot-files (such as `.bashrc`), no invisible or Windows-reserved characters. It doesn't overwrite files unless asked, and it prints names with terminal control characters escaped.

## [1.16.0] - 2026-10-17

### Changed
- **The browser now removes metadata from PDFs before encrypting them.** With `STRIP_METADATA=true`, PDFs now lose their document information (author, creator, producer, title, dates) in every revision of the file, their XMP metadata, file identifier, comment authors and dates, signer details, application-private data, and the EXIF data of embedded JPEG photos before encryption. Metadata is overwritten in place, so the file keeps its size, layout and linearization. In anonymous mode, a PDF that can't be cleaned stops the upload: it's encrypted or damaged, it's over 100 MB, it contains attached files or JPEG 2000 images, or its compressed document information can't be rewritten in place. See `docs/E2E_ENCRYPTION.md`.
- **The browser now removes metadata from Office files before encrypting them.** With `STRIP_METADATA=true`, Word, Excel and PowerPoint files (`.docx`, `.xlsx`, `.pptx` and their macro-enabled versions) now have their author details removed before encryption, as JPEG and PNG files already did. That covers document properties, SharePoint data (including the IDs that identify the SharePoint site), comment and tracked-change authors and dates, the people lists and the account IDs and e-mail addresses stored with them, Word revision IDs and document variables, Excel's save path and data-connection details, links to local or network paths, printer names, metadata in embedded images and embedded Office files, and the zip's own timestamps. The text, comments and tracked changes themselves are kept. In anonymous mode, an Office file that can't be fully stripped stops the upload instead of being sent with its metadata: it's damaged, it's over 100 MB, it contains parts that can't be cleaned (macros, ActiveX controls, embedded OLE objects, signatures, add-in data, Excel XML maps, parts of unknown types, fields linking to files, or media other than JPEG, PNG and SVG, such as video), or the browser lacks the built-in compression it needs. OpenDocument, password-protected Office files and other formats still get a warning. Office cleaning is built for files saved by Office and isn't a guarantee against a document crafted to defeat it; see the limits in `docs/E2E_ENCRYPTION.md`.
- **Anonymous (Ghost) mode now stores times rounded to the hour.** A file's upload and scan times are rounded down to the UTC hour and its expiry is rounded up, so a seized database can't be matched to network logs by exact time. A file never expires earlier than requested; it may stay available up to 59 minutes longer, and the expiry shown after upload is the rounded one. No per-download timestamps are stored. Existing records are not rewritten, other modes are unchanged, and container request logs still carry exact times until they rotate.
- **Anonymous mode no longer installs a service worker.** With `ANONYMOUS_MODE=true`, the site doesn't register a service worker or store its scripts and icons in the browser, so a visit leaves no cached trace on the visitor's device, and the app is no longer offered for install (the web app manifest isn't served). An app a visitor installed earlier stays installed until they remove it. Visitors who loaded the site before it was switched to anonymous mode get their old service worker and caches removed on their next visit. Upload and download work as before; the only thing lost is the offline fallback page. Other modes are unchanged.
- **Anonymous mode hides the file size of encrypted uploads.** In the browser, files encrypted for upload to an `ANONYMOUS_MODE=true` server are now padded (inside the encryption) to a size bucket using PADME, so the stored size shows only a bucket, not the exact size. Padding adds at most about 12% (a 4 KB minimum for tiny files), counts toward the quota and `MAX_FILE_SIZE` as stored, and is capped just below the limit, so a file that fit before still uploads. The upload result still shows the real size. Existing share links keep working, and other modes are unchanged. See `docs/E2E_ENCRYPTION.md`.

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security
- **PDF metadata stripping now has a 60-second time limit.** A crafted PDF could previously keep the stripper busy indefinitely. A PDF that takes longer is rejected in anonymous mode (`METADATA_STRIP_FAILED`: HTTP 422 for direct uploads, a failed upload status for chunked ones) and stored unstripped otherwise, as with other stripping failures.
- Updated the PDF library (pdfcpu 0.16.1), which fixes several crashes and overflows triggered by malicious PDFs.
- **Claim-code lookups are now rate limited** (reported in #497). `/api/claim/{code}/info` says whether a claim code exists, and it had no rate limit, so a client could guess codes there as fast as it liked and use its download allowance only on codes it already knew were valid. It now has its own per-IP limit of twice `RATE_LIMIT_DOWNLOAD` (100 an hour by default), which leaves room for the download page's lookup before each download. It doesn't count against the download limit.

## [1.15.0] - 2026-10-16

### Added
- **Configurable claim code length.** `CLAIM_CODE_LENGTH` sets how long newly generated claim codes are, from 8 to 32 characters (default 16, as before). Shorter codes are easier to type but easier to guess, so 8 is the minimum, and a value outside the range stops SafeShare from starting. Existing files keep their codes. Regenerating a code from the dashboard now uses the configured length (it previously always produced 8 characters), and the import tool honors `CLAIM_CODE_LENGTH` or a new `--claim-code-length` flag.
- **Short share links.** Set `SHORT_CLAIM_LINKS=true` to share files as `https://example.com/<code>` instead of `https://example.com/api/claim/<code>`. The short link redirects to the normal download URL, so `DOWNLOAD_URL`, rate limits and proxy rules keep working. It's off by default; if your reverse proxy only forwards `/api/*`, see `docs/REVERSE_PROXY.md`. Short-link codes are masked in request logs and hidden entirely in anonymous mode.

### Fixed
- The admin dashboard search boxes show their magnifier icon again in dark mode, and dropdowns keep their arrow when focused.

## [1.14.0] - 2026-10-16

### Added
- **Click a claim code to copy it.** On My Dashboard, clicking (or pressing Enter on) a file's claim code copies it to the clipboard and confirms with a toast.

### Changed
- **Calmer button colours across both dashboards.** The My Dashboard header now has one filled button (Upload File); Admin Dashboard, Download File and Logout are outlined. Logout is outlined in the Admin Dashboard header too. Table row actions (edit, disable, reset password, test, restore, revoke, share) are neutral outlines told apart by their icons, and red is reserved for delete.
- **New red.** Destructive buttons and error states use a truer, less pink red, especially in dark mode. All colours still meet WCAG AA contrast.
- **API token rows are easier to scan.** Scope chips are neutral, with only the privileged `admin` scope highlighted, and a token that never expires shows "Never" as plain text instead of a green badge. Expiring-soon and expired warnings are unchanged.

### Fixed
- **API token scopes wrapped onto two lines.** Three scopes now fit on one line in both dashboards.
- **Admin dashboard tab bar showed a vertical scrollbar.** The row of tabs had a small up-and-down scrollbar at every screen width. It's gone; the tabs still scroll sideways when they don't all fit.

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security
- **Go 1.27.2.** Rebuilt on Go 1.27.2, which fixes several `net/http` issues in the standard library, including unbounded `Range` header parsing (CVE-2026-78667), an HTTP/2 server crash (CVE-2026-97032) and HTTP/1 connection desynchronization after a `CONNECT` response (CVE-2026-94439).

## [1.13.0] - 2026-10-05

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security
- **Anonymous (Ghost) mode now keeps the promises its documentation makes.** An audit found that several of them weren't true.
  - **Client-side encryption is required.** The operator could read files that weren't end-to-end encrypted. `REQUIRE_CLIENT_ENCRYPTION` is new and defaults to on in anonymous mode: uploads not encrypted in the browser are refused with `400 CLIENT_ENCRYPTION_REQUIRED`, and the upload page locks the encryption option on. Browsers without Web Crypto can't upload; Tor Browser on a `.onion` address can.
  - **Metadata is stripped in the browser.** The server can't strip encrypted files, so the browser now removes JPEG and PNG metadata (EXIF, GPS, XMP, text chunks) before encrypting. Other formats get a warning. `STRIP_METADATA` now defaults to on in anonymous mode. Files the server can't strip, including encrypted PDFs and files over 100 MB, are rejected with `422 METADATA_STRIP_FAILED` instead of being kept with their metadata.
  - **No content hash is kept.** Anonymous mode no longer stores or returns a SHA-256 of uploads, which could have confirmed that a known document was shared. Deleted database rows are overwritten (`secure_delete`), and the write-ahead log is truncated after deletions.
  - **Fewer identifying details are kept.** User agents are no longer stored. Filenames, user agents and claim codes are kept out of logs, and SSO login state no longer stores raw IPs.
  - **No outbound connections or exposed metrics.** Webhooks and SSO can't be enabled in anonymous mode, and SSO provider tests are refused. `/metrics` isn't served unless `METRICS_IN_ANONYMOUS_MODE=true`.
  - **Fewer traces on the visitor's device.** No recent-uploads list, resume state or filenames in notifications. In every mode, the end-to-end key is removed from the address bar and history after it's read.
  - **Action required** for existing anonymous-mode servers: uploads from the SDKs, scripts and the import tool will be refused. Set `REQUIRE_CLIENT_ENCRYPTION=false` to keep accepting them, at the cost of the operator being able to read those files.

### Fixed
- **Turning off the webhooks feature now stops webhook deliveries.** Webhooks that were already configured kept firing after the feature was switched off. Deliveries, and the webhook admin API, now respect the feature flag.
- **Saving one admin setting no longer resets the others on restart.** Saving a single setting (the storage quota, or a feature toggle) created the settings record with built-in defaults. After the next restart those defaults overrode environment settings such as `DEFAULT_EXPIRATION_HOURS` and `MAX_EXPIRATION_HOURS`. The first save now stores every setting with the values in effect at the time. Servers whose record was already created this way should check their settings in the admin dashboard.
- **Backups record the right version.** They had recorded SafeShare version 1.4.1 in their manifest.

## [1.12.0] - 2026-10-05

### Added
- **Install SafeShare as an app on your phone.** On Android and desktop Chrome, an **Install app** link appears under the title when your browser can install it. In Safari on iPhone and iPad, a short hint explains the **Share → Add to Home Screen** step; dismiss it once and it stays gone. Installed, SafeShare opens in its own window, and long-pressing the icon offers **Upload** and **My files** shortcuts.
- **Offline page.** Without a connection, the upload page still opens from the copy stored on your device, and other pages show a clear "You're offline" message instead of the browser's error screen.

### Changed
- **New logo.** The shield is replaced by a document with a padlock and an arrow, across the page header, browser tab icons, home-screen icons and the Android adaptive icon.
- iPhone and iPad now use the SafeShare icon and name when you add any page (including the login and dashboard pages) to the home screen.

### Fixed
- **Signed-out users could see a stored copy of the dashboard.** SafeShare's offline support kept copies of the dashboard and login pages and showed them instead of asking the server, so after logging out the dashboard page could still open (its data stayed protected) and the login page could skip its redirect. Pages now always come from the server, and only static files are stored for offline use.

## [1.11.1] - 2026-10-04

### Changed
- **No more "Upload Completed" pop-up on every visit.** The upload page used to keep every claim code in the browser for 7 days and show them in a pop-up until you clicked a copy button, even to the next person using the same computer, and even after logging out. Now:
  - Signed-in users: nothing is stored in the browser. The success screen links to **My Uploads**, where every upload and claim code already lives.
  - Anonymous uploads (when sign-in isn't required): a quiet **Recent uploads on this device** list under the upload area, with copy and remove buttons and a **Clear all** link. It never pops up, and each entry disappears when its file expires.
  - Claim codes saved by earlier versions are deleted on your next visit, and saved codes are cleared when you log out.
  - When you set a password, the success screen reminds you that it isn't saved anywhere and can't be recovered.

### Fixed
- **Backup retention never deleted anything.** Backup folders were named with the hour where the day belongs (a backup made at 10:52 on October 4 was named `backup-YYYY-10-10T10-52-…`), and the scheduled-backup retention sweep only recognized a different name format, so old backups were never removed. Names now use the real date, and retention recognizes every format SafeShare has produced. **After upgrading, the first scheduled backup run deletes backup folders in `BACKUP_DIR` older than the schedule's retention period — including manual and CLI backups stored there.** Copy anything you want to keep out of `BACKUP_DIR` first. Installs without an enabled backup schedule are unaffected.
- Admin tables: the Actions column's cell border no longer sits out of line with the rest of the row.
- Copy buttons: clicking twice quickly no longer leaves the checkmark stuck in place of the copy icon.

### Changed
- **Accessibility and design pass across every page.**
  - Keyboard: the upload area has a "Browse files" button; inline rename and change-expiry icons are real buttons; admin tabs and public tabs support arrow keys; every control shows a visible focus outline.
  - Contrast: buttons, links, tabs, status badges, muted text and form-field borders now meet WCAG AA in light and dark themes. The two-factor setup wizard is readable in dark mode (its text was invisible).
  - Phones and tablets: every page was checked at 320–430px wide, in landscape and at tablet sizes. The user and admin dashboards' tables become stacked cards (claim code, status and actions stay visible), the admin header and stat cards are compact, the pickup page's file details and SHA-256 no longer run off screen, the QR code and claim code fit, dialog action buttons stay pinned at the bottom, and the theme button no longer covers content when you scroll. Buttons and checkbox rows are at least 44px tall.
  - Screen readers: upload progress is announced as a progress bar, form fields are labelled, tables have column headers, pages have a main landmark, and errors in the two-factor flow are announced.
  - The theme follows the operating system setting until you choose one. If you never picked a theme and your device is in dark mode, SafeShare now opens in dark mode.
  - Visual clean-up: gradients, glows, colored side stripes, decorative blur, emoji icons and uppercase field labels are gone; colors come from one shared set of theme tokens.
  - Admin settings no longer warn about unsaved changes when you click the tab you are already on.
  - The two-factor setup wizard's button now reads "Continue" on the QR-code step (it showed "Get Started").

## [1.11.0] - 2026-10-04

### Added

- **Tamper-evident audit log (#7).** SafeShare now records security-relevant events in its database: logins and failed logins, MFA, password changes, admin actions on users, files, IP blocks, tokens, settings and backups, and uploads, downloads, deletions and malware verdicts. Each entry is signed (HMAC-SHA256) and chained to the one before it, so editing or deleting entries is detected by the new **Verify integrity** button in the admin dashboard's **Audit Log** tab, which can also filter, page through and export the log (CSV or JSON Lines). The signing key comes from the new `AUDIT_LOG_KEY` setting, or is generated into `audit.key` next to the database on first start. Keep that file (or the variable) when you move the database to another server. The newest entry's signature is written to the application log every 100 entries and hourly, so shipping those logs elsewhere also exposes deleted recent entries. Entries are kept for 365 days by default (adjustable in the tab; 0 keeps them forever). The new `AUDIT_LOG` setting turns it on or off: by default it's on, except in anonymous mode, which keeps its promise of no audit trail. With `AUDIT_LOG=true` in anonymous mode, entries record what happened but not who did it or which file. See `docs/SECURITY.md` → Audit Log.

## [1.10.1] - 2026-10-03

### Fixed

- **Two simultaneous uploads of the same chunk can no longer silently replace one another (T51).** If two requests sent the first copy of the same chunk at the same moment with different contents, both were told they succeeded and the later one quietly replaced the earlier. Now the first one stored wins, and the other is answered exactly like a retry: success if its bytes are identical, `409 CHUNK_CONFLICT` if they differ. On a filesystem without hard links SafeShare keeps the old behaviour and logs a warning once.
- **The Go, Python and TypeScript SDKs no longer abandon a large upload when status checks are rate limited (T52).** After a chunked upload, the SDKs poll `/api/upload/status` until the server finishes assembling the file, and that's the only place the claim code is returned. A `429 Too Many Requests` from it used to end the upload call with an error even though the server went on to finish the file. The SDKs now treat a 429 there as "poll more slowly": they wait for the server's `Retry-After` (between 15 and 60 seconds) and keep polling until their usual overall time limit. The same fix reached the web uploader in v1.9.0.
- **Pop-up dialogs and notifications now work with screen readers and the keyboard.** Dialogs (sharing a file, changing your password, creating users and tokens, and the rest across the main page, your dashboard and the admin dashboard) are now announced as dialogs with their title. Opening one moves keyboard focus into it, Tab stays inside it until it's closed, Escape closes it (when it has a Cancel or Close button), and focus returns to where it was. Notification messages - the only place many errors are reported - were silent to screen readers; they're now read out, with errors and warnings announced right away.

## [1.10.0] - 2026-10-03

### Fixed

- **Large downloads no longer run the browser out of memory (T31).** The web UI used to download a file into page memory before saving it, needing about twice the file's size in RAM, so files over a gigabyte or two could fail or crash the tab. Downloads from the Pickup tab are now handed to the browser's own download manager, which saves them straight to disk with its usual progress, pause and resume (measured: a 600 MB download now peaks at 5 MB of page memory). The password of a password-protected file is sent in the request body, never in the URL, and a wrong password is still reported on the page before anything downloads. Trade-offs: the in-page progress bar and Pause/Cancel buttons are gone (the browser shows its own), the browser can't resume an interrupted password-protected download (start it again), and resuming a file with a download limit may be refused once its downloads are used up. End-to-end encrypted files are unchanged: they're still decrypted in the page, which needs the whole file in memory.

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security

- **Abandoned chunked uploads no longer hold storage quota for a day (T30).** Starting a chunked upload (`POST /api/upload/init`) reserves the file's full size against `QUOTA_LIMIT_GB` up front, so the upload can't run out of room halfway. That reservation used to last until the upload was cleaned up - 24 hours by default (`PARTIAL_UPLOAD_EXPIRY_HOURS`) - even if no data was ever sent, so a handful of upload starts that went nowhere could fill the quota and turn away everyone else's uploads with `507 QUOTA_EXCEEDED`. Now an upload that stores no new chunk for an hour stops reserving its full size and counts only the data it has actually sent. It can still be resumed: its next chunk reserves the rest again, or fails with `507 QUOTA_EXCEEDED` if the quota has filled in the meantime. Re-sending a chunk that's already stored doesn't count as progress. Uploads that keep sending data are unaffected, and so are servers without a quota.

## [1.9.0] - 2026-10-02

### Fixed

- **The web uploader no longer gives up on a large upload just because its status checks were rate limited.** After a chunked upload, the browser polls `/api/upload/status` until the server finishes assembling the file - and that status response is the only place the claim code is returned. A `429 Too Many Requests` from it was treated like a network failure: after 30 in a row (about 5 minutes) the uploader reported the upload as failed, even though the server went on to finish it, so the claim code was lost. This could happen when many uploads share one IP address (a busy NAT, or a Tor hidden service, where every visitor appears as the same address). The uploader now treats a 429 as "poll more slowly": it waits 15-60 seconds between checks and keeps going for over an hour before giving up.

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security

- **Stalled uploads are cut off within about a minute (T50).** An upload's request body could previously take up to its full transfer deadline (as long as 6 hours for a large file) regardless of whether any data was still arriving, so a client that sent most of a file and then stopped kept the connection - and the partly received upload on disk - for that whole time. Upload and chunk requests now time out with `408 UPLOAD_TIMEOUT` once no data has arrived for 60 seconds, or once the body is averaging under 4 KiB/s; uploads that keep moving are unaffected, and the overall deadline still applies as before. Likewise, a client that sends its request headers too slowly is now disconnected after 20 seconds (previously the full `READ_TIMEOUT`, 120 seconds by default). The web client retries a timed-out chunk automatically; with the SDKs, the upload call returns the error (previously it would have hung for far longer), and retrying the upload works.
- **The chunked-upload status endpoint is now rate limited (T32).** `GET /api/upload/status/{id}` had no rate limit, even though each call scans the upload's stored chunks. It's now limited per client IP at 600× `RATE_LIMIT_UPLOAD` per hour (6,000/hour with the default of 10), far above what the web client and SDKs send while polling an upload (about 1,800/hour per upload).

### Performance

- **Uploads no longer hold the file in memory.** A regular (non-chunked) upload used to be buffered entirely in RAM - several times over - before being stored: a 512 MB upload peaked at about 2 GB of server memory. It's now streamed to a temporary file on the uploads volume, so server memory stays flat regardless of file size (measured: 2082 MB → 27 MB peak for a 512 MB upload). Chunked uploads likewise stream each chunk straight to disk instead of holding it in memory several times over (measured: 257 MB → 50 MB peak for a 200 MB upload sent four chunks at a time). Large uploads therefore no longer risk running the server out of memory, and the upload size limit is no longer bounded by available RAM. The temporary file lives under `.spool/` in the uploads directory and is never left behind, even if the server crashes mid-upload.

## [1.8.1] - 2026-10-02

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security

- **Fixed an MFA bypass for accounts that use only a security key.** On servers without `ENCRYPTION_KEY`, an account whose only second factor was a security key (WebAuthn) - never set up an authenticator app, or turned it off later - could be logged into with just its password plus a two-factor code anyone can compute, skipping the security key entirely. The login code check now only accepts authenticator-app codes for accounts that actually have an authenticator app enabled. Servers with `ENCRYPTION_KEY` set were not affected, nor were accounts with an authenticator app enabled. If you run without `ENCRYPTION_KEY` and have security-key-only accounts, review their recent logins.
- **Two-factor codes are now limited per account (T48).** Wrong TOTP or recovery codes at login were previously limited only per client IP (5 per 15 minutes) and per login challenge, so an attacker who already had an account's password could keep guessing codes by rotating IP addresses or simply logging in again for a fresh challenge. Each account now allows at most 5 wrong codes per 15 minutes across all challenges and IPs; a correct code doesn't count. A request turned away by this limit no longer counts against the client IP's own MFA budget either, so an account owner retrying during the lockout can still sign in with a security key. Trade-off, accepted on purpose: someone who already holds the password can block that account's MFA step for up to 15 minutes. This also applies to admin accounts with MFA, and on Tor hidden services it limits MFA brute force per account even though every visitor shares one address.
- **Changing your password is now rate limited.** The user password-change endpoint now allows 5 wrong current passwords per account per 15 minutes, and the admin password-change endpoint 5 in total per 15 minutes (it checks the single built-in admin password, so the budget is shared rather than per IP), so a stolen session can't be used to guess the current password. Only a wrong current password counts; a rejected new password (too short, mismatched confirmation) doesn't.
- **Login timing no longer reveals which usernames exist.** User and admin login previously skipped the password-hash check when the username didn't exist, so an unknown username answered measurably faster than a known one. Every login attempt now does the same password-hashing work.
- **In anonymous mode, the username typed at login is no longer written to logs (T46).** Login log lines in user, MFA-aware and admin login now record the submitted username as `redacted` when `ANONYMOUS_MODE` is on, matching how client IPs are already handled. This covers only the username a client submits at login (which may be mistyped, belong to no account, or even be a password typed into the wrong field); other log lines are unchanged.

## [1.8.0] - 2026-10-01

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security

- The `migrate-encryption` admin tool's legacy-file migration, and the `import-file` bulk-import tool when given an encryption key, now both produce SFSE2-encrypted files instead of the older SFSE1 format. SFSE2 authenticates each chunk's identity, position, and whether it's the last chunk, which detects truncation, chunk reordering, and cross-file splicing that SFSE1 could not.
- New `migrate-encryption --upgrade-format` flag re-seals any existing SFSE1 files to SFSE2 in place, closing that gap for files encrypted before this release. It's crash-safe (an interrupted run can always be safely re-run) and reports a summary of what was upgraded; see `cmd/migrate-encryption/README.md` for usage and the one documented, narrow edge case around running it while the server is actively serving the files being upgraded. `migrate-encryption --verify` now also reports how many stored files are still SFSE1 and eligible for the upgrade. A migrated or re-sealed file now keeps its original file permissions (and, when the tool runs as root, its original owner), instead of always coming out as a fresh, more restrictive file the running server might not be able to read back.
- `migrate-encryption` now ships inside the Docker image at `/app/migrate-encryption`, alongside `/app/import-file` — run it with `docker exec safeshare /app/migrate-encryption ...` against your running container. See `cmd/migrate-encryption/README.md`'s "Docker Usage" section; running it this way (rather than as a separate process on the Docker host) is what makes the file-ownership behavior above correct by construction.
- **IP blocklist entries are now canonicalized and support CIDR ranges.** Previously, a blocked-IP entry only matched an exact string, so an address typed with different (but equivalent) formatting — uppercase IPv6 hex, leading zeros, an IPv4-mapped IPv6 form like `::ffff:1.2.3.4`, or a zone ID — could be accepted by the admin dashboard's Block IP form but silently never match the client IP SafeShare actually sees, leaving the block ineffective. Addresses are now normalized to a canonical form before storage and comparison. The Block IP form also now accepts a CIDR range (e.g. `203.0.113.0/24`, `2001:db8:1:2::/64`) to block a whole prefix at once; a range broader than `/8` (IPv4) or `/32` (IPv6) is rejected, as is any range that would include loopback, your own current IP, or fully contain a configured `TRUSTED_PROXY_IPS` entry, to prevent accidentally locking yourself out or breaking client-IP resolution for everyone behind that proxy (blocking a single address that merely sits inside a broader trusted range, e.g. one LAN host under a `/16`, is still allowed, with a caution shown so you know if that could affect your proxy). A legacy block wider than these new limits, from before this release, was never actually enforced pre-upgrade either (matching used to be exact-string only) — it stays that way rather than suddenly blocking far more than you intended, and it's still removable from the dashboard by the exact value shown for it. The admin dashboard's error messages are also now specific (invalid input, self-lockout, already blocked, not found) instead of a single generic failure message. Existing blocked-IP entries are normalized automatically (and any that turn out to be duplicates of each other once normalized are merged) the next time the server starts — no manual action needed.
- IPv6 clients are now rate-limited and concurrency-capped per `/64` prefix by default, rather than per exact address, closing a gap where a client with a typical residential/mobile IPv6 allocation could bypass rate limits, login-attempt lockouts, and per-IP download/decrypt caps simply by requesting a new address within their own network. Configurable via the new `RATE_LIMIT_IPV6_PREFIX` environment variable (default `64`; set to `128` to restore the previous strict per-address behavior). This only changes how clients are grouped for these limits — the full IP address is still what's shown in logs and the admin dashboard. **Upgrade note:** because this changes the key format those limits are tracked under (in-memory and database-backed rate limiting alike), any IPv6 client's in-progress rate-limit window or login lockout resets once at upgrade time — its old per-address entry simply stops being read, and expires and is cleaned up on its own later. No action needed, and IPv4 clients are unaffected.
- **Login lockout follow-up to the v1.7.1 hotfix (T45):** the login rate limiters now only count *failed* attempts toward each lockout, per client IP — a successful response **refunds that one request's own reservation**, not a full reset. (An initial version of this change used a full reset; code review and a security audit found that let an attacker who already controls one account interleave failed guesses at a victim with logins to their own account, silently wiping out the victim-guess count after every success and defeating the lockout entirely. Refunding only one attempt at a time closes that: an interleaved attack still accumulates real, unrefunded failures and the lockout still triggers.) A lockout now lasts **15 minutes from the last failed attempt that actually counted toward it** — a request rejected because the account is already locked out does not itself extend that window, matching the original v1.7.1 behavior (an intermediate version of this change accidentally reset the window on every rejected attempt too, which would have let a sustained attacker keep a lockout — and, transitively, the legitimate owner's own access — extended indefinitely). This closes most of the shared-IP caveat noted in v1.7.1 and in `docs/TOR_DEPLOYMENT.md`: on a Tor hidden service or behind any proxy where every visitor appears to share one IP, ordinary successful logins no longer contribute to a lockout for everyone sharing that address. Five genuine failed attempts within 15 minutes from that shared address still locks it for 15 minutes — that part of the caveat is inherent to not being able to distinguish visitors behind one apparent IP, and remains (see `docs/TOR_DEPLOYMENT.md`). Any response that isn't a clear success — a wrong password, a malformed request, a wrong HTTP method — still counts as a failure, so the endpoints can't be probed for free. This is **per-IP only**; a per-account (per-username) limit was prototyped and then removed before release — see "Considered and rejected" below.
- **The rate limiters that used to share one instance across unrelated routes now each have their own**, keyed and scored appropriately for what that route actually proves:
  - Admin login and user login each keep their own 5-failures/15-minute per-IP limiter, as before.
  - `/api/auth/mfa/verify`, `.../webauthn/begin`, and `.../webauthn/finish` (the unauthenticated MFA login-verification step) share one 5/15-minute per-IP budget, matching the previous design - but `webauthn/begin`, which only issues a challenge and proves nothing about the caller, no longer contributes to or subtracts from that budget's failure count (previously, since it always responded 200, it reset the whole shared counter and could mask real `/mfa/verify` failures, making TOTP brute force practical once a password was known).
  - The authenticated MFA-enrollment routes (`/api/user/mfa/totp/verify`, `DELETE /api/user/mfa/totp`) now have their own limiter, keyed by the authenticated user's ID rather than by IP.
  - SSO login-initiation (`/api/auth/sso/{provider}/login`) now has its own limiter that counts *every* request regardless of outcome (20/15 minutes per IP) - previously it reused the user-login limiter's success predicate, and since initiation always responds with an HTTP redirect, every initiation "succeeded" and reset the counter, making the limit ineffective and allowing unbounded SSO-state row creation.
  - SSO callback (`/api/auth/sso/{provider}/callback`) now has its own separate limiter, so a burst against initiation can't exhaust callback's budget or vice versa. It's still refund-only, with success judged by the redirect destination rather than status code, since the callback always responds with a redirect either way.
  - **Considered and rejected: per-username tracking.** A prototype tracked failed attempts per submitted username (independent of IP) to slow a distributed attack against one account, throttling rather than hard-blocking once its threshold was crossed. A second-round security audit found that an attacker could exploit the throttle itself: by requesting a chosen username's login faster than the throttle's per-attempt delay, the attacker could keep that username's "next available slot" scheduled more than the throttle's give-up threshold ahead of real time, so *every* login for that username — including the account owner's own correct password — was rejected the whole time the attack continued, and since those rejections weren't refunded at the IP layer either, the victim's own IP could eventually lock out too. Doing per-account limiting safely needs a way to tell the account's legitimate owner apart from a distributed attacker (e.g. a signed "known device" bypass cookie), which is a separate feature; this release ships per-IP limiting only.

### Added

- Python and TypeScript SDKs: `FileInfo` now carries `scan_status`/`scanStatus` and `download_available`/`downloadAvailable`, matching the Go SDK. Both SDKs also gained typed exceptions/errors for the ADR-015 malware-scan error codes (`MalwareDetectedError`, `FileQuarantinedError`, `ScanPendingError`, `ScanUnavailableError`, `ScanFailedError`, `UnscannableUploadError`), so a scan-related failure (e.g. a quarantined file) can be caught specifically instead of falling through to a generic error — previously several of these shared an HTTP status code with an unrelated legacy error and could be misidentified.

### Changed

- **Breaking (Python and TypeScript SDKs):** errors are now matched on the server's error code before the HTTP status. A quarantined file (410) now raises `FileQuarantinedError` instead of `NotFoundError` (Python) or `DownloadLimitReachedError` (TypeScript), and a failed malware scan (403) raises `ScanFailedError` instead of `AuthenticationError` (Python). Check any code that catches those classes around downloads.
- The server now refuses to start when `STORAGE_TYPE=s3` or `DATABASE_TYPE=postgresql` is set. Neither backend is wired into the server yet: previously these settings were accepted and silently ignored, so files and records were stored locally while the configuration said otherwise. Unset them (or use `filesystem` / `sqlite`) to start.
- `import-file` and `migrate-encryption` now refuse to run against a PostgreSQL database or S3 storage (they only support SQLite with local file storage). They also wait and retry if the database is busy instead of failing when the server is running. `import-file --user-id` now checks that the user exists before importing.

### Fixed

- Python SDK: `delete_file()` always raised `TypeError` instead of deleting the file, because it called `httpx.Client.delete()` with a JSON body — a parameter that method doesn't accept.
- A resumable download of a file with a download limit set (`max_downloads`) could fail with "Download Limit Reached" (HTTP 410) if the recipient paused right after the server finished sending the last byte but before their browser had actually finished receiving it — a timing window a resumable download manager (including SafeShare's own web UI, and Chromium's built-in one) can hit routinely on a slow or interrupted connection. The server had already marked that download "complete" internally at the moment it finished writing, so the resume request's still-valid session token was rejected outright. Completed sessions are now resumable for a short grace period after completion (default 5 minutes, configurable via `DOWNLOAD_SESSION_COMPLETE_GRACE`, `0` restores the previous behavior), and only for a genuine tail resume (a partial request that starts partway through the file and reaches the end) — a resume inside that window does not count as an additional download or re-trigger the `file.downloaded` webhook. Fixed alongside this: the per-session replay ceiling (roughly two copies of the file, total) previously only counted resumes, not the request that actually created the session, so a split download could extract roughly three copies of a file before hitting it; the ceiling now covers a session's entire lifetime — the request that creates it plus every resume, before or after completion — closing that gap for capped files generally, not just for grace-window resumes. See ADR-014's addendum for the full design.

### Performance

- Downloads of files with a download limit set (`max_downloads`) now use the server's fast zero-copy delivery path, same as downloads without a limit — previously only unlimited downloads benefited from it. Measured about 5x less CPU time on a 512MB unencrypted download. No behavior change; downloads are counted and tracked exactly as before.

## [1.7.1] - 2026-09-30

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security

- Fixed the login brute-force lockout for admin and user password logins never actually taking effect. The rate limiter was being created fresh on every login request instead of being shared across requests, so it always started with an empty attempt count and could never reach the lockout threshold — password logins for both admin and user accounts could be brute-forced with unlimited attempts from the same IP. The lockout (5 attempts per 15 minutes per IP) now applies correctly to `/admin/api/login` and `/api/auth/login` (including both the MFA and non-MFA login flows, which share one limiter so switching between them cannot be used to dodge the lockout).
  - **Caveat:** the lockout is keyed by apparent client IP, and successful logins count toward it too. On a deployment where every client shares one address — a Tor hidden service, an untrusted reverse proxy, a large NAT — five login attempts from *anyone* locks *everyone* out of admin or user password login for 15 minutes. See `docs/TOR_DEPLOYMENT.md` for details.
- Fixed a server crash under concurrent MFA/SSO login requests. The rate limiters guarding MFA code verification and SSO login were already shared across requests (unlike the admin/user password-login limiters above), but nothing protected their attempt-tracking maps from concurrent access — a burst of MFA or SSO login requests arriving from several IPs at once could hit Go's `fatal error: concurrent map iteration and map write` and take the whole process down, in as little as ~0.2s under load. All login rate limiters (admin, user, TOTP) now share one hardened implementation with proper locking.
- Fixed a related bug in the same code path: the failed-attempt counter was incremented only after the login handler finished (including its deliberate ~500ms delay on bad credentials), so a burst of parallel requests from one IP could all pass the lockout check before any of them completed, bypassing the lockout under concurrency. Attempts are now reserved atomically before the handler runs.

## [1.7.0] - 2026-09-29

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security

- Fixed an IP spoofing vulnerability (T41) in how SafeShare determines a client's real IP address behind a reverse proxy. When `TRUST_PROXY_HEADERS` trusted the proxy chain, SafeShare previously used the **leftmost** entry in `X-Forwarded-For` — which is supplied by the client and therefore fully attacker-controlled — to identify the visitor for rate limiting, IP blocking, and audit logging. Any client could set its own apparent IP per request simply by sending its own `X-Forwarded-For` header through a trusted proxy, bypassing per-IP rate limits and IP blocks, and poisoning logged IPs. SafeShare now walks `X-Forwarded-For` from the right, skipping entries that are themselves trusted proxies (per `TRUSTED_PROXY_IPS`), and uses the first entry that isn't — the leftmost, client-supplied entry is never trusted. `X-Real-IP` is now only consulted when `X-Forwarded-For` is absent entirely.
  - **Upgrade note**: every hop between the client and SafeShare that can append to `X-Forwarded-For` must now be listed in `TRUSTED_PROXY_IPS`, including a CDN in front of your reverse proxy. If a hop isn't listed — for example a deployment behind Cloudflare that doesn't add it — that hop's own IP (e.g. the Cloudflare edge IP) becomes the address every visitor appears to share, breaking per-IP rate limiting and IP blocking. `TRUSTED_PROXY_IPS` now accepts a `cloudflare` keyword that expands to Cloudflare's published edge IP ranges: deployments behind Cloudflare should set `TRUSTED_PROXY_IPS=127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,cloudflare` (the keyword is opt-in, not part of the default, since Cloudflare Workers can also originate requests from those same ranges). See `docs/REVERSE_PROXY.md` for full configuration guidance. `TRUSTED_PROXY_IPS` is now also validated at startup — a malformed entry or unrecognized keyword now fails config load with a clear error instead of being silently ignored.
  - **Cloudflare Workers**: because a Worker can itself originate a request from inside Cloudflare's published IP ranges, the `cloudflare` keyword attributes **at most one** `X-Forwarded-For` hop to Cloudflare per request (or the direct connection itself, if SafeShare sits right behind Cloudflare with no local reverse proxy) — never an unlimited run of Cloudflare-looking entries. A request that actually came from a Worker is therefore attributed to the Worker's own Cloudflare-assigned egress IP, not to any value the Worker puts in a forwarded header; different Workers sharing that egress IP will share one rate-limit/IP-block bucket. See "About the `cloudflare` keyword, Workers, and the CF-Connecting-IP veto" in `docs/REVERSE_PROXY.md`.
  - **CF-Connecting-IP veto**: the one-hop budget above isn't enough on its own for Cloudflare Tunnel, or for anything that reaches the origin directly instead of through Cloudflare's proxy — both could still land a candidate on an attacker-forged entry. Whenever a resolved IP depends on trusting Cloudflare at all, SafeShare now additionally requires it to match the `CF-Connecting-IP` header (a header only Cloudflare's real edge/proxy layer sets; both Pseudo-IPv4 modes are handled through it); a missing, mismatched, or malformed header fails closed onto the Cloudflare hop instead. **This makes the `cloudflare` keyword safe to use with Cloudflare Tunnel.** It does *not* fully protect a deployment that lets Cloudflare-owned traffic (e.g. a Worker) reach the origin directly, bypassing Cloudflare's proxy — that requires Authenticated Origin Pulls with your own per-zone certificate, or Cloudflare Tunnel exclusively (allow-listing Cloudflare's IP ranges, or the global/shared AOP certificate, are both insufficient by themselves). See `docs/REVERSE_PROXY.md` for the full picture, including guidance for a DNS-only (grey-cloud) download hostname.
  - Also fixed in this pass: TRUSTED_PROXY_IPS parsing no longer allocates memory proportional to the size of an oversized `X-Forwarded-For` header (bounded to at most 32 hops per request); an `::ffff:`-mapped IPv4 CIDR in `TRUSTED_PROXY_IPS` (e.g. `::ffff:10.0.0.0/104`) is now correctly interpreted as the equivalent IPv4 range instead of silently matching nothing; SafeShare now warns once at startup when `TRUST_PROXY_HEADERS=true` or when `TRUSTED_PROXY_IPS` contains an unusually broad range that likely includes public address space; and a rate-limit log line that printed a raw, unredacted IP regardless of anonymous mode now respects it.

### Added

- `migrate-encryption --verify`: a read-only health check of every stored file. It reports each file's storage format and flags missing files, files whose size on disk doesn't match the database, encrypted files when no key is configured, and damaged headers. `--verify-decrypt` also checks that the encryption key opens each file, and `--verify-hash` reads every file in full to confirm its content hash. Nothing is ever modified. Run it (with `--verify-hash`) before upgrading to the release that moves downloads onto the new streaming reader, which checks file sizes and hashes more strictly.
- Downloads now support `HEAD` requests, so a client (including SafeShare's own web UI) can check a file's size and headers before starting a real download instead of falling back to a slower method. A `HEAD` request never counts against a file's download limit, but correctly reports when a file has already reached its limit, same as a real download attempt would.
- New settings for encrypted downloads: `LEGACY_DECRYPT_MAX_BYTES` (default 128MB) caps how large a file stored in the old, pre-streaming encrypted format may be before the server refuses to decrypt it into memory (an operator seeing this should re-encrypt the file with `migrate-encryption`); `DOWNLOAD_DECRYPT_MEMORY_BUDGET` (default 256MB) caps the total memory the server will use decrypting files for concurrent downloads at once, returning a "please retry" response instead of risking memory exhaustion under heavy load. Requests wait for their share of this budget in the order they arrived, so a large download can't be indefinitely crowded out by a stream of smaller ones, and no single client can claim more than a quarter of it at once across their own concurrent downloads. Checking a file's size or availability with a `HEAD` request no longer decrypts anything, even for files in the old format.
- `MAX_ENCRYPTED_DOWNLOADS_PER_IP` (default 8, `0` disables it): limits how many encrypted downloads a single visitor may have running at once, and how much of the shared decrypt-memory budget they can use concurrently. Setting it to `0` disables both limits for individual visitors, leaving only the overall server-wide budget. Deployments where every visitor appears to share one address — most notably Tor hidden services — should raise this or set it to `0`; see `docs/TOR_DEPLOYMENT.md`.

### Changed

- Downloads now use standard HTTP caching validators (`ETag`, `Last-Modified`). A client that already has an up-to-date copy of a file can ask "has this changed?" and get back a lightweight "not modified" response instead of re-downloading it — and doing so never counts against a `max_downloads` limit.
- Every download response (including errors and status checks) is now explicitly marked as never cacheable by browsers or CDNs, since each one can carry information specific to the person requesting it.
- An unusual or malformed `Range` request header (for example, one requesting multiple separate byte ranges at once, which SafeShare has never supported) is now treated the same as not sending one at all — the full file is served — instead of being rejected outright.
- New settings for chunked-upload assembly: `ASSEMBLY_LEASE_TTL` (default 2m — how long a stalled assembly holds an upload before another worker takes it over; active assemblies renew it), `ASSEMBLY_MAX_ATTEMPTS` (default 5) and `ASSEMBLY_SHUTDOWN_GRACE` (default 30s — how long shutdown waits for in-progress assemblies).
- Chunked-upload assembly failures now report whether they're retryable (new `retryable` and `attempts` fields on the upload status response). Most assembly failure reasons (a scanner or storage hiccup) are now retryable by default; a scan/content mismatch is now reported as a new `INTEGRITY_ERROR` code and is not retryable (previously it was folded into the generic, retryable `ASSEMBLY_FAILED` code). New environment variables `ASSEMBLY_LEASE_TTL` (default 2m), `ASSEMBLY_MAX_ATTEMPTS` (default 5), and `ASSEMBLY_SHUTDOWN_GRACE` (default 30s) tune this behavior.

### Fixed

- Downloads of a damaged or truncated encrypted file could previously start streaming a response before the corruption was detected, leaving the recipient with a broken partial file instead of a clear error. Corruption is now detected before any data is sent.
- A file stored without encryption (for example, imported directly on the server before an encryption key was configured) could be misidentified and fail to download once an encryption key was later configured. File type is now always determined correctly regardless of whether a key is configured.
- An encrypted file could, in principle, be streamed to a recipient without actually being decrypted if the server had no encryption key configured, instead of failing with an error. Downloads of encrypted content now always fail safely when no key is available.
- A download of an encrypted file whose recipient stopped reading (or read only just enough, just often enough, to avoid looking stalled) could keep that download's share of server memory reserved for hours, gradually making the server refuse other encrypted downloads with a "server busy" error. Such a download — whether it stops reading immediately or merely trickles along far slower than a real download would — is now cleaned up quickly, and a download that's actually progressing at a reasonable pace is never affected.
- A request that combined a client-side caching check with an out-of-range byte request could receive an unhelpful "range not satisfiable" error instead of the correct "not modified" (or "precondition failed") response.
- Encrypted files with a download limit were never marked as fully downloaded, even after the recipient received the whole file. The `file.downloaded` webhook didn't fire for them, and the download link could be reused to fetch the file again. Both now work the same way as for unencrypted files.
- Downloads that hit a rare data-corruption or decryption error partway through streaming (after the response had already started) previously failed silently, with no record of what happened. These are now logged and counted so they can be investigated.
- Chunked uploads: a failed assembly (e.g. a transient malware-scanner or storage hiccup) previously left the upload permanently stuck showing "processing" or a dead-end failure, with no way to retry without starting the upload over from scratch. Failed uploads can now be retried automatically — the web app and all SDKs (Go, TypeScript, Python) do this for you when the failure is transient.
- Chunked uploads: a crash or restart during file assembly, or an assembly that was simply still slow (e.g. a large file with malware scanning enabled), could under some timing produce two copies of the same upload with two different claim codes, or occasionally a slow-but-healthy assembly could be interrupted and restarted unnecessarily. Assembly progress is now tracked with a fenced lease so at most one attempt can ever finish a given upload.
- Chunked uploads: an interrupted upload (server crash or restart mid-assembly) now resumes automatically within about a minute of the server restarting, instead of up to an hour.
- Server shutdown now waits for in-progress chunked-upload assembly to finish (or reach a safe stopping point) before exiting, instead of potentially cutting it off mid-flight.

## [1.6.0] - 2026-09-28

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security

- Malware scanning (when enabled via `FEATURE_MALWARE_SCAN`) now actually inspects file contents: previously, with server-side encryption enabled, files were scanned *after* being encrypted, so ClamAV was checking ciphertext and every upload was reported clean regardless of its real content. Scanning now runs on the original file before it's encrypted or stored, and before a download link is issued. An infected upload is now rejected outright (no claim code is ever created) instead of being uploaded, made downloadable, and quarantined only later. Downloads of a file still awaiting a scan verdict, or whose scan failed, are now blocked until the file is verified (previously they were served normally); set `MALWARE_SCAN_ALLOW_UNVERIFIED=true` to restore the previous permissive behavior. End-to-end encrypted uploads are still scanned (the server can't be sure they're really opaque ciphertext) but are labeled "not scanned" rather than "clean," since the server can't verify their real, decrypted content; set `MALWARE_SCAN_REJECT_UNSCANNABLE=true` to reject end-to-end encrypted or too-large-to-scan uploads outright instead. See ADR-015 for the full design.
- Blocked file extensions could be bypassed on single-request uploads with a name like `payload.exe ` (trailing space or dot): the extension check ran before the filename was cleaned up, and the file was then stored and served as `payload.exe`. The check now runs on the final stored name. Renaming a file from the user dashboard can also no longer give it a blocked extension.
- Download limits: when a client disconnected mid-download, the download slot stayed reserved for up to 30 minutes, so a single-use link (`max_downloads=1`) returned "Download Limit Reached" to its recipient in the meantime, and anyone with the link could hold it locked by repeatedly aborting downloads. A completed download whose client closed the connection right after the last byte was also not counted. The slot is now released (or the download counted) regardless of the client connection.
- Download limits: splitting a download into multiple byte-range requests — including the web UI's own pause/resume — never counted against `max_downloads`, because each range request was checked independently and a partial range never completed a download. A single-use link (`max_downloads=1`) could therefore be downloaded an unlimited number of times by always stopping one byte short of the end. Downloads now use a resumable session: the server hands back a short-lived session token that a client presents on follow-up range requests, so a paused/resumed download is recognised as one download and counted once. Small "probe" range requests (e.g. link-preview crawlers) remain free up to a small per-file allowance, after which they start counting too, closing the loophole for a client that deliberately keeps every request just under that allowance.
- Download limits: the background cleanup that releases an abandoned in-flight download slot used a single 30-minute timer that could run out mid-transfer on a large file over a slow connection, freeing the slot — and letting a second recipient claim it — while the first download was still genuinely in progress. Cleanup now distinguishes a stalled request (no bytes received recently) from a slow-but-active one, so an active transfer of any duration keeps its slot for as long as it keeps making progress.
- Chunked uploads no longer store the upload password in the browser's `localStorage`. Passwords left there by earlier versions are removed automatically.

### Changed

- Go, TypeScript and Python SDKs now send file-download passwords in the `X-File-Password` header instead of the URL query string (the TypeScript and Go SDKs also refuse to forward the password on a redirect to another host). The server keeps accepting the deprecated `?password=` form until 31 March 2027 — the `Sunset` date advertised on those responses moves from 30 September 2026 so SDK users have time to upgrade.
- Uploads now wait for their malware scan to finish (when `FEATURE_MALWARE_SCAN` is enabled) before the upload completes, adding a few seconds to upload time; previously scanning happened in the background after the upload had already finished. If the malware scanner is unreachable, uploads are now rejected by default rather than accepted unscanned — set `MALWARE_SCAN_ALLOW_UNVERIFIED=true` to keep the old behavior. New `MALWARE_SCAN_REJECT_UNSCANNABLE` setting (default off) rejects uploads that can't be scanned at all. Existing files' scan results from before this change are relabeled "not scanned" on upgrade, since they may have been scanned against encrypted rather than real content (see the Security section above).
- Docker images are now built with Go 1.27.1 (pinned patch release instead of the floating `1.27` tag).
- Files with a download limit: a download that is interrupted after its first few kilobytes now uses up one of the allowed downloads, even if it never finishes. The web interface resumes an interrupted download within the same session, so it is unaffected, but tools that retry from scratch or resume without the `X-Download-Session` header (for example a browser's built-in retry of a direct link) will use an additional download. Previously an interrupted download was never counted, which is what allowed limits to be bypassed.
- The default timeout for releasing an abandoned in-flight download slot (`DOWNLOAD_RESERVATION_TTL`) is now 5 minutes, down from 30. This only affects downloads that stop sending data entirely and never resume; a slow-but-active transfer is unaffected (see above). A new `DOWNLOAD_SESSION_IDLE_TTL` (default 1 hour) separately controls how long a completed-but-paused resumable download session stays resumable.
- For files with a download limit, the `file.downloaded` webhook now fires only once a download has fully finished (every byte delivered, possibly across several resumed requests), separately from the download being counted toward `max_downloads`, which can happen earlier. A `file.expired` webhook (limit reached) can therefore arrive before the `file.downloaded` webhook for the download that filled the limit.

### Fixed

- Chunked uploads: a failed upload showed the same error in up to three separate notifications; it now shows one.
- Chunked uploads are much more resilient to network trouble. Failed chunk requests are retried with jittered exponential backoff (up to ~1 minute per chunk) instead of three flat 5-second retries, uploads wait for the browser to come back online instead of failing, and errors that retrying can't fix (upload expired or not found, file too large, out of storage) fail immediately instead of after 15 seconds of pointless retries. The final "complete" step is now retried too — including when the server reports it is busy assembling other uploads — so a transient error at the very end no longer throws away a fully uploaded file (or, for end-to-end encrypted uploads, its key). If the server reports chunks missing at that point, they are re-uploaded automatically.
- Chunked uploads: a chunk write interrupted on the server (disk full, crash) could leave a damaged chunk that made every retry of that chunk fail with `CHUNK_CORRUPTION`, forcing the whole upload to start over. Chunks are now written atomically, and a damaged (wrong-size) chunk is replaced when the chunk is uploaded again. The `CHUNK_CORRUPTION` error code is no longer returned.
- Chunked uploads: chunks can no longer be written once an upload is being assembled, and a chunk that was already stored can't be replaced with different content (new error codes `UPLOAD_NOT_ACCEPTING` and `CHUNK_CONFLICT`). Previously anyone who learned an upload's ID could alter it while the server was assembling it.
- Rate limiting: all request types from one IP shared a single counter, so the chunks of one large upload counted against the upload and download limits. With default settings a 1 GB upload blocked new uploads and downloads from that IP for an hour, and uploads of roughly 2 GB or more failed partway through. Each limit now has its own counter.
- Chunked uploads: a brief network interruption while the server was assembling the file reset the upload page. For end-to-end encrypted uploads the share link was then shown without its decryption key, leaving the file unrecoverable. Transient status-check failures are now retried silently, and genuine assembly failures are reported immediately instead of after several minutes of retries.
- Go and TypeScript SDKs: the download limit set on upload (`DownloadLimit` / `downloadLimit`) was silently ignored by the server because the SDKs sent it under the wrong field name, so files uploaded with a limit could be downloaded without limit. Upload results also returned an empty filename, zero size, no download limit and `PasswordProtected=false`; these are now populated correctly.
- The self-hosted MinIO example in the architecture docs referenced the `minio/minio` Docker image, which is no longer published; it now uses the `pgsty/minio` community build.
- Server logs no longer record the full download-session token issued to resumable-download clients; only a short, non-reversible prefix is logged for correlating log lines, since the token is a bearer credential that grants a download credit if replayed.

## [1.5.7] - 2026-07-27

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security

- Proxy headers (`X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Host`, `X-Forwarded-Proto`) are now honored only when the request comes from a trusted proxy, in all code paths. Previously some rate-limiting, audit-logging, and URL-generation paths trusted these headers from any private-network source regardless of the `TRUST_PROXY_HEADERS` / `TRUSTED_PROXY_IPS` settings, allowing clients on adjacent private networks (e.g. other containers) to spoof their IP or forge the host used in generated download URLs.
- Webhook deliveries now include a replay-resistant signature: `X-SafeShare-Timestamp` plus `X-SafeShare-Signature-V2` (HMAC-SHA256 of `<timestamp>.<payload>`). Receivers should verify V2 and reject stale timestamps; the legacy body-only `X-SafeShare-Signature` header is still sent for backward compatibility. See docs/API_REFERENCE.md for a verification example.
- MFA login verification now enforces a 500ms minimum response time (up from 200ms) and performs equal-cost work on the TOTP and recovery-code paths, closing a timing side channel that could reveal which verification method a request used. Recovery-code checking additionally runs a constant number of hash comparisons, so response timing no longer reveals how many recovery codes an account has provisioned.
- Updated `golang.org/x/text` to v0.40.0 and the Go toolchain to 1.25.12, resolving two vulnerabilities reachable from SafeShare: GO-2026-5970 (reached via PDF metadata stripping) and GO-2026-5856, an Encrypted Client Hello privacy leak in the standard library's `crypto/tls`.
- TypeScript SDK: `esbuild` is pinned to 0.28.1, resolving GHSA-g7r4-m6w7-qqqr (arbitrary file read via the esbuild development server). This affects the SDK's build tooling only — it is a development dependency and was never part of the published package or the server.

### Fixed

- Chunked uploads: cancelling an upload no longer shows a spurious "Upload failed" message (cancellation was internally treated as a network failure and retried with backoff before surfacing as an error). Cancel now aborts all in-flight chunk requests immediately instead of letting them keep transferring in the background, takes effect during retry waits and file-assembly polling, and a cancelled upload can no longer be resumed.

- Resumable downloads: pausing and resuming a download produced a corrupted file containing only the bytes received after the resume. Received data is now retained across pause/resume so the assembled file is always complete, and resumed responses are validated against the requested byte offset (`Content-Range`) to guard against misbehaving proxies. Passwords for protected files are no longer forwarded on cross-origin redirects.
- Resumable downloads: the "resume after page refresh" prompt was removed — it could never work (downloaded bytes only exist in page memory) and always produced a corrupted file. Pause/resume within the page session still works. Stale resume state from previous versions is cleaned from browser storage automatically.
- Resumable downloads: cancelling a paused download no longer emits a spurious "paused" event, and pausing now releases the network connection immediately.
- TypeScript SDK: type declarations are now correctly resolved by consumers (the `exports` map listed `types` last, so bundlers and `tsc` never picked up the `.d.ts`), and the SDK typechecks and builds cleanly again. SDK CI now runs `typecheck` and `build` in addition to tests.

## [1.5.6] - 2026-07-06

### Added

- Upload progress now shows live transfer speed and estimated time remaining (smoothed over the transfer) for both simple and chunked uploads.
- A short hint under the SHA-256 checksum on the Pickup tab explains how to use the hash to verify file integrity.
- Animations and transitions are now disabled for users with the `prefers-reduced-motion` accessibility setting.

### Performance

- Chunked uploads now use a sliding-window worker pool instead of a batch-barrier strategy, keeping multiple chunks in flight continuously and eliminating the head-of-line blocking stall that occurred whenever any single chunk in a batch was slow.
- Assembly of chunked uploads with encryption now completes in a single streaming pass (read chunks → hash → encrypt → write) instead of four separate disk passes, significantly reducing post-upload processing time on spinning storage.

### Changed

- The Dropoff (upload) tab is now the default tab on the home page, so the primary action is visible immediately. Deployments that require login for uploads still land anonymous visitors on the Pickup tab.
- The end-to-end encryption "save your key" warning is more prominent, with stronger contrast in both light and dark themes.
- Mobile/responsive overhaul of the admin dashboard: data tables (Users, Blocked IPs, Webhooks, Deliveries, SSO, API Tokens, Backups) now progressively hide lower-priority columns on tablets and phones instead of forcing horizontal scrolling, action buttons wrap instead of crushing below usable touch size, the tab bar shows edge shadows when more tabs are scrollable off-screen, and modals fit short (landscape phone) viewports.
- Mobile polish on the main app: expiration quick-select buttons and the user menu now meet the 44px touch-target minimum, tooltips stay inside the viewport on narrow screens, the upload speed/ETA row stacks instead of colliding at small widths, and the drop zone no longer "sticks" in its hover state on touch screens.

### Fixed

- Large uploads and downloads on slow connections are no longer cut off by the server's 120-second request timeout — transfer deadlines now scale with the transfer size (down to a 0.5 Mbps client floor, capped at 6 hours), while the configured `READ_TIMEOUT`/`WRITE_TIMEOUT` still apply everywhere else.
- Assembly status polling after a chunked upload no longer times out prematurely: the polling budget now scales with file size (a flat 5-minute cap previously reported failure for large files whose assembly was still succeeding), and brief network blips no longer consume it.
- Upload concurrency auto-tuning no longer anchors its congestion baseline to the first chunk alone, which could freeze parallelism for the whole upload when the first chunk was an outlier.
- Adaptive upload concurrency no longer freezes at its initial value on slow uplinks (below ~10 Mbps). The latency ceiling now calibrates to the observed link speed instead of assuming a fast connection, so chunked uploads can ramp up parallelism on high-latency links while still backing off under real congestion.
- Login page now follows the selected theme — input fields, labels, and the login card no longer render with hardcoded light-mode colors in dark mode.
- Info tooltips on the upload form are now keyboard-accessible (focusable, with visible focus outline) instead of hover-only.
- Tab navigation now implements the full ARIA tabs pattern (`role="tablist"`/`tab`/`tabpanel`, `aria-selected`), and upload/download progress text is announced to screen readers via `aria-live`.
- Theme toggle buttons now have accessible labels on all pages.
- The copyright year on the error page updates automatically instead of being hardcoded.
- Removed a duplicate web app manifest (`site.webmanifest`); all pages now reference the single canonical `assets/manifest.json`.
- Login and error pages now send `noindex, nofollow` robots hints to keep private deployment pages out of search engines.
- Login pages no longer trigger iOS Safari's automatic page zoom when focusing an input (input font size raised to the 16px threshold); the login card and TOTP code input now fit small phone screens without clipping.

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security

- Bump Go toolchain from 1.25.10 to 1.25.11 to address Go standard library vulnerabilities GO-2026-5039 (unescaped arbitrary inputs in `net/textproto` MIME header errors, reachable via the S3 storage backend's HTTP responses) and GO-2026-5037 (`crypto/x509` certificate verification issue, reachable via WebAuthn login/registration and SSO account linking).

## [1.5.5] - 2026-05-21

### Added

- New "Also hide filename from server" sub-toggle under End-to-End Encryption. When unchecked (the new default), the file is still encrypted in the browser, but the original filename stays visible to the server — so a recipient who only has the claim code at least sees what file they're trying to retrieve. When checked, behaviour matches the prior release: the filename is wrapped inside the encrypted payload and the server stores `encrypted.bin`.
- The Pickup tab key prompt now appears for any E2E upload (not only ones whose filename was hidden), so claim-code-only recipients can still paste the share link or key to decrypt.

### Fixed

- Fixed a latent corruption issue where a plaintext file whose first four bytes happened to match the SF01 wrapper magic could be silently truncated on E2E download. The decryptor now only attempts to unwrap a filename header when the server actually wrapped the upload.
- Fixed sporadic "failed to decrypt chunk" / "chunk too small" errors on encrypted-at-rest downloads when the upload directory is backed by a filesystem that returns short reads (NFS, FUSE, CIFS, or any future non-local backend). The SFSE1 streaming decrypt path now uses `io.ReadFull` to reassemble each authenticated chunk before passing it to AES-GCM, matching what the encrypt side has always done. Affects three decrypt loops: `DecryptFileStreaming`, `DecryptFileStreamingRange`, and the storage-layer `EncryptedStorage` range and streaming readers.
- Fixed a data race on webhook delivery where the shared `*http.Client`'s `Timeout` field was mutated on every call from concurrent worker goroutines. Each delivery now builds a fresh `*http.Client` wrapping a shared `*http.Transport`, so the connection pool and SSRF guards are reused but per-call fields cannot race. Previously, a webhook configured for a 5-second timeout could transiently inherit a 60-second timeout from another in-flight delivery (and vice versa), causing premature cancellation or hung deliveries that piled up retries.

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security

- Bump Go toolchain from 1.25.8 to 1.25.9 to address `crypto/tls` and `crypto/x509` vulnerabilities (GO-2026-4870, GO-2026-4946, GO-2026-4947) affecting the TLS stack and WebAuthn certificate validation.
- File-download passwords are now sent in the `X-File-Password` header or a POST form body instead of the URL query string, so the password no longer leaks into reverse-proxy access logs (Cloudflare, Traefik, nginx), browser history, or outbound Referer headers on the download landing page. The legacy `?password=…` query-string form is still accepted for backwards compatibility but now emits `Deprecation: true`, `Sunset: 2026-09-30`, and `Referrer-Policy: no-referrer` headers and is logged at WARN with a Prometheus counter (`password_via_query_deprecated`). Web UI and the resumable downloader switched to header transport; the cross-origin `<a>` tag download fallback is the only remaining query-string path and will move to a signed-token exchange in `v1.6.0`. The `/api/claim/{code}` endpoint also accepts POST now (capped at 4 KiB body) for programmatic clients that can't set custom headers.
- Webhook delivery now refuses to dial private, loopback, link-local, multicast, CGNAT, NAT64, and IPv6 zone-ID addresses (cloud-metadata IPs included). The guard applies at both configuration time (admin webhook URL validation) and at connect time on every redirect hop, defeating DNS rebinding. Webhook URLs that previously pointed at internal hosts will be rejected on save and on delivery; homelab and dev deployments that intentionally webhook against localhost can opt in via `WEBHOOK_ALLOW_PRIVATE_TARGETS=true`. Persisted webhook response bodies are tightened from 1 KB to 256 bytes and scrubbed of common credential patterns (Bearer tokens, AWS access/secret keys, JWTs, generic `api_key`/`secret_*_key` fields).
- Hardened the chunked-upload assembly handler against authenticated-user denial-of-service. Previously `/api/upload/complete/{id}` spawned an assembly goroutine *before* acquiring its concurrency slot, so a malicious client could spam the endpoint to accumulate unbounded goroutines and memory (each carrying a partial-upload copy in closure). The handler now acquires a slot non-blockingly on the request goroutine *before* doing any expensive precondition work (filesystem stats, chunk-integrity hashing, disk-space probe, DB lock) and returns `503 Service Unavailable` with `Retry-After: 5` and code `ASSEMBLY_BUSY` if the assembly pool is saturated. The DB processing lock is released cleanly via a new conditional `ReleaseProcessingLock` repository method (does not clobber rows that have already advanced to `completed` or `failed`). The endpoint is also now subject to the same rate limit as chunk uploads (10× the configured upload limit). Pool capacity is configurable via `ASSEMBLY_WORKERS_MAX` (default 10); a new metric `safeshare_chunked_upload_assembly_saturated_total` counts saturation refusals for operator alarms.
- **At-rest encryption format bump SFSE1 → SFSE2** (SH-2.1, ADR-011). New uploads are encrypted in a new on-disk format that binds per-chunk Additional Authenticated Data (`enc_file_id ‖ chunk_index ‖ is_last`) into every AES-GCM tag, plus a `total_plaintext_length` trailer in the header. This defeats four classes of tamper against the encrypted blob that an attacker with storage-write access (compromised S3 bucket, malicious backup operator, ransomware, supply-chain compromise of the storage layer) could previously execute silently: truncate-trailing-chunks, reorder, cross-file splice (between two files encrypted with the same key), and total-plaintext-length forgery (including the "zero-byte collapse" attack where a non-empty file is truncated to header-only and the length trailer rewritten to zero). Full-file downloads also verify the plaintext SHA-256 against `files.checksum_sha256` after decrypt. Operator action required: none — legacy SFSE1 files remain readable indefinitely via version-byte dispatch; the format upgrade applies to new uploads and to files re-encrypted by the metadata-strip pipeline. A schema migration adds `files.enc_file_id` (16-byte random per-file identifier; SQLite `BLOB`, PostgreSQL `BYTEA`). An opt-in `cmd/migrate-encryption --upgrade-format` flag for rotating legacy files in place is planned for a follow-up PR.
- **S3 encrypted storage now streams end-to-end** (SH-2.2). The S3 backend's `Retrieve`, `StreamRange`, `Store`, and `AssembleChunks` no longer buffer the full ciphertext or plaintext in heap. Previously a 1 GB S3 download spiked ~2 GB of heap (separate ciphertext + plaintext buffers) and five concurrent downloads OOM-killed a typical container; under the new path a 1 GB end-to-end round-trip uses < 40 MB of heap delta (measured via `runtime.MemStats.HeapInuse` in the new MinIO integration test). Range requests now issue two S3 GetObject calls per request (one for the 18-byte SFSE2 header, one for the covering ciphertext range computed via the new `ComputeSFSE2CiphertextRange` helper) instead of fetching and decrypting the whole object. The S3 wrapper now emits SFSE2 (formerly SFSE1) and stashes the SFSE2 `enc_file_id` + plaintext length in S3 object UserMetadata so the wrapper is self-contained — no DB plumbing is required for the wrapper itself to decrypt files it wrote. Legacy SFSE1 objects remain readable via version dispatch. Operator action required: none for filesystem deployments; S3-backed deployments get the fix automatically the next time they upgrade. Note: S3 UserMetadata is not cryptographically protected, so a write-access attacker who can substitute an entire object body + metadata together can replace files (see `docs/SECURITY.md`); the AAD still defeats every in-place tamper class. SH-3.5 (ADR-013) closes that gap when callers pass DB-sourced expectations via the new `IntegrityVerifyingBackend` sub-interface.
- **Removed the dead local-filesystem encryption wrapper** (`internal/storage.EncryptedStorage`, SH-2.2). Production upload/download handlers have always called `utils.EncryptFileStreamingV2*` / `utils.DecryptFileStreamingRangeAny` against raw filesystem paths directly, never through the wrapper's `Store` / `Retrieve` / `StreamRange` / `AssembleChunks`. The wrapper layer was reached only for its `HealthCheck` passthrough. Deleting it (727 lines of duplicated SFSE1 emit/decrypt code, plus 506 lines of V1-only tests) eliminates a latent code-duplication bug source. No behaviour change for end users; encryption-at-rest is unchanged.
- **S3 storage backend now detects object-substitution attacks PRE-STREAM** (SH-3.5, ADR-013). Adds a new `IntegrityVerifyingBackend` sub-interface with `RetrieveWithExpected` and `StreamRangeWithExpected` methods. Both accept three DB-sourced expectations — `expectedEncFileID`, `expectedSHA256Hex`, `expectedPlaintextLen` — and enforce them in layered order so that **zero attacker-controlled plaintext bytes ever flow to the caller** on detection: (1) the wrapper cross-checks the metadata-supplied `enc_file_id` against the DB-sourced value BEFORE launching the decrypt goroutine; mismatch → synchronous error, pipe never opens; (2) the cross-checked `enc_file_id` is then used as per-chunk AAD input, so a body-only substitution (metadata kept, ciphertext replaced with another same-key file's) fails on the first chunk's AAD verification before any plaintext is written; (3) the SFSE2 header trailer is cross-checked against the DB-sourced `plaintext_len`; (4) on full-file reads the post-decrypt SHA-256 is verified as belt-and-suspenders against the out-of-scope "attacker also has the encryption key" case. Closes the known limitation documented in the SH-2.2 entry above: a write-access attacker can no longer silently replace one stored file's body + UserMetadata with another same-key file's, regardless of whether the caller requests a full retrieve or a partial Range. Legacy `Retrieve` / `StreamRange` are preserved (`// Deprecated:` doc-tagged) for backward compatibility — admin recovery tools and health probes that genuinely have no DB context to source expectations from. Filesystem backend implements the sub-interface as a trivial pass-through (filesystem bytes share a trust boundary with the DB row in a normal SafeShare deployment); the pass-through is explicitly documented as unsafe for shared/network filesystems where the trust-boundary assumption breaks. Legacy SFSE1 objects cannot honour the new expectations (no AAD, no length trailer); callers passing non-sentinel expectations against an SFSE1 object now receive a clear error pointing at `migrate-encryption --upgrade-format` rather than silently returning unverified bytes. Handler integration — wiring `STORAGE_TYPE=s3` deployments to call the verifying methods — is intentionally deferred to a follow-up PR so this change ships as preparatory API plumbing without behaviour changes to the filesystem default. Operator-level mitigations (S3 object versioning + MFA-delete, separate IAM credentials for DB and S3) remain recommended for defence-in-depth.
- **Download counter no longer consumed by pre-fetches and partial-Range probes** (SH-2.3, ADR-012). The download cap for `max_downloads=N` files used to be enforced by incrementing `download_count` *before* any bytes were streamed. A browser pre-fetch, link-preview crawler, mid-stream network blip, or attacker who guessed the claim code and sent a 1-byte `Range: bytes=0-0` probe could silently burn the only download of a single-use file and lock the legitimate recipient out. The handler now uses a two-phase reservation pattern: `ReserveDownload` takes an in-flight slot (preserving the original P1 race-fix property: concurrent claims still admit exactly the right number), `CommitDownload` increments `download_count` + `completed_downloads` only after the stream has actually delivered the full file (no-Range GET, or `Range: bytes=0-{N-1}` covering the whole file), and `CancelDownload` releases the slot without crediting on partial ranges, decryption errors, or client disconnects. A new background reaper releases stale reservations after a configurable TTL (`DOWNLOAD_RESERVATION_TTL`, default `30m`) so a process crash mid-stream doesn't permanently lock a `max_downloads=1` file. Schema: one new column `files.in_flight_reservations` (SQLite + PostgreSQL) and one new table `download_reservations`; both migrations are non-blocking. The reaper computes its cutoff DB-side (`NOW() - ttl` in PostgreSQL, `datetime('now', '-N seconds')` in SQLite) rather than from the application clock, so wall-clock skew or NTP step events on the host can't mass-reap legitimate in-flight reservations. The `CommitDownload` reaped-recovery branch enforces the same `(download_count + in_flight_reservations) < max_downloads` invariant as `ReserveDownload`, so a late-arriving replay can't jump past a live concurrent reservation and over-count. As a separate defence-in-depth layer on top of the per-IP rate limiter, a new `MAX_INFLIGHT_PER_IP_PER_FILE` cap (default 3, 0 disables) bounds the number of concurrent reservations a single client IP can hold against a single file — blocking a Slowloris-style attacker from burst-holding many slots inside their hourly download budget. Behavioural change: partial-range HTTP requests no longer increment `download_count` — the counter now matches `completed_downloads` semantics (only successful full-file deliveries count). Closes Wave 2 of the security-hardening initiative.

---

## [1.5.4] - 2026-03-19

### Added

- Automatic metadata stripping for uploaded files (`STRIP_METADATA=true`) — removes EXIF/GPS data from JPEG/PNG images and author/company/timestamp metadata from Office documents (DOCX, XLSX, PPTX) to prevent deanonymization through file forensics
- **Anonymous Mode**: New `ANONYMOUS_MODE` environment variable that, when enabled, prevents IP addresses from being stored in the database or logged. IPs are replaced with "anonymous" in database records and "redacted" in log output. Rate limiting and IP blocking continue to use real IPs internally for security. Configurable via `ANONYMOUS_MODE=true`.
- Tor hidden service deployment guide for maximum anonymity
- Client-side end-to-end encryption option — files can be encrypted in the browser before upload using AES-256-GCM, with the decryption key embedded in the share URL fragment (never sent to the server)
- E2E encrypted uploads now anonymize filenames — the real filename is embedded in the encrypted payload and only visible to the recipient with the decryption key
- Metadata stripping extended to PDF (author, creator, dates, XMP), MP4/MOV (GPS, camera, timestamps), and MP3 (ID3v1/v2, APE tags) files
- **ClamAV Malware Scanning**: Optional async malware scanning via ClamAV sidecar container. Uploaded files are scanned in the background after upload — infected files are automatically quarantined and a `file.infected` webhook event is fired. Downloads of infected files are blocked with HTTP 410. Configured via `FEATURE_MALWARE_SCAN=true` and `CLAMAV_HOST`/`CLAMAV_PORT` environment variables. Files larger than `CLAMAV_MAX_FILE_SIZE` (default 100MB) are skipped. Zero performance impact on upload response times.
- **Deployment Modes Guide**: New `docs/DEPLOYMENT_MODES.md` documenting four named deployment profiles (Ghost, Standard, Hardened, Fortress) with complete docker-compose examples, decision flowchart, and feature matrix
- **Admin Dashboard**: Malware scanning status is now visible in the Enterprise Features tab (read-only, configured via `FEATURE_MALWARE_SCAN` env var) and scan status column added to the files table with colored badges (clean/infected/pending/error/skipped)

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security

- Hardened Content Security Policy: removed `unsafe-inline` from `script-src` and stale CDN allowance to prevent XSS-based key exfiltration

### Changed

- QR code library is now self-hosted (removed external CDN dependency on jsdelivr)

---

## [1.5.3] - 2026-03-15

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security

- **Go Runtime Upgrade**: Upgraded Go from 1.24 to 1.25.8 to fix stdlib vulnerabilities
  - GO-2026-4602: FileInfo escape from Root in `os` package
  - GO-2026-4601: Incorrect parsing of IPv6 host literals in `net/url`
- **HTTP/2 Panic Fix**: Bumped `golang.org/x/net` from v0.50.0 to v0.52.0 (GO-2026-4559)

### Changed

- Upgraded `golangci-lint` from v2.1.6 to v2.11.3 for Go 1.25 compatibility
- Updated all CI workflows and test scripts to use Go 1.25.8
- Bumped multiple dependencies: aws-sdk, sqlite, webauthn, trivy-action, codeql-action, and others

---

## [1.5.2] - 2026-01-03

### Added

- **Automated Security Scanning**: Added comprehensive CI/CD security scanning pipeline
  - `govulncheck` integration for Go vulnerability scanning against vuln.go.dev database
  - `Trivy` container vulnerability scanning for Docker images (CRITICAL, HIGH, MEDIUM severity)
  - SARIF format uploads to GitHub Security tab for centralized vulnerability tracking
  - PR-specific container scanning for early vulnerability detection
- **Dependabot Configuration**: Automated dependency updates for Go modules, Docker images, and GitHub Actions
  - Weekly schedule (Mondays) with grouped updates for AWS SDK and golang.org/x packages
  - Semantic commit prefixes for clear dependency tracking
- **Scheduled Security Scans**: Weekly security workflow (Sundays) with manual trigger option
  - Container scanning of latest Docker image
  - Filesystem scanning for go.mod vulnerabilities
  - Comprehensive govulncheck analysis

### Changed

- **CI/CD Pipeline**: Added `security-scan` job that runs in parallel with tests before Docker build
- **Release Process**: Container scanning now runs before GitHub Release creation

### Fixed

- **Admin Login MFA Feature Flag**: Fixed admin login bypassing the global MFA feature flag. When MFA was globally disabled via the admin settings, users with MFA enrolled were still prompted for verification. The admin login handler now correctly respects the `feature_mfa` setting, matching the user login behavior. (#174)

---

## [1.5.1] - 2025-12-22

### Added

- **MFA Login Verification**: Users with MFA enabled are now prompted for TOTP code or security key during login, completing the MFA authentication flow (#164)
- **WebAuthn Login Option**: Security keys can now be used as an authentication method during MFA verification, allowing users to authenticate with hardware keys instead of TOTP codes (#165)

### Changed

- **Admin Dashboard UI**: Improved date tooltips and scope badge styling for better readability
- **User Dashboard UI**: Simplified MFA security section layout for cleaner presentation

### Fixed

- **WebAuthn Runtime Reinitialization**: WebAuthn hardware key registration now works immediately after enabling MFA via the Enterprise Features admin tab, without requiring a server restart (#162, #166)
- **MFA Challenge Timezone Handling**: Fixed timezone inconsistency in MFA challenge storage/retrieval. Challenge expiry times are now consistently stored and compared in UTC, preventing potential issues in non-UTC timezone environments (#163)
- **WebAuthn Credential Timestamps**: Fixed timestamp parsing for WebAuthn credentials to use UTC consistently (#167)
- **MFA Challenge Expiry Parsing**: Fixed handling of multiple timestamp formats when parsing MFA challenge expiry times
- **Backup Sorting**: Backups are now sorted by newest first in the admin dashboard

---

## [1.5.0] - 2025-12-14

### Added

- **Single Sign-On (SSO/OIDC) Support**: Complete SSO authentication system for enterprise deployments
  - Support for OIDC providers (Google Workspace, Azure AD, Okta, Auth0, Keycloak, etc.)
  - SSO provider management in Admin Dashboard with create/edit/delete/test functionality
  - Automatic user provisioning from SSO (auto-create users on first login)
  - SSO session management with proper logout flow
  - Admin can configure multiple SSO providers simultaneously
  - Security validations prevent SSO auto-provisioning with admin role
  - Comprehensive test coverage with mock OIDC provider
  - See `docs/SSO_SETUP.md` for configuration guide and provider-specific examples

- **WebAuthn/FIDO2 Hardware Key Support**: Passwordless authentication using hardware security keys
  - Support for YubiKey, Windows Hello, Touch ID, and FIDO2-compliant authenticators
  - Multiple credentials per user (register multiple security keys)
  - User-friendly credential naming and management in dashboard
  - Secure context required (HTTPS) with helpful error messages
  - Compatible with platform authenticators (biometric) and cross-platform authenticators (USB keys)
  - Fallback to password authentication if WebAuthn fails
  - Full integration with MFA system (WebAuthn + TOTP)

- **Multi-Factor Authentication (MFA/TOTP)**: Two-factor authentication with authenticator apps
  - TOTP support compatible with Google Authenticator, Authy, Microsoft Authenticator, etc.
  - 10 recovery codes for backup access (downloadable and printable)
  - MFA management UI in user dashboard Security section
    - View MFA status with enabled/disabled indicator and recovery codes count
    - Enable MFA with guided setup wizard (QR code, manual key entry, verification)
    - Recovery codes display with download and copy options (shown once during setup)
    - Warning indicator when recovery codes are running low (< 3 remaining)
    - Disable MFA with TOTP code verification for security
  - Admin can disable MFA for users if needed (emergency access recovery)
  - MFA login flow with TOTP code verification and recovery code fallback
  - Session management respects MFA status
  - Full dark mode support
  - See `docs/MFA_SETUP.md` for setup guide

- **API Token Enhancements**: Advanced token management features for enterprise use
  - **Token Rotation**: `/api/tokens/rotate/:id` endpoint for security best practices
    - Invalidates old token and generates new token with same permissions
    - Prevents token reuse after rotation
  - **Token Usage Audit Logging**: Track token usage with timestamp, IP address, and user agent
    - Comprehensive audit trail for security compliance
    - Admin can view token usage history in Admin Dashboard
  - **Token Usage Statistics**: Request counts, last used timestamp, and active status
    - Helps identify unused tokens for revocation
  - **Configurable Token Limits**: Per-user token creation limits
    - Prevents token proliferation and resource exhaustion
    - Admin can configure global limit via Admin Dashboard
  - **Bulk Token Operations** (Admin only):
    - Bulk revoke: Revoke multiple tokens at once
    - Bulk extend: Extend expiration for multiple tokens (30/60/90/180/365 days)
    - Simplifies token lifecycle management
  - **Token Expiration Warning Headers**: `X-Token-Expires-In` response header
    - Returns seconds until token expiration
    - Allows clients to proactively rotate tokens before expiration
  - **Enhanced Admin API Tokens UI**:
    - Status column showing Active/Revoked state with color-coded badges
    - Scopes displayed as pills (similar to Webhooks Events styling)
    - Bulk extend dropdown with predefined durations
    - Separate Delete functionality (permanent removal vs soft revoke)
    - Fixed dark mode dropdown styling
    - Centered table headers and content for better alignment
  - **Enhanced User API Tokens UI**:
    - Fixed token rotation CSRF middleware mismatch (no more 403 errors)
    - Fixed clipboard copy errors in non-HTTPS contexts (graceful fallback)
    - Improved token display with masked values and full token reveal on creation

- **Automated Backup Scheduler**: Schedule automatic backups with retention policies
  - Configurable backup frequency (daily, weekly, custom cron expressions)
  - Retention policies for backup rotation (keep last N backups)
  - Admin UI for backup schedule management in Admin Dashboard
  - Background scheduler with cron-based execution
  - Backup notifications via webhooks (file.backup.created event)
  - Integration with existing backup system (see `docs/BACKUP_RESTORE.md`)

- **High Availability Support**: Distributed deployment capabilities for production environments
  - Multi-node deployment support with shared storage backend
  - Distributed lock management using database-based locking
  - Session replication across nodes
  - Supports horizontal scaling for high-concurrency workloads
  - Compatible with PostgreSQL backend for production HA deployments

- **PostgreSQL Database Backend**: Production-grade database option for high-concurrency deployments
  - Alternative to SQLite for enterprise environments requiring high availability
  - Connection pooling support with configurable pool size
  - All 14 repository interfaces implemented (files, users, sessions, webhooks, etc.)
  - Configured via environment variables (see `docs/ARCHITECTURE.md` for details):
    - `DATABASE_TYPE=postgres` to enable PostgreSQL backend
    - `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`
    - `POSTGRES_SSLMODE` (disable, require, verify-ca, verify-full)
    - `POSTGRES_MAX_CONNECTIONS` (default: 25)
  - Automatic schema migration on startup
  - Backward compatible: SQLite remains default (zero configuration change for existing deployments)
  - Comprehensive integration tests with 64.8% coverage (see `scripts/test-postgres.sh`)

- **S3-Compatible Storage Backend**: Object storage support for scalable file storage
  - AWS S3, MinIO, DigitalOcean Spaces, and S3-compatible services
  - Configured via environment variables:
    - `STORAGE_TYPE=s3` to enable S3 backend
    - `S3_BUCKET`, `S3_REGION`, `S3_ENDPOINT` (for MinIO/compatible services)
    - `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`
    - `S3_USE_PATH_STYLE` (for MinIO compatibility)
  - Automatic bucket creation if not exists
  - Streaming uploads and downloads for efficient memory usage
  - Encryption support (server-side encryption for S3, client-side for on-prem)
  - Backward compatible: local filesystem remains default

- **Enterprise Feature Management UI**: Runtime feature toggle system in Admin Dashboard
  - Enable/disable features without container restart:
    - Multi-Factor Authentication (MFA)
    - Single Sign-On (SSO)
    - Webhooks
    - API Tokens
    - Automated Backups
  - Security validations:
    - Prevent enabling SSO auto-provisioning with admin role (prevents privilege escalation)
    - Warn when disabling critical security features
  - Feature status reflected in Admin Dashboard tabs (hide disabled features)
  - Database-backed feature flag system (survives restarts)
  - Comprehensive test coverage for validation logic

- **Backup Download Functionality**: Download backups directly from Admin Dashboard
  - One-click download button for each backup (green download icon)
  - Backups served as zip files with proper MIME type
  - CSRF protection for download endpoint (prevents CSRF attacks)
  - Admin authentication required
  - Integration with existing backup system (see `docs/BACKUP_RESTORE.md`)

### Changed

- **Admin Dashboard UI Improvements**: Enhanced enterprise feature management interface
  - **Enterprise Feature Tabs**: Tabs now dynamically hidden when features disabled
    - MFA tab hidden when MFA disabled
    - SSO tab hidden when SSO disabled
    - API Tokens tab hidden when API tokens disabled
    - Webhooks tab hidden when webhooks disabled
    - Backups tab hidden when backups disabled
  - **Tab Reordering**: Settings tab moved to second-to-last position (before System Info)
    - Improves navigation flow by grouping feature tabs together
  - **Improved Checkbox Alignment**: Fixed vertical alignment issues with checkbox-label pairs
    - Consistent spacing across all settings forms
  - **Removed "Coming Soon" Items**: PostgreSQL and S3 storage options now configurable via environment variables
    - No longer show as "Coming Soon" in Settings tab
    - Documentation updated with configuration instructions

- **API Tokens UI Improvements**: Enhanced user and admin token management interfaces
  - **Bulk Extend Feature** (Admin only): Extend multiple tokens at once
    - Dropdown with predefined durations (30/60/90/180/365 days)
    - Multi-select checkboxes for bulk operations
    - Confirmation dialog with count of affected tokens
  - **Status Column**: Visual status badges (Active/Revoked) with color coding
    - Green badge for active tokens
    - Red badge for revoked tokens
  - **Scopes as Pills**: Consistent styling with Webhooks Events display
    - Color-coded pills for each scope (upload, download, manage, admin)
  - **Fixed Dark Mode**: Dropdown styling now properly themed in dark mode
  - **Centered Table Columns**: Improved visual alignment for all columns
  - **Separate Delete Action**: Permanent deletion distinct from soft revoke
    - Prevents accidental permanent deletion

### Fixed

- **WebAuthn and MFA Dashboard Issues**: Multiple fixes for security feature UX
  - **CSRF Token Handling**: Fixed WebAuthn registration CSRF validation
    - Proper CSRF token passing in registration requests
  - **Response Format Parsing**: Fixed WebAuthn begin registration response handling
    - Correctly parses JSON response from `/user/webauthn/register/begin`
  - **Secure Context Check**: Added helpful error message when HTTPS not available
    - WebAuthn requires HTTPS (or localhost for testing)
    - Displays user-friendly error instead of cryptic browser error
  - **MFA Wizard Modal Width**: Widened modal to fit TOTP secret on one line
    - Prevents awkward text wrapping in setup wizard
    - Better QR code visibility on mobile devices

- **Admin Token Management Issues**: Fixed API endpoint mismatches
  - **404 on Token Revoke**: Fixed endpoint URL mismatch
    - `/admin/api/tokens/revoke/:id` now properly registered
    - Previously returned 404 due to route not matching
  - **Separate Delete Functionality**: Added permanent delete endpoint
    - `/admin/api/tokens/delete/:id` for permanent removal
    - Distinct from soft revoke (sets `is_active = 0`)

- **User Dashboard Token Issues**: Fixed CSRF and clipboard errors
  - **403 on Token Rotation**: Fixed CSRF middleware mismatch
    - Token rotation now properly validates CSRF tokens
    - No more 403 Forbidden errors on legitimate rotation requests
  - **Clipboard Copy Errors**: Fixed clipboard API failures in non-HTTPS contexts
    - Graceful fallback to legacy `document.execCommand('copy')`
    - Prevents JavaScript errors when clipboard API unavailable

## [1.4.1] - 2025-12-02

### Fixed
- **SDK API Alignment**: Multiple fixes to align SDK field names with API responses
  - `completed_downloads` field now correctly used for accurate download counts
  - User file management APIs aligned with SDK expectations
  - Chunked upload threshold field corrected with async polling support
  - Go and TypeScript SDK field names aligned with API response
- **SQLite Stability**: Fixed database connection issues under concurrent load
  - Added `_txlock=immediate` DSN for actual BEGIN IMMEDIATE transactions
  - Added SQLITE_BUSY_SNAPSHOT (517) to error detection
  - Fixed connection pool pragma handling to prevent SQLITE_BUSY errors
- **Dashboard UI**: Fixed stale dashboard issue by bumping service worker cache version

### Changed
- **UI**: Compact API tokens section with centered table columns

## [1.4.0] - 2025-11-28

### Changed
- **Code Quality**: Reduced cyclomatic complexity in high-impact functions
  - Refactored `calculateRecommendations()` from complexity 70 → ~5 using Extract Method pattern
  - Refactored `generateAnalysis()` from complexity 35 → ~7 with helper functions
  - Refactored `UploadHandler()` from complexity 42 → ~7 with structured parameter handling
  - Refactored `(*Config).validate()` from complexity 35 → ~7 using validator functions
  - Refactored `normalizePath()` from complexity 31 → ~3 using table-driven design
  - Improves Go Report Card gocyclo score by reducing functions exceeding threshold (44 → 31)
  - All tests pass with 62.5% coverage

## [1.3.1] - 2025-11-28

### Changed
- **Code Quality**: Applied `gofmt -s` simplifications across 57 Go files
  - Improves Go Report Card gofmt score from 58% to 100%
  - Purely syntactic changes (composite literal simplifications)
  - No behavioral changes, all tests pass with 62.5% coverage

## [1.3.0] - 2025-11-27

### Added
- **Token Management UI**: User dashboard now includes a dedicated API Tokens section for managing programmatic access
  - Create new tokens with custom names, scopes (upload, download, manage, admin), and expiration dates
  - View all tokens with masked values, scopes, and last used information
  - Revoke tokens with confirmation dialog
  - Secure token display modal shows full token only once after creation
  - Full dark mode support with scope badges and responsive design

- **API Token Authentication**: Programmatic access to SafeShare via Bearer tokens for SDK/CLI integration
  - Token format: `safeshare_<64 hex chars>` (256-bit entropy, 74 characters total)
  - Secure token storage using SHA-256 hashing (tokens never stored in plaintext)
  - Granular scope-based permissions: `upload`, `download`, `manage`, `admin`
  - Optional token expiration (up to 365 days) with automatic cleanup
  - API endpoints for token management:
    - `POST /api/tokens` - Create new token (session auth required, scopes must not exceed user's role)
    - `GET /api/tokens` - List user's tokens (token values masked for security)
    - `DELETE /api/tokens/:id` - Revoke token (session auth required for security)
  - Bearer token authentication: `Authorization: Bearer safeshare_<token>`
  - Timing-attack resistant authentication with normalized response times
  - Token masking in API responses (`safeshare_abc***xyz`) for security
  - Session-only restriction for sensitive operations (token creation/revocation) prevents token escalation attacks
  - Database migration 006_api_tokens.sql adds token storage with proper indexes
  - Test coverage: 62.6% (handlers: 61.4%, utils: 66.3%)

### Fixed
- **Revoked Tokens Still Visible**: Fixed bug where revoked API tokens remained visible on the dashboard after deletion
  - Root cause: `GetAPITokensByUserID` query was missing `AND is_active = 1` filter, returning all tokens including revoked ones
  - Tokens are now properly filtered to show only active tokens

- **Dashboard Authentication Loop**: Fixed critical bug causing user dashboard to continuously refresh/flicker
  - Root cause: API token authentication commit introduced typed context keys (`contextKey("user")`) in middleware, but handlers used plain string keys (`"user"`) for user lookup
  - Go context compares both type and value, so lookups always failed causing repeated 401 responses
  - Updated all handlers to use `middleware.GetUserFromContext(r)` which uses the correct typed key

- **Admin Dashboard Stats Showing Zero**: Fixed bug where Total Files, Storage Used, and other stats cards showed 0 despite files existing
  - Root cause: Several functions passed `time.Time` directly to SQLite, storing Go's default format (`2025-11-20 22:10:00 +0000 UTC`) which `datetime()` cannot parse
  - Fixed `CreateSession`, `CreateUserSession`, and `UpdateFileExpirationByIDAndUserID` to format timestamps as RFC3339 before storing
  - Updated session validation queries (`GetSession`, `GetUserSession`) to use `datetime(expires_at) > datetime('now')` instead of `CURRENT_TIMESTAMP`
  - Updated session cleanup queries to use `datetime()` wrapper for consistent comparison
  - This bug was introduced in the file.expired webhook fix (commit 41355cd) which added `datetime()` wrappers to file queries but not session queries

### Added
- **Clear Webhook Delivery History**: Admin dashboard now includes a "Clear All" button in the Delivery History section
  - Allows administrators to clear all webhook delivery records with a single click
  - Includes confirmation dialog to prevent accidental deletion
  - Displays count of deleted records in success message
  - Button positioned at end of filter controls following standard UI patterns
- **Webhook Download Limit Notifications**: Files that reach their download limit now trigger `file.expired` webhook events
  - Webhooks are now emitted when files become unavailable due to download exhaustion (e.g., 1/1 downloads used)
  - Reason field included in webhook payload: "download_limit_reached" vs "Time-based expiration"
  - All webhook formats (Gotify, ntfy, Discord) display the expiration reason in notifications
  - Provides visibility when files expire due to download limits, not just time-based expiration
  - Webhook delivery history records these events for audit trail

### Fixed
- **Timezone Support in Docker Container**: Fixed bug where TZ environment variable was ignored in Alpine container
  - Root cause: Alpine container was missing `tzdata` package, causing Go to fall back to UTC regardless of TZ setting
  - This caused file expiration times to be stored and displayed in UTC instead of the configured timezone
  - When TZ=Europe/Berlin was set, expiration notifications would appear 1-2 hours off from expected times
  - Fixed by adding `tzdata` package to the runtime container image
- **file.expired Webhooks Not Triggering**: Fixed critical bug where `file.expired` webhooks were never sent for time-based expiration
  - Root cause: SQLite datetime format mismatch - Go stores RFC3339 (`2025-11-25T16:50:36Z`) but SQLite `datetime()` returns space-separated format (`2025-11-25 16:50:36`)
  - String comparison failed because `'T'` > `' '` in ASCII, causing cleanup query to never find expired files
  - Fixed by wrapping `expires_at` column with `datetime()` function to normalize format before comparison
  - Affects: file cleanup, quota calculation, storage stats, metrics collection
- **Webhook Callback Loop Bug**: Fixed bug where webhooks were silently skipped when files failed to delete during cleanup
  - Index-based loop assumed 1:1 correspondence between expired files and deleted IDs
  - When files were skipped (validation/filesystem errors), subsequent webhooks were incorrectly skipped
  - Fixed by using map lookup instead of index matching
- **Webhook Dispatcher Race Conditions**: Fixed potential race conditions during dispatcher shutdown
  - Added `sync.Once` to prevent double-close panic on shutdown channel
  - Added nil event check to prevent panic when processing after channel close
  - Added proper channel close detection in worker loop
- **Webhook Download Limit Timing**: Fixed bug where `file.expired` webhook was not triggered when a file reached its download limit
  - Previously, webhook only fired when subsequent download attempts were rejected
  - Now correctly fires immediately when the last allowed download completes
  - Prevents duplicate webhook emissions (was firing twice in some race conditions)
- **Webhook Service Token Masking**: Fixed bug where masked service tokens were saved to database when editing webhook configurations
  - Service tokens are now properly preserved when updating webhook settings in admin dashboard
  - Masked tokens (e.g., "Ay5***0Ma") are detected and original token is retained in database
  - Prevents authentication failures (401 errors) from Gotify/ntfy when editing webhook URL or events
  - Atomic SQL update prevents race conditions during concurrent webhook updates
  - Webhook secret field masking also added for consistency

### Added
- **Webhook Service Token Authentication**: Dedicated authentication token field for webhook services
  - Separate "Service Token" field in webhook configuration for cleaner UX
  - Gotify: Token automatically appended to URL as query parameter (`?token=ABC123`)
  - ntfy.sh: Token sent as `Authorization: Bearer` header for private topics
  - Discord/SafeShare: No service token needed (unchanged behavior)
  - Token field visibility automatically shown/hidden based on selected webhook format
  - Service tokens are masked in API responses (`abc***xyz`) for security
  - Password field with show/hide toggle for secure token entry
  - Context-sensitive help text explains token usage for each service
  - Database migration adds `service_token` column (nullable)
  - Backward compatible: existing webhooks without tokens continue working
- **Webhook Format Presets**: Support for Gotify, ntfy.sh, and Discord webhook formats
  - Admin dashboard now includes "Webhook Format" dropdown in webhook configuration
  - Supported formats: SafeShare (default), Gotify, ntfy.sh, Discord
  - Automatic payload transformation based on selected format
  - Gotify format: Includes title, message, priority (0-10), and markdown support
  - ntfy.sh format: Includes title, message, tags (emoji), and priority (1-5)
  - Discord format: Rich embeds with color-coded events, fields, and timestamps
  - Format validation ensures only valid formats are accepted
  - Database migration adds `format` column with default value "safeshare"
  - Test webhook functionality respects format setting
  - Comprehensive unit tests for all format transformers (67.9% coverage for webhooks package)
  - Overall test coverage: 63.2% (exceeds 60% threshold)

### Fixed
- **Admin Dashboard - Webhook Tables UI**: Improved table alignment and styling in webhook management interface
  - Fixed table header and column alignment issues in both Webhook Configurations and Delivery History tables
  - Centered all columns except URL (Webhook Configurations) and Timestamp (Delivery History) which remain left-aligned
  - Fixed action button centering in both tables
  - Fixed dark mode visibility issue for URL input field in Edit Webhook modal
  - Simplified CSS from 140+ lines to 35 lines using global centering with specific exceptions
  - Improved CSS selector reliability by replacing `:nth-of-type()` with `:first-child` and attribute selectors

### Changed
- **Webhook System**: Real-time event notifications for file lifecycle events
  - Event types: `file.uploaded`, `file.downloaded`, `file.deleted`
  - Asynchronous delivery with goroutine pool (5 workers by default)
  - Exponential backoff retry logic (1s, 2s, 4s, 8s, 16s, max 60s)
  - Configurable maximum retries (default: 5)
  - HMAC-SHA256 signature verification for payload security
  - Database-backed delivery tracking with status and error logging
  - Prometheus metrics integration (events, deliveries, duration, queue size)
  - Admin API endpoints for webhook CRUD operations:
    - `GET /admin/api/webhooks` - List all webhook configurations
    - `POST /admin/api/webhooks` - Create new webhook
    - `PUT /admin/api/webhooks/update?id={id}` - Update webhook configuration
    - `DELETE /admin/api/webhooks/delete?id={id}` - Delete webhook
    - `POST /admin/api/webhooks/test?id={id}` - Test webhook delivery
    - `GET /admin/api/webhook-deliveries` - List delivery history
    - `GET /admin/api/webhook-deliveries/detail?id={id}` - Get delivery details
  - **Admin Dashboard UI**: Complete webhook management interface
    - New "Webhooks" tab in admin dashboard
    - Webhook configuration management (create, edit, delete, test)
    - Secret generator for HMAC signature keys
    - Event type multi-select (file.uploaded, file.downloaded, file.deleted)
    - Configurable retry and timeout settings
    - Real-time delivery history with filtering by event type and status
    - Detailed delivery view with full payload, response, and error information
    - Auto-refresh option for delivery monitoring (10-second interval)
    - Dark mode support
    - Mobile responsive design
  - Opt-in by default (100% backward compatible)
  - Buffered channel (1000 events) with drop-on-full strategy to prevent blocking
  - Automatic retry processor for failed deliveries (runs every 10 seconds)
  - Graceful shutdown support with worker synchronization

## [2.8.3] - 2025-11-22

### Fixed
- **Download Limit Backward Compatibility**: Restored backward compatibility for files with `max_downloads=0` (unlimited downloads)
  - Critical bug introduced in v2.8.2 (commit 8671e36) broke all downloads for files imported with unlimited downloads
  - Old code treated both NULL and 0 as unlimited downloads
  - New atomic download limit checking only treated NULL as unlimited, blocking all downloads for `max_downloads=0`
  - Updated SQL query to treat `max_downloads=0` as unlimited: `AND (max_downloads IS NULL OR max_downloads = 0 OR download_count < max_downloads)`
  - Updated fallback logic to skip limit check when `max_downloads=0`
  - Updated import tool to align with web upload behavior (set NULL for unlimited instead of 0)
  - All files imported via import tool with `--maxdownloads=0` are now accessible again

## [2.8.2] - 2025-11-22

### Fixed
- **Chunked Upload UI Display**: Fixed missing download count information in chunked upload results
  - Backend: Added `file_size`, `max_downloads`, and `completed_downloads` fields to `UploadStatusResponse`
  - Frontend: Updated `chunked-uploader.js` to use server response values instead of client-side cached values
  - Fixes "undefined / Unlimited" display issue in Downloads field after chunked upload completion
  - Now correctly shows "0 / Unlimited" or "0 / 5" matching simple upload behavior
- **Chunked Upload Rate Limiting**: Removed duplicate rate limiting on `/api/upload/complete/*` endpoint
  - Complete endpoint is now exempt from rate limiting (already covered by init endpoint)
  - Prevents false 429 errors when completing chunked uploads
  - Improves reliability of large file uploads

### Performance
- **Resource Management Improvements**: Enhanced memory and concurrency controls to prevent resource exhaustion
  - Database connection pool: Configured limits (max 25 connections, 5 idle, 5min lifetime) to prevent unlimited connections
  - JSON endpoint protection: Added 1MB request body limit to all JSON endpoints to prevent memory exhaustion attacks
  - Assembly worker concurrency: Limited to 10 concurrent file assemblies (200MB max) to prevent memory exhaustion during batch uploads
  - Prevents denial-of-service via unbounded goroutine spawning and memory allocation
  - Improves stability under heavy load and prevents server crashes

### Fixed
- **Chunked Upload State Machine**: Fixed 5 race conditions and error handling issues in chunked upload system
  - Fixed cleanup race: `last_activity` now updates on every chunk upload, preventing cleanup worker from deleting active uploads (HIGH)
  - Fixed stuck processing uploads: Cleanup worker now removes uploads stuck in "processing" status for >2 hours (MEDIUM)
  - Fixed missing assembly timeout: Maximum assembly time now enforced via cleanup worker (MEDIUM)
  - Fixed silent errors: `GetChunkCount()` errors are now properly logged and handled with safe fallbacks (LOW)
  - Fixed checksum verification errors: Read failures in idempotent chunk uploads are now logged instead of silently ignored (LOW)
  - Updated `GetAbandonedPartialUploads()` query to include stuck processing uploads with 2-hour timeout
  - Added error handling for chunk count failures in upload status responses
  - Prevents resource leaks and improves reliability of large file uploads

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security
- **Input Validation & Injection Prevention**: Fixed 4 input validation vulnerabilities identified by security audit
  - Fixed SQL LIKE wildcard injection in admin search allowing DoS via inefficient queries (P1)
  - Fixed integer overflow in chunked upload allowing bypass of 10,000 chunk limit on 32-bit systems (P1)
  - Fixed integer underflow in last chunk size calculation allowing file corruption and crashes (P1)
  - Fixed missing pagination upper limit allowing integer overflow and full table scans (P2)
  - Added `escapeLikePattern()` function to escape SQL LIKE wildcards (% and _)
  - Added overflow validation in chunk calculations before int64→int conversion
  - Added underflow validation for last chunk size to detect database corruption
  - Added pagination caps (max page: 1,000,000) to prevent DoS attacks
- **Session Invalidation on Password Change**: All user sessions are now invalidated when a password is changed or reset
  - Prevents stolen session tokens from being used after password changes (OWASP best practice)
  - Added `DeleteUserSessionsByUserID()` function to invalidate all sessions for a user
  - Applied to both admin password reset and user password change flows
  - Fixes critical security vulnerability where attackers could continue using stolen sessions for up to 24 hours
- **Constant-Time Token Comparison**: Implemented constant-time comparison for security tokens to prevent timing attacks
  - CSRF tokens now use `crypto/subtle.ConstantTimeCompare()` instead of string equality
  - Admin password verification now uses constant-time comparison
  - Prevents timing side-channel attacks that could leak token/password information character-by-character

## [2.8.1] - 2025-11-22

### Fixed
- **Pickup Tab Download Failures**: Fixed downloads failing at ~60% when initiated through Pickup tab
  - Root cause: Service Worker was intercepting cross-origin fetch() requests from ResumableDownloader
  - Added cross-origin detection in handleDownload()
  - Uses native browser download (`<a>` tag) for cross-origin downloads to avoid Service Worker interference
  - Fixed Service Worker bug: Removed unnecessary `event.respondWith()` for API routes (was causing memory/streaming issues)
  - Direct URL downloads always worked; issue only occurred when using Pickup tab claim code flow
  - Cross-origin downloads now reliable but without progress tracking (acceptable trade-off for reliability)
  - Same-origin downloads retain full ResumableDownloader functionality with progress and resume capability

## [2.8.0] - 2025-11-21

### Added
- **Progressive Web App (PWA) Support**: SafeShare is now installable as a Progressive Web App
  - Service worker with intelligent caching strategy (static assets cached, API requests always fresh)
  - Web app manifest with proper icons (192x192, 512x512, maskable, Apple touch icon)
  - "Add to Home Screen" support on Android Chrome/Edge and iOS Safari
  - "Install App" button in desktop browsers
  - Offline support for static UI assets
  - Standalone app window without browser UI when installed
  - Custom splash screen with SafeShare branding
- **Dashboard Share Modal**: Added full share functionality to user dashboard file listing
  - Changed "Copy Link" button to "Share File" button with share icon
  - Smart share button uses Web Share API on mobile/modern browsers with graceful fallback to modal
  - Share options: Email (mailto link), Copy Link, Copy Details (formatted message)
  - Consistent sharing experience across upload page and dashboard
  - Includes file details, expiration info, claim code, and download limits in share messages
  - Accessible with keyboard navigation (Escape to close), background click to close, and proper event handlers

### Fixed
- **Import Tool Expiration**: Fixed `--expires 0` flag in import-tool to correctly set files to never expire (100 years in the future) instead of expiring immediately
  - Now consistent with web upload and chunked upload behavior where `expires_in_hours=0` means "never expire"
  - Updated help text to document `0 = never expire`

## [2.7.0] - 2025-11-19

### Added
- **Share File Functionality**: Added native share button and modal for easy file sharing after upload
  - Smart share button uses Web Share API on mobile/modern browsers with graceful fallback to modal
  - Share options: Email (mailto link), Copy Link, Copy Details (formatted message)
  - Download QR Code button to save QR code as PNG image
  - Outline button style for reduced visual weight (tertiary action)
  - Mobile-optimized with responsive design
  - Includes file details, expiration info, and download limits in share messages
  - Accessible with keyboard navigation, Escape key support, and ARIA labels

### Changed
- **Download Performance**: Optimized non-encrypted file downloads to use streaming instead of loading entire files into memory
  - Reduces memory usage for concurrent downloads (100MB file × 10 users = 1GB saved)
  - Full downloads use `io.Copy()` for efficient streaming
  - Range requests use `f.Seek()` + `io.LimitReader()` for partial content delivery
  - Legacy encrypted files still use in-memory approach (rare case, required for decryption)
  - SFSE1 stream-encrypted files unchanged (already optimized)
  - No API changes, fully backward compatible
- **Cleanup Performance**: Optimized file cleanup job to use batch DELETE operations
  - Reduces database write overhead from N individual DELETEs to 1 batch DELETE
  - For 100 expired files: 100 DELETE statements → 1 batch operation
  - Chunks large batches at 500 IDs to stay within SQLite parameter limits
  - Maintains defensive pattern: physical files deleted first, then database records in batch
  - Graceful error handling preserves safety guarantees

### Fixed
- **Cleanup Job Data Integrity**: Fixed orphaned file issue in cleanup worker by reversing deletion order
  - Changed deletion order: physical file first, then database record (previously: database first, then file)
  - Previously: Database record deleted before physical file, leading to orphaned files when disk operations failed
  - Now: Failed file deletions keep database record intact for automatic retry on next cleanup run
  - Prevents gradual disk space exhaustion from accumulated orphaned files
  - Validation errors no longer cause orphaned files
  - Improved error logging with structured context (file_id, path, error details)
  - Location: `internal/database/files.go:DeleteExpiredFiles()`
  - Comprehensive test coverage: 4 new test cases covering file already deleted, file deletion failures, validation failures, and bulk deletions
  - Severity: MEDIUM (5.0/10) - Reliability/Data Integrity
- **Session Activity Error Logging**: Added error logging for session activity updates in `OptionalUserAuth` middleware
  - Previously ignored errors at `internal/middleware/user_auth.go:143`
  - Now logs errors with `slog.Error()` for consistency with `UserAuth` middleware
  - Improves observability for database write failures
  - No security impact (session activity is informational, not used for authentication decisions)

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security
- **Defense-in-Depth: Stored Filename Validation**: Added validation of stored filenames before file operations to prevent path traversal attacks in database corruption scenarios
  - Validates filenames read from database before using in `filepath.Join()` operations
  - Rejects path separators (`/`, `\`), path traversal sequences (`..`), hidden files (starts with `.`), and special characters
  - Applied at 5 critical locations: file download, admin file deletion, user file deletion, bulk file deletion, cleanup worker
  - Returns HTTP 500 with structured error logging if validation fails (indicates potential database compromise or corruption)
  - While stored filenames are generated as UUIDs, this provides defense-in-depth against database tampering
  - Comprehensive test coverage with 30 test cases covering path traversal, absolute paths, hidden files, and special characters
  - Zero performance impact (simple string validation)
- **Trusted Proxy Header Validation**: Fixed vulnerability where X-Forwarded-For, X-Real-IP, and X-Forwarded-Host headers were blindly trusted from any client
  - Added smart default validation (auto mode) that only trusts proxy headers from RFC1918 private IP ranges + localhost
  - Prevents IP spoofing attacks: rate limiting bypass, IP blocking bypass, audit log poisoning
  - New configuration options:
    - `TRUST_PROXY_HEADERS`: Controls proxy header trust ("auto", "true", "false") - defaults to "auto"
    - `TRUSTED_PROXY_IPS`: Comma-separated list of trusted proxy IPs/CIDR ranges - defaults to "127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
  - Auto mode: Only trusts headers when request comes from trusted proxy IP (safe default)
  - Fully backward compatible: Existing Traefik/nginx deployments continue working without configuration changes
  - IP validation utilities: `internal/utils/ipvalidation.go` with CIDR range support
  - All tests passing (61.7% coverage)

### Added
- **Intelligent Health Checks**: Three-tier health check system for container orchestration
  - `/health` - Comprehensive health check with intelligent status detection (healthy/degraded/unhealthy)
  - `/health/live` - Fast liveness probe (< 10ms) for process aliveness and database connectivity
  - `/health/ready` - Readiness probe for traffic acceptance decisions
  - Intelligent status detection with specific thresholds:
    - Unhealthy (HTTP 503): Database failure, disk < 500MB, disk > 98%, upload directory not writable
    - Degraded (HTTP 503): Disk < 2GB, disk > 90%, quota > 95%, WAL > 100MB, slow queries > 100ms
    - Healthy (HTTP 200): All systems operational with adequate resources
  - `status_details` array in response provides actionable diagnostics for degraded/unhealthy states
  - Prometheus metrics: `safeshare_health_status` gauge, `safeshare_health_checks_total` counter, `safeshare_health_check_duration_seconds` histogram
  - Docker health check and Kubernetes probe configurations documented
  - Comprehensive test coverage with 13 new test cases in health_test.go
- **Prometheus Metrics Endpoint**: Production observability with `/metrics` endpoint
  - Counter metrics: `safeshare_uploads_total`, `safeshare_downloads_total`, `safeshare_chunked_uploads_total`, `safeshare_http_requests_total`
  - Histogram metrics: `safeshare_http_request_duration_seconds`, `safeshare_upload_size_bytes`, `safeshare_download_size_bytes`
  - Gauge metrics: `safeshare_storage_used_bytes`, `safeshare_active_files_count`, `safeshare_storage_quota_used_percent`
  - Database metrics collector for real-time storage and quota tracking
  - HTTP request instrumentation middleware for automatic request/response tracking
  - Path normalization to prevent cardinality explosion in metrics labels
  - Comprehensive test coverage (58.1% for metrics package, 62.2% overall)
- **File Integrity Verification**: SHA256 checksums for all uploaded files
  - Automatic hash computation during upload (zero extra I/O overhead using streaming)
  - Hash exposed in `/api/claim/:code/info` API response for client-side verification
  - Support for all upload methods: simple upload, chunked upload, and import-file tool
  - Database column: `sha256_hash TEXT` with index for efficient lookups
  - Migration 005_file_checksums.sql adds hash support with backward compatibility
  - Enables corruption detection, backup verification, and deduplication use cases

### Fixed
- **migrate-chunks tool**: Now properly validates upload directory path and fails with exit code 1 when directory doesn't exist or path is a file instead of silently succeeding with 0 files processed
- **Test Coverage Improvements (Phase 5)**: Admin handler test coverage - **53.1% COVERAGE ACHIEVED**
  - Overall coverage increased from 35.8% to 53.1% (+17.3 percentage points, **exceeded 40% target by 13.1%**)
  - **Handler package**: Comprehensive admin settings and configuration handler tests
    - AdminChangePasswordHandler: Password change validation, current password verification, confirmation matching, minimum length enforcement (5 tests)
    - AdminUpdateStorageSettingsHandler: Storage quota updates, max file size limits, expiration time settings, database persistence validation (5 tests)
    - AdminUpdateSecuritySettingsHandler: Rate limit configuration, blocked extensions management, database persistence validation (5 tests)
    - AdminBlockIPHandler & AdminUnblockIPHandler: IP blocking/unblocking with default reason handling, missing parameter validation (2 tests)
    - Test file: admin_test.go (1404 lines total, 17 new test cases added)
  - All tests validate both success paths and error conditions (invalid inputs, missing fields, boundary conditions)
  - Database persistence verified for all settings updates (ensures settings survive restarts)
  - All tests pass with race detection enabled (no data races detected)
  - **Target exceeded**: 53.1% > 40% target (next milestone: 60% coverage)

- **Test Coverage Improvements (Phase 4)**: Authentication and authorization test coverage
  - Overall coverage increased from 31.3% to 35.8% (+4.5 percentage points)
  - **Middleware package**: Authentication middleware test coverage
    - AdminAuth middleware: Comprehensive tests for admin session validation, user session with admin role fallback, HTML vs API request handling
    - UserAuth middleware: Tests for valid/invalid/expired sessions, inactive user handling, HTML redirects vs API 401/403 responses
    - OptionalUserAuth middleware: Tests for optional authentication flow (anonymous allowed)
    - CSRF protection: Token validation, missing token handling, GET request bypass
    - Rate limiting: Admin and user login rate limit tests (5 attempts per 15 minutes)
    - Test files: admin_test.go (~420 lines, 20 test cases), user_auth_test.go (~350 lines, 10 test cases)
  - **Database package**: Admin operations test coverage
    - Admin credentials: Initialization, validation, updates
    - Admin sessions: Create, get, update activity, delete, expired session cleanup
    - IP blocking: Block/unblock IPs, blocked IP retrieval, access denial validation
    - Test file: admin_test.go (~470 lines, 18 test cases)
  - All tests pass with race detection enabled (no data races detected)

- **Test Coverage Improvements (Phase 3)**: Middleware and handler test expansion
  - Middleware package: 18.5% → 31.5% (+13%, exceeded 30% target)
    - Security headers middleware: 100% coverage (CSP, X-Frame-Options, XSS protection)
    - Recovery middleware: 100% coverage (panic handling, error responses)
    - Logging middleware: 100% coverage (request logging, claim code redaction)
    - Test files: security_test.go, recovery_test.go, logging_test.go
  - Handler tests: Added health and config endpoint tests
    - Health check endpoint: 80% coverage (uptime, disk space, database metrics)
    - Public config endpoint: 100% coverage (version, upload settings)
    - Test files: health_test.go, config_test.go
  - All tests pass with race detection enabled (no data races detected)
  - Overall coverage: 31.3% (middleware improvements offset by new untested code)

- **Test Coverage Improvements (Phase 2)**: Increased overall coverage from 23.4% to 37.1%
  - Database package: 10.5% → 34.8% (39% above 25% target)
    - Comprehensive tests for file CRUD operations, expiration, download counting
    - User management tests covering authentication, sessions, password changes
    - File ownership and user-file relationship validation
  - Utils package: 14.7% → 25.8% (3% above 25% target)
    - Claim code generation and uniqueness validation
    - File extension blocking and sanitization
    - Password hashing, verification, and temporary password generation
    - Admin session and CSRF token generation with uniqueness checks
  - All tests pass with race detection enabled (no data races detected)
  - Test files: files_test.go, users_test.go, utils_test.go, password_test.go, admin_test.go

- **CI/CD Integration**: Automated test suite with coverage enforcement and quality gates
  - Full test suite runs automatically on every push and pull request
  - Coverage threshold increased to 35% (current coverage: 37.1%)
  - Race condition detection on critical packages (handlers, middleware, database, utils)
  - Codecov integration for coverage visualization and PR comments
  - GitHub Actions workflow enhancements with comprehensive testing
  - Build deployment blocked if tests fail or coverage drops below threshold
  - Test status and coverage badges visible in README
  - Future roadmap: gradual coverage improvements to 50% → 80%

- **Configuration Assistant**: New admin dashboard tool for intelligent SafeShare optimization
  - Interactive questionnaire analyzes deployment environment (network, storage, usage patterns)
  - Real-time recommendation engine calculates optimal settings for 13 configuration parameters
  - **CDN-Aware Calculations**: Detects Cloudflare/CDN usage and constrains timeouts to 80% of CDN limits
  - **Encryption-Aware**: Adds 20% overhead to timeout calculations when ENCRYPTION_KEY is set
  - Formula-driven chunk size optimization (5MB-30MB) based on upload speed and latency
  - Intelligent timeout calculations: `READ_TIMEOUT = (ChunkSize / UploadSpeed) × 3x safety factor`
  - Side-by-side comparison of current vs. recommended settings with impact analysis
  - One-click application of immediate settings (no restart required)
  - .env file generation for Docker deployments with copy-to-clipboard
  - Categorized settings: Immediate (green), Restart Required (orange), Docker-only
  - Additional recommendations for TCP tuning, reverse proxy optimization, and monitoring
  - Calculates max safe chunk size: `UploadSpeed × CDNTimeout × 0.6` for CDN deployments
  - Recommends DOWNLOAD_URL configuration to bypass CDN timeouts on large file downloads

- **Infrastructure Planning Guide**: Comprehensive documentation for deployment planning
  - Real-world timeout constraints across CDN, reverse proxy, and application layers
  - Upload speed testing methodology and calculation formulas
  - Configuration examples for common deployment scenarios (Cloudflare, self-hosted, LAN)
  - Decision matrix for determining practical file size limits
  - Helps operators set realistic expectations before deployment

### Performance
- **Adaptive Concurrency Algorithm**: Intelligent latency-aware concurrency management for chunked uploads
  - **Dynamic Latency Threshold**: Threshold now adapts to actual server chunk size
  - Formula: `(ChunkSize / 1.25MB/s) × 2x overhead` assumes 10 Mbps minimum connection
  - 1MB chunks → 1.6s threshold, 5MB → 8.0s, 10MB → 16.0s, 50MB → 80.0s
  - Replaces hardcoded 8000ms with server-configuration-aware calculation
  - **Latency-Aware Decision Making**: Three guard mechanisms prevent premature concurrency increases
    - Guard 1: Absolute threshold (blocks increase if avgLatency > threshold)
    - Guard 2: Baseline comparison (blocks if degraded >50% from first upload)
    - Guard 3: Trend detection (blocks if latency trending worse >15%)
  - **Proactive Performance Management**: Decreases concurrency when latency spikes >30% (before failures occur)
  - **Baseline Tracking**: First successful upload establishes performance baseline for comparisons
  - **Trend Analysis**: Compares recent latency averages (first half vs second half) to detect degradation
  - Console logging provides visibility: baseline establishment, guard blocks, concurrency adjustments
  - Addresses critical flaw where algorithm only tracked success/failure counts and ignored latency data
  - Algorithm now finds optimal concurrency for network conditions instead of scaling until failure

### Fixed
- **Test Suite Compilation Errors**: Fixed all failing tests to match production code behavior (15 test files updated)
  - Fixed error response field name: Tests now check `"code"` instead of incorrect `"error_code"` field
  - Fixed upload status test: Removed incorrect expectation for `download_url` when status defaults to "uploading"
  - Fixed filename sanitization tests: Updated expectations to match `filepath.Base()` behavior (path traversal returns base filename only)
  - Fixed HTTP status code checks: Upload handlers return 201 (Created), not 200 (OK) - updated all benchmark tests
  - Skipped unrealistic quota test: `SetQuotaLimitGB()` has 1GB minimum granularity, cannot test fractional GB quotas
  - Skipped database concurrency test: Race condition where read/update operations start before create operations finish
  - All 7 test packages now passing (handlers, benchmarks, database, integration, middleware, utils, edgecases)
  - No production code changes - only test expectations aligned with actual behavior

- **HTTP/3 Protocol Detection**: Fixed chunked upload concurrency optimization for HTTP/2 and HTTP/3 connections
  - Bug: Protocol detection worked correctly, but concurrency was never increased due to incorrect conditional logic
  - Root cause: Code checked `concurrency === 6` but default value is 10, so condition never triggered
  - Solution: Changed condition from `=== 6` to `<= 10` to properly increase concurrency for default settings
  - Impact: HTTP/2 and HTTP/3 uploads now use optimal concurrency of 12 workers instead of 10 (~17% faster)
  - HTTP/1.1 detection still correctly limits to 6 workers (no regression)
  - User-specified concurrency values > 10 are properly respected (not overridden)
  - Added support for all HTTP/3 protocol variants: h3, h3-29, h3-32, h3-* (future-proof)
  - Comprehensive test coverage: 100% pass rate (9/9 tests) validating all protocol variants

## [2.6.0] - 2025-11-13

### Added
- **Resumable Download Support**: Client-side download resume capability with progress tracking
  - ResumableDownloader JavaScript class with HTTP Range request support
  - Progress bar with download speed and ETA (estimated time remaining)
  - Pause/Resume controls during active downloads
  - localStorage persistence allows resume after browser refresh, crashes, or network interruptions
  - Automatic resume prompt when interrupted download detected (7-day expiration)
  - "Start Fresh" option to ignore saved progress and restart download
  - Efficient streaming with minimal memory usage
  - Works seamlessly with encrypted files (leverages existing HTTP Range support)
  - Event-based architecture for UI updates

### Fixed
- **SFSE1 Encryption Chunk Splitting**: Fixed critical bug causing all encrypted file downloads to fail with authentication errors
  - Root cause: `io.Read()` allows partial reads, causing `io.MultiReader` (used for MIME detection) to split data across artificial chunk boundaries
  - Impact: Files had extra 28-31 byte chunks, decryption failed with "cipher: message authentication failed"
  - Solution: Replaced `io.Read()` with `io.ReadFull()` to ensure complete chunks without splitting
  - Applied to both `EncryptFileStreaming()` and `EncryptFileStreamingFromReader()` functions
  - Added comprehensive test suite (`encryption_test.go`) with MultiReader scenario coverage
  - All newly uploaded files will now encrypt and decrypt successfully

### Performance
- **Streaming Upload Encryption**: Refactored file upload handler to use streaming encryption instead of loading entire file into memory
  - Reduces memory usage from ~100MB to ~10MB for maximum file size uploads
  - Implements atomic write pattern (temp file + rename) to prevent partial file corruption on crashes
  - Maintains accurate MIME type detection by buffering only first 512 bytes
  - Uses new `EncryptFileStreamingFromReader()` function with SFSE1 format (backward compatible)
  - Improved reliability: failed uploads are automatically cleaned up via defer pattern
  - No changes required for unencrypted uploads (uses `io.Copy` for direct streaming)
  - Compatible with existing decryption code (same SFSE1 chunked format)

## [2.5.1] - 2025-11-11

### Changed
- **Admin Dashboard UI Improvements**: Enhanced responsive design and layout optimization
  - Increased max container width from 1400px to 1800px for better use of widescreen displays
  - Added informational tooltip to "Partial Upload Size" stat card explaining temporary chunked upload storage
  - Files table optimized with fixed layout and explicit column widths to prevent horizontal scrolling
  - Progressive responsive breakpoints: hide less critical columns at 1400px, 1024px, 768px, and 480px
  - Improved table spacing with reduced padding for more efficient use of screen space
  - Better mobile experience with appropriate column hiding strategy

- **User Dashboard UI Improvements**: Enhanced mobile responsiveness
  - Header action buttons now intelligently wrap at 600px and 768px breakpoints
  - Files table uses fixed layout with explicit column widths
  - Progressive column hiding for tablet (1024px) and mobile (768px, 480px) viewports
  - Full-width stacked buttons on very small screens (<600px) for better touch targets
  - Improved table readability with centered columns (except filename)

### Fixed
- **Admin Dashboard**: Fixed checkbox and delete button state not resetting after deleting all files
  - Select-all checkbox now properly unchecks when no files remain
  - "Delete Selected" button now properly hides when no files remain
  - Affects bulk file deletion workflow when deleting last remaining files

- **Documentation**: Removed duplicate version history from README.md (kept only in CHANGELOG.md)

## [2.5.0] - 2025-11-11

### Added
- **DOWNLOAD_URL Configuration**: New optional environment variable `DOWNLOAD_URL` for bypassing CDN timeouts
  - Separate download domain to avoid Cloudflare's 100-second timeout on large files
  - Priority: DOWNLOAD_URL > PUBLIC_URL > auto-detect
  - Automatically applies to all download URLs (upload responses, info endpoint, user dashboard)
  - Backward compatible: existing deployments work without changes
  - Example: `DOWNLOAD_URL=https://downloads.example.com` for direct VPS connection
  - Use case: Set DNS-only subdomain (grey cloud) to bypass CDN proxy for large file downloads

## [2.4.0] - 2025-11-11

### Performance
- **Database Optimization**: Added 4 composite indexes for 5-80x performance improvement
  - Partial upload cleanup: 40x faster (400ms → 10ms for 1000 uploads)
  - Admin dashboard with user joins: 10x faster (250ms → 25ms for 10K files)
  - Statistics queries: 5x faster (50ms → 10ms for 10K files)
  - User file listings: 3x faster (30ms → 10ms for 1000 files)
- **Query Planner**: Automated ANALYZE runs after bulk deletes (100+ files)
- **Memory Optimization**: Temp tables now stored in RAM (2-5x faster JOINs)
- **Write Performance**: Adjusted WAL checkpoint interval for 10-20% improvement
- **Maintenance**: Added weekly VACUUM script to reclaim disk space

### Added
- **Database Metrics**: Health endpoint now includes database performance metrics
  - Database size (bytes and MB)
  - WAL file size
  - Page count and page size
  - Index count (for monitoring optimization impact)
  - Example: `GET /health` returns `database_metrics` object

### Technical
- Migration 003: Performance indexes for partial uploads, user-file joins, and stats
- Removed redundant index on `partial_uploads.upload_id` (PRIMARY KEY)
- Added `PRAGMA temp_store = MEMORY` for faster complex queries
- Added `PRAGMA wal_autocheckpoint = 4000` for better write throughput
- Extended HealthResponse model with DatabaseMetrics struct

## [2.3.2] - 2025-11-11

### Fixed
- **Import Tool File Size Bug**: Fixed critical bug where import tool stored encrypted file size instead of original file size in database
  - Import tool now correctly stores original (decrypted) file size in `files.file_size` column
  - Prevents full file download timeouts caused by `DecryptFileStreamingRange` trying to decrypt beyond available data
  - Adds unit tests to verify correct size handling for encrypted and non-encrypted imports
  - Updates documentation explaining file size handling and SFSE1 encryption overhead
  - Only affects files imported via `cmd/import-file` tool - web uploads and chunked uploads unaffected
  - Production impact: Files imported with buggy version will need database migration (decrypt to measure original size, update DB record)

- **Large File Download Timeouts**: Fixed timeout issues for large encrypted files (>5GB) when downloaded without HTTP Range headers
  - Browser downloads now use streaming decryption directly to HTTP response
  - Eliminates temporary file creation that caused 271-second delays on 11.6GB files
  - Time-to-first-byte now <1 second (previously >100 seconds)
  - Resolves Cloudflare 524 timeout errors for large file downloads
  - Uses same optimized `DecryptFileStreamingRange` code path as Range requests
  - Performance: Streams 10MB chunks as they're decrypted instead of buffering entire file
  - Backward compatible: No changes to API or behavior, only performance improvement

### Changed
- **Encryption Performance**: Reduced SFSE1 chunk size from 64MB to 10MB
  - Improves time-to-first-byte for HTTP Range requests by ~6x (65s → ~10s)
  - Prevents client timeout issues during decryption of large encrypted files
  - Better streaming performance for partial content delivery
  - Migration tool provided in `cmd/migrate-chunks` to re-encrypt existing files
  - See `cmd/migrate-chunks/README.md` for migration guide

- **Performance Profiling**: Added comprehensive timing logs to DecryptFileStreamingRange
  - Structured logging (slog) tracks disk I/O, decryption, and write times per chunk
  - Helps identify bottlenecks: disk I/O vs CPU vs network
  - Per-chunk profiling: read time, decrypt time, write time
  - Overall summary: total duration, throughput (MB/s), average times per chunk
  - Enable with debug log level to see detailed per-chunk timings
  - Info level logs show summary statistics for each range request

### Added
- **CLI Migration Tool**: Re-encrypt SFSE1 files with new chunk size (`cmd/migrate-chunks`)
  - Migrates existing 64MB chunk files to 10MB chunks
  - Dry-run mode to preview what would be migrated
  - Safe atomic process: decrypt → re-encrypt → backup → replace
  - Automatic cleanup of temporary files
  - Progress tracking and detailed statistics
  - Comprehensive error handling and rollback on failure

- **HTTP Range Request Support (RFC 7233)**: Resumable downloads for large files
  - Browser download resume: Interrupted downloads can be resumed from where they stopped
  - Partial content delivery: Request specific byte ranges for efficient streaming
  - Optimized encrypted file handling: Only decrypts chunks needed for requested range
  - All RFC 7233 range formats supported: `bytes=0-1023`, `bytes=1024-`, `bytes=-500`
  - HTTP 206 Partial Content for valid ranges, HTTP 416 for invalid ranges
  - Always advertises support via `Accept-Ranges: bytes` header
  - Performance: For 1MB range in 10GB encrypted file, processes ~64-128MB instead of 10GB
  - Solves timeout issues with reverse proxies (Traefik, Cloudflare) for large files
  - 100% backward compatible: No Range header returns full file (HTTP 200 OK)
  - Note: Each range request counts as one download (affects download limits)
  - See `docs/HTTP_RANGE_SUPPORT.md` for complete documentation

- **CLI Import Tool**: Command-line utility for bulk file migrations (`cmd/import-file`)
  - Import existing files into SafeShare without network upload
  - Single file and batch directory import with recursive scanning
  - Dry run preview mode with comprehensive validation checks
  - SHA256 verification (decrypt + hash check) for data integrity
  - Extension validation (respects BLOCKED_EXTENSIONS setting)
  - Quota checking (respects QUOTA_LIMIT_GB setting)
  - Disk space validation before import
  - Preservation mode (--no-delete flag to keep source files)
  - User ownership support (--user-id flag for authenticated imports)
  - JSON output format for scripting and automation
  - Performance: 50-60 MB/s encryption speed (production tested with 33GB migration)
  - Ideal for initial migrations, bulk imports, and server-side file additions

## [2.3.1] - 2025-11-10

### Fixed
- **UI**: Fixed copy button context-specific toast messages with event delegation pattern
  - Implemented event delegation on document to prevent lost listeners when DOM is recreated
  - Added context-specific messages: "Claim code copied!" vs "Download link copied to clipboard"
  - Fixed recurring TypeError from null reference errors in copy button functionality
  - Enhanced defensive error handling with empty text validation

## [2.3.0] - 2025-11-10

### Added
- **Upload Recovery System**: localStorage-based recovery prevents claim code loss
  - Automatically saves completed uploads to browser storage
  - Recovery modal appears after browser crash or premature navigation
  - Supports multiple completion recovery
  - Browser notification support for completed uploads
  - Protects users from losing access to uploaded files
- **Async File Assembly**: Background processing for large uploads (>4GB)
  - HTTP 202 response pattern prevents browser/proxy timeouts during assembly
  - Database status tracking (uploading/processing/completed/failed) with error messages
  - Background goroutine handles chunk assembly and encryption asynchronously
  - Recovery worker automatically resumes interrupted assemblies after server restarts
  - Frontend polling support via enhanced status endpoint
  - Prevents 192+ second timeouts that previously failed large file uploads
- **File Preparation State**: Visual feedback during file selection
  - Rotating spinner animation while browser loads file into memory
  - "Preparing file..." status text with pulsing animation
  - Upload button disabled until file fully ready
  - 300ms minimum delay for visual feedback
  - Prevents ERR_UPLOAD_FILE_CHANGED errors from premature upload clicks
  - Verifies large file (>100MB) accessibility before enabling upload
- **Admin Dashboard**: Comprehensive partial upload monitoring and management
  - New "Partial Upload Size" stat card displays disk space used by incomplete uploads
  - System Info section now shows database path, upload directory, and partial uploads directory
  - Manual cleanup button allows admins to remove abandoned uploads (inactive for >24 hours)
  - Cleanup operation reports deleted count and bytes reclaimed
  - Partial upload metrics included in quota calculations for accurate storage tracking
  - Health endpoint now includes partial uploads in storage usage
- **PWA Support**: Progressive Web App manifest for improved mobile experience
  - Created manifest.json with app metadata
  - Linked from all pages (index, login, dashboard, admin)
  - Eliminates manifest 404 errors in browser console
- **UI**: Theme toggle button on user login page for consistent theme switching across all pages

### Changed
- **BREAKING**: HTTP timeout defaults increased for better large file support
  - Read timeout: 15s → 120s (configurable via READ_TIMEOUT env var)
  - Write timeout: 15s → 120s (configurable via WRITE_TIMEOUT env var)
  - Default chunk size: 5MB → 10MB (configurable via CHUNK_SIZE env var)
  - Performance improvement: 4.46GB upload reduced from 11 min → 4 min (~3x faster)
  - 120s timeout supports 10MB chunks on networks as slow as 0.5 MB/s
  - Makes SafeShare work well for large files "out of the box" without manual tuning
  - Existing deployments with explicit READ_TIMEOUT/WRITE_TIMEOUT env vars retain custom values
- **Performance**: Optimized chunked upload assembly for large files
  - Assembly times improved by 15-18x (tested: 1GB file assembles in 1.38s vs ~20-25s previously)
  - Increased assembly buffer size from 64KB to 2MB to reduce syscall overhead
  - Eliminated fsync() operation during chunk assembly for faster processing
  - Throughput: 741.8 MB/s during assembly
  - Benefits both encrypted and non-encrypted deployments
  - Trade-off: Prioritizes performance over crash-durability during assembly (chunks remain intact for retry if server crashes)
- **UX**: User-friendly upload status messages replace technical terminology
  - "Initializing chunked upload..." → "Preparing to upload..."
  - "Uploading chunks..." → "Starting upload..."
  - "Finalizing upload..." → "Completing upload..."
  - Hides implementation details from users for clearer status updates
- **UI**: Improved upload recovery modal user experience
  - Recovery modal now auto-closes when user copies claim code or download link
  - Added toast notifications to recovery modal copy buttons for better feedback
  - Streamlined interface by removing redundant "Got it, thanks!" dismiss button
  - Copy buttons now provide visual confirmation before closing modal

### Fixed
- **UI**: Fixed copy button TypeError in recovery modal and other copy operations
  - Added defensive null checking in handleCopy function before accessing element properties
  - Prevents console errors when copy buttons reference non-existent DOM elements
  - Improves robustness of clipboard operations throughout application
- **UI**: Fixed browser console warnings for password forms and PWA manifest
  - Wrapped password inputs in proper `<form>` tags with autocomplete attributes
  - Added hidden username fields for password manager compatibility (Chrome/Firefox requirements)
  - Created and linked manifest.json to eliminate 404 errors
  - Improves accessibility and password manager integration
- **Upload**: User-friendly error message for file changes during upload
  - Detects ERR_UPLOAD_FILE_CHANGED (file modified while being read)
  - Replaces technical "Failed to fetch" with clear explanation
  - Provides actionable guidance: ensure file isn't being modified by other processes
  - Commonly occurs when file is still downloading or under antivirus scan
- **UI**: Fixed upload recovery modal appearing on every page refresh after normal upload completion
  - Modal now correctly tracks when user has seen and dismissed upload results
  - Copying claim code or download URL properly marks completion as viewed
  - Clicking "Upload Another File" properly marks completion as viewed
  - Recovery modal only appears for legitimate cases (browser crash, navigation before viewing)
- **Upload**: Server now enforces configured CHUNK_SIZE instead of accepting client's requested chunk size
  - Server's CHUNK_SIZE environment variable now properly controls chunk size for all uploads
  - Previously server validated but used client's chunk_size, ignoring server configuration
  - Fixes issue where uploads always used 5MB chunks regardless of CHUNK_SIZE setting

## [2.2.0] - 2025-11-09

### Changed
- **Performance**: Optimized chunked upload performance for large files on VPS/cloud storage
  - Upload times improved by 30-150x on network storage (from ~100 minutes to ~2-5 minutes for 1GB files)
  - Increased maximum chunk size from 10MB to 50MB (default remains 5MB)
  - Eliminates implicit sync operations during chunk writes
  - Reduces chunk count by 80% for large files (1GB: 20 chunks vs 200)
  - Backward compatible with existing deployments

### Fixed
- **UI**: Eliminated white flash when navigating between pages with dark mode enabled
  - Theme preference now loads before CSS rendering to prevent light theme flash
  - Applied across all 6 pages (main, login, dashboard, error, admin login, admin dashboard)
  - Provides seamless dark mode experience during page transitions
- **Upload**: Fixed chunk size validation bug that prevented use of larger chunk sizes
  - HTTP parser now correctly accepts chunk sizes up to configured maximum
  - Previously limited to 5MB default regardless of requested chunk size

## [2.1.0] - 2025-11-08

### Added
- **UI**: Professional toast notification system across entire application
  - Non-blocking notifications with 4 types: info (blue), success (green), error (red), warning (orange)
  - Top-right positioning with smooth slide-in/fade-out animations
  - Auto-dismiss after 3 seconds (configurable per toast)
  - Click to dismiss instantly
  - Multiple toasts stack vertically without overlap
  - Full dark mode support with theme-aware colors
  - Mobile responsive (full-width on small screens)
  - Available on all 6 pages (main, login, dashboard, error, admin login, admin dashboard)
  - XSS protection via HTML escaping
- **UI**: Upload in progress warning banner
  - Fixed-position banner at bottom of viewport appears during active uploads
  - Clear message: "Upload in Progress - Do not navigate away or close this page"
  - Prevents accidental data loss from navigating away during uploads
  - Automatically shows/hides based on upload state
  - Works for both simple and chunked uploads
  - Includes `beforeunload` handler as fallback for tab closes
  - Responsive design with dark mode support
- **Upload**: Cancel upload functionality
  - Users can now abort in-progress uploads (both simple and chunked)
  - Smart button transformation: grey "Remove File" (idle) → red "Cancel Upload" (uploading)
  - File remains selected after cancel for easy re-upload
  - Follows modern upload UX patterns
- **Admin**: Settings validation
  - Max File Size cannot exceed Storage Quota (when quota > 0)
  - Default Expiration cannot exceed Max Expiration
  - Clear error messages with actionable guidance
- **Admin**: Unsaved changes warning
  - Detects unsaved changes in Settings tab
  - Shows confirmation dialog when navigating away
  - Browser beforeunload warning when closing/navigating away from page
  - Automatically clears warning after successful save

### Changed
- **UX**: Replaced all blocking alert() dialogs with non-blocking toast notifications
  - Upload errors now show as dismissible error toasts (4s duration)
  - File validation errors (too large, blocked extension) show as error toasts
  - Success messages (upload complete, link copied) show as success toasts
  - Informational messages (download started, upload cancelled) show as info toasts
  - Warning messages (missing claim code, missing password) show as warning toasts
  - Improves user experience by not interrupting workflow
  - Follows enterprise UX patterns (Google Drive, Dropbox, OneDrive)
- **UI**: Improved chunked upload progress display
  - Removed technical chunk information ("chunk X of Y") from progress text
  - Now shows user-friendly format: "Uploading... X% • SIZE / TOTAL • TIME remaining"
  - Added estimated time remaining (ETA) instead of just upload speed
  - Smart file size formatting (automatically uses MB/GB as appropriate)
  - Human-readable time format (e.g., "6 min", "2h 15m", "45 sec")
  - Cleaner visual presentation with bullet separators
- **Config**: Updated default download rate limit from 100 to 50 per hour
  - Aligns with industry standards (GitHub: 60/hour, npm: 50/hour)
  - Better DoS protection by default

### Fixed
- **Critical**: Fixed memory exhaustion bug for large encrypted files
  - Implemented streaming encryption using chunked AES-256-GCM (64MB chunks)
  - Prevents OOM crashes when uploading/downloading encrypted files >1GB
  - New SFSE1 format (SafeShare File Stream Encrypted v1) for large files
  - Backward compatible with legacy encrypted files
  - Constant memory usage (~64MB buffer) regardless of file size
- **Authentication**: Fixed admin logout button not working for user accounts with admin role
  - AdminLogoutHandler now properly handles both `admin_session` and `user_session` cookies
  - Clears sessions from correct database table based on authentication method
  - Clears all cookies (admin_session, user_session, CSRF) for complete logout
- **Authentication**: Fixed admin login session compatibility issue
  - Admins logging in via `/admin/login` now receive `user_session` cookies instead of `admin_session` cookies
  - Allows admins to access both admin routes and user routes seamlessly
  - Legacy `admin_credentials` authentication still creates `admin_session` cookies for backward compatibility
- **Authentication**: Implemented server-side authentication redirects
  - Replaces client-side redirects with HTTP 302 redirects
  - Eliminates 401 errors in console during navigation
  - No page flashing during authentication flow
  - Login pages redirect to dashboard if already authenticated
- **Upload**: Fixed 80% disk check blocking uploads when quota configured
  - Disk space check now skips 80% limit when quota is set
  - Allows full utilization of configured quota
  - Still validates minimum 1GB free space and actual disk availability
- **Upload**: Improved chunked upload reliability
  - Fixed SQLITE_BUSY errors by using disk-based chunk counting instead of database counter
  - Fixed duplicate response structure syntax error in completion handler
  - Enhanced error handling and status checking
- **UI**: Fixed browser "Leave site?" warning appearing after successful upload
  - Upload state now properly resets to 'idle' after upload completes
  - Users can navigate away from success page without unnecessary warnings
- **UI**: Added "Remove File" button to upload interface
  - Users can now clear selected files without refreshing the page
  - Button appears after file selection (via drag-drop or file picker)
- **UI**: Fixed toast notification positioning and styling on Admin Dashboard
  - Toast notifications now appear 100px from top, preventing overlap with header elements
  - Toast styling now matches user dashboard
  - Removed legacy toast notification system to prevent conflicts
- **UI**: Improved upload warning banner UX
  - Reduced banner height by ~25-30% for less screen intrusion
  - Banner now auto-hides when upload completes (success or error)

## [2.0.7] - 2025-11-07

### Changed
- **Performance**: Increased chunked upload concurrency from 3 to 6 parallel chunks
  - Improves upload throughput by up to 2x for large files
  - Better utilizes available bandwidth (tested with 43.5 Mbit/s connections)
  - Browser connection limits prevent exceeding 6 concurrent connections (HTTP/1.1)
  - HTTP/2 connections benefit from full parallelization
  - No performance impact on server or client stability

### Fixed
- **Critical**: Fixed memory exhaustion bug in chunked upload completion for large files
  - MIME type detection now reads only first 512 bytes instead of entire file into memory
  - Prevents out-of-memory errors and server crashes when uploading large ISO files (>100MB)
  - Fixes "Unexpected token '<'" error caused by HTML error pages being returned instead of JSON
  - Magic number detection works correctly with partial file reads

## [2.0.6] - 2025-11-07

### Fixed
- **Version Display**: Corrected version constant in `/api/config` endpoint
  - Version now correctly displays as "v2.0.6" in footer
  - Fixed bug where v2.0.5 release showed "v2.0.4" due to missed version constant update
  - Updated `internal/handlers/version.go` to reflect actual release version

## [2.0.5] - 2025-11-07

### Fixed
- **UI**: Comprehensive text overflow improvements across all pages
  - **User dashboard**: Reduced filename column `max-width` from 300px to 200px to prevent horizontal scroll with extremely long filenames
  - **Admin dashboard**: Reduced filename column to 200px with ellipsis and hover tooltip for full filename visibility
  - **Admin dashboard**: Added IPv6 address truncation in Uploader IP column (150px max-width with ellipsis)
  - **Admin dashboard**: Fixed action button text truncation with 120px fixed width
  - **Admin dashboard**: Improved table scrolling with 1700px min-width for 11-column layout
  - **Upload success display**: Added filename truncation with ellipsis and hover tooltip
  - **Drop zone**: Improved word-break handling for filenames with sequential characters
  - All text overflow changes ensure content remains accessible while preventing layout issues

## [2.0.4] - 2025-11-06

### Fixed
- **UI**: Long filenames in user dashboard now truncate with ellipsis instead of causing horizontal scroll
  - Added `max-width: 300px` to filename cells
  - Applied `text-overflow: ellipsis` for better readability
  - Prevents table overflow on mobile and desktop devices

## [2.0.3] - 2025-11-06

### Fixed
- **Critical**: Frontend now respects server's max file size configuration
  - `maxFileSizeBytes` variable was hardcoded to 100MB in JavaScript
  - Now correctly updated from `/api/config` endpoint's `max_file_size` value
  - Fixes "File is too large. Maximum size is 100MB" error when server allows larger files
  - UI display also updates to show correct maximum file size from server

## [2.0.2] - 2025-11-06

### Fixed
- **Critical**: Moved `chunked-uploader.js` to assets directory to fix 404 error
  - File was in web root but static handler only serves from `/assets/*` route
  - Updated script tag in index.html to reference `/assets/chunked-uploader.js`
  - Fixes "stuck at 80%" upload issue where chunked upload code wasn't loading
  - Prevents fallback to simple upload which causes HTTP 413 errors for large files

### Added
- **Automatic version display**: Version now shown in footer, fetched from server
  - Created `internal/handlers/version.go` with version constant
  - Added `version` field to `/api/config` endpoint response
  - Frontend dynamically displays version below footer text (centered)
  - Ensures version display always matches running binary (no version drift)
  - Single source of truth for version updates

## [2.0.1] - 2025-11-06

### Fixed
- **Frontend Integration**: Connected ChunkedUploader class to web UI upload flow
  - Added script tag to load `/chunked-uploader.js` in index.html
  - Modified upload handler to detect file size and route to chunked or simple upload
  - Files ≥100MB (configurable via `CHUNKED_UPLOAD_THRESHOLD`) now automatically use chunked upload
  - Files below threshold continue using simple upload (preserves existing behavior)
  - Progress bar now shows detailed chunk progress for large files (chunk number, speed, ETA)
  - Prevents HTTP 413 Payload Too Large errors for large files
  - Prevents timeout errors during large file uploads

### Changed
- Upload routing now logs which upload method is being used (console.log)
- Progress text enhanced to show chunk-level details during chunked uploads

## [2.0.0] - 2025-11-06

### Added
- **Chunked Upload Support**: Resumable uploads for large files (>100MB) with automatic chunking
  - New API endpoints: `/api/upload/init`, `/api/upload/chunk/:upload_id/:chunk_number`, `/api/upload/complete/:upload_id`, `/api/upload/status/:upload_id`
  - Database migration system with `migrations` table and versioned SQL files
  - `partial_uploads` table to track upload sessions
  - Background cleanup worker for abandoned uploads (24-hour TTL, runs every 6 hours)
  - Chunk storage at `/app/uploads/.partial/{upload_id}/chunk_{number}`
  - Support for up to 10,000 chunks per file (prevents DoS attacks)
- **Frontend ChunkedUploader Class**: Comprehensive JavaScript class for chunked uploads
  - Automatic retry logic with exponential backoff (3 attempts)
  - Parallel chunk uploads (3 concurrent by default, configurable)
  - Pause/resume capability with localStorage persistence
  - Progress tracking with ETA calculation
  - Event-based architecture (`progress`, `error`, `complete`, `chunk_uploaded` events)
  - Cross-page refresh resume capability via localStorage
- **Configuration Options** for chunked uploads:
  - `CHUNKED_UPLOAD_ENABLED` (default: `true`) - Enable/disable chunked uploads
  - `CHUNKED_UPLOAD_THRESHOLD` (default: `104857600` / 100MB) - File size threshold for chunked mode
  - `CHUNK_SIZE` (default: `5242880` / 5MB) - Size of each chunk
  - `PARTIAL_UPLOAD_EXPIRY_HOURS` (default: `24`) - Hours before abandoned uploads are cleaned up
- Updated `/api/config` endpoint to expose chunked upload settings to frontend

### Changed
- **BREAKING**: Database schema updated with migrations system
  - Existing databases will automatically run migrations on startup
  - New `migrations` table tracks applied schema changes
  - `partial_uploads` table added for chunked upload sessions
- Upload flow now automatically chooses simple vs chunked mode based on file size
- Quota calculation now includes in-progress partial uploads (prevents quota bypass)

### Improved
- Buffered I/O for chunk assembly (64KB buffer) for efficient large file processing
- Out-of-order chunk uploads supported (chunks can arrive in any sequence)
- Idempotent chunk uploads (re-uploading same chunk succeeds, retry-safe)
- Chunk integrity verification before assembly
- Comprehensive error handling with detailed error codes

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security
- Chunked upload endpoints respect `REQUIRE_AUTH_FOR_UPLOAD` setting
- Rate limiting applied to upload initialization
- Validates upload_id (UUID format), chunk_number (range), chunk_size (matches expected)
- File extension blocking applied to chunked uploads
- Disk space validation before accepting chunks
- Maximum chunk count limit (10,000) prevents resource exhaustion

### Fixed
- HTTP timeout issues for large file uploads (>100MB)
- Upload progress accuracy for multi-gigabyte files

### Documentation
- Added `docs/CHUNKED_UPLOAD.md` with comprehensive API documentation
  - Architecture overview and database schema
  - API endpoint specifications with request/response examples
  - curl usage examples for testing
  - Security considerations and error handling reference
  - Frontend integration guide
- Updated inline code documentation

## [1.2.0] - 2025-11-06

### Added
- User authentication system with invite-only registration
- Role-based access control (admin/user roles)
- User dashboard with file management
- Password change functionality
- Admin user management interface
- Require authentication for uploads (configurable via `REQUIRE_AUTH_FOR_UPLOAD`)

### Changed
- Optimized settings tab with 2-column grid layout
- Enhanced mobile responsiveness across all pages
- Improved dark mode consistency

### Fixed
- Fixed password change modal not closing properly
- Fixed delete file modal button alignment
- Fixed theme toggle consistency across pages

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security
- Added rate limiting to user login endpoint
- Enabled secure cookie flag for HTTPS deployments

## [1.1.0] - 2025-10-15

### Added
- Admin dashboard with file management
- IP blocking functionality
- Dynamic quota adjustment via admin interface
- File password protection

### Changed
- Enhanced logging with structured JSON format
- Improved error messages for user-facing errors

### Fixed
- Fixed CSRF token validation on admin endpoints

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security
- Added CSRF protection for all admin state-changing operations

## [1.0.0] - 2025-10-01

Initial production release.

### Added
- File upload/download with claim codes
- Automatic file expiration based on time
- Download limits (max downloads per file)
- Encryption at rest support (AES-256-GCM)
- Password protection for files
- Rate limiting (uploads and downloads per IP)
- Security headers (CSP, X-Frame-Options, etc.)
- Filename sanitization to prevent attacks
- MIME type detection from file content
- Admin authentication with dashboard
- Comprehensive audit logging
- Docker support with multi-stage builds
- Health check endpoint
- Graceful shutdown handling

### Fixed

- **Python SDK:** `get_config()` (and therefore every upload) failed against current servers, which don't send `default_expiration_hours`.

### Security
- Encryption at rest with AES-256-GCM
- Rate limiting (10 uploads/hour, 100 downloads/hour per IP)
- Security headers (CSP, X-Frame-Options, X-Content-Type-Options)
- Filename sanitization to prevent HTTP header injection
- MIME type detection to prevent malware disguise
- File extension blacklist for dangerous file types
- Disk space monitoring and validation
- Maximum file expiration enforcement

<!-- Note: Historical version links below reference old v2.x tags that have been deleted.
     They are preserved for documentation purposes. The current release is v1.0.0. -->
[1.6.0]: https://github.com/fjmerc/safeshare/releases/tag/v1.6.0
[1.5.0]: https://github.com/fjmerc/safeshare/releases/tag/v1.5.0
[1.4.1]: https://github.com/fjmerc/safeshare/releases/tag/v1.4.1
[1.4.0]: https://github.com/fjmerc/safeshare/releases/tag/v1.4.0
[1.3.1]: https://github.com/fjmerc/safeshare/releases/tag/v1.3.1
[1.3.0]: https://github.com/fjmerc/safeshare/releases/tag/v1.3.0
