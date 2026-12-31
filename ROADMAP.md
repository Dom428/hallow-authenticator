# Hallow Authenticator roadmap

## Done

| Version | What it added |
|---|---|
| **1.0** | Phone-first 2FA app delivered by Hallow Remote 1.19 (PWA, service worker cache-first, works offline): vault in IndexedDB (random DEK, AES-256-GCM; DEK wrapped by PBKDF2-SHA256 600k from the passcode and optionally by HKDF of a WebAuthn PRF output - fingerprint / face); auto-lock (idle 1-30 min, on hide); TOTP SHA-1/256/512, 6/8 digits, any period, HOTP, Steam Guard; otpauth:// parse / build; QR by camera (BarcodeDetector, else its own reader: finder / alignment patterns, perspective, format bits, RS error correction, versions 1-40) or a picture; import of Google Authenticator export (protobuf, batches), otpauth lists, Aegis plain / encrypted (scrypt), 2FAS plain / encrypted; Hallow Keys 2.11 transfer (copy / move, sealed with a one-time 160-bit code, HMAC receipt); encrypted backups (own password) to a file or to the PC through Remote, restore from either; optional PC mirror for Hallow Keys; Microsoft Authenticator move guide; strict CSP, light / dark, Hallow accent |
| **1.1** | Don't lose access: `navigator.storage.persist()` at setup and every start until granted, shown in Settings (with what still wipes it); backup reminders (none yet / N accounts not in the latest backup by per-account fingerprints kept in the vault / older than 14 days); automatic backup to the PC through Hallow Remote 1.21 (on after the first backup, after changes, at most once a day; the backup password's PBKDF2 key kept in the vault, or the passcode wrap + DEK-sealed accounts; Remote keeps the last 10 unopened); exports: Aegis vault file (scrypt slot + AES-256-GCM, notes as Aegis notes), Google `otpauth-migration` transfer QR codes (protobuf, batches of 8), plain `otpauth://` list (passcode + warning); one account's QR code (own QR encoder, penalty-chosen mask, SVG); Hide codes until tapped; per-account backup codes / notes (encrypted); service worker 1.1.0 caches the new files |
| **1.2** | Reorder accounts by hand: Reorder mode with a drag handle (pointer events, mouse and touch) and up / down buttons (keyboard and screen readers, focus kept, moves announced), Sort A-Z, pinned stay on top; the order is the order of the encrypted vault's entries plus a `pos` per account, so it survives restarts and travels in backups, automatic backups and exports; a 1.1 vault starts in the order 1.1 showed, a 1.1 backup restores in that order. "Code copied" countdown bar: seconds the copied code still works, "Copy next" in the last 5 s, "Copy the new code" after the change (TOTP and Steam; HOTP keeps the toast). No new app files (Hallow Remote serves a fixed list); service worker 1.2.0 |
| **1.3** | Google Authenticator import made complete: a guided "From Google Authenticator" page - camera (BarcodeDetector, else the app's own reader), several screenshots at once (every QR code BarcodeDetector finds in each), or pasted `otpauth-migration://` links; a collector takes the export's codes in any order, ignores repeats, keeps separate exports apart and says which are missing; the protobuf decoder now reads the data as written (an unescaped "+" no longer breaks it), negative int32 batch ids and damaged inner records; a preview before adding (icons, already-here / listed-twice left out by secret, untick any, a group for the new ones). Account icons: 49 simple built-in SVG icons (services and general), chosen from the issuer or the label's domain, changeable per account (automatic / letter / any). Groups: one per account, own order, sections with folding headers (kept), filter chips, a Groups page (new, rename / merge, order, choose accounts, delete keeps accounts); in the vault, in both backup kinds (with their order), Aegis export / import and 2FAS import. Vibration on copy (setting, on by default). Keyboard: / and Esc. No new app files; service worker 1.3.0 |
| **1.4** | The family's Graphite look: neutral greys, corners 12 / 18, the wordmark in the text colour |

## Next

- ~~Show an account's QR code (to move it to another app)~~ -> 1.1
- ~~Reorder accounts by hand~~ -> 1.2; ~~folders / tags~~ -> 1.3 (groups)
- ~~Encrypted export to other apps' formats (Aegis JSON)~~ -> 1.1 (also Google transfer QR codes and a plain list)
- ~~A reminder when no backup was made in a while~~ -> 1.1 (plus automatic backups to the PC)
- ~~Haptic feedback on Android~~ -> 1.3 (~~"code copied" countdown~~ -> 1.2)
- Ideas: icons from an Aegis icon pack file; more than one group per account (tags); import Google's export straight from a shared image

## Gaps vs Microsoft Authenticator / Aegis / 2FAS
- Push "approve sign-in" (Microsoft's own protocol - not possible for any other app)
- Cloud sync between phones (by design: backups instead)
- Not tested on a real phone by the developer tests (headless Edge as an Android phone, a fake camera and a virtual passkey instead)
