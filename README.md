# Hallow Authenticator

Your 2FA codes on your phone - a replacement for Microsoft Authenticator in the Hallow family. It's an installable web app (PWA) that [Hallow Remote](https://github.com/Dom428/hallow-remote) 1.19+ delivers to your phone; once installed, it works on its own, with your PC off and no internet.

- **Codes live on the phone, not the PC.** Encrypted at rest (IndexedDB, AES-256-GCM) with a key from your own Authenticator passcode (PBKDF2-SHA256, 600,000 rounds, random salt) - separate from Hallow Keys' master password.
- **Fingerprint / face unlock** with a passkey's PRF extension (Android Chrome; iPhone with iOS 18+), the passcode always works too. Auto-lock after 1-30 idle minutes and as soon as you switch away.
- **TOTP** (SHA-1 / 256 / 512, 6 / 8 digits, 30 / 60 s), **HOTP** and **Steam Guard** codes. Add them by scanning a QR code with the camera (BarcodeDetector on Android; this app's own QR reader elsewhere), from a picture, or by typing a setup key.
- **Import:** Google Authenticator's export QR codes (several in a row), `otpauth://` lists, Aegis (plain or encrypted), 2FAS (plain or encrypted), and **Hallow Keys** 2.11 (copy or move its 2FA codes, end-to-end encrypted).
- **Big codes, tap to copy**, countdown ring, next code, search, pin to the top, a letter tile per service (no logos fetched from the internet), light / dark following the phone, the Hallow accent.
- **Encrypted backups** with a separate backup password: save the file on the phone, or send it to the PC, where Hallow Remote stores it without being able to open it (`%APPDATA%\HallowAuthenticator\backups`, copy it to your NAS). Restore on a new phone from the file or the PC.
- **Don't lose access (1.1):** the app asks the browser to protect its storage from automatic clearing (at setup and on every start until it says yes; Settings shows "Protected from automatic clearing: yes / no"); a banner until your first backup, "N accounts not in your latest backup" after you add or change some, and a gentle reminder when the last backup is over 14 days old.
- **Automatic backup to your PC (1.1):** switched on after your first backup (you can turn it off). After changes, at most once a day, when the PC is reachable, the already-encrypted accounts go to Hallow Remote 1.21+, locked with the password of your latest backup (or your Authenticator passcode, if you choose). Remote keeps the last 10 in `%APPDATA%\HallowAuthenticator\autobackups` and can't open them.
- **Never locked in (1.1):** export an encrypted **Aegis** file (imported by Aegis, 2FAS, Ente Auth, Proton Pass...), **Google Authenticator-style transfer QR codes**, or - with a strong warning and your passcode - a plain list of `otpauth://` links; and **show one account's QR code** to move it to another app.
- **Hide codes until tapped (1.1)** for screens others can see, and **backup codes / notes per account** (encrypted with everything else) so each site's own recovery codes sit next to its account.
- **Your own order (1.2):** tap **Reorder** next to Search, then drag an account by its handle or use its up / down buttons (they work with a keyboard and screen readers too); **Sort A-Z** puts them back in alphabetical order. Pinned accounts stay at the top. The order is kept on the phone, survives restarts, and goes into your backups and exports - a restore puts the accounts back in the same order.
- **"Code copied" countdown (1.2):** after you copy a code, a bar at the bottom shows how many seconds it still works. In its last 5 seconds the bar offers **Copy next** (the next code, so a slow paste doesn't fail); after the change it offers **Copy the new code**.
- **Google Authenticator import (1.3):** **+ > From Google Authenticator** walks you through its "Transfer accounts" export: scan its QR codes with the camera (one after another, in any order - "2 of 3 codes read, still missing: 3"), **choose screenshots** of them (several at once), or **paste the otpauth-migration:// link(s)**. Before anything is added you see a preview with each account's icon: accounts already on this phone are left out (same secret = same account, whatever the name), you can untick any, and put the new ones straight into a group. Decoded on the phone (no library, nothing sent anywhere).
- **Account icons (1.3):** a simple built-in icon for about 35 common services (Google, Microsoft, GitHub, Steam, Discord, Epic, PlayStation, Xbox, Battle.net, PayPal, Proton, Bitwarden...) and general ones (bank, mail, games, work, NAS...), chosen automatically from the site's name; the letter tile for everything else. Change it per account (... > Icon > Change). Drawn by the app - no logos are fetched from the internet.
- **Groups (1.3):** put accounts in groups (Work, Games...): the list shows each group under its own heading - tap it to fold it away (kept after a restart; search still looks inside) - and chips above the list show one group at a time. Make, rename, order and fill groups in **Groups...** (or Settings > Manage groups); deleting a group never deletes its accounts. Groups are kept in your backups (and their order), and come along in Aegis exports and from Aegis / 2FAS imports.
- **Vibrate on copy (1.3):** a short buzz when a code is copied (a double one for "Copy next"), on by default; Settings > Copying and groups. iPhone Safari doesn't let web apps vibrate. Keyboard: `/` searches, Esc goes back.
- **The new Hallow look (1.4):** calm neutral greys and rounder corners, the same as the PC and phone apps.
- **Nothing secret goes to the PC** unless you turn on the PC mirror (off by default; a sealed read-only copy of the accounts you pick, shown by Hallow Keys while it's unlocked - convenience over strength).

## Install on your Android phone (Chrome)

1. On the PC: Hallow Remote 1.19 or newer, with **HTTPS on** (Remote's window shows how: turn on HTTPS certificates in the Tailscale admin console, then run the `tailscale cert` command it shows). Without HTTPS the app can't run (phones only allow encryption, the camera, passkeys and offline apps on secure pages).
2. On the phone: Tailscale on, open your Hallow Remote link in **Chrome**, then **Home > Authenticator > Open Hallow Authenticator**.
3. Tap **Install** in the banner (or Chrome's menu > **Add to Home screen** / **Install app**). From now on open it from its own icon - it starts even with the PC off.
4. Choose your Authenticator passcode (a passphrase of 8+ characters is best). Then **Settings > Turn on fingerprint / face unlock** (Chrome saves a passkey for it in Google Password Manager).
5. Add accounts with **+**. Then **Settings > Save a backup file** or **Back up to my PC**, and keep the backup password somewhere safe.

iPhone: open the link in Safari, **Share > Add to Home Screen first**, and set the app up from the Home Screen icon (Safari and the Home Screen app keep separate data on iOS). Fingerprint / face unlock needs iOS 18+.

## Don't lose access

Your codes live only on the phone, so a lost phone or cleared browser data must never be the end:

1. **Make a backup** as soon as you've added your accounts (Settings > Save a backup file, or Back up to my PC). Write the backup password down somewhere safe - nobody can open the backup without it.
2. Leave **Automatic backup to my PC** on (it switches on after your first backup): from then on, changes reach your PC by themselves, at most once a day.
3. **Install the app** (Add to Home screen) and open it now and then: that is what makes Chrome promise to keep its data ("Protected from automatic clearing: yes" in Settings). Even then, Chrome's **Clear browsing data** (cookies and site data) for this site, clearing Chrome's storage, uninstalling the app or resetting the phone wipes it - that's what the backups are for.
4. When you set up 2FA on a site, put its **backup / recovery codes** in the account's notes (open the account with ... > Add backup codes / notes).
5. Want to leave? **Settings > Move to another app**: an Aegis file, transfer QR codes or a plain list.

## Moving from Microsoft Authenticator

Microsoft Authenticator can't export, so each account is moved by setting it up again (the app has this guide built in: **+ > Moving from Microsoft Authenticator**):

1. Sign in to the site (on a computer is easiest) and open its security / two-step verification settings.
2. Add (or change) the authenticator app - it shows a QR code.
3. In Hallow Authenticator: **+ > Scan a QR code**, scan it, and type the code it shows back into the site.
4. Only then remove Microsoft Authenticator from that account. Keep the old app until every account is done.

Your **Microsoft account itself** works with normal codes: account.microsoft.com > Security > Manage how I sign in > Add a new way to sign in > "Use an app" > "Set up a different authenticator app". Microsoft's push "Approve sign-in?" prompts and passwordless phone sign-in can't be replicated by any other app; with Hallow you type the 6-digit code instead. Work or school accounts may require Microsoft Authenticator.

Accounts in **Google Authenticator**: **+ > From Google Authenticator**. On the old phone, Transfer accounts > Export, then scan each QR code, or choose screenshots of them (the app counts "1 of 3"... and shows what it will add first). In **Hallow Keys**: Settings > Hallow Authenticator > Send my 2FA codes to my phone.

## Steam Guard

Steam Guard codes need your account's shared secret, which Steam only gives out during its own mobile authenticator setup. If you already have it (for example a `.maFile` you made yourself), add it with + > Type a setup key > Steam Guard. This app never logs in to Steam or automates that; trade confirmations stay in the Steam app.

## What works offline

Everything on the phone: codes, copy, search, editing, scanning, saving a backup file, fingerprint unlock - with the PC off, Tailscale off or no internet (after the app has been opened once). Needs the PC (Hallow Remote over Tailscale): backup to / restore from the PC, receiving codes from Hallow Keys, the PC mirror, and app updates. Codes follow the phone's clock - keep automatic time on.

## Security model

- The vault: a random 256-bit data key encrypts the accounts (AES-256-GCM, authenticated - a changed byte is refused). The data key is stored only wrapped: by a key from your passcode (PBKDF2-SHA256, 600,000 rounds) and, if you turn it on, by a key derived (HKDF-SHA256) from the passkey's PRF output, which the phone's authenticator only releases after your fingerprint / face. Nothing readable is written to the phone's storage; `localStorage` holds only the accent colour. Locked = the key is dropped from memory and the page is cleared.
- A short passcode only slows down someone who has copied the phone's browser data (5 tries are free, then waits of 30 s growing to 15 min in the app; offline guessing is limited only by PBKDF2) - your phone's own screen lock is the first line. Use a passphrase.
- The page has a strict Content-Security-Policy (no inline script or style, only this PC), never puts anything from a QR code or file into the page as HTML, and calls only its own PC.
- Backups: their own password, the same PBKDF2 + AES-GCM; Hallow Remote checks only the outer shape and stores the bytes as they came.
- Automatic backups (1.1): after a backup, the 256-bit key derived from its password (PBKDF2, 600,000 rounds, with that backup's salt) is kept inside the encrypted vault, so later automatic backups use the same password without asking - the file format is the normal backup, so Restore opens it with that password. Or, if you pick the passcode: the phone's own passcode wrap of its data key plus the accounts sealed with that key (`hallow-authenticator-vault`) - it opens only with the passcode the phone had when it was made.
- Exports (1.1): the Aegis file uses Aegis' own format (scrypt N 2^15 / r 8 / p 1 password slot wrapping a random master key, AES-256-GCM); the transfer QR codes and the plain list contain every secret readable, so the app asks for your passcode first and warns. The QR codes are drawn by the app (an SVG, no network).
- Hallow Keys transfer: Keys makes a one-time 160-bit code it shows on the PC screen; the codes are sealed with a key derived from it; Remote gets only a lookup id and the sealed blob (memory only, given out once, 10 minutes). The phone proves receipt with an HMAC only the code's holder can make; only then does a move take the keys out of Hallow Keys.
- PC mirror: sealed with a 256-bit key Hallow Keys shows once as a QR code and keeps inside its encrypted vault; Remote stores the sealed file; Keys opens it only while unlocked. It puts codes back on the PC next to the passwords, so it's weaker 2FA - leave important accounts out.

## Honest limits

- HTTPS through Tailscale's certificate is required (Remote's home-network mode has no HTTPS, so the app can't run there).
- If you change Remote's link (New link), open the new link once; the installed app keeps working offline and your data stays (it's kept per site, not per link).
- No push "approve" sign-ins, no cloud sync between phones (use backups), no automatic Steam setup.
- On iPhone there's no BarcodeDetector, so QR codes are read by this app's own reader (tested on generated images; real camera conditions vary - a picture or typing the key always works), and Safari may clear website data of sites you don't use for weeks unless the app is on the Home Screen.
- Encrypted 2FAS files are supported as documented by 2FAS but weren't tested against a real 2FAS export; Aegis files were tested against fixtures built from Aegis' published format.

## Build and test

There is nothing to build: `app/` is the app. Hallow Remote serves a fixed list of its files, so new code goes into the existing ones (a test checks this). Hallow Remote embeds a copy (`tools/sync-to-remote.ps1` copies `app/` into Remote's `src/web/auth`; the version is in `app/sw.js`). `tools/make-icons.ps1` draws the icons. Tests (Node 18+, no packages): `node test/unit.mjs` - 1.3: Google export payloads assembled byte by byte (a known-answer link, negative batch ids, a 2-byte HOTP counter, UTF-8 names, unknown fields skipped, MD5 refused, cut-off payloads, unescaped + in pasted links, several links in one text), the collector (any order, codes read twice, separate exports), duplicates (base32 case / spaces, Steam base64), groups (tidying, sections, folding, rename / merge / delete / order, 3,000 accounts), groups and icons in the vault and both backup kinds (a 1.2 backup still opens, 1.2 fingerprints unchanged), Aegis / 2FAS groups both ways, the icon matcher and that every icon is only plain shapes, and vibration with a stand-in; 1.2: the order (a 1.1 vault keeps the order it showed, move up / down / to inside the pinned or the other group, Sort A-Z, kept after a restart, in password and passcode backups, a 1.1 backup restored in its old order, the Aegis export) and the copied countdown (seconds left, the next code offered at 5 s, the next code's start, 60 s and Steam codes, no bar for HOTP); 1.1: the QR encoder read back by the app's reader, the Aegis export opened independently with node's scrypt + AES-GCM, the transfer codes decoded by an independent protobuf reader, both automatic backup kinds, the reminder and once-a-day rules; RFC 4226 / 6238 vectors, Steam Guard vectors, scrypt RFC 7914 vectors, Google export protobuf, Aegis / 2FAS fixtures, the vault (round trip, wrong passcode, tamper, PRF wrap), backups, auto-lock, the Keys transfer and mirror formats, and the QR reader on generated images (all EC levels, masks, versions 1-40, rotation, perspective, noise, blur, inverted).

Made-up test data only - never real accounts or secrets.
