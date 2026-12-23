// Hallow Authenticator - unit tests (Node 18+, no packages): node test/unit.mjs [folder of extra QR images from another encoder]
// Only made-up secrets and accounts - never real ones.
import * as otp from '../app/otp.js';
import * as V from '../app/vault.js';
import * as Q from '../app/qr.js';
import * as I from '../app/importers.js';
import { scrypt } from '../app/scrypt.js';
import { encode, render } from './qrgen.mjs';
import fs from 'fs'; import path from 'path';
const subtle = globalThis.crypto.subtle, te = new TextEncoder();
let passes = 0, fails = 0;
const check = (name, ok, info) => { if (ok) { passes++; console.log('PASS ' + name); } else { fails++; console.log('FAIL ' + name + (info !== undefined ? '  ' + JSON.stringify(info).slice(0, 300) : '')); } };
const ascii = s => te.encode(s);
const hex = I.hex;

// ---- RFC 4226 (HOTP) appendix D
const k20 = ascii('12345678901234567890');
const hv = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
for (let c = 0; c < 10; c++) check('RFC 4226 HOTP count ' + c, (await otp.hotp(k20, c)) === hv[c]);
// ---- RFC 6238 (TOTP) appendix B, 8 digits
const seeds = { SHA1: k20, SHA256: ascii('12345678901234567890123456789012'), SHA512: ascii('1234567890123456789012345678901234567890123456789012345678901234') };
const tv = [[59, '94287082', '46119246', '90693936'], [1111111109, '07081804', '68084774', '25091201'], [1111111111, '14050471', '67062674', '99943326'],
  [1234567890, '89005924', '91819424', '93441116'], [2000000000, '69279037', '90698825', '38618901'], [20000000000, '65353130', '77737706', '47863826']];
for (const [t, a, b, c] of tv) {
  check('RFC 6238 SHA1 t=' + t, (await otp.totp(seeds.SHA1, t, 30, 8, 'SHA1')) === a);
  check('RFC 6238 SHA256 t=' + t, (await otp.totp(seeds.SHA256, t, 30, 8, 'SHA256')) === b);
  check('RFC 6238 SHA512 t=' + t, (await otp.totp(seeds.SHA512, t, 30, 8, 'SHA512')) === c);
}
check('6 digits = last 6 of the 8 (t=59)', (await otp.totp(k20, 59, 30, 6)) === '287082');
check('60 s period: t=59 and t=0 share a code, t=60 differs', (await otp.totp(k20, 59, 60)) === (await otp.totp(k20, 0, 60)) && (await otp.totp(k20, 60, 60)) !== (await otp.totp(k20, 59, 60)));
// ---- Steam Guard (the vectors in ValvePython/steam's tests: secret b'superdupersecret')
const ss = ascii('superdupersecret');
check('Steam Guard t=3000030 -> YRGQJ', (await otp.steam(ss, 3000030)) === 'YRGQJ', await otp.steam(ss, 3000030));
check('Steam Guard t=3000029 -> 94R9D', (await otp.steam(ss, 3000029)) === '94R9D', await otp.steam(ss, 3000029));
const steamE = { type: 'steam', secret: otp.bytesToB64(ss), secretFormat: 'base64', label: 'made-up' }; otp.normalize(steamE);
check('Steam entry from a base64 shared_secret', (await otp.codeFor(steamE, 3000030)) === 'YRGQJ');
const steamUri = otp.parseOtpauth('otpauth://totp/Steam:made-up?secret=' + otp.base32Encode(ss) + '&issuer=Steam&encoder=steam');
check('otpauth with encoder=steam -> Steam code', steamUri.entry && steamUri.entry.type === 'steam' && (await otp.codeFor(steamUri.entry, 3000029)) === '94R9D');
check('Steam alphabet has no vowels or look-alikes', !/[AEIOU01LSZ]/.test(otp.STEAM_ALPHABET) && otp.STEAM_ALPHABET.length === 26);

// ---- base32 and otpauth links
check('base32 RFC 4648 "foobar"', otp.base32Encode(ascii('foobar')) === 'MZXW6YTBOI' && new TextDecoder().decode(otp.base32Decode('mzxw 6ytb-oi======')) === 'foobar');
check('base32 rejects 0/1/8', otp.base32Decode('ABC1') === null && otp.base32Decode('ABC8') === null);
const p1 = otp.parseOtpauth('otpauth://totp/ACME%20Co:jo%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60');
check('otpauth: issuer, label, SHA256, 8 digits, 60 s', p1.entry && p1.entry.issuer === 'ACME Co' && p1.entry.label === 'jo@example.com' && p1.entry.algo === 'SHA256' && p1.entry.digits === 8 && p1.entry.period === 60, p1);
const p2 = otp.parseOtpauth('otpauth://hotp/Made%20Up?secret=GEZDGNBVGY3TQOJQ&counter=7');
check('otpauth hotp with counter', p2.entry && p2.entry.type === 'hotp' && p2.entry.counter === 7 && p2.entry.label === 'Made Up');
check('otpauth: no secret -> error', !!otp.parseOtpauth('otpauth://totp/x?issuer=y').error);
check('otpauth: MD5 refused', !!otp.parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5').error);
check('otpauth: bad base32 refused', !!otp.parseOtpauth('otpauth://totp/x?secret=JBSW0Y3DP').error);
const rt = otp.parseOtpauth(otp.toOtpauth(p1.entry)).entry;
check('otpauth round trip', rt && rt.secret === p1.entry.secret && rt.issuer === 'ACME Co' && rt.label === 'jo@example.com' && rt.digits === 8 && rt.period === 60 && rt.algo === 'SHA256');
const lst = otp.parseOtpauthList('otpauth://totp/A:a?secret=JBSWY3DPEHPK3PXP\n junk \notpauth://totp/B:b?secret=GEZDGNBVGY3TQOJQ&issuer=B\notpauth://totp/C?issuer=C');
check('otpauth list: 2 good, 1 error', lst.entries.length === 2 && lst.errors.length === 1);
check('label with odd % does not throw', !!otp.parseOtpauth('otpauth://totp/50%off?secret=JBSWY3DPEHPK3PXP').entry);

// ---- Google Authenticator export (made-up fixtures)
const pbV = n => { const o = []; n = BigInt(n); do { let b = Number(n & 127n); n >>= 7n; if (n) b |= 128; o.push(b); } while (n); return o; };
const pbF = (f, bytes) => [...pbV((f << 3) | 2), ...pbV(bytes.length), ...bytes];
const pbI = (f, v) => [...pbV(f << 3), ...pbV(v)];
const otpParam = o => [...pbF(1, o.secret), ...pbF(2, [...ascii(o.name)]), ...pbF(3, [...ascii(o.issuer)]), ...pbI(4, o.algo), ...pbI(5, o.digits), ...pbI(6, o.type), ...(o.counter ? pbI(7, o.counter) : [])];
const gm = (params, idx, size, id) => 'otpauth-migration://offline?data=' + encodeURIComponent(otp.bytesToB64(new Uint8Array([...params.flatMap(p => pbF(1, otpParam(p))), ...pbI(2, 1), ...pbI(3, size), ...pbI(4, idx), ...pbI(5, id)])));
const g1 = gm([{ secret: [...k20], name: 'MadeUp:alex@example.com', issuer: 'MadeUp', algo: 1, digits: 1, type: 2 }, { secret: [...seeds.SHA256], name: 'bob@example.net', issuer: 'Fakebank', algo: 2, digits: 2, type: 2 },
  { secret: [...k20], name: 'counter-thing', issuer: '', algo: 0, digits: 0, type: 1, counter: 5 }, { secret: [...k20], name: 'old', issuer: 'Md5Site', algo: 4, digits: 1, type: 2 }], 0, 2, 4242);
const gr = I.parseGoogleMigration(g1);
check('Google export: 3 entries, MD5 one skipped', gr.entries.length === 3 && gr.skipped.length === 1, gr);
check('Google export: issuer / label split, secret round trip', gr.entries[0].issuer === 'MadeUp' && gr.entries[0].label === 'alex@example.com' && gr.entries[0].secret === otp.base32Encode(k20));
check('Google export: SHA256 + 8 digits', gr.entries[1].algo === 'SHA256' && gr.entries[1].digits === 8 && gr.entries[1].issuer === 'Fakebank');
check('Google export: HOTP with counter 5', gr.entries[2].type === 'hotp' && gr.entries[2].counter === 5);
check('Google export: batch 1 of 2, id 4242', gr.batch.index === 0 && gr.batch.size === 2 && gr.batch.id === 4242);
check('Google export: codes are right', (await otp.codeFor(gr.entries[1], 59)) === '46119246');
const g2 = I.parseGoogleMigration(gm([{ secret: [...k20], name: 'second', issuer: 'Batch2', algo: 1, digits: 1, type: 2 }], 1, 2, 4242));
check('Google export: second QR of the batch', g2.batch.index === 1 && g2.entries[0].issuer === 'Batch2');
let gerr = null; try { I.parseGoogleMigration('otpauth-migration://offline?data=CgUKAw'); } catch (x) { gerr = x.message; }
check('Google export: a cut-off code is refused, not crashed on', !!gerr && /damaged/.test(gerr), gerr);
check('parseAny sees a Google export', (await I.parseAny(g1)).kind === 'google');

// ---- scrypt (RFC 7914 section 12)
check('scrypt RFC 7914 vector 1 ("", "", 16, 1, 1)', hex(await scrypt('', new Uint8Array(0), 16, 1, 1, 64)) === '77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906');
check('scrypt RFC 7914 vector 2 (password, NaCl, 1024, 8, 16)', hex(await scrypt('password', ascii('NaCl'), 1024, 8, 16, 64)) === 'fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640');

// ---- Aegis plain and encrypted (made up, built here the way Aegis documents it)
const aegisDb = { version: 2, entries: [{ type: 'totp', uuid: 'u1', name: 'sam@example.org', issuer: 'MadeUpMail', favorite: true, info: { secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 6, period: 30 } },
  { type: 'steam', uuid: 'u2', name: 'made-up-steam', issuer: 'Steam', info: { secret: otp.base32Encode(ss), algo: 'SHA1', digits: 5, period: 30 } },
  { type: 'hotp', uuid: 'u3', name: 'h', issuer: 'HotpCo', info: { secret: 'GEZDGNBVGY3TQOJQ', algo: 'SHA1', digits: 6, counter: 3 } },
  { type: 'yandex', uuid: 'u4', name: 'y', issuer: 'Yandex', info: { secret: 'GEZDGNBVGY3TQOJQ', pin: '1234' } }] };
const ap = await I.parseAny(JSON.stringify({ version: 1, header: { slots: null, params: null }, db: aegisDb }));
check('Aegis plain: 3 in, Yandex skipped, Steam kept, favourite kept', ap.entries.length === 3 && ap.skipped.length === 1 && ap.entries[1].type === 'steam' && ap.entries[0].fav, ap);
check('Aegis Steam code right', (await otp.codeFor(ap.entries[1], 3000030)) === 'YRGQJ');
async function aegisEncrypted(pw, N) {
  const master = crypto.getRandomValues(new Uint8Array(32)), salt = crypto.getRandomValues(new Uint8Array(32));
  const kk = await scrypt(pw, salt, N, 8, 1, 32), sn = crypto.getRandomValues(new Uint8Array(12));
  const skey = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: sn }, await subtle.importKey('raw', kk, 'AES-GCM', false, ['encrypt']), master));
  const dn = crypto.getRandomValues(new Uint8Array(12));
  const body = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: dn }, await subtle.importKey('raw', master, 'AES-GCM', false, ['encrypt']), te.encode(JSON.stringify(aegisDb))));
  return JSON.stringify({ version: 1, header: { slots: [{ type: 2, uuid: 'bio' }, { type: 1, uuid: 's', key: hex(skey.slice(0, 32)), key_params: { nonce: hex(sn), tag: hex(skey.slice(32)) }, n: N, r: 8, p: 1, salt: hex(salt), repaired: true }], params: { nonce: hex(dn), tag: hex(body.slice(body.length - 16)) } }, db: otp.bytesToB64(body.slice(0, body.length - 16)) });
}
const ae = await aegisEncrypted('made-up aegis pw', 1024);
check('Aegis encrypted: asks for the password', (await I.parseAny(ae)).needsPassword === true);
const aeo = await I.parseAny(ae, 'made-up aegis pw');
check('Aegis encrypted: opens with it (scrypt + AES-GCM)', aeo.entries && aeo.entries.length === 3 && aeo.entries[0].issuer === 'MadeUpMail');
let aw = null; try { await I.parseAny(ae, 'wrong'); } catch (x) { aw = x.message; }
check('Aegis encrypted: wrong password said plainly', aw === 'Wrong Aegis password', aw);
const t0 = Date.now(); const ae2 = await aegisEncrypted('pw2', 32768); const ae2o = await I.parseAny(ae2, 'pw2');
check('Aegis encrypted with its real settings (N=32768) opens (' + (Date.now() - t0) + ' ms in Node)', ae2o.entries.length === 3);

// ---- 2FAS
const tf = { services: [{ name: 'MadeUpGit', secret: 'JBSWY3DPEHPK3PXP', otp: { account: 'dev@example.com', issuer: 'MadeUpGit', digits: 6, period: 30, algorithm: 'SHA1', tokenType: 'TOTP' } }, { name: 'Steamy', secret: otp.base32Encode(ss), otp: { tokenType: 'STEAM', digits: 5 } }], schemaVersion: 4 };
const tp = await I.parseAny(JSON.stringify(tf));
check('2FAS plain: 2 entries incl. Steam', tp.entries.length === 2 && tp.entries[0].label === 'dev@example.com' && tp.entries[1].type === 'steam');
{
  const salt = crypto.getRandomValues(new Uint8Array(256)), iv = crypto.getRandomValues(new Uint8Array(12));
  const base = await subtle.importKey('raw', te.encode('made-up 2fas pw'), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 10000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(JSON.stringify(tf.services))));
  const enc2 = JSON.stringify({ services: [], servicesEncrypted: [ct, salt, iv].map(otp.bytesToB64).join(':'), schemaVersion: 4 });
  check('2FAS encrypted: asks for the password', (await I.parseAny(enc2)).needsPassword === true);
  check('2FAS encrypted: opens', (await I.parseAny(enc2, 'made-up 2fas pw')).entries.length === 2);
}

// ---- the vault: encryption round trip, wrong passcode, nothing readable stored
{
  const st = V.memoryStorage(), v = new V.Vault(st, { iterations: 2000 });
  await v.create('made-up passcode 1');
  v.data.entries.push({ id: 'a', type: 'totp', issuer: 'MadeUpMail', label: 'sam@example.org', secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 6, period: 30 });
  await v.save(); v.lock();
  check('locked: no data, no key', !v.unlocked && v.data === null && v.dekRaw === null);
  const stored = await v.storedText();
  check('stored: no secret, no account name, no issuer', !stored.includes('JBSWY3DPEHPK3PXP') && !stored.includes('sam@example.org') && !stored.includes('MadeUpMail'));
  let wrong = null; try { await v.unlock('wrong'); } catch (x) { wrong = x; }
  check('wrong passcode -> WrongPasscode, stays locked', wrong instanceof V.WrongPasscode && !v.unlocked);
  check('wrong tries are counted', (await v.meta()).fails === 1);
  await v.unlock('made-up passcode 1');
  check('right passcode -> the account is back', v.unlocked && v.data.entries[0].secret === 'JBSWY3DPEHPK3PXP' && (await v.meta()).fails === 0);
  // tampering with the stored vault is caught (AES-GCM)
  const box = await st.get('vault'); const b = otp.b64ToBytes(box.ct); b[5] ^= 1; await st.set('vault', { iv: box.iv, ct: otp.bytesToB64(b) }); v.lock();
  let tam = null; try { await v.unlock('made-up passcode 1'); } catch (x) { tam = x; }
  check('a changed byte in the stored vault is refused', !!tam && !v.unlocked);
  await st.set('vault', box);
  await v.changePasscode('made-up passcode 1', 'made-up passcode 2'); v.lock();
  let old = null; try { await v.unlock('made-up passcode 1'); } catch (x) { old = x; }
  await v.unlock('made-up passcode 2');
  check('change passcode: old one fails, new one opens the same accounts', old instanceof V.WrongPasscode && v.data.entries.length === 1);
  // fingerprint (PRF): the DEK wrapped by a key from the passkey's PRF output
  const prf = crypto.getRandomValues(new Uint8Array(32));
  await v.setPrf(new Uint8Array([1, 2, 3]), new Uint8Array(32), prf); v.lock();
  await v.unlockWithPrf(prf);
  check('PRF unlock with the same output', v.unlocked && v.data.entries.length === 1);
  v.lock(); let bp = null; try { await v.unlockWithPrf(crypto.getRandomValues(new Uint8Array(32))); } catch (x) { bp = x; }
  check('PRF unlock with a different output fails', !!bp && !v.unlocked);
  check('stored PRF record has no raw key', !(await v.storedText()).includes(otp.bytesToB64(prf)));
  await v.erase(); check('erase removes everything', !(await v.exists()) && st.raw.size === 0);
  check('waits after wrong tries: 0 for 4, 30 s at 5, capped at 15 min', V.waitAfterFails(4) === 0 && V.waitAfterFails(5) === 30 && V.waitAfterFails(30) === 900);
  const t1 = Date.now(); const st2 = V.memoryStorage(), v2 = new V.Vault(st2); await v2.create('real-strength'); v2.lock(); await v2.unlock('real-strength');
  check('full strength (600,000 PBKDF2 rounds) works: create + unlock in ' + (Date.now() - t1) + ' ms', v2.unlocked && (await v2.meta()).iter === 600000);
}

// ---- backup / restore
{
  const data = { entries: [{ id: 'x', type: 'totp', issuer: 'MadeUpMail', label: 'sam@example.org', secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 6, period: 30 }] };
  const file = await V.makeBackup(data, 'made-up backup pw', 100000);
  check('backup file: nothing readable in it', !file.includes('JBSWY3DPEHPK3PXP') && !file.includes('sam@example.org') && JSON.parse(file).format === V.BACKUP_FORMAT);
  const back = await V.readBackup(file, 'made-up backup pw');
  check('restore with the backup password', back.length === 1 && back[0].secret === 'JBSWY3DPEHPK3PXP');
  let w = null; try { await V.readBackup(file, 'nope'); } catch (x) { w = x; } check('restore with a wrong password refused', w instanceof V.WrongPasscode);
  let nb = null; try { await V.readBackup('{"x":1}', 'a'); } catch (x) { nb = x.message; } check('not a backup -> said so', /isn't a Hallow Authenticator backup/.test(nb));
  check('parseAny recognises a backup', (await I.parseAny(file)).kind === 'backup');
}

// ---- auto-lock (a fake clock)
{
  let t = 0, why = []; const L = new V.Locker(w => why.push(w), { now: () => t });
  L.set(2, true); L.arm();
  t = 119000; L.tick(); check('not locked before 2 minutes', why.length === 0);
  L.touch(); t = 200000; L.tick(); check('a touch restarts the timer', why.length === 0);
  t = 239000 + 1000; L.tick(); check('locked after 2 idle minutes', why.join() === 'idle');
  L.arm(); L.visibility('hidden'); check('locked when hidden', why.join() === 'idle,hidden');
  L.arm(); L.set(5, false); L.visibility('hidden'); check('not locked when hidden if that setting is off', why.length === 2);
  L.disarm(); t = 1e9; L.tick(); check('a locked app does not lock again', why.length === 2);
}

// ---- Hallow Keys transfer and the PC mirror
{
  const code = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const ids = await I.transferIds('abcd-efgh ijkl-mnop-qrst-uvwx-yz23-4567');
  check('transfer code: dashes / case ignored; id is 32 hex', ids.id.length === 32 && /^[0-9a-f]+$/.test(ids.id) && (await I.transferIds(code)).id === ids.id);
  check('transfer: known id and proof (the C# side uses the same)', ids.id === hex(new Uint8Array(await subtle.digest('SHA-256', te.encode('HallowAuthXferId' + code)))).slice(0, 32));
  const payload = { v: 1, mode: 'move', entries: [{ ref: 'i1|main', title: 'MadeUpMail', username: 'sam@example.org', uri: 'otpauth://totp/MadeUpMail:sam@example.org?secret=JBSWY3DPEHPK3PXP&issuer=MadeUpMail' }, { ref: 'i2|f0', title: 'BareKey', username: 'u2', uri: 'GEZD GNBV GY3T QOJQ' }, { ref: 'i3|main', title: 'Broken', uri: 'not a key 0189' }] };
  const blob = await I.sealTransfer(payload, ids);
  check('sealed transfer has no secret / name in it', !JSON.stringify(blob).includes('JBSWY3DP') && !JSON.stringify(blob).includes('MadeUpMail'));
  const op = await I.openTransfer(blob, ids);
  check('transfer opens: move, 2 entries, bad one skipped', op.mode === 'move' && op.entries.length === 2 && op.skipped.length === 1, op);
  check('transfer: a bare key gets the item title and username', op.entries[1].issuer === 'BareKey' && op.entries[1].label === 'u2');
  let wc = null; try { await I.openTransfer(blob, await I.transferIds('ABCDEFGHIJKLMNOPQRSTUVWXYZ234566')); } catch (x) { wc = x.message; }
  check('transfer: another code cannot open it', /doesn't open/.test(wc || ''));
  check('transfer: a short code is refused', await I.transferIds('ABC').then(() => false, () => true));
  const mk = crypto.getRandomValues(new Uint8Array(32));
  check('mirror code parses', hex(I.mirrorKeyFrom('HALLOWMIRROR1:' + otp.base32Encode(mk))) === hex(mk));
  const mir = JSON.parse(await I.sealMirror(mk, [{ type: 'totp', issuer: 'MadeUpMail', label: 'sam', secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 6, period: 30 }, { type: 'hotp', issuer: 'H', label: 'h', secret: 'GEZDGNBVGY3TQOJQ', counter: 1 }, steamE]));
  const plain = JSON.parse(new TextDecoder().decode(await subtle.decrypt({ name: 'AES-GCM', iv: otp.b64ToBytes(mir.iv), additionalData: te.encode('HallowAuthMirror1') }, await subtle.importKey('raw', mk, 'AES-GCM', false, ['decrypt']), otp.b64ToBytes(mir.ct))));
  check('mirror: sealed, HOTP left out, Steam secret as base32', plain.entries.length === 2 && plain.entries[1].type === 'steam' && plain.entries[1].secret === otp.base32Encode(ss) && !JSON.stringify(mir).includes('MadeUp'));
}

// ---- QR reader
{
  // Reed-Solomon: a block with errors is fixed
  const g = encode('otpauth://totp/MadeUp:x?secret=JBSWY3DPEHPK3PXP', 'M');
  check('the test encoder output decodes cleanly', Q.decodeGrid(g.grid) === 'otpauth://totp/MadeUp:x?secret=JBSWY3DPEHPK3PXP');
  let ok = 0, total = 0;
  for (const ecl of ['L', 'M', 'Q', 'H']) for (const m of [0, 1, 2, 3, 4, 5, 6, 7]) { total++; const e = encode('Hallow test ' + ecl + m, ecl, m); if (Q.decodeGrid(e.grid) === 'Hallow test ' + ecl + m) ok++; }
  check('every EC level x every mask (32 codes) decode', ok === total, ok + '/' + total);
  let vok = 0; const vs = [1, 2, 5, 6, 7, 10, 14, 20, 27, 32, 40];
  for (const v of vs) { const txt = 'v' + v + '-' + 'x'.repeat(Math.max(1, v * 3)); const e = encode(txt, 'M', -1, v); if (e.version === v && Q.decodeGrid(e.grid) === txt) vok++; else console.log('  version ' + v + ' failed'); }
  check('versions 1-40 (' + vs.join(',') + ') decode (alignment and version blocks right)', vok === vs.length, vok);
  // damaged modules: flip some data modules - error correction fixes them
  const dm = encode('otpauth://totp/Damaged:x?secret=JBSWY3DPEHPK3PXP&issuer=Damaged', 'H');
  const grid = dm.grid.map(r => r.slice()); let flipped = 0; const fm = Q.functionMap(dm.version);
  for (let y = 0; y < dm.size && flipped < 40; y += 2) for (let x = 0; x < dm.size && flipped < 40; x += 5) if (!fm[y][x]) { grid[y][x] = !grid[y][x]; flipped++; }
  check('EC level H with 40 flipped modules still decodes', Q.decodeGrid(grid) === 'otpauth://totp/Damaged:x?secret=JBSWY3DPEHPK3PXP&issuer=Damaged');
  // images
  const longGoogle = gm([{ secret: [...k20], name: 'MadeUp:alex@example.com', issuer: 'MadeUp', algo: 1, digits: 1, type: 2 }, { secret: [...seeds.SHA512], name: 'bob@example.net', issuer: 'Fakebank', algo: 3, digits: 2, type: 2 }, { secret: [...seeds.SHA256], name: 'carol', issuer: 'Third', algo: 2, digits: 1, type: 2 }], 0, 1, 7);
  const cases = [
    ['plain, straight', 'otpauth://totp/MadeUp:sam@example.org?secret=JBSWY3DPEHPK3PXP&issuer=MadeUp', 'M', { px: 6 }],
    ['rotated 17 degrees', 'otpauth://totp/MadeUp:sam@example.org?secret=JBSWY3DPEHPK3PXP&issuer=MadeUp', 'M', { px: 6, rot: 17 }],
    ['rotated 90 degrees', 'HALLOWAUTH1:ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 'L', { px: 7, rot: 90 }],
    ['upside down (180)', 'HALLOWAUTH1:ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 'Q', { px: 6, rot: 180 }],
    ['perspective tilt', 'otpauth://totp/Tilted:x?secret=GEZDGNBVGY3TQOJQ', 'M', { px: 7, tilt: 0.25 }],
    ['tilt + rotation + noise', 'otpauth://totp/Noisy:x?secret=GEZDGNBVGY3TQOJQ&issuer=Noisy', 'Q', { px: 6, tilt: 0.18, rot: -12, noise: 45 }],
    ['blurred, low contrast, uneven light', 'otpauth://totp/Dim:x?secret=JBSWY3DPEHPK3PXP', 'M', { px: 6, blur: true, dark: 90, light: 170, gradient: true }],
    ['inverted (light on dark)', 'otpauth://totp/Inv:x?secret=JBSWY3DPEHPK3PXP', 'M', { px: 6, invert: true }],
    ['small modules (3 px)', 'otpauth://totp/Small:x?secret=JBSWY3DPEHPK3PXP', 'L', { px: 3 }],
    ['Google export (3 accounts), version ' + encode(longGoogle, 'M').version, longGoogle, 'M', { px: 4, rot: 6, noise: 25 }],
  ];
  for (const [name, txt, ecl, o] of cases) { const e = encode(txt, ecl); const img = render(e.grid, o); const t1 = Date.now(); const got = Q.decodeImage(img); check('QR image: ' + name + ' (v' + e.version + ', ' + img.width + 'px, ' + (Date.now() - t1) + ' ms)', got === txt, got); }
  // no QR code -> null, quickly
  const blank = render([[false]], { size: 300, noise: 60 }); check('a picture with no QR code -> nothing', Q.decodeImage(blank) === null);
  // images made by another encoder (Hallow Remote's C# Qr.cs), if given: <name>.rgba (w, h as 2 int32 then RGBA) + <name>.txt
  const extra = process.argv[2];
  if (extra && fs.existsSync(extra)) {
    let n = 0, good = 0;
    for (const f of fs.readdirSync(extra).filter(f => f.endsWith('.rgba'))) {
      const buf = fs.readFileSync(path.join(extra, f)), w = buf.readInt32LE(0), h = buf.readInt32LE(4);
      const want = fs.readFileSync(path.join(extra, f.replace('.rgba', '.txt')), 'utf8'); n++;
      const got = Q.decodeImage({ data: new Uint8ClampedArray(buf.buffer, buf.byteOffset + 8, w * h * 4), width: w, height: h });
      if (got === want) good++; else console.log('  ' + f + ' -> ' + JSON.stringify(got));
    }
    check('QR images from Hallow Remote\'s C# encoder: ' + good + ' of ' + n, n > 0 && good === n);
  }
}
// ======== 1.1 ========
{
  const X = await import('../app/exporters.js'), QE = await import('../app/qrcode.js');
  const nodeCrypto = await import('crypto');
  const E = (o) => { const e = Object.assign({ type: 'totp', algo: 'SHA1', digits: 6, period: 30, counter: 0 }, o); otp.normalize(e); e.id = e.id || Math.random().toString(36).slice(2); return e; };
  const acc = [E({ issuer: 'MadeUpMail', label: 'sam@example.org', secret: 'JBSWY3DPEHPK3PXP', notes: 'made-up backup codes: 1111-2222 3333-4444' }), E({ issuer: 'Made Up Bank', label: 'sam', secret: 'GEZDGNBVGY3TQOJQ', algo: 'SHA256', digits: 8 }),
    E({ issuer: 'SlowSite', label: 'x', secret: 'KRSXG5CTMVRXEZLU', period: 60 }), E({ type: 'hotp', issuer: 'CounterCo', label: 'c', secret: 'MFRGGZDFMZTWQ2LK', counter: 7 }), Object.assign({ id: 'st' }, steamE), E({ label: 'no issuer here', secret: 'ORSXG5AJBSWY3DP' })];

  // ---- QR encoder (app/qrcode.js): every code it makes is read back by the app's reader through the tests' own renderer
  let qrOk = 0, qrN = 0;
  for (const ecl of ['L', 'M', 'Q', 'H']) for (const len of [1, 17, 60, 140, 300, 700]) {
    const txt = 'otpauth://totp/Made%20Up:me?secret=JBSWY3DPEHPK3PXP&n=' + 'x'.repeat(len); const q = QE.encode(txt, ecl); qrN++;
    const got = Q.decodeImage(render(q.grid, { px: 3 })); if (got === txt) qrOk++; else console.log('  qr ' + ecl + ' ' + len + ' v' + q.version + ' mask ' + q.mask + ' -> ' + JSON.stringify(got).slice(0, 60));
  }
  check('QR encoder: ' + qrOk + ' of ' + qrN + ' codes (EC L/M/Q/H, up to ~750 bytes) read back by the app\'s reader', qrOk === qrN);
  const masks = new Set(); for (let i = 0; i < 30; i++) masks.add(QE.encode('mask test ' + i, 'M').mask); check('QR encoder picks masks by the penalty rules (several used: ' + [...masks].join(',') + ')', masks.size >= 3);
  check('QR encoder: the SVG path has one square per dark module', (() => { const q = QE.encode('hello', 'M'); const dark = q.grid.flat().filter(Boolean).length; return (QE.qrPath(q.grid).match(/M/g) || []).length === dark; })());
  const one = otp.toOtpauth(acc[1]); check('one account\'s QR (otpauth link) reads back and parses to the same account', (() => { const t = Q.decodeImage(render(QE.encode(one, 'M').grid, { px: 4 })); const r = otp.parseOtpauth(t); return !!r.entry && r.entry.secret === acc[1].secret && r.entry.digits === 8 && r.entry.algo === 'SHA256' && r.entry.issuer === 'Made Up Bank'; })());

  // ---- plain otpauth list
  const plain = X.otpauthList(acc), back = otp.parseOtpauthList(plain);
  check('plain list: one link per account, all parse back (TOTP / HOTP / Steam / 60 s / SHA256 8 digits)', back.entries.length === acc.length && back.errors.length === 0 && back.entries.every((e, i) => e.secret === (acc[i].secretFormat === 'base64' ? otp.base32Encode(otp.b64ToBytes(acc[i].secret)) : acc[i].secret) && e.type === acc[i].type && e.digits === acc[i].digits), back);
  check('plain list: notes are never in it', !plain.includes('1111-2222'));

  // ---- Aegis export, opened independently (node:crypto scrypt + AES-256-GCM, written from Aegis' vault.md - not the app's code)
  const aeg = await X.aegisExport(acc, 'made-up aegis pw', 1024), aj = JSON.parse(aeg);
  check('Aegis file: version 1, one password slot (type 1, scrypt n/r/p, salt), db sealed', aj.version === 1 && aj.header.slots.length === 1 && aj.header.slots[0].type === 1 && aj.header.slots[0].n === 1024 && aj.header.slots[0].r === 8 && aj.header.slots[0].p === 1 && typeof aj.db === 'string' && !aeg.includes('JBSWY3DP') && !aeg.includes('MadeUpMail'));
  const indep = (txt, pw) => {
    const j = JSON.parse(txt), s = j.header.slots[0];
    const k = nodeCrypto.scryptSync(Buffer.from(pw), Buffer.from(s.salt, 'hex'), 32, { N: s.n, r: s.r, p: s.p, maxmem: 256 * 1024 * 1024 });
    const d1 = nodeCrypto.createDecipheriv('aes-256-gcm', k, Buffer.from(s.key_params.nonce, 'hex')); d1.setAuthTag(Buffer.from(s.key_params.tag, 'hex'));
    const master = Buffer.concat([d1.update(Buffer.from(s.key, 'hex')), d1.final()]);
    const d2 = nodeCrypto.createDecipheriv('aes-256-gcm', master, Buffer.from(j.header.params.nonce, 'hex')); d2.setAuthTag(Buffer.from(j.header.params.tag, 'hex'));
    return JSON.parse(Buffer.concat([d2.update(Buffer.from(j.db, 'base64')), d2.final()]).toString('utf8'));
  };
  let db = null; try { db = indep(aeg, 'made-up aegis pw'); } catch (x) { db = { err: x.message }; }
  check('Aegis file opens with node:crypto (independent): db version 3, all accounts', !!db && db.version === 3 && Array.isArray(db.entries) && db.entries.length === acc.length, db);
  const de = (db && db.entries) || [];
  check('Aegis entries: type, name, issuer, info (secret base32, algo, digits, period / counter), note, uuid', de.length === acc.length && de[1].info.algo === 'SHA256' && de[1].info.digits === 8 && de[2].info.period === 60 && de[3].type === 'hotp' && de[3].info.counter === 7 && de[4].type === 'steam' && de[4].info.secret === otp.base32Encode(ss) && de[0].note.includes('1111-2222') && /^[0-9a-f-]{36}$/.test(de[0].uuid) && de[0].name === 'sam@example.org' && de[0].issuer === 'MadeUpMail', de);
  let wrongA = null; try { indep(aeg, 'not it'); } catch (x) { wrongA = x; } check('Aegis file: a wrong password doesn\'t open it', !!wrongA);
  const reim = await I.parseAny(aeg, 'made-up aegis pw');
  check('Aegis file re-imported by this app: same accounts and codes, notes kept', reim.entries.length === acc.length && (await otp.codeFor(reim.entries[4], 3000030)) === 'YRGQJ' && reim.entries[0].notes.includes('1111-2222') && (await otp.codeFor(reim.entries[1], 1234567890)) === (await otp.codeFor(acc[1], 1234567890)), reim.skipped);
  const t0 = Date.now(), full = await X.aegisExport(acc.slice(0, 1), 'made-up aegis pw'); const ft = Date.now() - t0;
  check('Aegis file at Aegis\' own strength (scrypt N 32768): made in ' + ft + ' ms and opens independently', JSON.parse(full).header.slots[0].n === 32768 && indep(full, 'made-up aegis pw').entries.length === 1);

  // ---- Google Authenticator transfer codes: an independent protobuf reader, and this app's importer
  const pbRead = b => { let p = 0; const out = []; const vi = () => { let r = 0, s = 0, x; do { x = b[p++]; r += (x & 127) * 2 ** s; s += 7; } while (x & 128); return r; }; while (p < b.length) { const k = vi(), f = Math.floor(k / 8), t = k & 7; if (t === 0) out.push({ f, v: vi() }); else if (t === 2) { const n = vi(); out.push({ f, b: b.slice(p, p + n) }); p += n; } else throw new Error('wire ' + t); } return out; };
  const many = []; for (let i = 0; i < 19; i++) many.push(E({ issuer: 'Made Up ' + i, label: 'u' + i + '@example.org', secret: otp.base32Encode(new Uint8Array(10).fill(i + 1)) }));
  const g = X.googleMigration(acc.concat(many), 8, 4242);
  check('transfer codes: Steam and the 60 s one left out (named), 23 accounts in 3 codes of up to 8', g.count === 23 && g.uris.length === 3 && g.skipped.length === 2 && /SlowSite/.test(g.skipped.join()) && /Steam/.test(g.skipped.join()), g);
  const pay = g.uris.map(u => pbRead(otp.b64ToBytes(decodeURIComponent(u.split('data=')[1]))));
  check('transfer codes (independent reader): version 1, batch size 3, index 0/1/2, the same batch id', pay.every((p, i) => p.find(x => x.f === 2).v === 1 && p.find(x => x.f === 3).v === 3 && (p.find(x => x.f === 4) || { v: 0 }).v === i && p.find(x => x.f === 5).v === 4242));
  const first = pbRead(pay[0].filter(x => x.f === 1)[0].b), bankP = pbRead(pay[0].filter(x => x.f === 1)[1].b), hotpP = pbRead(pay[0].filter(x => x.f === 1)[2].b);
  check('transfer codes (independent reader): secret bytes, "issuer:account" name, issuer, SHA1 / 6 digits / TOTP', Buffer.from(first.find(x => x.f === 1).b).equals(Buffer.from(otp.base32Decode('JBSWY3DPEHPK3PXP'))) && new TextDecoder().decode(first.find(x => x.f === 2).b) === 'MadeUpMail:sam@example.org' && new TextDecoder().decode(first.find(x => x.f === 3).b) === 'MadeUpMail' && first.find(x => x.f === 4).v === 1 && first.find(x => x.f === 5).v === 1 && first.find(x => x.f === 6).v === 2);
  check('transfer codes (independent reader): SHA256 + 8 digits, and HOTP with its counter', bankP.find(x => x.f === 4).v === 2 && bankP.find(x => x.f === 5).v === 2 && hotpP.find(x => x.f === 6).v === 1 && hotpP.find(x => x.f === 7).v === 7);
  const gi = g.uris.map(u => I.parseGoogleMigration(u)), all = gi.flatMap(x => x.entries);
  check('transfer codes read back by this app\'s importer (as from Google): 23 accounts, codes match', all.length === 23 && gi.every((x, i) => x.batch.index === i && x.batch.size === 3) && (await otp.codeFor(all[1], 59)) === (await otp.codeFor(acc[1], 59)) && all[2].type === 'hotp' && all[2].counter === 7, gi.map(x => x.skipped));
  check('transfer codes fit a QR code each (and read back through the app\'s reader)', g.uris.every(u => Q.decodeImage(render(QE.encode(u, 'M').grid, { px: 3 })) === u));

  // ---- backups 1.1: a kept backup-password key, a passcode-locked automatic backup
  const bk = await V.backupKeyFrom('made-up backup pw 2', 100000);
  const f1 = await V.makeBackupWithKey(acc, bk);
  check('backup with the kept key: the normal backup format, opens with the password', JSON.parse(f1).format === V.BACKUP_FORMAT && (await V.readBackup(f1, 'made-up backup pw 2')).length === acc.length && !f1.includes('JBSWY3DP') && !f1.includes('1111-2222'));
  const f1b = await V.makeBackupWithKey(acc, bk); check('two backups with the same key differ (fresh IV each time)', JSON.parse(f1).ct !== JSON.parse(f1b).ct && JSON.parse(f1).salt === JSON.parse(f1b).salt);
  const st = V.memoryStorage(), v = new V.Vault(st, { iterations: 100000 }); await v.create('made-up passcode 9'); v.data.entries = acc.map(e => Object.assign({}, e)); await v.save();
  check('checkPasscode: right yes, wrong no', (await v.checkPasscode('made-up passcode 9')) === true && (await v.checkPasscode('nope')) === false);
  const f2 = await v.passcodeBackup(), j2 = JSON.parse(f2);
  check('passcode-locked backup: format "hallow-authenticator-vault", nothing readable, the phone\'s passcode wrap', j2.format === 'hallow-authenticator-vault' && !f2.includes('JBSWY3DP') && !f2.includes('MadeUp') && !f2.includes('1111') && j2.wct === (await v.meta()).wrap.ct && V.backupKind(f2) === 'passcode' && V.backupKind(f1) === 'password');
  const r2 = await V.readAnyBackup(f2, 'made-up passcode 9'); check('passcode-locked backup opens with the passcode: all accounts, notes kept', r2.length === acc.length && r2[0].notes.includes('1111-2222'));
  let w2 = null; try { await V.readAnyBackup(f2, 'made-up passcode 1'); } catch (x) { w2 = x; } check('passcode-locked backup: a wrong passcode is refused', w2 instanceof V.WrongPasscode);
  await v.changePasscode('made-up passcode 9', 'made-up passcode 10');
  const r3 = await V.readAnyBackup(f2, 'made-up passcode 9'); check('an older passcode backup still opens with the passcode it was made with', r3.length === acc.length);
  check('parseAny knows both backup kinds', (await I.parseAny(f2)).kind === 'backup' && (await I.parseAny(f1)).kind === 'backup');
  const t2 = JSON.parse(f2); t2.ct = t2.ct.slice(0, 10) + (t2.ct[10] === 'A' ? 'B' : 'A') + t2.ct.slice(11); let tam2 = null; try { await V.readVaultBackup(JSON.stringify(t2), 'made-up passcode 9'); } catch (x) { tam2 = x; } check('a changed byte in a passcode backup is refused', !!tam2);

  // ---- reminders: none yet, N not in the latest backup, older than 14 days; automatic backup due at most once a day after changes
  const d = { entries: acc.slice(0, 3).map(e => Object.assign({}, e)) }, day = 86400000, T = Date.parse('2026-11-23T12:00:00Z');
  let s1 = V.backupStatus(d, T); check('reminder: no backup yet', s1.never && s1.notIn === 3);
  V.markBackedUp(d, 'pc', T); s1 = V.backupStatus(d, T); check('reminder: after a backup nothing is missing', !s1.never && s1.notIn === 0 && !s1.stale);
  d.entries.push(Object.assign({}, acc[3])); d.entries[0].label = 'renamed'; s1 = V.backupStatus(d, T + 1000); check('reminder: an added and a changed account -> "2 not in your latest backup"', s1.notIn === 2, s1);
  d.entries[1].notes = 'new made-up codes'; check('reminder: new backup codes / notes count as a change', V.backupStatus(d, T).notIn === 3);
  d.entries.pop(); check('reminder: a deleted account isn\'t "missing"', V.backupStatus(d, T).notIn === 2);
  V.markBackedUp(d, 'file', T); check('reminder: not stale at 14 days, stale at 15', !V.backupStatus(d, T + 14 * day).stale && V.backupStatus(d, T + 15 * day + 1000).stale && V.backupStatus(d, T + 15 * day + 1000).days === 15);
  const on = { autoBackup: true }, off = { autoBackup: false }, undecided = { autoBackup: null };
  check('auto backup: not due with nothing changed', !V.autoBackupDue(d, on, T + 1000));
  d.entries[0].label = 'changed again'; check('auto backup: due after a change (never sent before)', V.autoBackupDue(d, on, T + 1000));
  check('auto backup: never when off or not decided yet', !V.autoBackupDue(d, off, T + 1000) && !V.autoBackupDue(d, undecided, T + 1000));
  d.auto = { last: new Date(T).toISOString() }; check('auto backup: at most once a day (23 h no, 24 h yes)', !V.autoBackupDue(d, on, T + 23 * 3600000) && V.autoBackupDue(d, on, T + 24 * 3600000));
  check('auto backup: nothing to send with no accounts', !V.autoBackupDue({ entries: [] }, on, T));
  check('default settings: codes shown, auto backup undecided, backup-password mode', V.defaultSettings().hideCodes === false && V.defaultSettings().autoBackup === null && V.defaultSettings().autoMode === 'backup');

  // ---- notes stay out of the PC mirror
  const mk2 = crypto.getRandomValues(new Uint8Array(32)), mir2 = JSON.parse(await I.sealMirror(mk2, [acc[0]]));
  const pl2 = new TextDecoder().decode(await subtle.decrypt({ name: 'AES-GCM', iv: otp.b64ToBytes(mir2.iv), additionalData: te.encode('HallowAuthMirror1') }, await subtle.importKey('raw', mk2, 'AES-GCM', false, ['decrypt']), otp.b64ToBytes(mir2.ct)));
  check('per-account notes never go into the PC mirror', !pl2.includes('1111-2222') && pl2.includes('JBSWY3DPEHPK3PXP'));
  // ---- the offline list covers every app file
  const sw = fs.readFileSync(new URL('../app/sw.js', import.meta.url), 'utf8'), appFiles = fs.readdirSync(new URL('../app/', import.meta.url)).filter(f => !/\.md$/.test(f) && f !== 'sw.js');
  check('service worker caches every app file (offline): ' + appFiles.length, appFiles.every(f => sw.includes("'" + f + "'")), appFiles.filter(f => !sw.includes("'" + f + "'")));
  // not pinned to one release: the service worker's cache version is the package version (so every release drops the old cache),
  // and the app's VERSION is the same release (1.1 <-> 1.1.0)
  const pkgV = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version, swV = (/VERSION = '([^']+)'/.exec(sw) || [])[1];
  const appV = (/export const VERSION = '([^']+)'/.exec(fs.readFileSync(new URL('../app/app.js', import.meta.url), 'utf8')) || [])[1], norm = v => String(v).replace(/(\.0)+$/, '');
  check('service worker version ' + swV + ' = package ' + pkgV + ' = app ' + appV + ' (new cache each release, the old one dropped)', swV === pkgV && norm(appV) === norm(pkgV));
}
// ======== 1.2 ========
{
  const mk = (issuer, label, fav, extra) => Object.assign({ id: 'id-' + issuer.replace(/\W/g, '') + label, type: 'totp', issuer, label, secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 6, period: 30, fav: !!fav }, extra || {});
  const ids = l => l.map(e => e.id.slice(3)).join(',');
  // ---- a 1.1 vault keeps the order it showed (pinned first, then A-Z), once
  const d11 = { entries: [mk('zeta', ''), mk('Alpha', ''), mk('mid', '', true), mk('beta', ''), mk('Omega', '', true)] };
  check('1.2 order: a 1.1 vault is put in the order 1.1 showed (pinned, then A-Z), pos 0..n-1', V.ensureOrder(d11) && ids(d11.entries) === 'mid,Omega,Alpha,beta,zeta' && d11.entries.every((e, i) => e.pos === i) && d11.order === 1, ids(d11.entries));
  check('1.2 order: only once - after that your order stays', (() => { d11.entries.reverse(); return !V.ensureOrder(d11) && ids(d11.entries) === 'zeta,beta,Alpha,Omega,mid'; })());
  d11.entries.reverse(); V.renumber(d11.entries);
  const empty = { entries: [] }; check('1.2 order: a new (empty) vault is marked too, so restored accounts keep the backup\'s order', V.ensureOrder(empty) && empty.order === 1);
  // ---- move up / down / to, kept inside the pinned or the other group
  const L = d11.entries;
  check('1.2 order: move down one', V.moveBy(L, 'id-Alpha', 1) === 3 && ids(L) === 'mid,Omega,beta,Alpha,zeta' && L.every((e, i) => e.pos === i), ids(L));
  check('1.2 order: move up one', V.moveBy(L, 'id-Alpha', -1) === 2 && ids(L) === 'mid,Omega,Alpha,beta,zeta');
  check('1.2 order: an unpinned account can\'t go above the pinned ones', V.moveBy(L, 'id-Alpha', -1) === -1 && ids(L) === 'mid,Omega,Alpha,beta,zeta' && V.moveTo(L, 'id-zeta', 0) === 2 && ids(L) === 'mid,Omega,zeta,Alpha,beta', ids(L));
  check('1.2 order: a pinned account stays among the pinned', V.moveTo(L, 'id-mid', 99) === 1 && ids(L) === 'Omega,mid,zeta,Alpha,beta' && V.moveBy(L, 'id-mid', 1) === -1, ids(L));
  check('1.2 order: the last one can\'t go further down, the first not up', V.moveBy(L, 'id-beta', 1) === -1 && V.moveBy(L, 'id-Omega', -1) === -1 && V.moveBy(L, 'nope', 1) === -1);
  const cm = V.canMove(L, 'id-zeta'), cp = V.canMove(L, 'id-Omega'), cl = V.canMove(L, 'id-beta');
  check('1.2 order: the arrow buttons know the edges (first unpinned: no up; first pinned: no up; last: no down)', !cm.up && cm.down && !cp.up && cp.down && cl.up && !cl.down && cm.index === 2 && cm.count === 5, [cm, cp, cl]);
  check('1.2 order: the list shows pinned first, each group in your order', ids(V.shown([mk('a', ''), mk('b', '', true), mk('c', ''), mk('d', '', true)])) === 'b,d,a,c');
  // pinning later: it joins the pinned group where it is in your order; unpinning puts it back among the others
  L.find(e => e.id === 'id-Alpha').fav = true;
  check('1.2 order: pinning moves an account up to the pinned group (your order kept)', ids(V.shown(L)) === 'Omega,mid,Alpha,zeta,beta', ids(V.shown(L)));
  L.find(e => e.id === 'id-Alpha').fav = false;
  V.sortByName(L); check('1.2 order: Sort A-Z (pinned still first)', ids(L) === 'mid,Omega,Alpha,beta,zeta', ids(L));
  // ---- kept across a restart (the order is in the encrypted vault)
  const st12 = V.memoryStorage(), v12 = new V.Vault(st12, { iterations: 100000 });
  await v12.create('made-up passcode 12');
  v12.data.entries.push(mk('One', 'a'), mk('Two', 'b'), mk('Three', 'c')); V.ensureOrder(v12.data); V.moveTo(v12.data.entries, 'id-Threec', 0); await v12.save(); v12.lock();
  const v12b = new V.Vault(st12, { iterations: 100000 }); await v12b.unlock('made-up passcode 12');
  check('1.2 order: kept after locking and unlocking again (a restart)', ids(v12b.data.entries) === 'Threec,Onea,Twob' && !V.ensureOrder(v12b.data) && ids(v12b.data.entries) === 'Threec,Onea,Twob', ids(v12b.data.entries));
  check('1.2 order: nothing readable stored (names stay encrypted)', !(await v12b.storedText()).includes('Three'));
  // ---- kept across backups and restores (file, automatic with a kept key, passcode-locked)
  const bk = await V.backupKeyFrom('made-up backup pw 12', 100000);
  const fromFile = V.restoreOrder(await V.readBackup(await V.makeBackupWithKey(v12b.data.entries, bk), 'made-up backup pw 12'));
  const fromPass = V.restoreOrder(await V.readAnyBackup(await v12b.passcodeBackup(), 'made-up passcode 12'));
  check('1.2 order: a backup restores in the same order (password backup and passcode-locked automatic backup)', ids(fromFile) === 'Threec,Onea,Twob' && ids(fromPass) === 'Threec,Onea,Twob', [ids(fromFile), ids(fromPass)]);
  const shuffled = [fromFile[2], fromFile[0], fromFile[1]];
  check('1.2 order: restore goes by pos, not by where they sit in the file', ids(V.restoreOrder(shuffled)) === 'Threec,Onea,Twob');
  const old = [mk('zed', ''), mk('Ann', ''), mk('Pin', '', true)];
  check('1.2 order: a backup from 1.1 (no pos) restores in the order 1.1 showed', ids(V.restoreOrder(old)) === 'Pin,Ann,zed');
  check('1.2 order: reordering alone doesn\'t count as "not in your latest backup" (fingerprints ignore pos)', (() => { const d = { entries: v12b.data.entries }; V.markBackedUp(d, 'file', Date.now()); V.moveBy(d.entries, 'id-Twob', -1); return V.backupStatus(d, Date.now()).notIn === 0; })());
  const X12 = await import('../app/exporters.js'), ax = await I.parseAny(await X12.aegisExport(v12b.data.entries, 'made-up aegis pw 12', 1024), 'made-up aegis pw 12');
  check('1.2 order: the Aegis export (and so the other apps) gets your order', ax.entries.map(e => e.issuer).join() === v12b.data.entries.map(e => e.issuer).join() && ax.entries[0].issuer === 'Three', ax.entries.map(e => e.issuer));

  // ---- "Code copied" countdown
  const T = { id: 't', type: 'totp', period: 30 }, S = { id: 's', type: 'steam' }, H = { id: 'h', type: 'hotp' };
  const c1 = otp.startCopied(T, 1000.2);   // step 33 (990..1020)
  check('1.2 copied: the step of the copied code (t=1000.2, 30 s -> 33)', c1.step === 33 && c1.period === 30);
  let s1 = otp.copiedState(c1, 1000.2);
  check('1.2 copied: 20 s left at t=1000.2, no next yet', s1.left === 20 && !s1.offerNext && !s1.expired && Math.abs(s1.frac - 19.8 / 30) < 1e-9, s1);
  check('1.2 copied: the bar says it', otp.copiedText('MadeUp', s1) === 'Copied MadeUp code - changes in 20 s');
  s1 = otp.copiedState(c1, 1015.5); check('1.2 copied: 5 s left (4.5) - offers the next code', s1.left === 5 && s1.offerNext, s1);
  s1 = otp.copiedState(c1, 1014.5); check('1.2 copied: 6 s left (5.5) - not yet', s1.left === 6 && !s1.offerNext, s1);
  s1 = otp.copiedState(c1, 1015.0); check('1.2 copied: exactly 5 s left - offered', s1.left === 5 && s1.offerNext);
  s1 = otp.copiedState(c1, 1019.9); check('1.2 copied: 0.1 s left - still offered, 1 s shown', s1.left === 1 && s1.offerNext && !s1.expired);
  s1 = otp.copiedState(c1, 1020); check('1.2 copied: at the change - expired, "has just changed"', s1.expired && s1.left === 0 && !s1.offerNext && !s1.gone && otp.copiedText('MadeUp', s1) === 'That MadeUp code has just changed.');
  check('1.2 copied: the bar goes away a few seconds after', !otp.copiedState(c1, 1023.9).gone && otp.copiedState(c1, 1024).gone);
  const cn = otp.startCopied(T, 1017, true), sn = otp.copiedState(cn, 1017);
  check('1.2 copied: the next code copied at 3 s left - works in 3 s, then for 30 more', cn.step === 34 && sn.startsIn === 3 && sn.left === 33 && !sn.offerNext && otp.copiedText('MadeUp', sn) === 'Next MadeUp code copied - it works in 3 s', sn);
  const sn2 = otp.copiedState(cn, 1021); check('1.2 copied: once the next code is the current one it counts down normally', sn2.startsIn === 0 && sn2.left === 29 && otp.copiedText('X', sn2) === 'Copied X code - changes in 29 s', sn2);
  check('1.2 copied: and it offers the one after that near its end', otp.copiedState(cn, 1046).offerNext);
  const c60 = otp.startCopied({ id: 'm', type: 'totp', period: 60 }, 59.5);
  check('1.2 copied: 60 s codes (0.5 s left at t=59.5)', c60.step === 0 && otp.copiedState(c60, 59.5).left === 1 && otp.copiedState(c60, 59.5).offerNext);
  check('1.2 copied: Steam Guard counts 30 s; HOTP codes don\'t expire (no bar)', otp.startCopied(S, 45).period === 30 && otp.startCopied(S, 45).step === 1 && otp.startCopied(H, 45) === null);
  // the code the bar offers as "next" is the code of the next step
  const nextT = (c1.step + 1) * c1.period, eT = mk('MadeUp', 'n'); otp.normalize(eT);
  check('1.2 copied: "Copy the next code" is the code the list shows next', (await otp.codeFor(eT, nextT)) === (await otp.codeFor(eT, 1020 + 7)) && (await otp.codeFor(eT, nextT)) !== (await otp.codeFor(eT, 1000)));

  // ---- Hallow Remote serves a fixed list of app files (src\Auth119.cs): a new file would not reach the phone without a Remote update
  const served = ['index.html', 'app.css', 'app.js', 'otp.js', 'vault.js', 'qr.js', 'importers.js', 'scrypt.js', 'exporters.js', 'qrcode.js', 'sw.js', 'manifest.json', 'icon-192.png', 'icon-512.png', 'icon-mask-512.png', 'apple-touch-icon.png'];
  const have = fs.readdirSync(new URL('../app/', import.meta.url)).filter(f => !/\.md$/.test(f));
  check('1.2: no app files beyond what Hallow Remote serves (' + have.length + ')', have.every(f => served.includes(f)), have.filter(f => !served.includes(f)));
}
// ======== 1.3 ========
{
  const X = await import('../app/exporters.js');
  const unhexB = s => new Uint8Array(s.replace(/\s+/g, '').match(/../g).map(x => parseInt(x, 16)));
  const linkOf = hexs => 'otpauth-migration://offline?data=' + encodeURIComponent(otp.bytesToB64(unhexB(hexs)));
  // ---- Google Authenticator "Transfer accounts" payloads, assembled byte by byte (field numbers from Google's MigrationPayload:
  //      1 otp_parameters, 2 version, 3 batch_size, 4 batch_index, 5 batch_id; in OtpParameters 1 secret, 2 name, 3 issuer,
  //      4 algorithm (1 SHA1, 2 SHA256, 3 SHA512, 4 MD5), 5 digits (1 six, 2 eight), 6 type (1 HOTP, 2 TOTP), 7 counter)
  const hexA = ['0a 35',                                                  // otp_parameters, 53 bytes:
    '0a 0a 48656c6c6f21deadbeef',                                         //   secret "Hello!" + de ad be ef (= JBSWY3DPEHPK3PXP)
    '12 18 4578616d706c653a616c69636540676f6f676c652e636f6d',             //   name "Example:alice@google.com"
    '1a 07 4578616d706c65',                                               //   issuer "Example"
    '20 01', '28 01', '30 02',                                            //   SHA1, 6 digits, TOTP
    '10 01', '18 01', '20 00',                                            // version 1, batch size 1, index 0
    '28 aefaa7b3fbffffffff01'].join('').replace(/\s/g, '');               // batch id -1234567890 (an int32 sent as 10 bytes)
  check('1.3 Google vector A: bytes as assembled', hexA === '0a350a0a48656c6c6f21deadbeef12184578616d706c653a616c69636540676f6f676c652e636f6d1a074578616d706c6520012801300210011801200028aefaa7b3fbffffffff01', hexA);
  const linkA = 'otpauth-migration://offline?data=CjUKCkhlbGxvId6tvu8SGEV4YW1wbGU6YWxpY2VAZ29vZ2xlLmNvbRoHRXhhbXBsZSABKAEwAhABGAEgACiu%2Bqez%2B%2F%2F%2F%2F%2F8B';
  check('1.3 Google vector A: the link (known answer)', linkOf(hexA) === linkA, linkOf(hexA));
  const ga = I.parseGoogleMigration(linkA);
  check('1.3 Google vector A: Example / alice@google.com, JBSWY3DPEHPK3PXP, SHA1, 6 digits, 30 s', ga.entries.length === 1 && ga.entries[0].issuer === 'Example' && ga.entries[0].label === 'alice@google.com' && ga.entries[0].secret === 'JBSWY3DPEHPK3PXP' && ga.entries[0].algo === 'SHA1' && ga.entries[0].digits === 6 && ga.entries[0].period === 30 && ga.entries[0].type === 'totp', ga);
  check('1.3 Google vector A: negative batch id read as int32', ga.batch.id === -1234567890 && ga.batch.size === 1 && ga.batch.index === 0, ga.batch);
  check('1.3 Google vector A: the code matches the same secret typed in', (await otp.codeFor(ga.entries[0], 59)) === (await otp.totp(otp.base32Decode('JBSWY3DPEHPK3PXP'), 59)));
  // the base64 has + and / in it: a link pasted without its %-escapes must still read the same (URLSearchParams would turn + into a space)
  const rawA = 'otpauth-migration://offline?data=' + decodeURIComponent(linkA.split('data=')[1]);
  check('1.3 Google: a link with unescaped + / = in its data reads the same', rawA.includes('+') && rawA.includes('/') && I.parseGoogleMigration(rawA).entries[0].secret === 'JBSWY3DPEHPK3PXP', rawA);
  check('1.3 Google: extra query fields around data are fine', I.parseGoogleMigration('otpauth-migration://offline?x=1&data=' + linkA.split('data=')[1] + '&y=2').entries.length === 1);
  // vector B: the 2nd code of 2 - HOTP with a 2-byte counter and a non-ASCII issuer, then TOTP SHA256 / 8 digits with the issuer only in the
  // name, plus fields this app doesn't know (a fixed32 inside, a fixed64 outside) that must be skipped
  const hexB = ('0a 3b' + ' 0a 14 3132333435363738393031323334353637383930' + ' 12 0c 636f756e7465722d73697465' + ' 1a 0c 5ac3bc7269636820 42616e6b' + ' 20 01 28 01 30 01' + ' 38 ac02') +
    (' 0a 3f' + ' 0a 20 3132333435363738393031323334353637383930313233343536373839303132' + ' 12 0e 46616b652047616d65733a73616d' + ' 1a 00' + ' 20 02 28 02 30 02' + ' 4d 01020304') +
    ' 10 01 18 02 20 01 28 07 31 0102030405060708';
  const gb = I.parseGoogleMigration(linkOf(hexB));
  check('1.3 Google vector B: 2 accounts, code 2 of 2, batch 7', gb.entries.length === 2 && gb.batch.index === 1 && gb.batch.size === 2 && gb.batch.id === 7 && !gb.skipped.length, gb);
  check('1.3 Google vector B: HOTP, counter 300, "Zürich Bank" (UTF-8)', gb.entries[0].type === 'hotp' && gb.entries[0].counter === 300 && gb.entries[0].issuer === 'Zürich Bank' && gb.entries[0].label === 'counter-site');
  check('1.3 Google vector B: HOTP code = RFC 4226 key at counter 300', (await otp.codeFor(gb.entries[0], 0)) === (await otp.hotp(k20, 300)));
  check('1.3 Google vector B: empty issuer taken from "Fake Games:sam"', gb.entries[1].issuer === 'Fake Games' && gb.entries[1].label === 'sam' && gb.entries[1].algo === 'SHA256' && gb.entries[1].digits === 8);
  check('1.3 Google vector B: SHA256 8-digit code = RFC 6238 (t=59 -> 46119246)', (await otp.codeFor(gb.entries[1], 59)) === '46119246');
  // vector C: SHA512, type and digits left unspecified (0 = TOTP, 6), and an MD5 one that can't be added
  const hexC = '0a 28 0a 14 3132333435363738393031323334353637383930 12 04 6e6f6e65 1a 04 4e6f6e65 20 03 28 00 30 00' + ' 0a 26 0a 14 3132333435363738393031323334353637383930 12 03 6f6c64 1a 03 4d6435 20 04 28 01 30 02' + ' 10 01 18 01 20 00 28 01';
  const gc = I.parseGoogleMigration(linkOf(hexC));
  check('1.3 Google vector C: unspecified type / digits -> TOTP, 6; MD5 left out with a reason', gc.entries.length === 1 && gc.entries[0].type === 'totp' && gc.entries[0].digits === 6 && gc.entries[0].algo === 'SHA512' && gc.skipped.length === 1 && /MD5/.test(gc.skipped[0]), gc);
  let cut = null; try { I.parseGoogleMigration(linkOf('0a 35 0a 0a 48656c6c6f')); } catch (x) { cut = x.message; }
  check('1.3 Google: a payload cut short is refused (damaged), not misread', /damaged/.test(cut || ''), cut);
  let nod = null; try { I.parseGoogleMigration('otpauth-migration://offline?foo=1'); } catch (x) { nod = x.message; }
  check('1.3 Google: no data -> a plain message', /no data/.test(nod || ''), nod);
  // several links in one text (a QR scanner's history, a note), in any order
  const linkB = linkOf(hexB), linkB1 = gm([{ secret: [...k20], name: 'first-of-two', issuer: 'Batch7', algo: 1, digits: 1, type: 2 }], 0, 2, 7);
  const many = I.googleLinks('scanned:\n"' + linkB + '"\n\n  ' + linkB1 + ' <- first\njunk otpauth-migration://offline?data=%%%');
  check('1.3 Google: every link in a text is found (2 good, 1 damaged)', many.length === 3 && !many[0].error && !many[1].error && !!many[2].error, many.map(x => x.error || x.batch));
  const pa = await I.parseAny(linkB + '\n' + linkB1);
  check('1.3 parseAny: two export links -> kind google with both parts', pa.kind === 'google' && pa.parts.length === 2 && pa.parts[1].batch.index === 0);
  // ---- the collector: codes in any order, a code read twice, separate exports kept apart, what's missing
  const col = new I.GoogleCollector();
  check('1.3 collector: code 2 of 2 first -> not complete, code 1 missing', col.add(I.parseGoogleMigration(linkB)) === 'new' && !col.complete && col.missing().join() === '1' && col.progress() === '1 of 2 codes read');
  check('1.3 collector: the same code again is ignored', col.add(I.parseGoogleMigration(linkB)) === 'again' && col.count === 1);
  check('1.3 collector: a damaged one is "bad"', col.add({ error: 'x' }) === 'bad' && col.add(null) === 'bad');
  check('1.3 collector: then code 1 -> complete, in Google\'s order', col.add(I.parseGoogleMigration(linkB1)) === 'new' && col.complete && col.result().entries.map(e => e.issuer).join() === 'Batch7,Zürich Bank,Fake Games', col.result().entries.map(e => e.issuer));
  col.add(ga); check('1.3 collector: another export (other batch id) counts on its own', col.complete && col.total === 3 && col.result().entries.length === 4);
  const col2 = new I.GoogleCollector(); col2.add(I.parseGoogleMigration(gm([{ secret: [...k20], name: 'a', issuer: 'A', algo: 1, digits: 1, type: 2 }], 2, 3, 99)));
  check('1.3 collector: 3 of a batch of 3 -> missing 1, 2', col2.missing().join() === '1,2' && col2.total === 3);
  // the app's own transfer codes (1.1 export) come back through the collector, all 23 accounts
  const lots = Array.from({ length: 23 }, (_, i) => { const e = { id: 'l' + i, type: 'totp', issuer: 'Fake' + i, label: 'u' + i, secret: otp.base32Encode(crypto.getRandomValues(new Uint8Array(10))), algo: 'SHA1', digits: 6, period: 30 }; otp.normalize(e); return e; });
  const gx = X.googleMigration(lots, 8, -5), col3 = new I.GoogleCollector();
  for (const u of gx.uris.slice().reverse()) col3.add(I.parseGoogleMigration(u));
  check('1.3 collector: 3 transfer codes read backwards -> 23 accounts in order', col3.complete && col3.result().entries.map(e => e.issuer).join() === lots.map(e => e.issuer).join());

  // ---- duplicates: the same secret is the same account, however it's written or named
  const ex = [{ id: 'a', type: 'totp', issuer: 'Example', label: 'alice@google.com', secret: 'JBSWY3DPEHPK3PXP', secretFormat: 'base32' }, { id: 's', type: 'steam', secret: otp.bytesToB64(ss), secretFormat: 'base64' }];
  check('1.3 duplicates: lower case with spaces = the same key', V.sameAccount(ex[0], { type: 'totp', secret: 'jbsw y3dp ehpk 3pxp' }));
  check('1.3 duplicates: a Steam secret in base64 = the same in base32', V.sameAccount(ex[1], { type: 'steam', secret: otp.base32Encode(ss) }));
  check('1.3 duplicates: same secret but HOTP is another account', !V.sameAccount(ex[0], { type: 'hotp', secret: 'JBSWY3DPEHPK3PXP' }));
  const pv = V.previewImport(ex, [...ga.entries, ...gb.entries, Object.assign({}, gb.entries[0], { issuer: 'renamed' })]);
  check('1.3 preview: here / new / new / twice', pv.map(p => p.dup || 'new').join() === 'here,new,new,twice', pv.map(p => p.dup));

  // ---- groups
  const mkE = (id, issuer, extra) => Object.assign({ id, type: 'totp', issuer, label: '', secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 6, period: 30 }, extra || {});
  const gd = { entries: [mkE('1', 'Work Mail', { group: ' Work ' }), mkE('2', 'Steam', { group: 'games' }), mkE('3', 'Bank', { fav: true, group: 'Money' }), mkE('4', 'Forum'), mkE('5', 'Epic', { group: 'Games' }), mkE('6', 'Blank', { group: '   ' })] };
  check('1.3 groups: names tidied, "games" and "Games" are one group, empty ones dropped', V.groupNames(gd).join() === 'Work,games,Money' && gd.entries[4].group === 'games' && gd.entries[0].group === 'Work' && !('group' in gd.entries[5]), gd.groups);
  check('1.3 groups: addGroup matches without case, too long names cut to 30', V.addGroup(gd, 'WORK') === 'Work' && V.addGroup(gd, 'x'.repeat(40)) === 'x'.repeat(30) && V.addGroup(gd, '  ') === '');
  V.deleteGroup(gd, 'x'.repeat(30));
  const sec = V.listSections(gd, '', '');
  check('1.3 sections: Pinned, then groups in their order, then No group', sec.map(s => s.title + ':' + s.items.map(e => e.id).join('')).join(' | ') === 'Pinned:3 | Work:1 | games:25 | No group:46', sec.map(s => s.title + ':' + s.items.map(e => e.id).join('')));
  check('1.3 sections: one group (filter chip) - pinned first, no headers', V.listSections(gd, 'Money', '').map(s => s.title + s.items.map(e => e.id).join('')).join() === '3');
  check('1.3 sections: an unknown filter shows everything', V.listSections(gd, 'Nope', '').length === 4);
  check('1.3 sections: no groups in use -> one list without a header', (() => { const s = V.listSections({ entries: [mkE('a', 'A'), mkE('b', 'B', { fav: true })] }, '', ''); return s.length === 1 && !s[0].title && s[0].items.map(e => e.id).join('') === 'ba'; })());
  check('1.3 sections: fold a group, it stays folded (in data.ui)', V.toggleCollapsed(gd, 'g:games') === true && V.listSections(gd, '', '').find(s => s.key === 'g:games').collapsed && gd.ui.collapsed.includes('g:games'));
  check('1.3 sections: searching opens folded groups and finds group names', (() => { const s = V.listSections(gd, '', 'games'); return s.length === 1 && !s[0].collapsed && s[0].items.length === 2; })());
  check('1.3 sections: unfold', V.toggleCollapsed(gd, 'g:games') === false && !V.listSections(gd, '', '').find(s => s.key === 'g:games').collapsed);
  V.setGroup(gd, ['4', '6'], 'New one');
  check('1.3 groups: setGroup makes the group and moves accounts; counts', gd.entries[3].group === 'New one' && V.groupCounts(gd)['New one'] === 2 && V.groupNames(gd).at(-1) === 'New one');
  V.setGroup(gd, ['6'], ''); check('1.3 groups: setGroup "" takes an account out', !('group' in gd.entries[5]));
  gd.ui.filter = 'games'; V.toggleCollapsed(gd, 'g:games');
  check('1.3 groups: rename keeps the chip and the fold', V.renameGroup(gd, 'GAMES', 'Play') === 'Play' && gd.entries[1].group === 'Play' && gd.ui.filter === 'Play' && gd.ui.collapsed.includes('g:Play') && V.groupNames(gd).join() === 'Work,Play,Money,New one');
  check('1.3 groups: rename into another group merges them', V.renameGroup(gd, 'New one', 'work') === 'Work' && gd.entries[3].group === 'Work' && V.groupNames(gd).join() === 'Work,Play,Money');
  check('1.3 groups: move a group down / not past the end', V.moveGroup(gd, 'Work', 1) === 1 && V.groupNames(gd).join() === 'Play,Work,Money' && V.moveGroup(gd, 'Money', 1) === -1);
  check('1.3 groups: delete keeps its accounts (no group) and clears the chip', V.deleteGroup(gd, 'play') && gd.entries.length === 6 && !('group' in gd.entries[1]) && gd.ui.filter === '' && !gd.ui.collapsed.includes('g:Play'));
  check('1.3 groups: merge a backup\'s names (new ones at the end)', V.mergeGroups(gd, ['money', 'Travel', 7]).join() === 'Work,Money,Travel');
  { // big made-up lists stay quick
    const big = { entries: Array.from({ length: 3000 }, (_, i) => mkE('b' + i, 'Site ' + i, { group: i % 7 ? 'Group ' + (i % 25) : undefined, fav: i % 50 === 0 })) };
    const t1 = Date.now(); for (let k = 0; k < 20; k++) V.listSections(big, '', k % 2 ? 'site 1' : ''); const ms = Date.now() - t1;
    check('1.3 sections: 3,000 accounts in 25 groups, 20 renders in ' + ms + ' ms (< 1500)', ms < 1500 && V.listSections(big, '', '').reduce((n, s) => n + s.items.length, 0) === 3000);
  }
  // groups and icons in the vault, backups (both kinds) and the backup reminder
  {
    const st = V.memoryStorage(), v = new V.Vault(st, { iterations: 100000 });
    await v.create('made-up passcode 13');
    v.data.entries.push(mkE('x1', 'GitHub', { group: 'Work', icon: 'code', pos: 0 }), mkE('x2', 'Steam', { group: 'Games', pos: 1 }), mkE('x3', 'Plain', { pos: 2 }));
    V.groupNames(v.data); V.moveGroup(v.data, 'Games', -1); v.data.ui = { filter: 'Games', collapsed: ['g:Work'] }; await v.save(); v.lock();
    await v.unlock('made-up passcode 13');
    check('1.3 vault: groups, their order, icons and the folded / chosen state survive a restart', v.data.groups.join() === 'Games,Work' && v.data.entries[0].icon === 'code' && v.data.ui.filter === 'Games' && v.data.ui.collapsed[0] === 'g:Work');
    check('1.3 vault: group names aren\'t readable in storage', !(await v.storedText()).includes('Games'));
    const bk = await V.backupKeyFrom('made-up backup pw 13', 100000), text = await V.makeBackupWithKey(v.data.entries, bk, v.data.groups), d = await V.readAnyBackupData(text, 'made-up backup pw 13');
    check('1.3 backup: groups (in order) and each account\'s group / icon', d.groups.join() === 'Games,Work' && d.entries[0].group === 'Work' && d.entries[0].icon === 'code' && d.entries[1].group === 'Games');
    check('1.3 backup: readAnyBackup still gives the list of accounts', (await V.readAnyBackup(text, 'made-up backup pw 13')).length === 3);
    const pc = await v.passcodeBackup(), dp = await V.readAnyBackupData(pc, 'made-up passcode 13');
    check('1.3 backup: the passcode kind carries the groups too', dp.groups.join() === 'Games,Work' && dp.entries[1].group === 'Games');
    const old = await V.makeBackup({ entries: [mkE('o1', 'Old')] }, 'made-up old pw', 100000), dold = await V.readAnyBackupData(old, 'made-up old pw');
    check('1.3 backup: a backup without groups (1.2) opens with none', dold.groups.length === 0 && dold.entries.length === 1);
    // 1.2's fingerprint, worked out the 1.2 way: accounts with no group / icon keep the same one (no "not in your latest backup" after the update)
    const fnv = s => { let h = 0x811c9dc5; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; } return h.toString(16).padStart(8, '0'); };
    const e3 = v.data.entries[2], print12 = fnv(JSON.stringify([e3.type, e3.issuer, e3.label, e3.secret, e3.algo, e3.digits, e3.period, e3.notes || '']));
    check('1.3 reminder: an account without a group or icon keeps its 1.2 fingerprint', V.entryPrint(e3) === print12);
    V.markBackedUp(v.data, 'file', Date.now()); V.setGroup(v.data, ['x3'], 'Work');
    check('1.3 reminder: putting an account in a group counts as a change', V.backupStatus(v.data, Date.now()).notIn === 1);
    check('1.3 settings: vibrate on by default, also for settings saved by 1.2', V.defaultSettings().vibrate === true && (await v.settings()).vibrate === true);
    const m = await st.get('meta'); m.settings = { lockMinutes: 5 }; await st.set('meta', m);
    check('1.3 settings: a 1.2 settings record loads with vibrate on', (await v.settings()).vibrate === true && (await v.settings()).lockMinutes === 5 && (await v.setSettings({ vibrate: false })).vibrate === false);
  }
  // Aegis and 2FAS groups, both ways
  {
    const list = [mkE('a1', 'GitHub', { group: 'Work' }), mkE('a2', 'Steam', { group: 'Games' }), mkE('a3', 'Plain')];
    const db = X.aegisDb(list);
    check('1.3 Aegis export: groups as Aegis groups (uuid + name), each entry pointing at its own', db.groups.length === 2 && db.entries[0].groups[0] === db.groups.find(g => g.name === 'Work').uuid && db.entries[2].groups.length === 0);
    const back = await I.parseAny(JSON.stringify({ version: 1, header: { slots: null, params: null }, db }));
    check('1.3 Aegis import: groups come back (version 3)', back.entries.map(e => e.group || '-').join() === 'Work,Games,-');
    const v2 = await I.parseAny(JSON.stringify({ version: 1, header: { slots: null, params: null }, db: { version: 2, entries: [{ type: 'totp', name: 'n', issuer: 'Old', group: 'Personal', info: { secret: 'JBSWY3DPEHPK3PXP', algo: 'SHA1', digits: 6, period: 30 } }] } }));
    check('1.3 Aegis import: an older vault\'s "group" name', v2.entries[0].group === 'Personal');
    const tf2 = { services: [{ name: 'MadeUpGit', secret: 'JBSWY3DPEHPK3PXP', groupId: 'g1', otp: { tokenType: 'TOTP' } }, { name: 'Other', secret: 'GEZDGNBVGY3TQOJQ', otp: {} }], groups: [{ id: 'g1', name: 'Dev stuff' }], schemaVersion: 4 };
    const t2 = await I.parseAny(JSON.stringify(tf2));
    check('1.3 2FAS import: groups by groupId', t2.entries[0].group === 'Dev stuff' && !t2.entries[1].group);
  }

  // ---- icons
  const ai = (issuer, label) => V.autoIcon({ issuer, label });
  check('1.3 icons: picked from the issuer', ai('GitHub') === 'github' && ai('Google') === 'google' && ai('Microsoft Account') === 'microsoft' && ai('Steam') === 'steam' && ai('Battle.net') === 'battlenet' && ai('EA') === 'ea' && ai('Twitter') === 'x' && ai('X') === 'x' && ai('Epic Games') === 'epic');
  check('1.3 icons: from the label\'s domain when there is no issuer', ai('', 'alex@gmail.com') === 'google' && ai('', 'sam@proton.me') === 'proton');
  check('1.3 icons: general words (bank, mail, NAS as a word)', ai('Example Bank') === 'bank' && ai('MadeUpMail') === 'mail' && ai('My NAS') === 'server' && ai('Acme Shop') === 'cart');
  check('1.3 icons: no wrong guesses for plain names', ai('Test Forum') === null && ai('Nasdaq Fan Club') === null && ai('Digital Ocean') === null && ai('') === null && ai('Example') === null);
  check('1.3 icons: every service icon is found from its own name', V.ICONS.filter(i => i.has || i.exact).every(i => V.autoIcon({ issuer: i.name }) === i.id), V.ICONS.filter(i => (i.has || i.exact) && V.autoIcon({ issuer: i.name }) !== i.id).map(i => i.id));
  const ie = mkE('i', 'GitHub');
  check('1.3 icons: automatic, letter, chosen, unknown id falls back to automatic', V.iconFor(ie).id === 'github' && V.setIcon(ie, 'letter') === 'letter' && V.iconFor(ie) === null && V.setIcon(ie, 'star') === 'star' && V.iconFor(ie).id === 'star' && V.setIcon(ie, 'auto') === 'auto' && !('icon' in ie) && V.iconFor(Object.assign({}, ie, { icon: 'no-such' })).id === 'github');
  check('1.3 icons: setIcon refuses ids it doesn\'t know', V.setIcon(mkE('j', 'A', { icon: 'star' }), 'evil') === 'star');
  const ids13 = V.ICONS.map(i => i.id), badShape = [];
  for (const i of V.ICONS) {
    if (!/^#[0-9a-f]{6}$/i.test(i.bg) || !i.name || !i.d.length) badShape.push(i.id + ' meta');
    for (const [tag, at] of i.d) {
      if (!V.ICON_TAGS.includes(tag)) badShape.push(i.id + ' ' + tag);
      for (const k in at) { const val = String(at[k]); if (!V.ICON_ATTRS.includes(k) || /[<>"]|url\(|script|href/i.test(val)) badShape.push(i.id + ' ' + k + '=' + val); if (k === 'fill' || k === 'stroke') if (!/^(none|#[0-9a-f]{6}([0-9a-f]{2})?)$/i.test(val)) badShape.push(i.id + ' colour ' + val); }
      if (tag === 'path' && !/^[MmLlHhVvCcSsQqAaZz0-9.,\s-]+$/.test(at.d)) badShape.push(i.id + ' d');
    }
  }
  check('1.3 icons: ' + V.ICONS.length + ' icons, unique ids, only plain shapes and colours (nothing that could load or run anything)', new Set(ids13).size === ids13.length && V.ICONS.length >= 40 && !badShape.length, badShape);

  // ---- vibration on copy (a stand-in for navigator)
  const calls = [], nav = { vibrate: p => { calls.push(p); return true; } };
  check('1.3 vibrate: a short buzz on copy (on by default)', otp.copyBuzz(V.defaultSettings(), nav) === true && calls[0] === otp.COPY_BUZZ);
  check('1.3 vibrate: a double buzz for "Copy next"', otp.copyBuzz({ vibrate: true }, nav, true) === true && calls[1] === otp.NEXT_BUZZ);
  check('1.3 vibrate: off in Settings -> no buzz', otp.copyBuzz({ vibrate: false }, nav) === false && calls.length === 2);
  check('1.3 vibrate: a browser without vibrate (iPhone Safari) or one that throws -> nothing, no error', otp.copyBuzz({ vibrate: true }, {}) === false && !otp.canVibrate({}) && otp.copyBuzz({ vibrate: true }, { vibrate: () => { throw new Error('x'); } }) === false && otp.copyBuzz({ vibrate: true }, null) === false);
  // ---- the version is the same everywhere
  const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')), swv = /VERSION = '([0-9.]+)'/.exec(fs.readFileSync(new URL('../app/sw.js', import.meta.url), 'utf8'))[1], appv = /VERSION = '([0-9.]+)'/.exec(fs.readFileSync(new URL('../app/app.js', import.meta.url), 'utf8'))[1];
  check('1.3 version: package ' + pkg.version + ', service worker ' + swv + ', app ' + appv, pkg.version === '1.3.0' && swv === '1.3.0' && appv === '1.3');
}
console.log(fails ? fails + ' FAILED (' + passes + ' passed)' : 'ALL PASSED (' + passes + ')');
process.exit(fails ? 1 : 0);
