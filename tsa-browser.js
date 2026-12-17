// Minimal RFC 3161 token checker for the browser. It reads a TimeStampResp (.tsr), checks that the token's
// message imprint equals the hash of the batch file, that the signed attributes carry the hash of the TSTInfo,
// and that the CMS signature verifies with the signer certificate inside the token (WebCrypto).
// It also checks that the signer certificate was signed by another certificate in the token, when one is there.
// Then it walks the certificate chain inside the token up to one of two root keys copied from the Mozilla/OS trust store
// (DigiCert Trusted Root G4, USERTrust RSA Certification Authority), verifying every signature on the way.
// Not checked here: certificate validity periods and revocation; `openssl ts -verify` (verify.mjs) does those.
const TSA = (() => {
  function read(b, i) {
    const tag = b[i]; let len = b[i + 1], hl = 2;
    if (len & 0x80) { const n = len & 0x7f; len = 0; for (let k = 0; k < n; k++) len = len * 256 + b[i + 2 + k]; hl = 2 + n; }
    return { tag, start: i, hs: i + hl, end: i + hl + len, len };
  }
  const kids = (b, n) => { const out = []; for (let i = n.hs; i < n.end;) { const c = read(b, i); out.push(c); i = c.end; } return out; };
  const raw = (b, n) => b.subarray(n.start, n.end), val = (b, n) => b.subarray(n.hs, n.end);
  const oid = (b, n) => {
    const v = val(b, n), p = [Math.floor(v[0] / 40), v[0] % 40]; let x = 0;
    for (let i = 1; i < v.length; i++) { x = x * 128 + (v[i] & 0x7f); if (!(v[i] & 0x80)) { p.push(x); x = 0; } }
    return p.join('.');
  };
  const eq = (a, c) => a.length === c.length && a.every((x, i) => x === c[i]);
  const HASH = { '2.16.840.1.101.3.4.2.1': 'SHA-256', '2.16.840.1.101.3.4.2.2': 'SHA-384', '2.16.840.1.101.3.4.2.3': 'SHA-512', '1.3.14.3.2.26': 'SHA-1' };
  const SIG = {
    '1.2.840.113549.1.1.11': ['RSA', 'SHA-256'], '1.2.840.113549.1.1.12': ['RSA', 'SHA-384'], '1.2.840.113549.1.1.13': ['RSA', 'SHA-512'],
    '1.2.840.10045.4.3.2': ['EC', 'SHA-256'], '1.2.840.10045.4.3.3': ['EC', 'SHA-384'], '1.2.840.10045.4.3.4': ['EC', 'SHA-512'],
  };
  const digest = async (alg, d) => new Uint8Array(await crypto.subtle.digest(alg, d));
  function name(b, n) {
    const out = {};
    for (const rdn of kids(b, n)) for (const atv of kids(b, rdn)) {
      const [o, v] = kids(b, atv); const id = oid(b, o);
      const k = id === '2.5.4.3' ? 'CN' : id === '2.5.4.10' ? 'O' : null;
      if (k) out[k] = new TextDecoder().decode(val(b, v));
    }
    return out;
  }
  function cert(b, n) {
    const [tbs, sigAlg, sig] = kids(b, n); const t = kids(b, tbs); const off = t[0].tag === 0xa0 ? 1 : 0;
    return { tbs: raw(b, tbs), sigAlg: oid(b, kids(b, sigAlg)[0]), sig: val(b, sig).subarray(1), issuer: name(b, t[off + 2]), subject: name(b, t[off + 4]), spki: raw(b, t[off + 5]), spkiNode: t[off + 5], b };
  }
  function ecRaw(der, size) { // DER ECDSA signature -> r||s
    const s = read(der, 0), [r, q] = kids(der, s);
    const fix = v => { let x = val(der, v); while (x.length > size && x[0] === 0) x = x.subarray(1); const o = new Uint8Array(size); o.set(x, size - x.length); return o; };
    const out = new Uint8Array(size * 2); out.set(fix(r)); out.set(fix(q), size); return out;
  }
  async function verifySig(c, keyAlg, hash, data, sig) {
    // keyAlg: 'RSA' or 'EC'; the curve comes from the certificate's key.
    if (keyAlg === 'RSA') {
      const k = await crypto.subtle.importKey('spki', c.spki, { name: 'RSASSA-PKCS1-v1_5', hash }, false, ['verify']);
      return crypto.subtle.verify('RSASSA-PKCS1-v1_5', k, sig, data);
    }
    const b = c.b, algId = kids(b, kids(b, c.spkiNode)[0]), curveOid = algId[1] ? oid(b, algId[1]) : '';
    const curve = { '1.2.840.10045.3.1.7': ['P-256', 32], '1.3.132.0.34': ['P-384', 48], '1.3.132.0.35': ['P-521', 66] }[curveOid];
    if (!curve) throw new Error('unsupported curve');
    const k = await crypto.subtle.importKey('spki', c.spki, { name: 'ECDSA', namedCurve: curve[0] }, false, ['verify']);
    return crypto.subtle.verify({ name: 'ECDSA', hash }, k, ecRaw(sig, curve[1]), data);
  }
  // Root public keys (SubjectPublicKeyInfo, DER, base64) from the OS trust store (ca-certificates / Mozilla).
  const ROOTS = {
    'DigiCert Trusted Root G4': 'MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAv+aQc2jeu+RdSjwwIjBpM+zCpyUuySE98orYWcLhKac9WKt2ms2uexuEDcQwH/MbpDgW61bGl20dq7J58soR0uRf1gU8Ug9SH8aeFaV+vp+pVxZZVXKvaJNwwrK6dZlqczKU0RBEEC7fgvMHhOZ0O21x4i0MG+4g1ckgHWMpLc7sXk7Ik/ghYZs06wXGXuxbGrzryc/NrDRAX7F6Zu53yEioZldXn1RYjgwrt0+nMNlW7sp7XeOtyU9e5TXnMcvak17cjo+A2raRmECQecN4x7axxLVqGDgDEI3Y1DekLgV9iPWCPhCRcKtVgkEy19sEcypukQF8IUzUvK4bA3VdeGbZOjFEmjNAvwjXWkmkwuapoGfdpCe8oU85tRFYF/ckXEaPZPfBaYh2mHY9WV1CdoeJl2l6SPDgohIbZpp0yt5LHucOY67m1O+SkjqePdwA5EUlibaaRBkrfsCUtNJhbesz2cXfSwQAzH0clcOP9yGyshG3u3/y1YxwLEFgqrFjGESVGnZifvaAsPvoZKYz0YkH4b235kOkGLimdwHhD5QMIR2yVCkliWzlDlJRR3S+Jqy2QXXeeqxfjT/JvNNBERJb5RBQ6zHFynIWIgnffEx1P2PsIV/EIFFrb7GrhotPwtZFX50g/KEexcCPorF+CiaZ9eRpL5gdLfXZqbId5RsCAwEAAQ==',
    'USERTrust RSA Certification Authority': 'MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAgBJlFzYOw9sIs9CsVw127c0n00ytUINh4qogTQktZAnczomfzD2p7PbPwdzx07HWezcoEStH2jnGvDoZtF+mvX2do2NCtnbyqTsrkfjib9DsFiCQCT7i6HTJGLSR1GJk23+jBvGIGGqQIjy8/hPwhxR79uQfjtTkUcYRZ0YIUcuGFFQ/vDP+fmyc/xadGL1RjjWmp2bIcmfbIWax1Jt4A8BQOujM8Ny8nkz+rwWWNR9XWrf/zvk9tyy29lTdyOcSOk2uTIq3XJq0tyA9yn8iNK5+O2hmAUTnAU5GU5szYPeUvlM3kHND8zLDU+/bqv50TmnHa4xgk97Exwzf4TKuzJM7UXiVZ4vuPVb+DNBpDxsP8yUmazNt925H+nND5X4OpWaxKXwyhGNVicQNwZNUMBkTrNN9N6frXTpsNVzbQdcS2qlJC9/YgIoJk2KOtWbPJYjNhLixP6Q5D9kCnusSTJV882sFqV4Wg8y4Z+LoE53MW4LTTLPtW//e5XOsIzstAL81VXQJSdhJWBp/kjbmUZIO8yZ9HE0XvMnsQybQv0FfQKlERPSZ51eHnlAfV1SoPv10Yy+xUGUJ5lhCLkMaTLTwJUdZ+gQek9QmRkpQgbLevni3/GcV4clXhB4PY9bpYrrWX1Uu6lzGKAgEJTm4Diup8kyXHAc/DVL17e8vgg8CAwEAAQ==',
  };
  const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  async function chain(certs, c) {
    const seen = new Set(), path = [c.subject.CN];
    for (let cur = c; cur && !seen.has(cur); ) {
      seen.add(cur);
      for (const [rn, k] of Object.entries(ROOTS)) if (eq(cur.spki, b64(k))) return { ok: true, root: rn, path };
      const alg = SIG[cur.sigAlg]; if (!alg) return { ok: false, path, why: 'unknown signature algorithm' };
      const up = certs.find(x => x !== cur && x.subject.CN === cur.issuer.CN && !seen.has(x));
      if (up) { if (!(await verifySig(up, keyAlgOf(up), alg[1], cur.tbs, cur.sig))) return { ok: false, path, why: `${cur.subject.CN} not signed by ${up.subject.CN}` }; path.push(up.subject.CN); cur = up; continue; }
      const rk = ROOTS[cur.issuer.CN];
      if (rk) { const fake = { spki: b64(rk), b: b64(rk), spkiNode: read(b64(rk), 0) }; const ok = await verifySig(fake, 'RSA', alg[1], cur.tbs, cur.sig); return ok ? { ok: true, root: cur.issuer.CN, path: [...path, cur.issuer.CN] } : { ok: false, path, why: `${cur.subject.CN} not signed by the ${cur.issuer.CN} root key` }; }
      return { ok: false, path, why: `chain ends at ${cur.issuer.CN}, which is not a pinned root` };
    }
    return { ok: false, path, why: 'chain loop' };
  }
  const keyAlgOf = c => { const b = c.b, o = oid(b, kids(b, kids(b, c.spkiNode)[0])[0]); return o === '1.2.840.10045.2.1' ? 'EC' : 'RSA'; };

  /** tsrBytes: the .tsr file; dataBytes: the batch file it stamps. */
  async function verify(tsrBytes, dataBytes) {
    const b = new Uint8Array(tsrBytes), out = { ok: false };
    const resp = read(b, 0), [status, token] = kids(b, resp);
    if (!token) return { ...out, why: 'no token in the response' };
    const statusVal = val(b, kids(b, status)[0])[0];
    if (statusVal > 1) return { ...out, why: 'TSA refused the request' };
    const signed = kids(b, kids(b, kids(b, token)[1])[0]); // ContentInfo -> [0] -> SignedData
    const encap = signed.find((n, i) => i > 1 && n.tag === 0x30);
    const tstOct = kids(b, kids(b, encap)[1])[0], tst = val(b, tstOct);
    const tk = kids(tst, read(tst, 0));
    const imprint = kids(tst, tk[2]), imprintAlg = HASH[oid(tst, kids(tst, imprint[0])[0])], hashed = val(tst, imprint[1]);
    const gt = new TextDecoder().decode(val(tst, tk[4]));
    out.genTime = `${gt.slice(0, 4)}-${gt.slice(4, 6)}-${gt.slice(6, 8)}T${gt.slice(8, 10)}:${gt.slice(10, 12)}:${gt.slice(12, 14)}Z`;
    out.imprintOk = !!imprintAlg && eq(await digest(imprintAlg, dataBytes), hashed);
    const certsNode = signed.find(n => n.tag === 0xa0), certs = certsNode ? kids(b, certsNode).filter(n => n.tag === 0x30).map(n => cert(b, n)) : [];
    const si = kids(b, kids(b, signed[signed.length - 1])[0]);
    const dAlg = HASH[oid(b, kids(b, si[2])[0])];
    const attrs = si[3].tag === 0xa0 ? si[3] : null;
    const sigAlgNode = si[attrs ? 4 : 3], sigVal = val(b, si[attrs ? 5 : 4]);
    if (!attrs) return { ...out, why: 'token has no signed attributes' };
    let md = null;
    for (const a of kids(b, attrs)) { const [o, set] = kids(b, a); if (oid(b, o) === '1.2.840.113549.1.9.4') md = val(b, kids(b, set)[0]); }
    out.attrOk = !!md && eq(await digest(dAlg, tst), md);
    const signedAttrs = raw(b, attrs).slice(); signedAttrs[0] = 0x31; // [0] IMPLICIT -> SET for the signature
    const so = oid(b, kids(b, sigAlgNode)[0]);
    for (const c of certs) {
      const kAlg = keyAlgOf(c), hash = SIG[so]?.[1] || dAlg;
      try { if (await verifySig(c, kAlg, hash, signedAttrs, sigVal)) { out.signer = c.subject; out.issuer = c.issuer; out.sigOk = true;
        try { out.chain = await chain(certs, c); } catch (e) { out.chain = { ok: false, why: e.message }; }
        break; } } catch {}
    }
    if (!certs.length) out.why = 'token carries no certificate (check with openssl)';
    out.ok = !!(out.imprintOk && out.attrOk && out.sigOk && out.chain?.ok);
    if (!out.ok && !out.why) out.why = !out.imprintOk ? 'token is for a different file' : !out.attrOk ? 'signed attributes do not match the token' : !out.sigOk ? 'signature does not verify' : 'certificate chain does not reach a trusted root: ' + (out.chain?.why || '?');
    return out;
  }
  return { verify };
})();
