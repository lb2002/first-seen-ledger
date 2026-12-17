// Minimal OpenTimestamps verifier for the browser (same format rules as monitor/ots.mjs): walks every path of the
// .ots proof, and for each Bitcoin attestation asks mempool.space and blockstream.info for that block's merkle root.
const OTS = (() => {
  const sha = async b => new Uint8Array(await crypto.subtle.digest('SHA-256', b));
  const cat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };
  const h = b => [...b].map(x => x.toString(16).padStart(2, '0')).join('');
  async function walk(b, st, msg, out, depth = 0) {
    if (depth > 256) throw new Error('too deep');
    const item = async tag => {
      if (tag === 0) {
        const t = h(b.subarray(st.i, st.i + 8)); st.i += 8;
        const len = vu(b, st), payload = b.subarray(st.i, st.i + len); st.i += len;
        if (t === '0588960d73d71901') out.push({ type: 'bitcoin', height: vu(payload, { i: 0 }), msg });
        else if (t === '83dfe30d2ef90c8e') { const p = { i: 0 }, n = vu(payload, p); out.push({ type: 'pending', uri: new TextDecoder().decode(payload.subarray(p.i, p.i + n)) }); }
        return;
      }
      let next;
      if (tag === 0x08) next = await sha(msg);
      else if (tag === 0xf0 || tag === 0xf1) { const n = vu(b, st), arg = b.subarray(st.i, st.i + n); st.i += n; next = tag === 0xf0 ? cat(msg, arg) : cat(arg, msg); }
      else throw new Error('unsupported op ' + tag.toString(16));
      await walk(b, st, next, out, depth + 1);
    };
    let tag = b[st.i++];
    while (tag === 0xff) { await item(b[st.i++]); tag = b[st.i++]; }
    await item(tag);
  }
  function vu(b, st) { let v = 0, s = 0; for (;;) { const x = b[st.i++]; v += (x & 0x7f) * 2 ** s; if (!(x & 0x80)) return v; s += 7; } }
  async function verify(otsBytes, fileBytes) {
    const b = new Uint8Array(otsBytes), st = { i: 31 };
    if (b[st.i++] !== 1 || b[st.i++] !== 0x08) throw new Error('unsupported proof');
    const digest = b.subarray(st.i, st.i + 32); st.i += 32;
    if (h(await sha(new Uint8Array(fileBytes))) !== h(digest)) return { ok: false, why: 'batch file does not match its proof' };
    const out = []; await walk(b, st, digest, out);
    const btc = out.filter(a => a.type === 'bitcoin').sort((x, y) => x.height - y.height);
    if (!btc.length) return { ok: false, why: 'Bitcoin confirmation pending', calendars: out.map(a => a.uri) };
    for (const a of btc) {
      const root = h([...a.msg].reverse()); const seen = [];
      for (const api of ['https://mempool.space/api', 'https://blockstream.info/api']) {
        for (let k = 0; k < 2; k++) {
          try { const id = (await (await fetch(`${api}/block-height/${a.height}`)).text()).trim(); const j = await (await fetch(`${api}/block/${id}`)).json(); seen.push({ host: new URL(api).host, match: j.merkle_root === root, time: j.timestamp, id }); break; } catch {}
        }
      }
      if (seen.some(s => !s.match)) return { ok: false, why: `${seen.filter(s => !s.match).map(s => s.host).join(', ')} reports a different merkle root: proof NOT confirmed` };
      if (seen.length) return { ok: true, partial: seen.length < 2, height: a.height, time: new Date(seen[0].time * 1000).toISOString(), hosts: seen.map(s => s.host) };
    }
    return { ok: false, why: 'block explorers unreachable right now, try again later' };
  }
  return { verify };
})();
