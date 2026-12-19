// Advisory times, read the same way as verify.mjs. OSV's "published" is the earliest detection among the merged
// sources, and api.osv.dev replicas can briefly serve an older copy (seen 18 Dec: 20:06Z on one, 18:30Z on another).
// So every copy is read and the EARLIEST time wins: two API reads plus the record in github.com/ossf/malicious-packages,
// which OSV imports. publicAt = earliest import_time = when the advisory became visible in OSV.
const ADV = (() => {
  const GH = { npm: 'npm', pypi: 'pypi', crates: 'crates-io', rubygems: 'rubygems', nuget: 'nuget', go: 'go' };
  const ECO = { npm: 'npm', pypi: 'PyPI', crates: 'crates.io', rubygems: 'RubyGems', nuget: 'NuGet', go: 'Go' };
  const to = () => (AbortSignal.timeout ? AbortSignal.timeout(20000) : undefined);
  const get = async u => { try { const r = await fetch(u, { signal: to(), cache: 'no-store' }); return r.ok ? await r.json() : null; } catch { return null; } };
  const coarseOf = (id, t) => /^RUSTSEC-/.test(id) || /T(00|12):00:00(\.0+)?Z$/.test(t || '');
  // ids: advisory ids from the ledger (may be empty: then OSV is asked by package/version).
  async function lookup(r) {
    // Confirmed by a Hugging Face takedown: there is no advisory to look up.
    if (r.confirmed_by && !(r.osv_ids || []).length) return [];
    let ids = r.osv_ids || [], reached = false;
    if (!ids.length && ECO[r.ecosystem]) {
      try {
        const j = await (await fetch('https://api.osv.dev/v1/query', { method: 'POST', signal: to(), body: JSON.stringify({ package: { ecosystem: ECO[r.ecosystem], name: r.name }, version: r.version }) })).json();
        reached = true; ids = (j.vulns || []).map(v => v.id).filter(id => /^(MAL-|RUSTSEC-)/.test(id));
      } catch {}
    }
    const out = [];
    for (const id of ids) {
      const copies = (await Promise.all([get(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`), get(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`),
        id.startsWith('MAL-') && GH[r.ecosystem] ? get(`https://raw.githubusercontent.com/ossf/malicious-packages/main/osv/malicious/${GH[r.ecosystem]}/${r.name}/${id}.json`) : null])).filter(Boolean);
      if (!copies.length) continue;
      reached = true;
      const allOrig = copies.flatMap(j => j.database_specific?.['malicious-packages-origins'] || []);
      // Only origins that list this version: a release added to an advisory later is not dated to its first import.
      const orig = r.version ? allOrig.filter(o => !Array.isArray(o.versions) || o.versions.includes(r.version)) : allOrig;
      const versionOwnTime = orig.some(o => o.modified_time) && orig.length < allOrig.length;
      const coarse = coarseOf(id, copies[0].published);
      let t = [...(versionOwnTime ? [] : copies.map(j => j.published)), ...orig.map(o => o.modified_time)].filter(Boolean).sort((a, b) => Date.parse(a) - Date.parse(b))[0];
      if (coarse) t = t.slice(0, 10) + 'T00:00:00Z';
      const first = orig.slice().sort((a, b) => Date.parse(a.modified_time) - Date.parse(b.modified_time))[0];
      out.push({ id, t, coarse, publicAt: orig.map(o => o.import_time).filter(Boolean).sort()[0] || null, firstSource: first?.source || null,
        sources: [...new Set(orig.map(o => o.source).filter(Boolean))], aliases: copies[0].aliases || [], credits: [...new Set(copies.flatMap(j => (j.credits || []).map(c => c.name)))] });
    }
    out.sort((a, b) => Date.parse(a.t) - Date.parse(b.t));
    return reached ? out : null;
  }
  return { lookup };
})();
