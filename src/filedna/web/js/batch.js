import { sha256File, sha256Hex } from "./integrity.js";

export const PARTIAL_BYTES = 4 * 1024 * 1024;
export const RISK_ORDER = { high: 3, medium: 2, low: 1, none: 0, "—": -1 };

export async function detectBatchDuplicates(fileList, onHashProgress, signal) {
  const bySize = new Map();
  const dupFlags = new Map();
  for (const f of fileList) {
    const g = bySize.get(f.size) || [];
    g.push(f);
    bySize.set(f.size, g);
  }
  const fullHashes = new Map();
  for (const [sz, grp] of bySize) {
    if (grp.length < 2) continue;
    const byPartial = new Map();
    for (const f of grp) {
      if (signal?.aborted) throw new DOMException("Cancelled", "AbortError");
      const pkey = sz <= PARTIAL_BYTES ? "full" : await sha256Hex(await f.slice(0, PARTIAL_BYTES).arrayBuffer());
      const pg = byPartial.get(pkey) || [];
      pg.push(f);
      byPartial.set(pkey, pg);
    }
    for (const pg of byPartial.values()) {
      if (pg.length < 2) continue;
      const seen = new Set();
      for (const f of pg) {
        const fh = await sha256File(f, (pct) => onHashProgress && onHashProgress(f.name, pct), signal);
        fullHashes.set(f, fh);
        if (seen.has(fh)) dupFlags.set(f, true);
        else seen.add(fh);
      }
    }
  }
  return { fullHashes, dupFlags };
}
