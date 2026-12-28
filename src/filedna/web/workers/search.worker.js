self.onmessage = async (e) => {
  const { type, file, start, needle, pat } = e.data;
  const CHUNK = 1024 * 1024;
  try {
    if (type === "hex") {
      const n = new Uint8Array(needle);
      const ov = Math.max(0, n.length - 1);
      let pos = start || 0;
      while (pos < file.size) {
        const end = Math.min(file.size, pos + CHUNK + ov);
        const buf = new Uint8Array(await file.slice(pos, end).arrayBuffer());
        for (let i = 0; i <= buf.length - n.length; i++) {
          let ok = true;
          for (let j = 0; j < n.length; j++) {
            if (buf[i + j] !== n[j]) {
              ok = false;
              break;
            }
          }
          if (ok) {
            self.postMessage({ ok: true, hit: pos + i });
            return;
          }
        }
        if (end >= file.size) break;
        pos += CHUNK;
      }
      self.postMessage({ ok: true, hit: -1 });
    } else if (type === "regex") {
      const rx = new RegExp(pat, "g");
      const dec = new TextDecoder("latin1");
      const ov = 4096;
      const hits = [];
      let pos = 0;
      while (pos < file.size && hits.length < 10) {
        const end = Math.min(file.size, pos + CHUNK + ov);
        const txt = dec.decode(await file.slice(pos, end).arrayBuffer());
        rx.lastIndex = 0;
        for (const m of txt.matchAll(rx)) {
          if (pos + m.index < pos + CHUNK || end >= file.size) {
            hits.push("0x" + (pos + m.index).toString(16) + ": " + m[0].slice(0, 80));
            if (hits.length >= 10) break;
          }
        }
        if (end >= file.size) break;
        pos += CHUNK;
      }
      self.postMessage({ ok: true, hits });
    }
  } catch (err) {
    self.postMessage({ ok: false, error: err.message });
  }
};
