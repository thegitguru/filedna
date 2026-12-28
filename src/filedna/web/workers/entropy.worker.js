const SIGNATURES = [
  { name: "PE Executable (MZ)", magic: [0x4d, 0x5a] },
  { name: "ELF Binary", magic: [0x7f, 0x45, 0x4c, 0x46] },
  { name: "PDF Document", magic: [0x25, 0x50, 0x44, 0x46] },
  { name: "PNG Image", magic: [0x89, 0x50, 0x4e, 0x47] },
  { name: "JPEG Image", magic: [0xff, 0xd8, 0xff] },
  { name: "GIF Image", magic: [0x47, 0x49, 0x46, 0x38] },
  { name: "ZIP / Office Open XML", magic: [0x50, 0x4b, 0x03, 0x04] },
  { name: "SQLite Database", magic: [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65] },
];

function detectHeader(bytes) {
  for (const sig of SIGNATURES) {
    if (bytes.length < sig.magic.length) continue;
    let ok = true;
    for (let i = 0; i < sig.magic.length; i++) {
      if (bytes[i] !== sig.magic[i]) {
        ok = false;
        break;
      }
    }
    if (ok) return sig.name;
  }
  return "Unknown";
}

self.onmessage = async (e) => {
  const { file, chunkSize = 1024 * 1024 } = e.data;
  try {
    const counts = new Uint32Array(256);
    let total = 0;
    let header = null;
    for (let pos = 0; pos < file.size; pos += chunkSize) {
      const end = Math.min(file.size, pos + chunkSize);
      const buf = new Uint8Array(await file.slice(pos, end).arrayBuffer());
      if (header === null) header = buf.slice(0, 16);
      for (let i = 0; i < buf.length; i++) counts[buf[i]]++;
      total += buf.length;
    }
    let entropy = 0;
    if (total > 0) {
      for (let i = 0; i < 256; i++) {
        if (!counts[i]) continue;
        const p = counts[i] / total;
        entropy -= p * Math.log2(p);
      }
    }
    self.postMessage({
      ok: true,
      bytes: total,
      entropy: Number(entropy.toFixed(4)),
      detected: detectHeader(header || new Uint8Array()),
      wasmSupported: typeof WebAssembly === "object",
    });
  } catch (err) {
    self.postMessage({ ok: false, error: err.message });
  }
};
