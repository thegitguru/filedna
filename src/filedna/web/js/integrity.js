// Streaming FIPS 180-4 SHA-256 hasher (constant memory, chunk-based)
export class Sha256Stream {
  constructor() {
    this.h = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    this.k = Sha256Stream.K || (Sha256Stream.K = new Uint32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]));
    this.buf = new Uint8Array(64);
    this.bufLen = 0;
    this.bytes = 0;
    this.w = new Uint32Array(64);
  }

  _compress(block, off) {
    const { w, k, h } = this;
    for (let i = 0; i < 16; i++) {
      w[i] = (block[off + i * 4] << 24) | (block[off + i * 4 + 1] << 16) | (block[off + i * 4 + 2] << 8) | block[off + i * 4 + 3];
    }
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15], b = w[i - 2];
      const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
      const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ ((~e) & g);
      const t1 = (hh + S1 + ch + k[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
  }

  update(chunk) {
    this.bytes += chunk.length;
    let pos = 0;
    if (this.bufLen > 0) {
      const take = Math.min(64 - this.bufLen, chunk.length);
      this.buf.set(chunk.subarray(0, take), this.bufLen);
      this.bufLen += take;
      pos += take;
      if (this.bufLen === 64) { this._compress(this.buf, 0); this.bufLen = 0; }
    }
    while (pos + 64 <= chunk.length) { this._compress(chunk, pos); pos += 64; }
    if (pos < chunk.length) { this.buf.set(chunk.subarray(pos), 0); this.bufLen = chunk.length - pos; }
  }

  hex() {
    const bits = this.bytes * 8;
    this.buf[this.bufLen++] = 0x80;
    if (this.bufLen > 56) { this.buf.fill(0, this.bufLen); this._compress(this.buf, 0); this.bufLen = 0; }
    this.buf.fill(0, this.bufLen, 56);
    const dv = new DataView(this.buf.buffer);
    dv.setUint32(56, Math.floor(bits / 0x100000000), false);
    dv.setUint32(60, bits >>> 0, false);
    this._compress(this.buf, 0);
    return Array.from(this.h).map((v) => v.toString(16).padStart(8, "0")).join("");
  }
}

export async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256File(file, onProgress, signal) {
  const CHUNK = 1024 * 1024;
  const hasher = new Sha256Stream();
  const total = file.size || 1;
  for (let pos = 0; pos < file.size; pos += CHUNK) {
    if (signal?.aborted) throw new DOMException("Cancelled", "AbortError");
    const end = Math.min(file.size, pos + CHUNK);
    hasher.update(new Uint8Array(await file.slice(pos, end).arrayBuffer()));
    if (onProgress) onProgress(Math.min(100, Math.round((end / total) * 100)));
  }
  return hasher.hex();
}

export function matchDigest(raw, hashes) {
  const q = String(raw || "").trim().toLowerCase();
  if (!q || !hashes) return null;
  const hit = Object.entries(hashes).find(([, v]) => String(v).toLowerCase() === q);
  if (hit) return { matched: true, algorithm: hit[0].toUpperCase() };
  if (/^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$/.test(q)) {
    return { matched: false, algorithm: q.length === 64 ? "SHA-256" : q.length === 40 ? "SHA-1" : "MD5" };
  }
  return { matched: false, invalid: true };
}
