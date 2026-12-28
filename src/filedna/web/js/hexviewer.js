export function formatHexPage(buf, startOffset = 0) {
  const lines = [];
  for (let i = 0; i < buf.length; i += 16) {
    const slice = Array.from(buf.slice(i, i + 16));
    const hex = slice.map((v) => v.toString(16).padStart(2, "0")).join(" ").padEnd(48);
    const ascii = slice.map((v) => (v >= 32 && v < 127 ? String.fromCharCode(v) : ".")).join("");
    lines.push((i + startOffset).toString(16).padStart(8, "0") + "   " + hex + "  " + ascii);
  }
  return lines.join("\n") || "Empty file";
}
