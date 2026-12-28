import { downloadBlob } from "./utils.js";

export function buildBatchCsv(rows) {
  const lines = [
    "name,status,type,risk,findings,bytes,sha256",
    ...rows.map((r) =>
      [r.name, r.status, r.type, r.risk, r.findings, r.bytes, r.sha256]
        .map((x) => `"${String(x).replace(/"/g, '""')}"`)
        .join(",")
    ),
  ];
  return lines.join("\n");
}

export function exportBatchJson(rows) {
  const clean = rows.map(({ file, ...rest }) => rest);
  downloadBlob(new Blob([JSON.stringify(clean, null, 2)], { type: "application/json" }), "filedna-batch.json");
}

export function triggerPrintPdf(filename) {
  const prev = document.title;
  if (filename) document.title = "FileDNA-" + filename + "-report";
  window.print();
  setTimeout(() => { document.title = prev; }, 500);
}
