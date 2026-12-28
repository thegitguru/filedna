export function getConfig() {
  return window.__FILEDNA__ || {
    token: "",
    version: "1.0.0",
    maxUpload: 4 * 1024 * 1024,
    maxUploadLabel: "4 MiB",
    localMode: false,
  };
}

export async function apiFetch(url, opts = {}, errEl = null) {
  try {
    const res = await fetch(url, opts);
    if (!res.ok) {
      let msg = "HTTP " + res.status;
      try {
        const j = await res.json();
        if (j && j.error) msg = j.error;
      } catch (_) {}
      throw new Error(msg);
    }
    return res;
  } catch (e) {
    if (errEl) errEl.textContent = "Request failed: " + e.message;
    throw e;
  }
}
