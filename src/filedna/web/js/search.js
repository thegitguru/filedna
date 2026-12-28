export function runSearchWorker(msg) {
  return new Promise((resolve, reject) => {
    const w = new Worker("/web/workers/search.worker.js");
    w.onmessage = (ev) => {
      w.terminate();
      ev.data.ok ? resolve(ev.data) : reject(new Error(ev.data.error));
    };
    w.onerror = (ev) => {
      w.terminate();
      reject(new Error(ev.message || "Worker error"));
    };
    w.postMessage(msg);
  });
}
