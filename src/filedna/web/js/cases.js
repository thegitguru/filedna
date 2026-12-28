import { getItem, keysByPrefix, removeByPrefix, setItem } from "./storage.js";

const PREFIX = "filedna_case_";

export function saveCaseRecord(sha256, record) {
  if (!sha256) return;
  setItem(PREFIX + sha256, JSON.stringify(record));
}

export function loadCaseRecord(sha256) {
  if (!sha256) return null;
  const raw = getItem(PREFIX + sha256);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch (_) {
    return null;
  }
}

export function clearAllCases() {
  removeByPrefix(PREFIX);
}

export function exportAllCases() {
  const out = {};
  for (const k of keysByPrefix(PREFIX)) {
    try {
      out[k] = JSON.parse(getItem(k));
    } catch (_) {}
  }
  return out;
}
