export function getItem(key) {
  try {
    return localStorage.getItem(key);
  } catch (_) {
    return null;
  }
}

export function setItem(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch (_) {}
}

export function keysByPrefix(prefix) {
  try {
    return Object.keys(localStorage).filter((k) => k.startsWith(prefix));
  } catch (_) {
    return [];
  }
}

export function removeByPrefix(prefix) {
  for (const k of keysByPrefix(prefix)) {
    localStorage.removeItem(k);
  }
}
