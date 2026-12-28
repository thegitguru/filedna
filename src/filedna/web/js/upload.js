export const MULTIPART_OVERHEAD = 65536;

export function validateSingleUpload(file, config) {
  if (!file) return { ok: false, error: "No file selected." };
  if (file.size > config.maxUpload) {
    return { ok: false, error: `Choose a file up to ${config.maxUploadLabel}.` };
  }
  return { ok: true };
}

export function validateCompareUpload(fileA, fileB, config) {
  if (!fileA || !fileB) return { ok: false, error: "Select both files to compare." };
  if (fileA.size + fileB.size + MULTIPART_OVERHEAD > config.maxUpload) {
    return {
      ok: false,
      error: `Combined file size (including multipart overhead) exceeds ${config.maxUploadLabel}.`,
    };
  }
  return { ok: true };
}
