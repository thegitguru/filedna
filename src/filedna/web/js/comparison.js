export function formatCompareSummary(byteDiff) {
  return {
    identical: byteDiff?.identical ? "Yes" : "No",
    differingBytes: byteDiff?.total_differing_bytes ?? 0,
    sizeDelta: byteDiff?.size_delta ?? 0,
    fuzzySimilarity: byteDiff?.fuzzy_similarity ?? null,
  };
}
