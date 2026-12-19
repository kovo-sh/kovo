/**
 * Shrink-only `allowedCycles` writer for `check-unwired.ts --write-baseline`.
 *
 * Ledger / live-shim canonicalization can pool many raw elementary cycles (e.g. every path through a split monolith)
 * onto ONE canonical cycle the base already allows. The writer must never expand such a grandfathered class back into
 * its raw members: it keeps the existing baseline entries (verbatim, one per canonical cycle) whose canonical cycle
 * still exists and prunes fixed ones, so `allowedCycles` only ever shrinks. Genuinely new cycles are refused upstream.
 */
export function shrinkOnlyAllowedCycles(
  existingAllowed: readonly string[],
  currentCycles: readonly string[],
  canon: (cycle: string) => string,
): string[] {
  const present = new Set(currentCycles.map(canon))
  const kept = new Map<string, string>()
  for (const entry of [...existingAllowed].sort()) {
    const k = canon(entry)
    if (present.has(k) && !kept.has(k)) kept.set(k, entry)
  }
  return [...kept.values()].sort()
}
