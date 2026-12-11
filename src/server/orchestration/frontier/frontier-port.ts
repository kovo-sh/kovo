/**
 * W3-B — per-run frontier port carrying Universal Precision Primitive 2 (root-violation edge closure).
 *
 * `closeRootViolationEdge()` closes an edge (normalized key) once its primary finding is confirmed; the
 * first primary finding id wins and re-closing is a no-op. `isRootViolationEdgeClosed()` is the predicate
 * `ExecBoardManager` applies at dispatch and during the closure sweep.
 *
 * All state is instance-owned (one port per run/board, evicted by `ExecBoardManager.cleanupRun`); there is
 * no module-level mutable state.
 */

/**
 * Deterministic root-violation edge key normalization: trim, collapse internal whitespace runs to a
 * single space, lowercase. Returns `''` for blank / non-string keys (callers treat `''` as "no edge").
 */
export function normalizeRootViolationEdgeKey(edgeKey: string): string {
  if (typeof edgeKey !== 'string') return ''
  return edgeKey.trim().replace(/\s+/g, ' ').toLowerCase()
}

export class DefaultFrontierPort {
  /** `normalizedEdgeKey -> primaryFindingId`. */
  private readonly closedEdges = new Map<string, string>()

  isRootViolationEdgeClosed(edgeKey: string): boolean {
    const key = normalizeRootViolationEdgeKey(edgeKey)
    return key !== '' && this.closedEdges.has(key)
  }

  /**
   * Close a root-violation edge. Idempotent: the first `primaryFindingId` for an edge is preserved and
   * re-closing an already-closed edge never overwrites it. Blank keys are ignored.
   */
  closeRootViolationEdge(edgeKey: string, primaryFindingId: string): void {
    const key = normalizeRootViolationEdgeKey(edgeKey)
    if (key === '' || this.closedEdges.has(key)) return
    this.closedEdges.set(key, primaryFindingId)
  }
}

export function createFrontierPort(): DefaultFrontierPort {
  return new DefaultFrontierPort()
}
