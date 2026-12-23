/**
 * The JS/TS module-path test, split out of `test-impact-graph.ts` so the repo-guard analyser identity
 * (`test-impact-repo-guards-analyzer.mts`) hashes only this leaf, never the whole graph builder that re-exports it.
 */
const CODE_EXT_RE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/
/** JS/TS module path (graph-scanned); anything else is a data file traced through its referrers. */
export const isCodeFile = (f: string): boolean => CODE_EXT_RE.test(f)
