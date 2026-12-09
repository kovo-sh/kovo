/**
 * `$0` repo topology digest ceilings (`discovery/repo-topology.ts`). The walk itself is bounded by the route-IR
 * walk ceilings (`DEFAULT_ROUTE_IR_BUDGET`: files / depth); these are the digest's own physical guards. Every hit is
 * counted in the digest telemetry or stated in the rendered document, never dropped silently.
 */

/** Leading bytes sniffed per file for a NUL byte (git's binary heuristic window). */
// kovo-cap: physical:REPO_TOPOLOGY_DIGEST_OOM_GUARD
export const REPO_TOPOLOGY_TEXT_SNIFF_BYTES = 8000

/** Byte budget of the rendered `repo-tree.md` directory x extension histogram (omitted rows are counted in it). */
// kovo-cap: physical:REPO_TOPOLOGY_DIGEST_OOM_GUARD
export const REPO_TOPOLOGY_TREE_MAX_BYTES = 64 * 1024
