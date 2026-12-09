/**
 * Shared tRPC mount-prefix resolution (`/api/trpc` vs `/trpc` vs any `<base>/trpc`).
 *
 * Every consumer that renders bare tRPC procedures onto the wire (the Turn-1 App Knowledge Index briefing and unit
 * dossiers) resolves the mount through this ONE primitive, in evidence order:
 *
 *   1. `observed`  — mounts already present on known routes (live traffic or declared-spec routes);
 *   2. `fallback`  — the bare `/trpc` mount.
 *
 * The agent resolves any other mount by reading the repo (`/repos` `rg` / `ast-grep`) or the WireTap HAR; the host
 * never harvests mounts with framework-specific layout or literal heuristics. Purely structural path segments.
 */
const PLAIN_TRPC_MOUNT = '/trpc'
const TRPC_SEGMENT = 'trpc'

export interface TrpcMountResolution {
  /** Mount used to project `trpc:<proc>` procedures (`<mount>/<proc>`). */
  readonly primary: string
  /** Every mount with evidence at the winning tier, primary first (observed traffic may legitimately show >1). */
  readonly mounts: readonly string[]
}

/** `/api/trpc/a.b` -> `/api/trpc`; `/trpc/x` -> `/trpc`; `trpc:<proc>` and non-tRPC paths -> null. */
function trpcMountOfPath(path: string): string | null {
  const raw = path.trim()
  if (!raw.startsWith('/')) return null
  const segs = (raw.split(/[?#]/)[0] ?? '').split('/').filter(Boolean)
  const idx = segs.findIndex(s => s.toLowerCase() === TRPC_SEGMENT)
  return idx < 0 ? null : `/${segs.slice(0, idx + 1).join('/')}`
}

function observedMounts(routes: readonly { readonly pathTemplate: string }[]): string[] {
  const counts = new Map<string, number>()
  for (const r of routes) {
    const mount = trpcMountOfPath(r.pathTemplate)
    if (mount) counts.set(mount, (counts.get(mount) ?? 0) + 1)
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([m]) => m)
}

/** Resolve the live tRPC mount for `routes`: the most-observed mount, else the bare `/trpc` fallback. */
export function resolveTrpcMountPrefix(
  routes: readonly { readonly pathTemplate: string }[],
): TrpcMountResolution {
  const observed = observedMounts(routes)
  if (observed.length > 0) return { primary: observed[0]!, mounts: observed }
  return { primary: PLAIN_TRPC_MOUNT, mounts: [PLAIN_TRPC_MOUNT] }
}
