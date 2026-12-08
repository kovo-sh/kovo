/**
 * Single canonical oracle routing table for `kernel.runProofScript` / `kernel.prove` (`layer: verify`).
 *
 * Every name `listOracles()` advertises resolves here, so an engine can never be handed an oracle the
 * host then rejects as `oracle_not_routable`. Routing only picks WHICH untouched confirmation-kernel
 * settlement evaluates the evidence; it never confirms anything itself.
 */

/** Host settlement a canonical oracle is evaluated by (all settle through the confirmation kernel). */
export type ProveSettlementKind =
  | 'tenancy'
  | 'intra_tenant_rbac'
  | 'query_differential'
  | 'compute_expr'
  | 'terminal'

export interface ProveOracleRoute {
  readonly canonical: string
  readonly settlement: ProveSettlementKind
  readonly aliases: readonly string[]
  /** Script-mode default when the caller omits `mode` (e.g. `cross_tenant_write` -> tenancy `write`). */
  readonly defaultMode?: string
  /** Read-only proofs share the per-route-family lease; everything else takes the write lease. */
  readonly readOnly: boolean
  /** Kernel single-hop vulnClass used when the oracle name itself has no kernel spec. */
  readonly kernelVulnClass: string
}

export const ORACLE_ROUTES: readonly ProveOracleRoute[] = Object.freeze([
  {
    canonical: 'cross_tenant_read',
    settlement: 'tenancy',
    aliases: ['tenancy_canary', 'bola', 'idor'],
    defaultMode: 'read',
    readOnly: false,
    kernelVulnClass: 'bola',
  },
  {
    canonical: 'cross_tenant_write',
    settlement: 'tenancy',
    aliases: [],
    defaultMode: 'write',
    readOnly: false,
    kernelVulnClass: 'bola',
  },
  {
    canonical: 'intra_tenant_rbac',
    settlement: 'intra_tenant_rbac',
    aliases: ['intra_tenant_rbac_bfla', 'bfla', 'role_escalation'],
    readOnly: false,
    kernelVulnClass: 'bfla',
  },
  {
    canonical: 'query_differential',
    settlement: 'query_differential',
    aliases: ['boolean', 'sqli_boolean', 'sqli_error', 'nosqli'],
    readOnly: true,
    kernelVulnClass: 'sqli',
  },
  {
    canonical: 'compute_expr',
    settlement: 'compute_expr',
    aliases: ['template_eval', 'ssti', 'cmdi', 'code_eval'],
    readOnly: true,
    kernelVulnClass: 'ssti',
  },
  {
    canonical: 'oob_custody',
    settlement: 'terminal',
    aliases: ['oob', 'ssrf', 'blind_ssrf'],
    readOnly: false,
    kernelVulnClass: 'oob',
  },
  {
    canonical: 'file_boundary',
    settlement: 'terminal',
    aliases: ['path_traversal'],
    readOnly: false,
    kernelVulnClass: 'path_traversal',
  },
  {
    canonical: 'auth_state_machine',
    settlement: 'terminal',
    aliases: [],
    readOnly: false,
    kernelVulnClass: 'auth_bypass',
  },
] satisfies readonly ProveOracleRoute[])

const ROUTE_BY_NAME: ReadonlyMap<string, ProveOracleRoute> = new Map(
  ORACLE_ROUTES.flatMap(r => [r.canonical, ...r.aliases].map(n => [n, r] as const)),
)

/** Clean canonical routable oracle names, in table order. */
export const CANONICAL_PROVE_ORACLES: readonly string[] = Object.freeze(
  ORACLE_ROUTES.map(r => r.canonical),
)

/** Resolve a canonical name or alias (case/whitespace-insensitive); `null` when not in the table. */
export function resolveOracleRoute(name: unknown): ProveOracleRoute | null {
  if (typeof name !== 'string') return null
  return ROUTE_BY_NAME.get(name.trim().toLowerCase()) ?? null
}

/**
 * The kernel single-hop vulnClass for `oracle`: the name itself when the kernel resolves it (unchanged
 * legacy behavior), else its route's `kernelVulnClass` when THAT resolves, else `null`.
 */
export function resolveKernelVulnClass(
  oracle: string,
  kernelResolves: (vulnClass: string) => boolean,
): string | null {
  if (kernelResolves(oracle)) return oracle
  const fallback = resolveOracleRoute(oracle)?.kernelVulnClass
  return fallback !== undefined && kernelResolves(fallback) ? fallback : null
}

function editDistance(a: string, b: string): number {
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j)
  for (let i = 1; i <= a.length; i++) {
    const cur = [i]
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      cur[j] = Math.min(prev[j]! + 1, cur[j - 1]! + 1, prev[j - 1]! + cost)
    }
    prev = cur
  }
  return prev[b.length]!
}

/** Closest canonical oracle to an unroutable name (by edit distance over canonical names and aliases). */
export function closestProveOracle(name: unknown): string {
  const needle = typeof name === 'string' ? name.trim().toLowerCase() : ''
  let best = ORACLE_ROUTES[0]!
  let bestScore = Number.POSITIVE_INFINITY
  for (const [alias, route] of ROUTE_BY_NAME) {
    const score = editDistance(needle, alias)
    if (score < bestScore) {
      best = route
      bestScore = score
    }
  }
  return best.canonical
}

/** Actionable recovery hint attached to every `oracle_not_routable` verdict. */
export function oracleNotRoutableHint(name: unknown): string {
  return (
    `Use kernel.runProofScript({ oracle, script }) with one of: [${CANONICAL_PROVE_ORACLES.join(', ')}]. ` +
    `Closest match for "${typeof name === 'string' ? name : String(name)}": ${closestProveOracle(name)}.`
  )
}
