/**
 * Single canonical oracle routing table for `kernel.runProofScript` / `kernel.prove` (`layer: verify`).
 *
 * Every name `listOracles()` advertises resolves here, so an engine can never be handed an oracle the
 * host then rejects as `oracle_not_routable`. Routing only picks WHICH untouched confirmation-kernel
 * settlement evaluates the evidence; it never confirms anything itself.
 *
 * `describeOracles()` is the ONE oracle manifest: each canonical route joined with the schema-validated
 * `prove-dialects.data.json` dialects that settle through it. Every other name table here (canonical list,
 * alias lookup) is derived from it, and a catalog dialect naming an unroutable oracle fails closed at load.
 */
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { DEFAULT_PROVE_DIALECTS_CATALOG, type ProveDialectEntry } from './prove-dialects-catalog.ts'

/** Host settlement a canonical oracle is evaluated by (all settle through the confirmation kernel). */
type ProveSettlementKind =
  | 'tenancy'
  | 'intra_tenant_rbac'
  | 'query_differential'
  | 'compute_expr'
  | 'file_boundary'
  | 'auth_state_machine'
  | 'header_contract'
  | 'missing_authentication'
  | 'signed_url_upload_policy'
  | 'protocol_state'
  | 'timing_dose'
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
  /** One sentence on how the settlement establishes its premise, rendered beside the route in oracle catalogs. */
  readonly note?: string
}

const ORACLE_ROUTES: readonly ProveOracleRoute[] = Object.freeze([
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
    note:
      'The role premise is host-derived, never script-declared: an outranking same-tenant persona 2xx plus the ' +
      'probe persona 403 on a sibling GET under the probe path and a probe-persona active-session GET (read ' +
      'probes need a white-box guard premise).',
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
    settlement: 'file_boundary',
    aliases: ['path_traversal'],
    defaultMode: 'out_of_root_read',
    readOnly: false,
    kernelVulnClass: 'path_traversal',
    note:
      "kovo.mint('fsSentinel', { webRoot }) plants a host secret file outside the served root; read mode needs " +
      "role:'baseline' + role:'benignControl' + role:'variant' (the variant body must carry the secret), write modes " +
      "need kovo.mint('fsSnapshot') before / after role:'benignControl' and after role:'variant' (nonce file appears).",
  },
  {
    canonical: 'auth_state_machine',
    settlement: 'auth_state_machine',
    aliases: [],
    readOnly: false,
    kernelVulnClass: 'auth_bypass',
    note:
      "One attacker persona: denied role:'baseline' < paired denied role:'control' (transition without the flawed " +
      "parameter) < role:'probe' transition carrying it < role:'afterRead' readback (baseline's shape, now a clean 2xx).",
  },
  {
    canonical: 'header_contract',
    settlement: 'header_contract',
    aliases: ['cors_credentialed_read', 'cors', 'open_redirect'],
    readOnly: true,
    kernelVulnClass: 'open_redirect',
    note:
      "role:'variant' + role:'control' on one surface: CORS = credentialed read sending kovo.mint('corsCanaryOrigin') " +
      "as Origin vs an anonymous control; open_redirect = 3xx to kovo.mint('redirectCanary') vs a benign control.",
  },
  {
    canonical: 'missing_authentication',
    settlement: 'missing_authentication',
    aliases: [],
    readOnly: false,
    kernelVulnClass: 'auth_bypass',
    note:
      "CWE-306: an authenticated role:'control' 2xx and a credential-free anonymous role:'probe' 2xx on the same " +
      'mutating route minting a fresh id, plus an anonymous 401/403 on a sibling route in the same namespace.',
  },
  {
    canonical: 'signed_url_upload_policy',
    settlement: 'signed_url_upload_policy',
    aliases: [],
    readOnly: false,
    kernelVulnClass: 'signed_url_mint',
    note:
      "The role:'probe' 2xx JSON mint of an upload URL; kovo.args.handler (source handler witness) and " +
      'kovo.args.mintedUrl name the white-box premise and the minted URL the kernel re-checks for size bounds.',
  },
  {
    canonical: 'protocol_state',
    settlement: 'protocol_state',
    aliases: [
      'jwt_oauth_bypass',
      'csrf_bypass',
      'serial_twin_race',
      'authority_twin_mass_assign',
      'step_up_bypass',
    ],
    readOnly: false,
    kernelVulnClass: 'auth_bypass',
    note:
      'The sub-oracle is the alias (or mode); arms are role tags: jwt baseline/control/probe (args.tamperKind); ' +
      "csrf control/unauthControl/probe/beforeRead/afterRead carrying kovo.mint('mutationCanary'); race per twin " +
      'freshState (fresh mutationCanary) < beforeRead < parallel|serial burst < afterRead (args.statePath); mass ' +
      'assign beforeRead/benignControl/twinRead/probe/afterRead (+capabilityDenied/capabilityGranted premise); ' +
      'step-up wrongFactor/unauthControl/beforeRead/probe/afterRead (args.effect, args.statePath).',
  },
  {
    canonical: 'timing_dose',
    settlement: 'timing_dose',
    aliases: [],
    readOnly: false,
    kernelVulnClass: 'sqli_time',
    note:
      "mode = the delay mechanism; kovo.mint('timingDose', { unitSeconds }) returns a dose handle sent in ONE " +
      'request (dose 0); the host replays that request over a randomized interleaved 0 / u / 2u dose schedule ' +
      'and times every trial itself.',
  },
  {
    canonical: 'auth_bypass',
    settlement: 'terminal',
    aliases: [],
    readOnly: false,
    kernelVulnClass: 'auth_bypass',
    note:
      "Single-request bypass: a role:'control' the target denies anonymously (401/403, or a 3xx redirect leaving " +
      "the probed path) plus a role:'probe' on the same method + route differing only in a client-supplied " +
      'identity header/cookie that the target answers 2xx.',
  },
] satisfies readonly ProveOracleRoute[])

/** One manifest row: a canonical route plus the catalog dialects (script modes / mint kinds) it settles. */
export interface ProveOracleDescriptor extends ProveOracleRoute {
  readonly dialects: readonly ProveDialectEntry[]
}

const normalizeOracleName = (name: string): string => name.trim().toLowerCase()

const ORACLE_MANIFEST: readonly ProveOracleDescriptor[] = ORACLE_ROUTES.map(r => ({
  ...r,
  dialects: [],
}))

const ROUTE_BY_NAME: ReadonlyMap<string, ProveOracleDescriptor> = new Map(
  ORACLE_MANIFEST.flatMap(r => [r.canonical, ...r.aliases].map(n => [n, r] as const)),
)

// Join the schema-validated dialect catalog onto its routes; a dialect naming an unroutable oracle fails closed.
for (const d of DEFAULT_PROVE_DIALECTS_CATALOG.dialects) {
  const route = ROUTE_BY_NAME.get(normalizeOracleName(d.oracle))
  if (route === undefined) {
    throw new TypeError(
      `prove-oracle-routing: dialect "${d.id}" names unroutable oracle "${d.oracle}"`,
    )
  }
  ;(route.dialects as ProveDialectEntry[]).push(d)
}
for (const r of ORACLE_MANIFEST) {
  Object.freeze(r.dialects)
  Object.freeze(r)
}
Object.freeze(ORACLE_MANIFEST)

/** The single oracle manifest (routes joined with their catalog dialects), in routing-table order. */
export function describeOracles(): readonly ProveOracleDescriptor[] {
  return ORACLE_MANIFEST
}

/** Clean canonical routable oracle names, in table order. */
export const CANONICAL_PROVE_ORACLES: readonly string[] = Object.freeze(
  describeOracles().map(r => r.canonical),
)

/** Resolve a canonical name or alias (case/whitespace-insensitive); `null` when not in the table. */
export function resolveOracleRoute(name: unknown): ProveOracleDescriptor | null {
  if (typeof name !== 'string') return null
  return ROUTE_BY_NAME.get(normalizeOracleName(name)) ?? null
}

function requireRoute(canonical: string): ProveOracleDescriptor {
  const route = ROUTE_BY_NAME.get(canonical)
  if (route === undefined)
    throw new Error(`prove-oracle-routing: route ${canonical} missing from the manifest`)
  return route
}
const TENANCY_READ_ROUTE = requireRoute('cross_tenant_read')
const TENANCY_WRITE_ROUTE = requireRoute('cross_tenant_write')

/** Object-level tenancy route a surface's method exercises: state-changing -> `cross_tenant_write`, else read. */
export function tenancyRouteForMethod(method: unknown): ProveOracleDescriptor {
  return isStateChangingMethod(method) ? TENANCY_WRITE_ROUTE : TENANCY_READ_ROUTE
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
function closestProveOracle(name: unknown): string {
  const needle = typeof name === 'string' ? name.trim().toLowerCase() : ''
  let best: ProveOracleRoute = ORACLE_ROUTES[0]!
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
