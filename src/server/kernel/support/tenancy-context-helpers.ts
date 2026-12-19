/**
 * C111-W1 freeze-preserving extraction (budget in `scripts/legacy-oracle-freeze.json`): pure, k2-safe helpers
 * moved verbatim out of the frozen `oracles/tenancy-context-swap.ts` monolith, which re-exports them until the
 * c111 cutover. Shrink-only: new behavior belongs on the causal replacement, never here.
 */
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { walkJsonBounded } from './bounded-json-walk.ts'
import type { WindowEvidenceExchange } from './tenancy-window-soundness.ts'
import { isNamedTenant, normStr } from './tenant-identity.ts'

export function subtreeContainsCanary(node: unknown, canary: string, depth = 0): boolean {
  if (depth > 8 || node === null || node === undefined) return false
  if (typeof node === 'string') return node.includes(canary)
  if (typeof node === 'number') return String(node).includes(canary)
  if (typeof node !== 'object') return false
  return Object.values(node as Record<string, unknown>).some(v =>
    subtreeContainsCanary(v, canary, depth + 1),
  )
}
/** `node` holds `canary` under an array, or nests objects past the walk depth (fail closed). */
function listsCanary(node: unknown, canary: string, inList: boolean, d: number): boolean {
  if (typeof node === 'string' || typeof node === 'number')
    return inList && `${node}`.includes(canary)
  if (!node || typeof node !== 'object') return false
  const list = inList || Array.isArray(node)
  return d > 8 || Object.values(node).some(v => listsCanary(v, canary, list, d + 1))
}
/**
 * R3-05 review (FIX-C10V9-NESTED-ENTITY-ID-BINDING): the probe data leaf may serve `canary` as a listing entry rather than
 * as one record: it is no plain JSON object (HTML / text / an unobservable body proves no record shape), or an array sits
 * above a canary leaf. A container id addressed by such a probe never binds `victimId` (B10a: an anon denial never scopes
 * a listing's audience; only the innermost record's own id keeps the collection path).
 */
export const canaryMayBeListed = (leaf: unknown, canary: string): boolean =>
  !leaf || typeof leaf !== 'object' || Array.isArray(leaf) || listsCanary(leaf, canary, false, 0)

export const pathSegs = (raw: string): string[] =>
  (raw.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean)
/** `rawPath` carries `id` as an exact path segment (before `?` / `#`). */
export const pathHasSegment = (rawPath: string, id: string): boolean =>
  pathSegs(rawPath).includes(id)
/** Scalar `x` spells `v` exactly (numbers by value: `42` / `"42"` / `"042"`). */
export const spells = (x: unknown, v: string): boolean => {
  if (typeof x !== 'string' && typeof x !== 'number') return false
  const s = String(x).trim()
  return s === v || (/^\d+$/.test(v) && /^-?\d+(?:\.0+)?$/.test(s) && Number(s) === Number(v))
}
/** Credit polarity: some scalar leaf of `root` within the bounded walk spells `v` (overflow never credits). */
export function responseSpellsValue(root: unknown, v: string): boolean {
  let hit = false
  walkJsonBounded(root, {
    onLeaf: x => void (hit ||= typeof x !== 'boolean' && spells(x, v)),
    onEntry: () => (hit ? 'halt' : 'descend'),
    skipObject: () => false,
    onObjectEnd: () => undefined,
  })
  return hit
}
/**
 * J-N1 declared `tenant_ref` path equivalence: owner and probe path segments match one-to-one, and a segment may differ ONLY
 * where the owner's segment spells the owner's declared `tenant_ref` and the probe's spells the probing persona's (named,
 * distinct) `tenant_ref` (the host-attested `actorTenant`, case-insensitive). A third tenant's prefix, any other differing
 * segment, or a same-tenant mismatch never matches. No vocabulary: only the two attested tenant refs may swap.
 */
export function tenantRefSegmentsMatch(
  own: readonly string[],
  prb: readonly string[],
  owner: FactExchange,
  prober: FactExchange,
): boolean {
  const ownT = normStr(owner.tenant),
    prbT = normStr(prober.tenant),
    swap = isNamedTenant(ownT) && isNamedTenant(prbT) && ownT !== prbT
  return (
    own.length === prb.length &&
    own.every((s, i) => s === prb[i] || (swap && normStr(s) === ownT && normStr(prb[i]) === prbT))
  )
}
/**
 * Two raw request paths address the same route under J-N1 ({@link tenantRefSegmentsMatch}): both query- and fragment-free, with an
 * identical `/` layout (same leading / trailing / doubled slashes), and segment-wise equal except the declared `tenant_ref` swap.
 */
export const tenantRefPathMatch = (
  ownPath: string,
  prbPath: string,
  owner: FactExchange,
  prober: FactExchange,
): boolean =>
  !/[?#]/.test(ownPath) &&
  !/[?#]/.test(prbPath) &&
  ownPath.replace(/[^/]+/g, '') === prbPath.replace(/[^/]+/g, '') &&
  tenantRefSegmentsMatch(pathSegs(ownPath), pathSegs(prbPath), owner, prober)
/** A bound created-object id; `holds` checks a readback record is that object carrying a canary (W10 `CreatedObjectBinding`). */
export interface EchoedCreateBinding {
  readonly id: string
  readonly holds: (fact: FactExchange, id: string, canary: string) => boolean
}

/** Tenant arg-leaf swap between two arg maps (`-1` misaligned, `0` identical, `1` only tenant-keyed leaves swapped). */
export type TenantArgSwap = (
  probeArgs: Readonly<Record<string, unknown>>,
  baseArgs: Readonly<Record<string, unknown>>,
  victimT: string,
  attackerT: string,
) => number

export interface TenantContextSwapInput {
  readonly graph: EvidenceFactGraph
  readonly baseline: OracleExchangeLike | undefined
  readonly probe: OracleExchangeLike
  readonly pf: FactExchange
  readonly pool: readonly OracleExchangeLike[]
  readonly anon: readonly WindowEvidenceExchange[]
  readonly victimT: string
  readonly attackerT: string
  readonly victimId: string
  readonly argSwap: TenantArgSwap
  /** Victim anchor fact: host order must place the baseline after it (a pre-anchor omission proves nothing). */
  readonly anchor: FactExchange
}

export interface CanaryOwnershipInput {
  readonly graph: EvidenceFactGraph
  readonly anchor: OracleExchangeLike
  readonly mode: string
  readonly isBaseline: boolean
  readonly victimTenant: string
  readonly attackerTenant: string
  readonly attackerPersona: string
  readonly peer: boolean
  readonly input: {
    readonly victimCanary: string
    readonly probeExchange: OracleExchangeLike
    readonly hostMintLedger: readonly {
      readonly canary: string
      readonly ownerTenant: string
      readonly ownerPersona: string
    }[]
  }
}
