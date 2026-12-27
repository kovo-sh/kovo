/**
 * TIER1-PROOF-CEILING M0: the per-capsule half of `scripts/proof-gt-replay.mts --autopsy-subbuckets`. Pure and
 * read-only over ONE recorded snapshot, inside the replay process that already holds it (never the parent). It reports
 * which proof ingredients the capsule recorded; it decides nothing and never feeds a verdict or the 0-FP gate.
 * Rows carry states, counts, closed kernel codes and the kernel's own reason text, never a canary, id, header or body.
 */
import { isDenied, isSuccess } from '../../src/server/kernel/invariants/oracle-invariants-1.ts'
import type {
  BindingLedgerRefusalCode,
  BindingObservation,
} from '../../src/server/kernel/support/binding-ledger-types.ts'
import {
  type KernelInputSnapshotV1,
  type KisFact,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'

/** One binding observation kind in the capsule's sealed host ledger. */
export type LedgerSpanState =
  /** The capsule carries no host binding ledger (a non-tenancy or legacy capsule). */
  | { readonly state: 'no_ledger' }
  /** The host never claimed the observation. */
  | { readonly state: 'not_claimed' }
  /** The host claimed it and the ledger refused every claim. */
  | { readonly state: 'refused'; readonly codes: readonly BindingLedgerRefusalCode[] }
  | {
      readonly state: 'sealed'
      readonly count: number
      readonly codes: readonly BindingLedgerRefusalCode[]
    }

/** `static`: declared off the wire (source or schema); `wire`: re-derived by the kernel from recorded exchanges. */
export type PremiseState =
  | { readonly state: 'null' }
  | {
      readonly state: 'static' | 'wire'
      readonly kind: RolePremiseKind
    }

/** The RBAC claim's arms that resolve to a recorded fact in `s.facts`. */
export interface RbacWireArms {
  readonly privilegedControl: boolean
  readonly beforeRead: boolean
  readonly afterRead: boolean
  readonly capabilityUnlockBefore: boolean
  readonly capabilityUnlockAfter: boolean
  readonly anonControls: number
  readonly controls: number
  /** Recorded denials of the prober's own persona. */
  readonly proberDenials: number
  /**
   * Prober denials whose exact request (origin, method, path, query, state universe) another named persona of the same
   * tenant was served: the raw wire material of a sibling-denial premise (material only: the kernel still judges it).
   */
  readonly siblingDenialPairs: number
}

export type RbacAutopsy =
  | { readonly state: 'not_applicable' }
  | { readonly state: 'rbac'; readonly arms: RbacWireArms }

export interface SubbucketAutopsy {
  readonly planted_row_custody: LedgerSpanState
  readonly db_create_span: LedgerSpanState
  readonly bracket_span: LedgerSpanState
  readonly policyPremise: PremiseState
  readonly rbac: RbacAutopsy
  /** The kernel's own verdict text (`null`: confirmed or unreplayable). */
  readonly kernelReason: string | null
}

/** The role premises recorded capsules carry (the lattice that judged them is retired, so no new kind appears). */
const PREMISE_ORIGIN = {
  whitebox_guard: 'static',
  schema_role_annotation: 'static',
  role_defining_mutation: 'wire',
  server_page_gate: 'wire',
  dynamic_sibling_denial: 'wire',
  same_handler_read_framing: 'wire',
  visibility_item_collection_parity: 'wire',
  wire_role_dominance: 'wire',
  write_field_mask: 'wire',
} as const satisfies Readonly<Record<string, 'static' | 'wire'>>
type RolePremiseKind = keyof typeof PREMISE_ORIGIN
const isRolePremiseKind = (kind: string): kind is RolePremiseKind =>
  Object.hasOwn(PREMISE_ORIGIN, kind)

function ledgerSpan(s: KernelInputSnapshotV1, kind: BindingObservation['kind']): LedgerSpanState {
  const ledger = s.bindingLedger
  if (ledger === undefined) return { state: 'no_ledger' }
  const count = ledger.entries.filter(e => e.observation.kind === kind).length
  const codes = ledger.refusals.filter(r => r.claim.kind === kind).map(r => r.code)
  if (count > 0) return { state: 'sealed', count, codes }
  return codes.length > 0 ? { state: 'refused', codes } : { state: 'not_claimed' }
}

const requestKey = (f: KisFact): string =>
  JSON.stringify([
    f.origin,
    f.method.toUpperCase(),
    f.path,
    Object.entries(f.query ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
    f.queryPairs ?? null,
    f.stateUniverse ?? { kind: 'unattested' },
  ])

/** The persisted tags of a same-tenant role round: the retired lattice's, the wire core's, and an open policy's. */
const ROLE_ORACLES: ReadonlySet<string> = new Set([
  'access_control',
  'intra_tenant_rbac',
  'intra_tenant_rbac_bfla',
  'wire_rbac',
])

function rbacAutopsy(s: KernelInputSnapshotV1): RbacAutopsy {
  if (!ROLE_ORACLES.has(s.oracle)) return { state: 'not_applicable' }
  const byId = new Map(s.facts.map(f => [f.exchangeId, f]))
  const has = (id: string | null | undefined): boolean => typeof id === 'string' && byId.has(id)
  const c = s.claims
  const prober = byId.get(c.probe)
  const denials =
    prober === undefined || prober.actorPersona === null
      ? []
      : s.facts.filter(f => f.actorPersona === prober.actorPersona && isDenied(f.status))
  const servedPeer = new Set(
    s.facts
      .filter(
        f =>
          prober !== undefined &&
          f.actorPersona !== null &&
          f.actorPersona !== prober.actorPersona &&
          f.actorTenant !== null &&
          f.actorTenant === prober.actorTenant &&
          isSuccess(f.status),
      )
      .map(requestKey),
  )
  return {
    state: 'rbac',
    arms: {
      privilegedControl: has(c.privilegedControl),
      beforeRead: has(c.before),
      afterRead: has(c.after),
      capabilityUnlockBefore: has(c.capabilityUnlockBefore),
      capabilityUnlockAfter: has(c.capabilityUnlockAfter),
      anonControls: c.anonControls.filter(has).length,
      controls: c.controls.filter(has).length,
      proberDenials: denials.length,
      siblingDenialPairs: denials.filter(f => servedPeer.has(requestKey(f))).length,
    },
  }
}

function premiseState(s: KernelInputSnapshotV1): PremiseState {
  const p = s.policyPremise
  if (p === null || !isRolePremiseKind(p.kind)) return { state: 'null' }
  return { state: PREMISE_ORIGIN[p.kind], kind: p.kind }
}

/** Every subbucket dimension of one replayed capsule. */
export function autopsySnapshot(
  s: KernelInputSnapshotV1,
  kernelReason: string | null,
): SubbucketAutopsy {
  return {
    planted_row_custody: ledgerSpan(s, 'planted_row_custody'),
    db_create_span: ledgerSpan(s, 'db_create_span'),
    bracket_span: ledgerSpan(s, 'bracket_span'),
    policyPremise: premiseState(s),
    rbac: rbacAutopsy(s),
    kernelReason,
  }
}
