/**
 * TIER1-PROOF-CEILING M0: the per-capsule half of `scripts/proof-gt-replay.mts --autopsy-subbuckets`. Pure and
 * read-only over ONE recorded snapshot, inside the replay process that already holds it (never the parent). It reports
 * which proof ingredients the capsule recorded; it decides nothing and never feeds a verdict or the 0-FP gate.
 *
 * The PRG verdict and the witness tokens come from the kernel's own exports (`prgNodeBinding`, `prgClaimOf`), because
 * the live reject reason (`victim_object_binding_missing`) erases the PRG refusal. The leg is replayed STANDALONE: an
 * earlier kernel gate may have rejected first, so read `prg` beside the case's `rejectReason`. Rows carry states,
 * counts, closed kernel codes and the kernel's own reason text, never a canary, id, header or body.
 */
import type { TenancyCanaryInput } from '../../src/server/kernel/index.ts'
import { oracleFactId } from '../../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { isDenied, isSuccess } from '../../src/server/kernel/invariants/oracle-invariants-1.ts'
import * as prgSeal from '../../src/server/kernel/oracles/tenancy-location-id.ts'
import { buildOracleFactGraph } from '../../src/server/kernel/oracles/tenancy-visibility.ts'
import type {
  BindingLedgerRefusalCode,
  BindingObservation,
} from '../../src/server/kernel/support/binding-ledger-types.ts'
import { prgNodeBinding } from '../../src/server/kernel/support/tenancy-prg-node-binding.ts'
import { prgClaimOf, runPool } from '../../src/server/kernel/support/tenancy-sealed-run.ts'
import {
  hydrateTenancyCanaryInput,
  type KernelInputSnapshotV1,
  kernelFamilyOf,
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

export type PrgAutopsy =
  /** Not a tenancy read / write / delete claim. */
  | { readonly state: 'not_applicable' }
  /** The capsule records no anchor or mint exchange to start the leg from. */
  | { readonly state: 'mint_unrecorded' }
  | { readonly state: 'not_prg' }
  | { readonly state: 'unsealed' }
  | { readonly state: 'write_unlanded' }
  | { readonly state: 'bound'; readonly arm: string }
  | { readonly state: 'refused'; readonly detail: string }

export type WitnessCanaryState =
  | { readonly state: 'not_applicable' }
  | { readonly state: 'absent' }
  | { readonly state: 'present'; readonly count: number }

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
  readonly witnessCanaries: WitnessCanaryState
  readonly prg: PrgAutopsy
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

/** The modes with a PRG claim (`prgClaimOf`); `secondary_fk_write` and `derived_copy` bind on their own legs. */
const PRG_MODES: ReadonlySet<string> = new Set<TenancyCanaryInput['mode']>([
  'read',
  'write',
  'delete',
])

/** The victim mint's fact key, selected as the oracle's admission does (`tenancy-canary-admission.ts`). */
function mintKeyOf(input: TenancyCanaryInput): string | null {
  const anchor = input.mode === 'read' ? input.victimSetupExchange : input.beforeReadExchange
  if (anchor === undefined) return null
  if (input.mode === 'read') return oracleFactId(anchor)
  const mint = input.hostMintLedger.find(
    m => m.canary === input.victimCanary && m.purpose === 'victim_seed',
  )
  const id = mint?.mintedInExchangeId ?? null
  const minted =
    id === null
      ? undefined
      : [...runPool(input), ...(input.transcript ?? [])].find(x => x.exchangeId === id)
  return minted === undefined ? null : oracleFactId(minted)
}

function prgAutopsy(input: TenancyCanaryInput): PrgAutopsy {
  const mintKey = mintKeyOf(input)
  if (mintKey === null) return { state: 'mint_unrecorded' }
  const graph = buildOracleFactGraph([...runPool(input), ...(input.transcript ?? [])])
  const b = prgNodeBinding(graph, input, mintKey, prgSeal)
  switch (b.kind) {
    case 'not_prg':
    case 'unsealed':
    case 'write_unlanded':
      return { state: b.kind }
    case 'bound':
      return { state: 'bound', arm: b.arm }
    case 'refused':
      return { state: 'refused', detail: b.detail }
    default: {
      const never: never = b
      throw new Error(`unknown PRG binding ${JSON.stringify(never)}`)
    }
  }
}

function tenancyAutopsy(
  s: KernelInputSnapshotV1,
): Pick<SubbucketAutopsy, 'prg' | 'witnessCanaries'> {
  const input = kernelFamilyOf(s.oracle) === 'tenancy_canary' ? hydrateTenancyCanaryInput(s) : null
  if (input === null || !PRG_MODES.has(input.mode))
    return { prg: { state: 'not_applicable' }, witnessCanaries: { state: 'not_applicable' } }
  const count = prgClaimOf(input, () => null).witnessCanaries.length
  return {
    prg: prgAutopsy(input),
    witnessCanaries: count === 0 ? { state: 'absent' } : { state: 'present', count },
  }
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
    ...tenancyAutopsy(s),
    policyPremise: premiseState(s),
    rbac: rbacAutopsy(s),
    kernelReason,
  }
}
