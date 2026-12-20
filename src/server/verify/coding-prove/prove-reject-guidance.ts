/**
 * PROVE-DX W1: the `why:` / `fix:` lines of a rejected `kovo-run --prove` verdict (`layer: verify`, pure), rendered
 * from the round's typed `RoundRejectFacts` only: every line is a projection of the facts' own fields (ids, steps,
 * keys, counts, enums), never a reject-code recipe. A family's long form is its `/kovo-sdk/errors/<kind>.md` card.
 * Leaves were already scrubbed, redacted and clipped at the rejection boundary (`rejectFactsWithLeaves`).
 */
import type { ProveRejectionFactsWire } from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { roleSlotArmOf } from './prove-rejection-browser-checklist.ts'
import type { RoundRejectFacts, RoundRejectKind } from './prove-reject-facts-types.ts'

export interface RejectGuidance {
  readonly why: readonly string[]
  readonly fix: readonly string[]
}

type FactsOf<K extends RoundRejectKind> = Extract<RoundRejectFacts, { readonly kind: K }>

const NONE: RejectGuidance = { why: [], fix: [] }
const list = (xs: readonly string[]): string => `[${xs.join(',')}]`
const proveCall = (oracle: string, mode: string): string =>
  `kovo-run --prove ${oracle} --mode ${mode}`
/**
 * The `kovo.user(id)` jar of a typed fact's persona id (`JSON.stringify` quotes any id as a JS string literal; an
 * unknown id throws fast with the known ids), else the topology slot placeholder when the fact carries no persona.
 */
const userOf = (id: string | undefined, slot: string): string =>
  id === undefined || id === '' ? slot : `kovo.user(${JSON.stringify(id)})`
/** The pure SDK v2 `kovo.diff` arm pair of a pivot, as `kovo.users` expressions. */
const diffCall = (control: string, probe: string): string =>
  `kovo.diff({ control: () => ${control}.fetch(url, init), probe: () => ${probe}.fetch(url, init) })`

/**
 * The fix of a role premise gap is a wire premise, never a zero-send `--premise` query (no guard anchors bind on stacks
 * the AST resolver cannot read): a denied parent read the admin is served (target id listed) plus a post-denial
 * self-read licenses a WRITE/DELETE probe (`collection_read_gate`); a READ probe pivots to the object's write.
 */
function rolePremise(f: FactsOf<'role_premise_gap'>): RejectGuidance {
  const p = f.peerPivot
  const probe = userOf(f.probePersona, 'probe')
  const isRead = isSafeMethod(f.probeMethod)
  return {
    why: [
      `premise unresolved=${f.unresolved ?? 'none'} probe=${f.probeMethod} denials=${f.denialWitnessCount} ` +
        `writeDenials=${f.writeDenialWitnesses} ${list(f.writeDenialRoutes)}`,
      ...(f.autoGuardUnresolved === null ? [] : [`autoGuard=${f.autoGuardUnresolved}`]),
      ...(f.denialWitnessCount === 0
        ? ['denials=0: check 404-hiding (forbidden served as 404)']
        : []),
    ],
    fix: [
      ...(p === null ? [] : [`${proveCall(p.route, p.mode)} (equal-rank peers ${list(p.peers)})`]),
      ...(isRead
        ? [
            `collection_read_gate licenses WRITE/DELETE only: re-probe PATCH or DELETE ${f.probePath} as ${probe}`,
          ]
        : []),
      ...(f.denialWitnessCount === 0 || isRead
        ? [
            `wire premise first: admin 200 (lists the id) vs ${probe} 403 on the parent collection, ` +
              `then ${probe} reads /me (200) before the probe`,
          ]
        : []),
    ],
  }
}

function grantVeto(f: FactsOf<'grant_veto'>): RejectGuidance {
  return {
    why: [
      `kernel cites ${f.citationScope} grant ${f.citedExchangeId}: grantActorIsProbe=${f.grantActorIsProbePersona} ` +
        `sameCredential=${f.sameCredentialFingerprint} grantTenantIsOwner=${f.grantTenantIsOwner}`,
    ],
    fix:
      f.reanchor.kind === 'in_window_grant'
        ? [`re-anchor on in-window grant ${f.reanchor.exchangeId}`]
        : f.grantActorIsProbePersona
          ? ['probe as a persona that sent no grant']
          : [],
  }
}

function objectBinding(f: FactsOf<'object_binding_gap'>): RejectGuidance {
  return {
    why: [
      `unbound object: ownerStep=${f.skippedOwnerResponseStep ?? '-'} anchorIds=${list(f.anchorRootIds)} ` +
        `candidates=${list(f.candidateIds)} sent=${list(f.observedIds)}`,
    ],
    fix: [
      ...(f.skippedOwnerResponseStep === null
        ? []
        : [`address an id step #${f.skippedOwnerResponseStep} returned: ${list(f.candidateIds)}`]),
      ...(f.locationStaticTail === null
        ? []
        : [
            `address the created Location (tail ${f.locationStaticTail}): new URL(res.headers.get('location'), kovo.origin)`,
          ]),
    ],
  }
}

function roleSlot(f: FactsOf<'role_slot_gap'>): RejectGuidance {
  return {
    why: [
      `open slots ${list(f.missing)} filled ${list(f.present)} via ${f.origin}`,
      ...(f.personaCollisions.length === 0
        ? []
        : [`persona names as slots ${list(f.personaCollisions)}`]),
    ],
    fix: f.missing.map(roleSlotArmOf),
  }
}

function protocolCustody(f: FactsOf<'protocol_custody_gap'>): RejectGuidance {
  const g = f.subGap
  const why = `${f.subOracle} ${g.gap}`
  switch (g.gap) {
    case 'sub_oracle_unresolved':
      return { why: [`${why} ${g.named}`], fix: ['kovo-run --prove protocol_state --dry-run'] }
    case 'role_arm_missing':
      return { why: [`${why} ${g.role}`], fix: [roleSlotArmOf(g.role)] }
    case 'mint_missing':
      return { why: [`${why} ${list(g.kinds)}`], fix: g.kinds.map(k => `kovo.mint('${k}')`) }
    case 'param_missing':
    case 'param_malformed':
      return { why: [`${why} ${g.name}`], fix: [`--args '{"${g.name}": <value>}'`] }
    case 'token_custody':
      return { why: [`${why} ${g.tamperKind}`], fix: [] }
    case 'arm_target_mismatch':
      return {
        why: [`${why} ${g.role} expected=${g.expected} observed=${g.observed}`],
        fix: [`send ${g.role} to ${g.expected}`],
      }
    case 'arm_order':
      return { why: [`${why} ${g.early} > ${g.late}`], fix: [`record ${g.early} before ${g.late}`] }
    case 'credential_unbound':
      return { why: [`${why} ${g.persona}`], fix: [] }
    case 'ambiguous_csrf_control':
      return {
        why: [`${why} ${g.refusal}`],
        fix: ['kovo.diff({ control }) holds the ONE valid-token request of the probe operation'],
      }
    default:
      return assertNever(g, 'protocol custody sub-gap')
  }
}

function baselineReadback(f: FactsOf<'baseline_readback_unbound'>): RejectGuidance {
  const steps = list(f.candidateReadSteps.map(s => `#${s}`))
  return {
    why: [`baseline ${f.failedPredicate} candidates ${steps}`],
    fix: [
      f.candidateReadSteps.length === 0
        ? 'kovo.bind({ baseline: await user.fetch(readUrl) }) before the action'
        : `bind as baseline a 2xx GET of the action's route sent before it (not ${steps})`,
    ],
  }
}

function readbackShape(f: FactsOf<'readback_shape_diff'>): RejectGuidance {
  const missing = f.expectedKeys.filter(k => !f.observedKeys.includes(k))
  return {
    why: [`readback #${f.step} keys ${list(f.observedKeys)} expected ${list(f.expectedKeys)}`],
    fix: missing.length === 0 ? [] : [`read a view carrying ${list(missing)}`],
  }
}

function controlOrBudget(f: FactsOf<'control_or_budget_gap'>): RejectGuidance {
  const g = f.gap
  switch (g.gap) {
    case 'missing_leg':
      return {
        why: [`missing ${g.leg} leg`],
        fix: [
          g.leg === 'control'
            ? roleSlotArmOf('control')
            : `await kovo.users.${g.leg}.fetch(url, init)`,
        ],
      }
    case 'budget_exhausted':
      return { why: [`${g.ceiling} ${g.used}/${g.limit}`], fix: [`stay within ${g.ceiling}`] }
    case 'timing_window':
      return {
        why: [`arms spread ${g.observedMs}ms > window ${g.windowMs}ms`],
        fix: ['release the arms together: kovo.sync([...])'],
      }
    default:
      return assertNever(g, 'control or budget gap')
  }
}

function topology(f: FactsOf<'tenancy_topology_gap'>): RejectGuidance {
  const p = f.pivot
  return {
    why: [`${p.gap} probe=${f.probePersona}@${f.probeTenant ?? '-'} peers=${list(f.peers)}`],
    fix: [
      proveCall(p.oracle, p.mode),
      // Same-tenant pivot: a peer is the privileged control, the probe persona re-probes. Cross-tenant pivot: the
      // probe persona is the owner-side control, the other-tenant peer is the outsider probe.
      p.oracle === 'intra_tenant_rbac'
        ? diffCall(userOf(f.peers[0], 'admin'), userOf(f.probePersona, 'owner'))
        : diffCall(userOf(f.probePersona, 'owner'), userOf(f.peers[0], 'outsider')),
    ],
  }
}

function causalTransition(f: FactsOf<'causal_transition_gap'>): RejectGuidance {
  const reads = list(f.ownerReadSteps.map(s => `#${s}`))
  return {
    why: [`causal write unarmed=${f.reason} probe=#${f.probeStep} ownerReads=${reads}`],
    fix: f.ownerReadSteps.length < 2 ? [OWNER_READS_FIX] : [],
  }
}

function privateReadCustody(f: FactsOf<'private_read_custody_gap'>): RejectGuidance {
  const steps = list(f.ownerResponseSteps.map(s => `#${s}`))
  return {
    why: [
      `no read custody probe=#${f.probeStep ?? '-'} ownerResponses=${steps} adopted=${f.adoptedValues}`,
    ],
    fix: [
      f.ownerResponseSteps.length === 0
        ? 'kovo.bind({ beforeRead: await owner.fetch(url) })'
        : `probe an id owner step ${steps} returned`,
    ],
  }
}

function fieldScopeClaim(f: FactsOf<'field_scope_claim_gap'>): RejectGuidance {
  return {
    why: [`binary body ${list(f.binarySteps.map(s => `#${s}`))} ${f.contentType ?? '-'}`],
    fix: [
      proveCall('intra_tenant_rbac', 'resource_scoped_rbac'),
      diffCall(userOf(f.baselinePersona, 'admin'), userOf(f.probePersona, 'owner')),
    ],
  }
}

function publicVeto(f: FactsOf<'public_veto'>): RejectGuidance {
  const steps = (xs: readonly number[]) => list(xs.map(s => `#${s}`))
  return {
    why: [
      `public veto anonControls=${steps(f.anonControlSteps)} anonOk=${steps(f.anonOkSteps)} ` +
        `canaryEcho=${steps(f.canaryEchoSteps)}`,
    ],
    fix: [
      f.canaryEchoSteps.length > 0
        ? `anonymous step ${steps(f.canaryEchoSteps)} read the victim canary: the object is public; probe an owner-private object`
        : 'probe an owner-private object no anonymous control reads 2xx',
    ],
  }
}

function seedCustody(f: FactsOf<'seed_custody_fact'>): RejectGuidance {
  return {
    why: [`seed custody ${f.status} blocked=${f.blockedMarkers} missing=${f.missingLeg}`],
    fix: ["owner.fetch(url, { method: 'POST', ... }) a fresh object in-round, then probe it"],
  }
}

/** The owner's before / after reads that bracket a canary-less write's probe (`kovo.diff` `observe`). */
const OWNER_READS_FIX = 'kovo.diff({ observe: () => owner.fetch(url), control, probe })'

/** The `why:` / `fix:` lines of one typed witness family (`unwitnessed`: none). */
export function rejectGuidanceOf(f: RoundRejectFacts): RejectGuidance {
  switch (f.kind) {
    case 'role_premise_gap':
      return rolePremise(f)
    case 'grant_veto':
      return grantVeto(f)
    case 'object_binding_gap':
      return objectBinding(f)
    case 'role_slot_gap':
      return roleSlot(f)
    case 'protocol_custody_gap':
      return protocolCustody(f)
    case 'baseline_readback_unbound':
      return baselineReadback(f)
    case 'readback_shape_diff':
      return readbackShape(f)
    case 'control_or_budget_gap':
      return controlOrBudget(f)
    case 'tenancy_topology_gap':
      return topology(f)
    case 'field_scope_claim_gap':
      return fieldScopeClaim(f)
    case 'causal_transition_gap':
      return causalTransition(f)
    case 'private_read_custody_gap':
      return privateReadCustody(f)
    case 'public_veto':
      return publicVeto(f)
    case 'seed_custody_fact':
      return seedCustody(f)
    case 'unwitnessed':
      return NONE
    default:
      return assertNever(f, 'round reject facts')
  }
}

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null

/** Closed `RoundRejectKind` membership (a kind missing here fails to compile via the `satisfies`). */
const KINDS = {
  role_premise_gap: true,
  grant_veto: true,
  object_binding_gap: true,
  role_slot_gap: true,
  protocol_custody_gap: true,
  baseline_readback_unbound: true,
  readback_shape_diff: true,
  control_or_budget_gap: true,
  tenancy_topology_gap: true,
  field_scope_claim_gap: true,
  causal_transition_gap: true,
  private_read_custody_gap: true,
  public_veto: true,
  seed_custody_fact: true,
  unwitnessed: true,
} as const satisfies Record<RoundRejectKind, true>

/**
 * The core port erases the witness to its discriminant; the in-process host built it as `RejectionWitness`, so a
 * `typed_fact` whose `fact.kind` is a closed `RoundRejectKind` is that family. Anything else is no typed fact (no
 * guidance, never a guess).
 */
const isRoundRejectFacts = (v: unknown): v is RoundRejectFacts =>
  isRecord(v) && typeof v['kind'] === 'string' && Object.hasOwn(KINDS, v['kind'])

function typedFactOf(facts: ProveRejectionFactsWire | undefined): RoundRejectFacts | null {
  const w: unknown = facts?.witness
  if (!isRecord(w) || w['kind'] !== 'typed_fact') return null
  const fact = w['fact']
  return isRoundRejectFacts(fact) ? fact : null
}

/** Guidance of a rejection's wire facts: its typed witness family's lines, else none. */
export const rejectGuidanceOfWire = (
  facts: ProveRejectionFactsWire | undefined,
): RejectGuidance => {
  const fact = typedFactOf(facts)
  return fact === null ? NONE : rejectGuidanceOf(fact)
}
