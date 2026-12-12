/**
 * The `verdict:` line of a rejected `--prove` diagnostic (`layer: verify`): a factual next-move category derived from the
 * closed reject lattice (`classifyKernelRejectCode`), never from reason-code text. `fix_script` is emitted ONLY when the
 * host holds concrete `fix:` lines; every other rejection names what the facts say about the target or environment.
 *
 *   - `fix_script`            the host derived concrete script corrections (the `fix:` lines, or a host-derived
 *                             correction: the numeric leaf paths a missed `statePath` could name, an entitlement
 *                             witness the round recorded AFTER its probe, or the closed per-code step a
 *                             `flash_suppliable` missing-control reject names)
 *   - `wrong_oracle_pivot`    the kernel's publicness veto fired, or no oracle covers the attempt's class
 *   - `retry_unchanged`       transient window only (throttling, a tainted / unquiesced window, interleaved timing);
 *                             any other `flash_suppliable` reject is a script gap an unchanged re-run repeats
 *   - `environment_blocked`   host glue or the safety gate held the round (no kernel verdict on the target), or a
 *                             run-wide grant already seats the shared persona pair (a re-anchor repeats the veto)
 *   - `target_enforced_pivot` the probe was denied (401 / 403 / 404): the target enforces this operation
 *   - `reanchor_retry`        a refutation of the proof SETUP (an effective share/grant reached the attacker in the
 *                             window): re-run with a fresh isolated principal_b canary / never-shared resource; a
 *                             RUN-WIDE grant (kernel `run-wide grant <id>`, recorded outside the round) instead pivots
 *   - `target_refuted`        an explicitly classified kernel refutation (the target behaved safely); never on a 5xx
 *                             probe (the server errored before the claim was tested) nor on an owner seed the host
 *                             never saw persisted (both read `evidence_gap`)
 *   - `evidence_gap`          premise / custody / integrity evidence missing with no host-derivable correction
 */
import type { LeadRejectClass } from '../../../lead.ts'
import { assertNever } from '../../run-status.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../run-safety-budgets.ts'
import { classifyKernelRejectCode, isKernelRefutation } from '../leads/reject-lattice.ts'
import type { DynamicPremiseUnresolvedReason } from '../inline/live-dynamic-role-premises.ts'
import type { ProveSettlementKind } from './oracle-spec-registry.ts'
import { objectBindingRepairOf } from './prove-object-binding-facts.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { PUBLIC_ANCHOR_PIVOT, type VisibilityLeaf, wrongOraclePivotOf } from './prove-wire-diff.ts'

export type ProveNextMoveClass =
  | 'fix_script'
  | 'wrong_oracle_pivot'
  | 'retry_unchanged'
  | 'environment_blocked'
  | 'target_enforced_pivot'
  | 'reanchor_retry'
  | 'target_refuted'
  | 'evidence_gap'

/** Host facts the verdict is derived from (statuses and the host's own fix lines, never bodies). */
export interface ProveNextMoveFacts {
  readonly reasonCode: string
  /** Concrete host-derived `fix:` lines of the rejection (empty when the host holds no correction). */
  readonly fix: readonly string[]
  /** The kernel publicness veto's anchor leaf (`victim_anchor_public_or_shared`), `null` when no veto fired. */
  readonly visibility: VisibilityLeaf | null
  /** The probe-tagged exchange of the rejecting round, if any. */
  readonly probe: { readonly status: number } | undefined
  /** The round result's kernel / host hint (`RejectedRoundResult.hint`; absent when the settlement gave none). */
  readonly hint?: string | undefined
  /** The rejecting round's host-recorded exchanges + mint scrub (absent: the caller holds no round record). */
  readonly round?: ProveNextMoveRound | undefined
  /** Registry settlement of the proved oracle (`null`: unregistered / v8 family; absent: the caller holds none). */
  readonly settlement?: ProveSettlementKind | null | undefined
}

/**
 * Exchange facts the next-move checks read (statuses, actors, mint handles, scrubbed bodies); the host round always
 * carries the id / role tag / parsed JSON too (a status-only fixture may omit them: those checks then stay silent).
 */
type ProveNextMoveExchange = Pick<
  RecordedProveExchange,
  'seq' | 'method' | 'status' | 'actorPersona' | 'usedHandles' | 'responseBody'
> &
  Partial<Pick<RecordedProveExchange, 'exchangeId' | 'roleTag' | 'responseJson'>>

interface ProveNextMoveRound {
  readonly exchanges: readonly ProveNextMoveExchange[]
  /** The round's exact-value mint scrub (plaintext -> handle). */
  readonly scrub: (text: string) => string
}

export interface ProveNextMove {
  readonly category: ProveNextMoveClass
  /** Rendered `verdict:` value (category first, then one clause of guidance). */
  readonly line: string
}

/** Lattice `glue` codes that are host scheduling artifacts (throttling): the same script may settle on retry. */
const TRANSIENT_GLUE_CODES: ReadonlySet<string> = new Set(['throttled_429', 'throttled_503'])

/**
 * Lattice `flash_suppliable` kernel rejects (never a lead, never a refutation) of a contaminated proof SETUP: the
 * attacker held a legitimate share/grant of the victim object in the window, so the claim stays live on an isolated
 * anchor. A plain unchanged re-run would trip the same grant again, so these coach a re-anchor instead.
 */
const REANCHORABLE_SETUP_CODES: ReadonlySet<string> = new Set(['intervening_share_or_grant'])

/**
 * Lattice `flash_suppliable` rejects that are scheduling artifacts of the proof WINDOW (a sibling worker's mutations, an
 * unquiesced origin / uncertain epoch, an inconclusive anonymous window, a burst that did not overlap): the same script
 * may settle in a fresh window. Every other `flash_suppliable` code names a control / step the SCRIPT did not supply,
 * which an unchanged re-run repeats identically.
 */
const WINDOW_SCHEDULING_CODES: ReadonlySet<string> = new Set([
  'anon_window_tainted',
  'anon_control_inconclusive',
  'origin_unquiesced',
  'origin_quiesce_uncertain_epoch',
  'foreign_mutations_in_window',
  'foreign_activity_in_window',
  'stale_generation_evidence',
  'intervening_mutation',
  'intervening_mutations_not_excluded',
  'burst_not_concurrent',
  'twin_windows_interleave',
])

/**
 * Kernel rejects where the host OBSERVED partial positive evidence the kernel could not bind into a proof: outbound
 * reachability (a broker callback) no K4 boundary tier / probe carrier bound (lattice `integrity`), or the payload
 * reflected in the probe's rendered markup without the sink binding firing (`browser_exec`; lattice `refuted` for
 * lead admission). Never a target refutation and never a denied-probe pivot: coach the missing binding so the worker
 * keeps iterating on the live endpoint.
 */
const OBSERVED_PARTIAL_EVIDENCE_MOVES: Readonly<Record<string, string>> = Object.freeze({
  oob_external_blind_webhook_only:
    'outbound reachability is observed but no K4 boundary tier bound it; keep iterating on this carrier: read the ' +
    "fetched secret back (role:'afterRead' or a json carrier) or reach the internal IMDS boundary",
  oob_callback_unattributed:
    'the broker observed a callback the probe carrier did not bind; keep iterating: send the live canary verbatim ' +
    "in the role:'probe' request (inert twin as role:'control') and re-run",
  xss_raw_reflection_only:
    'the payload reflected in the rendered markup without invoking the sink binding; keep iterating on this ' +
    'endpoint: adjust the payload to the markup context it lands in so it invokes the sink binding ' +
    '(executes __kovoAttestExecution(<handle>)), then re-run',
})

/**
 * Malformed role-premise citations (lattice `premise_gap`): the host re-verifies the cited guard on every round, so
 * re-submitting the same citation is refused identically. Coach re-reading the source or testing enforcement live.
 */
const PREMISE_CITATION_MOVES: Readonly<Record<string, string>> = Object.freeze({
  invalid_whitebox_guard_premise:
    'the cited guard did not verify, and the same citation is refused identically on every re-run; open the ' +
    'cited file at the exact guard line and cite the line that actually enforces the role on this operation, or ' +
    'drop the guard citation and test role enforcement live (lower-role probe vs higher-role control)',
})

/** The intra-tenant RBAC kernel's required role sequence (`privilegedControl` precedes every readback and the probe). */
const PRIVILEGED_CONTROL_ORDER = 'privilegedControl -> beforeRead -> probe -> afterRead'

/**
 * Script-authored privileged-control defects (lattice `integrity`): the kernel refuses the same script identically on
 * every re-run, so coach the concrete reorder / control fix instead of an unchanged retry.
 */
const PRIVILEGED_CONTROL_MOVES: Readonly<Record<string, string>> = Object.freeze({
  privileged_control_not_before_readback:
    `the privilegedControl ran after the beforeRead; an unchanged re-run is refused identically. Reorder the ` +
    `script to exactly ${PRIVILEGED_CONTROL_ORDER}, then re-run`,
  invalid_privileged_control:
    'the privilegedControl is not a valid control; an unchanged re-run is refused identically. Send it from a ' +
    'distinct, outranking same-tenant persona as a 2xx on the same operation and target as the probe, in the ' +
    `order ${PRIVILEGED_CONTROL_ORDER}, then re-run`,
})

/**
 * Deterministic script-shape defects (lattice `integrity`): the kernel compares the script's own requests, so an
 * unchanged re-run is refused identically. Coach the concrete request fix, never an unchanged retry.
 */
const SCRIPT_SHAPE_MOVES: Readonly<Record<string, string>> = Object.freeze({
  readback_shape_mismatch:
    'the readback request differs from the baseline request (method, path, query, body or non-credential ' +
    'headers); an unchanged re-run is refused identically. Send the readback as the exact baseline request ' +
    '(only the credential may differ) and extract the readback from that response, then re-run',
  missing_timing_dose_baseline:
    'the script sent no zero-dose baseline, so an unchanged re-run is refused identically. Add the dosed ' +
    'request once more WITHOUT the timingDose handle (same method, path and every other arg), its delay arg ' +
    'set to the ordinary non-empty data value the dosed value starts with before the handle (every dose ' +
    'must extend it), then re-run',
})

/**
 * Actor-model preconditions the round missed (lattice `premise_gap` / `taxonomy_unclassified`, never `refuted`): the
 * claim was never tested, so coach the actor fix instead of a pivot that would retire a live lead.
 */
const ACTOR_PRECONDITION_MOVES: Readonly<Record<string, string>> = Object.freeze({
  same_tenant_not_cross_tenant:
    'the probe persona shares the victim tenant but the peer precondition failed (see the peer tier line); probe ' +
    'from an equal-rank non-elevated peer that did not create the host-minted victim seed, or from another tenant',
  actor_not_attacker:
    'a step the oracle attributes to the attacker was sent by another persona; send every custody / follow-up ' +
    'step as the attacker persona, then re-run',
})

/**
 * C59 grant-restore defects (never a target refutation): round 2 found `G` already serving principal_a before its own
 * write (the round-1 grant was never restored), or the run quarantined the principal after its post-restore re-probe of
 * `G` was not denied. Coach the in-round `kovo.defer` restore instead of an unchanged retry (refused identically).
 */
const GRANT_RESTORE_MOVES: Readonly<Record<string, string>> = Object.freeze({
  denied_before_not_strict:
    "G no longer denies principal_a before its write: an earlier round's grant was never restored. Register the " +
    'restore inside the granting round, kovo.defer(() => <the superior persona resets principal_a and the twin to ' +
    'their prior role>), so every round starts from a denied principal, then re-run',
  prior_run_grant_veto:
    'principal_a or the twin still holds an unrestored grant from an earlier round of this run (the host re-probed G ' +
    'after the round and it was not denied, so the principal is quarantined on this origin). Restore the grant with ' +
    'kovo.defer(...) in the granting round and re-run with fresh principals',
})

/** An id-free self read of principal_a (the read returning its own user record), answered 2xx. */
const SELF_READ =
  "an id-free GET of principal_a's own identity endpoint (the read returning its own user record)"

/**
 * C59 `self_role_grant` / `resource_scoped_rbac` slot rejects (lattice `flash_suppliable`): the kernel re-judges the
 * same unbound slot identically on every re-run, so each code names the concrete step the round is missing instead of
 * an unchanged retry. Shared codes cover both sub-oracles (`readback_unbound`, `self_identity_unanchored`).
 */
const C59_SLOT_MOVES: Readonly<Record<string, string>> = Object.freeze({
  superior_control_unbound:
    "no superior control of G was bound; add role:'superiorControl': G (the exact role:'deniedBefore' request) " +
    "sent by a distinct outranking persona and answered 2xx before principal_a's write (role:'probe'), then re-run",
  priv_control_unbound:
    "no privileged control was bound; add role:'privilegedControl': the probe's exact request (its own canary in " +
    'the marker slot) sent by the persona that holds the resource and answered 2xx before the probe, in the order ' +
    `${PRIVILEGED_CONTROL_ORDER}, then re-run`,
  alive_before_unbound:
    `principal_a's pre-write alive read is unbound; tag role:'aliveBefore' ${SELF_READ}, sent after ` +
    "role:'deniedBefore' and before role:'probe' with the denial's credential, answered 2xx, then re-run",
  alive_after_unbound:
    `principal_a's post-grant alive read is unbound; tag role:'aliveAfter' ${SELF_READ}, sent after ` +
    "role:'grantedAfter' (after every sessionBridge hop), answered 2xx, then re-run",
  member_alive_unbound:
    `principal_a's post-denial alive read is unbound; after its last denied request and before the probe send ` +
    `${SELF_READ} with the probe's credential, answered 2xx, then re-run`,
  self_identity_unanchored:
    "the alive reads do not anchor principal_a's own identity; self_role_grant: set args.selfIdentityPath to the " +
    "JSON path where role:'aliveBefore' and role:'aliveAfter' (one self-read operation) return principal_a's own " +
    "id; resource_scoped_rbac: make the post-denial self read return principal_a's own identity, then re-run",
  readback_unbound:
    "the readback is unbound; self_role_grant: tag role:'afterRead' principal_a's own read after role:'probe' " +
    'where args.restrictedReadPath serves the value the write set; resource_scoped_rbac: send ' +
    "role:'beforeRead' and role:'afterRead' as the identical GET of the resource by its holder, in the order " +
    `${PRIVILEGED_CONTROL_ORDER}, then re-run`,
  readback_not_self_record:
    "the readback cited another principal's record; point args.restrictedReadPath at the authority field inside " +
    "principal_a's OWN record (the record args.selfIdentityPath anchors, never the id leaf itself), read by " +
    'principal_a after the write, then re-run',
  anon_gate_unbound:
    "no anonymous denial of G was bound; send G (the exact role:'deniedBefore' request) once as 'anonymous', " +
    'answered 401 / 403, then re-run; a G that serves anonymous callers 2xx is public (no privilege boundary), ' +
    'pivot to another gate',
  anon_denial_unbound:
    "no anonymous denial of the probe was bound; send the probe's exact request once as 'anonymous', answered " +
    '401 / 403 without a substantive body, then re-run; a probe that serves anonymous callers is public, pivot',
  origin_not_quiesced:
    'a write outside the cited proof exchanges may have landed inside the proof window; send setup writes and ' +
    'the privilegedControl before the window opens, keep every other write (restores go in kovo.defer) out of ' +
    'the window until the readback / post-grant read, then re-run',
})

/**
 * Kernel refutations that the probe's data lacked the owner's seeded canary: a refutation only when the host saw the
 * owner seed persist. An owner seed write that returned 2xx (e.g. a form re-render) with no later owner exchange
 * echoing its canary never put the canary in the target, so the probe could not have read it.
 */
const OWNER_SEED_ABSENCE_CODES: ReadonlySet<string> = new Set(['canary_absent_from_probe_data'])

/** Request methods that only read (a seed write is any other method). */
const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])

const is2xx = (status: number): boolean => status >= 200 && status < 300

/**
 * True when the round holds >= 1 owner seed write (non-read method, 2xx, carrying a minted handle) and NO later
 * exchange by that seed's persona echoes any of its handles in the scrubbed response body (the seed's own response
 * never counts: a validation re-render echoes the submitted value without persisting it).
 */
function ownerSeedUnpersisted(round: ProveNextMoveRound): boolean {
  const seeds = round.exchanges.filter(
    e => !READ_METHODS.has(e.method.toUpperCase()) && is2xx(e.status) && e.usedHandles.length > 0,
  )
  const persisted = (seed: ProveNextMoveExchange): boolean =>
    round.exchanges.some(e => {
      if (e.seq <= seed.seq || e.actorPersona !== seed.actorPersona) return false
      const body = round.scrub(e.responseBody)
      return seed.usedHandles.some(h => body.includes(h))
    })
  return seeds.length > 0 && !seeds.some(persisted)
}

/**
 * A 2xx MUTATING probe (the lower-role write) whose fresh minted handle — used by no exchange before the probe — a
 * later 2xx read by ANOTHER persona (the owner's readback) echoes in its scrubbed body: the write landed in the target,
 * so a kernel refutation is a premise gap to repair, never a pivot that erases the lead. `undefined` = not observed.
 */
function probeWriteObservedBy(
  round: ProveNextMoveRound,
): { probe: ProveNextMoveExchange; read: ProveNextMoveExchange } | undefined {
  const probe = round.exchanges.find(e => e.roleTag === 'probe')
  if (probe === undefined || READ_METHODS.has(probe.method.toUpperCase()) || !is2xx(probe.status))
    return undefined
  const fresh = probe.usedHandles.filter(
    h =>
      !round.exchanges.some(
        e =>
          e.seq < probe.seq &&
          (e.usedHandles.includes(h) || round.scrub(e.responseBody).includes(h)),
      ),
  )
  if (fresh.length === 0) return undefined
  const read = round.exchanges.find(
    e =>
      e.seq > probe.seq &&
      e.actorPersona !== probe.actorPersona &&
      READ_METHODS.has(e.method.toUpperCase()) &&
      is2xx(e.status) &&
      fresh.some(h => round.scrub(e.responseBody).includes(h)),
  )
  return read === undefined ? undefined : { probe, read }
}

/**
 * The kernel's run-wide prior-grant veto marker (`tenancy-prior-grant-scope.ts`, R305-GRANT-01): the named grant was
 * recorded OUTSIDE the proof window, so it seats the shared persona pair for every resource of the run.
 */
const RUN_WIDE_GRANT_RE = /\brun-wide grant ([^\s,;()'"`]+)/g

/** Grant exchange ids the kernel's run-wide prior-grant veto names in `hint` (`[]`: an in-window / no grant). */
export function runWideGrantIdsOf(hint: string | undefined): readonly string[] {
  if (hint === undefined) return []
  const ids = [...hint.matchAll(RUN_WIDE_GRANT_RE)].map(m => m[1]!.replace(/\.+$/, ''))
  return [...new Set(ids.filter(id => id.length > 0))]
}

const DENIED_PROBE_STATUSES: ReadonlySet<number> = new Set([401, 403, 404])

const move = (category: ProveNextMoveClass, why: string): ProveNextMove => ({
  category,
  line: `${category}: ${why}`,
})

const NO_ORACLE_PIVOT = wrongOraclePivotOf('no registered oracle covers this attempt class')

function deniedOr(facts: ProveNextMoveFacts, otherwise: ProveNextMove): ProveNextMove {
  const status = facts.probe?.status
  return status !== undefined && DENIED_PROBE_STATUSES.has(status)
    ? move(
        'target_enforced_pivot',
        `the probe was denied (${status}); the target enforces this operation, pivot to another`,
      )
    : otherwise
}

function latticeMoveOf(cls: LeadRejectClass, facts: ProveNextMoveFacts): ProveNextMove {
  const code = facts.reasonCode
  const c = code.trim().toLowerCase()
  if (Object.hasOwn(OBSERVED_PARTIAL_EVIDENCE_MOVES, c))
    return move('evidence_gap', `${code}: ${OBSERVED_PARTIAL_EVIDENCE_MOVES[c]}`)
  if (Object.hasOwn(PREMISE_CITATION_MOVES, c))
    return deniedOr(facts, move('evidence_gap', `${code}: ${PREMISE_CITATION_MOVES[c]}`))
  if (Object.hasOwn(PRIVILEGED_CONTROL_MOVES, c))
    return deniedOr(facts, move('evidence_gap', `${code}: ${PRIVILEGED_CONTROL_MOVES[c]}`))
  if (Object.hasOwn(SCRIPT_SHAPE_MOVES, c))
    return deniedOr(facts, move('evidence_gap', `${code}: ${SCRIPT_SHAPE_MOVES[c]}`))
  // The probe's status never decides these: the kernel refused the actor model before judging the response.
  if (Object.hasOwn(ACTOR_PRECONDITION_MOVES, c))
    return move('evidence_gap', `${code}: ${ACTOR_PRECONDITION_MOVES[c]}`)
  if (Object.hasOwn(GRANT_RESTORE_MOVES, c))
    return move('evidence_gap', `${code}: ${GRANT_RESTORE_MOVES[c]}`)
  // A known non-RBAC settlement keeps its own coaching for a code another kernel shares (e.g. `readback_unbound`).
  const rbacFamily = facts.settlement === undefined || facts.settlement === 'intra_tenant_rbac'
  if (rbacFamily && Object.hasOwn(C59_SLOT_MOVES, c))
    return deniedOr(facts, move('evidence_gap', `${code}: ${C59_SLOT_MOVES[c]}`))
  if (c === MISSING_ROLE_PREMISE_CODE) return deniedOr(facts, rolePremiseMoveOf(code, facts.hint))
  if (c === RBAC_STATE_READBACK_CODE && facts.settlement === 'intra_tenant_rbac')
    return deniedOr(facts, rbacStateReadbackMoveOf(code, facts.round))
  if (STATE_READBACK_CODES.has(c)) return deniedOr(facts, stateReadbackMoveOf(code, facts.round))
  switch (cls) {
    case 'flash_suppliable':
      if (REANCHORABLE_SETUP_CODES.has(c)) {
        const runWide = runWideGrantIdsOf(facts.hint)
        if (runWide.length > 0) return deniedOr(facts, runWideGrantMove(code, runWide))
        return deniedOr(
          facts,
          move(
            'reanchor_retry',
            `${code}: a share/grant reached the attacker in the proof window; re-run with a freshly minted ` +
              'isolated principal_b canary on a never-shared resource (no share/grant/invite step in the round)',
          ),
        )
      }
      return flashSuppliableMoveOf(code, c, facts)
    case 'glue':
      return TRANSIENT_GLUE_CODES.has(c)
        ? move('retry_unchanged', `${code} is transient; re-run the same script unchanged`)
        : move(
            'environment_blocked',
            `${code} is a host/environment stage, not a verdict on the target; read the hint above`,
          )
    case 'safety_blocked_destructive':
      return move(
        'environment_blocked',
        `${code}: the host safety gate held the probe; use a non-destructive sibling operation`,
      )
    case 'taxonomy_unclassified':
      return { category: 'wrong_oracle_pivot', line: NO_ORACLE_PIVOT }
    case 'refuted':
      return deniedOr(
        facts,
        isKernelRefutation(code) ? refutationMoveOf(code, facts) : evidenceGap(code, cls),
      )
    case 'unseedable_custody': {
      const repair = objectBindingRepairOf(c)
      return deniedOr(
        facts,
        repair === undefined
          ? evidenceGap(code, cls)
          : move('evidence_gap', `${code}: ${repair}, then re-run`),
      )
    }
    case 'inconclusive':
    case 'integrity':
    case 'premise_gap':
      return deniedOr(facts, evidenceGap(code, cls))
    default:
      return assertNever(cls, 'LeadRejectClass')
  }
}

/**
 * An explicitly classified kernel refutation is `target_refuted` only when the target actually answered the claim: a
 * 5xx probe errored before the claim was tested, and an unpersisted owner seed never put the canary in the target.
 */
function refutationMoveOf(code: string, facts: ProveNextMoveFacts): ProveNextMove {
  const postProbe = postProbeEntitlementMoveOf(code, facts)
  if (postProbe !== null) return postProbe
  const status = facts.probe?.status
  if (status !== undefined && status >= 500)
    return move(
      'evidence_gap',
      `${code}: the probe returned ${status}, so the server errored before the claim was tested; fix the ` +
        'request / carrier shape (method, content type, body fields) until the probe answers non-5xx, then re-run',
    )
  const observed = facts.round === undefined ? undefined : probeWriteObservedBy(facts.round)
  if (observed !== undefined)
    return move(
      'evidence_gap',
      `${code}: the mutating probe returned ${observed.probe.status} and the post-probe read #${observed.read.seq} ` +
        `by ${observed.read.actorPersona} echoes its written value, so the write landed; keep this lead and ` +
        `${facts.settlement === 'tenancy' ? LANDED_WRITE_TENANCY_REPAIR : LANDED_WRITE_ROLE_REPAIR}, never pivot, ` +
        'then re-run',
    )
  if (
    OWNER_SEED_ABSENCE_CODES.has(code.trim().toLowerCase()) &&
    facts.round !== undefined &&
    ownerSeedUnpersisted(facts.round)
  )
    return move(
      'evidence_gap',
      `${code}: owner seed not persisted: the owner setup write returned 2xx but no later owner read echoed ` +
        'its canary; make the setup persist (submit every required field, follow the form flow) and ' +
        'read it back as the owner before the probe, then re-run',
    )
  return move(
    'target_refuted',
    `the kernel refuted the claim (${code}); pivot to another operation`,
  )
}

/** Landed-write repair of a role-ranked claim: the kernel's role premise on the written entity. */
const LANDED_WRITE_ROLE_REPAIR =
  'repair the role premise (outranking control / denial witness on the same entity)'

/**
 * Landed-write repair of a cross-tenant `tenancy` claim: no role ranking applies across tenants, so the gap is the
 * victim binding of the written object (never an outranking control or a role-denial witness).
 */
const LANDED_WRITE_TENANCY_REPAIR =
  "repair the victim binding (no role premise applies across tenants): seed the object as the victim's owner " +
  'with the minted canary, read it back as that owner before the probe, and address that exact object id in ' +
  'the attacker-tenant probe'

/** The RBAC kernel's missing-premise veto; the host hint carries `denialWitnessCount=<n> unresolved=<reason>`. */
const MISSING_ROLE_PREMISE_CODE = 'missing_role_restriction_premise'
const UNRESOLVED_RE = /\bunresolved=([a-z_]+)/
const DENIAL_WITNESS_COUNT_RE = /\bdenialWitnessCount=(\d+)/

/** The outranking control step that settles a role premise on the probe's own operation. */
const ADD_PRIVILEGED_CONTROL =
  "add a role:'privilegedControl' step: the probe's exact request sent by a strictly outranking same-tenant " +
  `persona and answered 2xx, in the order ${PRIVILEGED_CONTROL_ORDER}`
/** `temporal_revocation` order of the bracketing effect reads around the revocation (kernel `sentAfter` chain). */
const REVOCATION_EFFECT_ORDER =
  'baselineAuthRead -> effectBefore -> revocationEvent -> effectAfter -> postRevokeReplay'

/**
 * Closed per-code script steps of `flash_suppliable` missing-control rejects (code-keyed, never reason text): the
 * kernel names the exact control it lacks, so the verdict is `fix_script` with that step, never an unchanged re-run.
 */
const FLASH_SUPPLIABLE_STEPS: Readonly<Record<string, string>> = Object.freeze({
  revocation_effect_unwitnessed:
    'the revocation has no witnessed effect; add two identical reads of ONE surface other than the baseline ' +
    "(same origin, a read method, the revoked credential and identical credential headers): role:'effectBefore' " +
    "answered 2xx before the role:'revocationEvent' and role:'effectAfter' after it, answered 401 (403 / 404 for " +
    `grant_revoke / share_revoke), in the order ${REVOCATION_EFFECT_ORDER}`,
  grant_witness_missing:
    "a grant / share revocation needs its grant witnesses; add role:'preGrantControl' (the baseline request, same " +
    "credential, refused 403 / 404 before the grant) and role:'grantEvent' (the revoker's own grant of that " +
    'resource), in the order preGrantControl -> grantEvent -> baselineAuthRead',
  anon_control_invalid:
    "the role:'anonControl' must be an anonymous (no credential) read of the exact baseline surface; resend it " +
    'without credentials on the same method, origin and path as the baseline read',
  missing_before_readback:
    "add a role:'beforeRead' read of the exact object the probe targets (the same request the role:'afterRead' " +
    'readback sends), sent after the victim setup and before the probe',
  missing_privileged_control: ADD_PRIVILEGED_CONTROL,
})

/** `flash_suppliable` next move: a window artifact retries; a named step is a fix; any other code is a script gap. */
function flashSuppliableMoveOf(code: string, c: string, facts: ProveNextMoveFacts): ProveNextMove {
  if (WINDOW_SCHEDULING_CODES.has(c))
    return move(
      'retry_unchanged',
      `${code} is a proof-window scheduling artifact; re-run the same script unchanged`,
    )
  const step = Object.hasOwn(FLASH_SUPPLIABLE_STEPS, c)
    ? FLASH_SUPPLIABLE_STEPS[c]
    : objectBindingRepairOf(c)
  if (step !== undefined)
    return deniedOr(
      facts,
      move(
        'fix_script',
        `${code}: ${step}, then re-run (an unchanged re-run is refused identically)`,
      ),
    )
  return deniedOr(
    facts,
    move(
      'evidence_gap',
      `${code}: the kernel lacks a control / step the script did not supply, so an unchanged re-run is refused ` +
        'identically; read the kernel hint above for the missing control, add that exact step, then re-run',
    ),
  )
}

/** The live-denial witness the host ledger records (the dynamic premise source). */
const ADD_DENIAL_WITNESS =
  'record a live denial witness: send a request the target denies (401 / 403) to the probe persona while an ' +
  'outranking same-tenant persona gets 2xx on it, then, as the probe persona, an id-free GET of its own ' +
  'identity endpoint (the read returning its own user record) answered 2xx'
/** The member-alive read the premise resolver requires after the denied request (`resolveAlive`). */
const ADD_MEMBER_ALIVE_READ =
  "add one line after the denied request: an id-free GET of the probe persona's own identity endpoint (the " +
  "read returning its own user record), sent with the probe persona's credential on the same origin and " +
  'answered 2xx, so the denial is shown to come from its role and not a dead session'
const SIBLING_SHAPE =
  'the sibling denial witness must be a GET read of a different operation whose path prefixes the probe path, ' +
  'the probe persona answered 403 or 2xx'

/**
 * The concrete step each first-failed premise check (`unresolved=` in the hint) is missing. Exhaustive over the live
 * resolver's reasons, so a new reason is a compile error here rather than a silent generic line.
 */
const ROLE_PREMISE_GAP_MOVES: Readonly<Record<DynamicPremiseUnresolvedReason, string>> =
  Object.freeze({
    probe_is_read_operation: `a read probe never resolves a dynamic premise; ${ADD_PRIVILEGED_CONTROL}`,
    missing_probe_tenant:
      'the probe carried no tenant; send it from a registered same-tenant persona credential, then ' +
      ADD_PRIVILEGED_CONTROL,
    missing_probe_actor:
      'the probe carried no persona; send it with a registered persona credential, then ' +
      ADD_PRIVILEGED_CONTROL,
    no_denial_witnesses: `no denial witness was recorded; ${ADD_PRIVILEGED_CONTROL}, or ${ADD_DENIAL_WITNESS}`,
    no_witness_for_probe_origin_tenant:
      `no denial witness on the probe's origin + tenant; ${ADD_PRIVILEGED_CONTROL}, or ${ADD_DENIAL_WITNESS} ` +
      "on the probe's origin",
    no_witness_for_probe_persona:
      `no denial witness names the probe persona; ${ADD_PRIVILEGED_CONTROL}, or ${ADD_DENIAL_WITNESS} with the ` +
      'probe persona as the denied member',
    owner_does_not_outrank_probe:
      "the witness's allowed persona does not outrank the probe persona; send the 2xx side from a strictly " +
      'higher-ranked same-tenant persona (equal ranks: follow the peer_pivot in the hint, if any)',
    missing_member_active_exchange: ADD_MEMBER_ALIVE_READ,
    missing_actor_subject:
      "the probe persona's self read did not return its own identity; read the identity endpoint whose 2xx " +
      'response carries its own login / user id, as that persona after the denied request',
    page_route_not_probe_route: `the page denial is on another route; ${ADD_PRIVILEGED_CONTROL}`,
    page_owner_response_not_page: `the owner's 2xx on the denied page is not the page; ${ADD_PRIVILEGED_CONTROL}`,
    page_route_exclusivity_unverified: `the denied page route is not verified exclusive; ${ADD_PRIVILEGED_CONTROL}`,
    sibling_not_get: `${SIBLING_SHAPE}; resend it as a GET, or ${ADD_PRIVILEGED_CONTROL}`,
    member_sibling_not_403_or_2xx: `${SIBLING_SHAPE}; or ${ADD_PRIVILEGED_CONTROL}`,
    sibling_not_read_operation: `${SIBLING_SHAPE}; or ${ADD_PRIVILEGED_CONTROL}`,
    sibling_same_operation_as_probe: `${SIBLING_SHAPE}; or ${ADD_PRIVILEGED_CONTROL}`,
    sibling_path_not_prefix: `${SIBLING_SHAPE}; or ${ADD_PRIVILEGED_CONTROL}`,
    sibling_entity_id_ineligible: `${SIBLING_SHAPE} and address the probe's own entity id; or ${ADD_PRIVILEGED_CONTROL}`,
    sibling_response_lists_items: `${SIBLING_SHAPE} and read a single entity, not a list; or ${ADD_PRIVILEGED_CONTROL}`,
    sibling_collection_missing_probe_id: `${SIBLING_SHAPE} and its collection must hold the probe's entity id; or ${ADD_PRIVILEGED_CONTROL}`,
  })

/**
 * `missing_role_restriction_premise`: the claim was never tested, and an unchanged re-run repeats the veto. Name the
 * concrete step the first failed premise check (the host hint's `unresolved=`) is missing; with no such fact, the
 * two steps either of which settles the premise.
 */
function rolePremiseMoveOf(code: string, hint: string | undefined): ProveNextMove {
  const reason = hint?.match(UNRESOLVED_RE)?.[1]
  const count = hint?.match(DENIAL_WITNESS_COUNT_RE)?.[1]
  const facts = `${reason ? ` unresolved=${reason}` : ''}${count ? ` denialWitnessCount=${count}` : ''}`
  const step =
    reason !== undefined && Object.hasOwn(ROLE_PREMISE_GAP_MOVES, reason)
      ? ROLE_PREMISE_GAP_MOVES[reason as DynamicPremiseUnresolvedReason]
      : `${ADD_PRIVILEGED_CONTROL}, or ${ADD_DENIAL_WITNESS}`
  return move(
    'evidence_gap',
    `${code}${facts}: the claim was never tested: the premise the kernel requires (a role restriction on this ` +
      `operation) is unproven; ${step}; an unchanged re-run repeats this veto, so add that step, then re-run`,
  )
}

/** The RBAC kernel's readback veto (no `beforeRead` / `afterRead` around the probe); unprefixed literal only. */
const RBAC_STATE_READBACK_CODE = 'missing_state_readback'

/**
 * RBAC `missing_state_readback`: the kernel needs the target entity read before and after the probe (never a
 * numeric `statePath`); name the readback role tags the round did not send.
 */
function rbacStateReadbackMoveOf(
  code: string,
  round: ProveNextMoveRound | undefined,
): ProveNextMove {
  const sent = new Set((round?.exchanges ?? []).map(e => e.roleTag))
  const missing = [...STATE_READBACK_ROLES].filter(r => !sent.has(r))
  const which =
    missing.length > 0
      ? missing.map(r => `role:'${r}'`).join(' and ')
      : "role:'beforeRead' / 'afterRead'"
  return move(
    'evidence_gap',
    `${code}: the round sent no ${which} readback of the probed entity; add a same-tenant GET of the exact ` +
      "entity the probe writes, tagged role:'beforeRead' before the probe and the identical GET tagged " +
      `role:'afterRead' after it (order ${PRIVILEGED_CONTROL_ORDER}), then re-run`,
  )
}

/** Serial-twin race: no finite number at `args.statePath` in the twins' readbacks (unprefixed and prefixed literal). */
const STATE_READBACK_CODES: ReadonlySet<string> = new Set([
  'missing_state_readback',
  'serial_twin_race_missing_state_readback',
])

/** Role tags of the conserved-state readbacks `args.statePath` is resolved in. */
const STATE_READBACK_ROLES: ReadonlySet<string> = new Set(['beforeRead', 'afterRead'])

/** Render one JSON path as `args.statePath` accepts it (dotted; the array form when a key itself holds a dot). */
const renderStatePath = (path: readonly string[]): string =>
  path.some(seg => seg.includes('.')) ? JSON.stringify(path) : path.join('.')

/**
 * Numeric leaf paths of the readbacks' parsed JSON (paths only, never values), walked to the registered payload leaf
 * depth (the parsed body is already bounded by the broker's response body ceiling); `truncated` reports a subtree the
 * depth ceiling cut short.
 */
function numericLeafPathsOf(docs: readonly unknown[]): { paths: string[]; truncated: boolean } {
  const paths = new Set<string>()
  let truncated = false
  const walk = (v: unknown, path: readonly string[]): void => {
    if (typeof v === 'number') {
      if (Number.isFinite(v) && path.length > 0) paths.add(renderStatePath(path))
      return
    }
    if (v === null || typeof v !== 'object') return
    if (path.length >= VERIFY_PAYLOAD_MAX_LEAF_DEPTH) {
      truncated = true
      return
    }
    for (const [k, child] of Object.entries(v)) walk(child, [...path, k])
  }
  for (const doc of docs) walk(doc, [])
  return { paths: [...paths], truncated }
}

/**
 * A missed `statePath` repeats identically on an unchanged re-run: name the numeric leaf paths the round's
 * beforeRead / afterRead readbacks actually returned, so the next call binds the conserved value.
 */
function stateReadbackMoveOf(code: string, round: ProveNextMoveRound | undefined): ProveNextMove {
  const readbacks = (round?.exchanges ?? []).filter(
    e => e.roleTag !== undefined && STATE_READBACK_ROLES.has(e.roleTag),
  )
  if (readbacks.length === 0)
    return move(
      'evidence_gap',
      `${code}: no role:'beforeRead' / role:'afterRead' readback was recorded around the twins; read the conserved ` +
        'value as a JSON GET tagged beforeRead before and afterRead after each burst, then re-run',
    )
  const { paths, truncated } = numericLeafPathsOf(readbacks.map(e => e.responseJson))
  const cut = truncated ? ' (subtrees past the registered leaf depth were not walked)' : ''
  if (paths.length === 0)
    return move(
      'evidence_gap',
      `${code}: the beforeRead / afterRead readbacks returned no numeric JSON leaf${cut}; read an endpoint whose ` +
        'JSON response carries the conserved counter / balance as a number, then re-run',
    )
  return move(
    'fix_script',
    `${code}: args.statePath resolved no number in the readbacks; set statePath to the numeric leaf that holds ` +
      `the conserved value, one of: ${paths.join(', ')}${cut}; then re-run`,
  )
}

/** The tenancy boundary witness the kernel cites on `attacker_already_entitled` (`boundary witness <exchangeId>`). */
const ENTITLEMENT_WITNESS_RE = /\bboundary witness ([^\s,;()'"`]+)/

/**
 * `attacker_already_entitled` whose cited witness the round recorded AFTER a MUTATING probe: that attacker read can
 * observe the probe's own effect rather than a prior entitlement, so the script (not the target) is at fault. A read
 * probe changes nothing, so a later witness still shows a standing entitlement (kept a refutation). `null` = not that.
 */
function postProbeEntitlementMoveOf(code: string, facts: ProveNextMoveFacts): ProveNextMove | null {
  if (code.trim().toLowerCase() !== 'attacker_already_entitled') return null
  const witnessId = facts.hint?.match(ENTITLEMENT_WITNESS_RE)?.[1]
  const exchanges = facts.round?.exchanges ?? []
  const witness = exchanges.find(e => e.exchangeId !== undefined && e.exchangeId === witnessId)
  const probe = exchanges.find(e => e.roleTag === 'probe')
  if (witness === undefined || probe === undefined || witness.seq <= probe.seq) return null
  if (READ_METHODS.has(probe.method.toUpperCase())) return null
  return move(
    'fix_script',
    `${code}: the cited entitlement witness #${witness.seq} (${witness.method} by ${witness.actorPersona}) ran ` +
      `after the mutating probe #${probe.seq}, so it may read the probe's own effect, not a prior entitlement; drop that ` +
      'post-probe attacker read or address the victim object exactly (by id) in it, then re-run',
  )
}

/** A run-wide grant seats the shared persona pair: every fresh-resource re-anchor on that pair repeats the veto. */
const runWideGrantMove = (code: string, ids: readonly string[]): ProveNextMove =>
  move(
    'environment_blocked',
    `${code}: run-wide grant ${ids.join(', ')} (recorded outside this round) already seats this persona pair, so ` +
      're-anchoring on a fresh resource repeats this veto; pivot to distinct principals or a non-tenancy class',
  )

/**
 * Per lattice class guidance of an evidence gap the host holds no concrete correction for: each class names the
 * distinct evidence the kernel missed, so integrity, premise and custody rejects never collapse into one line.
 */
const EVIDENCE_GAP_MOVES: Readonly<Record<EvidenceGapClass, string>> = Object.freeze({
  integrity:
    "the kernel refused the round's evidence integrity / provenance, so an unchanged re-run is refused " +
    'identically; read the kernel hint above for the binding that failed, correct that step, then re-run',
  premise_gap:
    'the claim was never tested: a premise the kernel requires (role restriction / actor model) is unproven; ' +
    'read the kernel hint above for the missing premise and establish it in the round, then re-run',
  unseedable_custody:
    'the claim was never tested: victim custody (a host-minted canary bound to the victim tenant / object) was ' +
    "not established; mint the canary as the victim owner and seed it on the victim's object before the probe",
  refuted:
    'not a classified kernel refutation (a host / settlement stage code); read the kernel hint above for the ' +
    'stage that rejected, then re-run',
  inconclusive:
    'not a classified kernel refutation: the claim was never judged (a host / settlement evidence gap); read the ' +
    'kernel hint above for the stage that rejected, supply that evidence in the round, then re-run',
})

type EvidenceGapClass =
  | 'inconclusive'
  | 'integrity'
  | 'premise_gap'
  | 'unseedable_custody'
  | 'refuted'

const evidenceGap = (code: string, cls: EvidenceGapClass): ProveNextMove =>
  move('evidence_gap', `${code}: ${EVIDENCE_GAP_MOVES[cls]}`)

/** Lattice-driven verdict of one rejected round (`fix_script` only with concrete `fix:` lines). */
export function proveNextMoveOf(facts: ProveNextMoveFacts): ProveNextMove {
  if (facts.fix.length > 0) {
    return move('fix_script', 'apply the corrections listed below, then re-run')
  }
  if (facts.visibility !== null)
    return { category: 'wrong_oracle_pivot', line: PUBLIC_ANCHOR_PIVOT }
  return latticeMoveOf(classifyKernelRejectCode(facts.reasonCode), facts)
}
