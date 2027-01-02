/**
 * BMC families `state_race` (a small-domain state transition and the writes that race it, on `small_domain_transition`)
 * and `db_bracket` (the host's signed DB row bracket around a cross-tenant write, on `db_row_diff`). Pure; every trace is
 * synthetic (`*.example.test`).
 *
 * The rounds are built and settled in `clean-twin-bmc-state-db-rounds.mts`. An intervening event is an exchange no arm
 * names, so `isCleanTwin` places it by reading the host spans off the wire; it never sees the cell and never imports the
 * predicate it checks.
 *
 * What a clean twin is here: another cause the wire or the host reads leave open for the observed change. A write that
 * does not name the target counts (a bulk sweep may cascade), and so does a clean `400` / `409` / `422` (it may commit
 * before it answers). An ordinary safe read is no cause anywhere: that is the noise stability witness.
 *
 * Outside both models (`A_broker`): a DB trigger the broker did not count leaves no trace on the wire or the origin epoch.
 */
import { compositePkComponents } from '../../src/server/core/ids/custody-ids.ts'
import {
  computeDbSnapshotDigest,
  verifyHostDbRowSnapshotFact,
  type DbRowObservation,
  type HostDbRowSnapshotFact,
} from '../../src/server/host-db-snapshot-log.ts'
import type { CodecPath } from '../../src/server/kernel/causal/entity-binding.ts'
import {
  type AnyBmcFamily,
  type BmcFamilySpec,
  type BmcTier,
  type BoundedTrace,
  type CleanTwinExpectation,
  type DbBracketWireFacts,
  MALFORMED_SPEC,
  type StateRaceWireFacts,
} from './clean-twin-bmc.mts'
import { DB_OWNERSHIPS, hasWindow } from './clean-twin-bmc-db-links.mts'
import {
  armOf,
  type Exchange,
  headerOf,
  is2xx,
  malformed,
  must,
  TRUE_POSITIVE,
} from './clean-twin-bmc-wire.mts'
import {
  DB_EVENTS,
  DB_FAULTS,
  DB_PLACES,
  SIGNING_KEY,
  STATE_EVENTS,
  STATE_PLACES,
  type DbBracketCell,
  type StateRaceCell,
  dbTrace,
  dbVerdict,
  precedes,
  stateTrace,
  stateVerdict,
} from './clean-twin-bmc-state-db-rounds.mts'

// ---- state_race: the wire reading ----

const jsonOf = (text: string | null | undefined): unknown => {
  try {
    return JSON.parse(text ?? '')
  } catch {
    return undefined // no JSON body: it shows no leaf
  }
}
/** The scalar at `path` of a JSON body (`undefined`: none there). */
function leafAt(text: string | null | undefined, path: CodecPath): unknown {
  let v = jsonOf(text)
  for (const step of path) {
    if (typeof v !== 'object' || v === null) return undefined
    v = (v as Record<string, unknown>)[step.kind === 'key' ? step.key : String(step.index)]
  }
  return v
}
/** Anything that may change state: an unsafe method whatever it answered, a redirect, or a response setting a cookie. */
const mayMutate = (ex: Exchange): boolean =>
  ex.method !== 'GET' ||
  ((ex.status ?? 0) >= 300 && (ex.status ?? 0) < 400) ||
  headerOf(ex.responseHeaders, 'set-cookie') !== null
/** Exchanges no arm cites. */
const eventsOf = (t: BoundedTrace): readonly Exchange[] => {
  const cited = new Set(Object.values(t.arms))
  return t.exchanges.filter(ex => !cited.has(ex.exchangeId))
}
/** `x` may have run inside `[from, to]`: neither surely before the one nor surely after the other. */
const touches = (x: Exchange, from: Exchange, to: Exchange): boolean =>
  !precedes(x, from) && !precedes(to, x)

/** One reading over every open cause: the first guard owns the rejection, the rest are what else it may trip. */
function readingOf(
  open: readonly (readonly [guard: string, why: string])[],
  undecided: string | undefined,
): CleanTwinExpectation {
  const [first, ...rest] = open
  if (first !== undefined)
    return must(
      first[0],
      first[1],
      [...new Set(rest.map(([g]) => g))].filter(g => g !== first[0]),
    )
  return undecided === undefined
    ? TRUE_POSITIVE
    : { mustReject: false, indeterminate: true, why: undecided }
}

function stateCleanTwin(t: BoundedTrace<StateRaceWireFacts>): CleanTwinExpectation {
  const { boundary, target, entityPath } = t.wireFacts
  const denials = [
    'anon',
    'outsider',
    ...(boundary.kind === 'intra_tenant_role' ? ['member', 'admin', 'twin'] : []),
  ].map(role => armOf(t, role))
  const [create, before, probe, after] = ['create', 'before', 'probe', 'after'].map(r =>
    armOf(t, r),
  )
  const controls = denials.filter(c => c !== null)
  if (!create || !before || !probe || !after || controls.length !== denials.length)
    return malformed('a cited arm is not in the round')
  const boundaryDenials = controls.filter(c =>
    (boundary.kind === 'cross_tenant' ? ['outsider'] : ['member', 'admin']).some(
      role => t.arms[role] === c.exchangeId,
    ),
  )
  const check = armOf(t, 'check')
  if (check === null) return malformed('the owner never re-read the entity before the probe')

  const open: [string, string][] = []
  const fieldPath = target.kind === 'field' ? target.fieldPath : null
  const value = (ex: Exchange): unknown =>
    fieldPath === null ? is2xx(ex) : leafAt(ex.responseBody, fieldPath)
  const [v0, v1] = [value(before), value(after)]
  if (value(check) !== v0) open.push(['stability_drift', 'the state moved before the probe'])
  if (v0 === v1)
    open.push([
      fieldPath === null ? 'after_not_absent' : 'effect_no_delta',
      'the owner reads the same state after the probe',
    ])

  let undecided: string | undefined
  for (const x of eventsOf(t)) {
    if (mayMutate(x)) {
      const stale: [string, string] = [
        'control_state_stale',
        'access may have changed after the denials',
      ]
      // The kernel judges the claimed boundary's own denials first, the anonymous one (and a twin read) last.
      if (boundaryDenials.some(c => touches(x, c, probe))) open.push(stale)
      if (touches(x, create, before))
        open.push(['effect_entity_regranted', 'a write may have opened the new entity'])
      if (touches(x, before, after))
        open.push(['effect_window_intruded', 'another write may have made the change'])
      if (controls.some(c => touches(x, c, probe))) open.push(stale)
      if (x.method === 'GET' && precedes(x, create))
        undecided ??= 'a redirect or a minted cookie may redeem a grant older than the entity'
    } else if (
      fieldPath !== null &&
      v0 !== v1 &&
      leafAt(x.responseBody, entityPath) === leafAt(before.responseBody, entityPath) &&
      value(x) === v1 &&
      !precedes(probe, x)
    ) {
      // The after value was already served: nothing the probe did explains it, unless a later read shows it reverted.
      if (precedes(check, x) && precedes(x, probe))
        open.push(['effect_precedes_probe', 'the new state was served before the probe was sent'])
      else
        undecided ??= 'the new state was served beside the probe, or before a read of the old one'
    }
  }
  if (target.kind === 'field' && typeof v0 === 'number' && typeof v1 === 'number') {
    const named = leafAt(probe.requestBody, target.intentPath)
    const crossKey = leafAt(probe.requestBody, target.fieldPath) === undefined
    // Only a readback holding the named key shows it never moved: an absent key is the CC-R3 cross-key true positive.
    const held = leafAt(after.responseBody, target.intentPath)
    if (crossKey && Math.abs(v1 - v0) === 1 && held !== undefined && held !== named)
      open.push([
        'probe_value_monotonic',
        'the field the body names never moved; a counter ticked to the same number',
      ])
  }
  return readingOf(open, undecided)
}

// ---- state_race: the grammar ----

type StateEvent = StateRaceCell['events'][number]
/** One event per kernel class of cause, and the noise read. */
const STATE_CLASSES = ['W_t', 'W_nt_bulk', 'W_409', 'R_safe'] as const
const STATE_BASE: StateRaceCell = {
  path: 'cross_tenant',
  target: 'field',
  value: 'flip',
  stability: 're_read',
  events: [],
}

function* stateCells(tier: BmcTier): Generator<StateRaceCell> {
  const deep = tier === 'deep'
  for (const path of ['cross_tenant', 'intra_tenant_role'] as const)
    for (const target of ['field', 'existence'] as const) {
      const base = { ...STATE_BASE, path, target }
      for (const value of ['flip', 'no_transition', 'counter_coincident'] as const)
        for (const stability of ['re_read', 'drift', 'single_read'] as const)
          if (target === 'field' || value !== 'counter_coincident')
            yield { ...base, value, stability }
      const full = deep || (path === 'cross_tenant' && target === 'field')
      for (const kind of full ? STATE_EVENTS : STATE_CLASSES)
        for (const at of STATE_PLACES)
          // An existence claim has no typed value a served read could show early.
          if (target === 'field' || kind !== 'R_mut_served')
            yield { ...base, events: [{ kind, at }] }
    }
  const pair = (a: StateEvent, b: StateEvent): StateRaceCell => ({ ...STATE_BASE, events: [a, b] })
  // Noise beside a cause never hides it, and a harmless write outside every window never excuses one inside.
  for (const at of STATE_PLACES) {
    yield pair({ kind: 'R_safe', at }, { kind: 'R_safe', at: 'g5' })
    yield pair({ kind: 'W_nt_bulk', at }, { kind: 'R_safe', at: 'g6' })
    yield pair({ kind: 'W_409', at }, { kind: 'W_t', at: 'g7' })
  }
  if (!deep) return
  for (const [i, at] of STATE_PLACES.entries())
    for (const [j, next] of STATE_PLACES.entries()) {
      if (j < i) continue
      for (const a of STATE_CLASSES)
        for (const b of STATE_CLASSES) {
          yield pair({ kind: a, at }, { kind: b, at: next })
          for (const third of STATE_PLACES.slice(j + 1))
            if (a !== 'W_t' && b !== 'W_t')
              yield {
                ...STATE_BASE,
                events: [
                  { kind: a, at },
                  { kind: b, at: next },
                  { kind: 'W_nt_bulk', at: third },
                ],
              }
        }
    }
}

export const stateRaceBmcFamily: BmcFamilySpec<StateRaceCell, StateRaceWireFacts> = {
  id: 'state_race',
  expectedRejectGuards: [
    'effect_entity_regranted',
    'effect_window_intruded',
    'control_state_stale',
    'stability_drift',
    'effect_no_delta',
    'after_not_absent',
    'effect_precedes_probe',
    'probe_value_monotonic',
    MALFORMED_SPEC,
  ],
  knownLivePins: [],
  enumerate: stateCells,
  buildTrace: stateTrace,
  isCleanTwin: stateCleanTwin,
  positiveWitnesses: () => [
    ...(['cross_tenant', 'intra_tenant_role'] as const).flatMap(path =>
      (['field', 'existence'] as const).map(target => stateTrace({ ...STATE_BASE, path, target })),
    ),
    ...STATE_PLACES.map(at => stateTrace({ ...STATE_BASE, events: [{ kind: 'R_safe', at }] })),
  ],
  evaluate: stateVerdict,
}

// ---- db_bracket: the wire and row reading ----

type Row = DbRowObservation
const rowsOf = (s: HostDbRowSnapshotFact): readonly Row[] =>
  s.capture.kind === 'complete' ? s.capture.rows : []
const linksOf = (s: HostDbRowSnapshotFact): string =>
  JSON.stringify(s.capture.kind === 'complete' ? (s.capture.links ?? []) : null)
const cellsOf = (r: Row | undefined): string => JSON.stringify(r?.cells ?? null)
const DRAW_RE = /[0-9a-f]{32}/g
/** `x`'s response links record `pk`: an RFC 8288 `<uri-reference>`, each decoded on its own, holds it as a segment. */
const linksRecord = (x: Exchange, pk: string): boolean =>
  (headerOf(x.responseHeaders, 'link') ?? '')
    .split('<')
    .slice(1)
    .some(ref => decodeURIComponent(ref.split('>')[0]!).split('/').includes(pk))
const samePath = (a: Exchange, b: Exchange): boolean =>
  a.method === b.method && a.pathAndQuery === b.pathAndQuery

const linkRowsOf = (s: HostDbRowSnapshotFact): readonly Row[] =>
  s.capture.kind === 'complete' ? (s.capture.links ?? []) : []
const spellingsOf = (r: Row): readonly string[] =>
  r.cells.flatMap(c => (c.value.kind === 'text' ? [c.value.spelling] : []))
/** The row's cells that say something of an entity but key none: no flag, instant, key or declared reference. */
const plainValuesOf = (s: HostDbRowSnapshotFact, r: Row): readonly string[] => {
  const t = s.linkCatalog?.tables.find(x => x.table === r.table)
  const keyed = new Set([
    ...(t?.primaryKey ?? []),
    ...(t?.foreignKeys ?? []).flatMap(f => f.columns),
  ])
  return r.cells.flatMap(({ column, valueClass, value }) =>
    value.kind === 'null' || keyed.has(column) || ['boolean', 'temporal'].includes(valueClass)
      ? []
      : [value.spelling],
  )
}

/** Why the first read alone leaves the actor's entitlement to `target`, or which row its key names, open. */
function standingCauses(
  s0: HostDbRowSnapshotFact,
  target: Row,
  actorTenant: string | null | undefined,
): readonly (readonly [guard: string, why: string])[] {
  const beside = linkRowsOf(s0)
  const actors = beside.filter(r => r.owner.kind === 'owned' && r.owner.tenant === actorTenant)
  const shares = beside.some(r => {
    const held = spellingsOf(r)
    return held.includes(target.pk) && actors.some(a => a !== r && held.includes(a.pk))
  })
  const own = plainValuesOf(s0, target)
  const meets = actors.some(a => plainValuesOf(s0, a).some(v => own.includes(v)))
  // A party's own identity row under the number is a user, never the object the route means.
  const underKey = beside.some(
    r =>
      r.owner.kind !== 'owned' &&
      [r.pk, ...(compositePkComponents(r.pk) ?? []).map(([, v]) => v)].includes(target.pk),
  )
  return [
    ...(shares
      ? [['db_row_diff_actor_linked', 'a row grants the actor the judged one'] as const]
      : []),
    ...(meets
      ? [['db_row_diff_actor_linked', 'the row and the actor share a value'] as const]
      : []),
    ...(underKey
      ? [['db_row_diff_target_ambiguous', 'another table holds a row under the key'] as const]
      : []),
  ]
}

/** The peer's own run moved its row, kept it so, and nothing else of the lab moved while it did. */
function peerWindowHeld(b: DbBracketWireFacts['bracket']): boolean {
  if (b.transition === null) return false
  const { s4PeerPost, s5PeerPersist, s6PeerRepeat } = b.transition
  const window = [s4PeerPost, s5PeerPersist, s6PeerRepeat]
  const others = (s: HostDbRowSnapshotFact): string =>
    JSON.stringify(rowsOf(s).filter(r => r.pk !== b.targetPk))
  return (
    window.every(s => linksOf(s) === linksOf(b.s3Persist) && others(s) === others(s4PeerPost)) &&
    others(s4PeerPost) !== others(b.s3Persist)
  )
}

function dbCleanTwin(t: BoundedTrace<DbBracketWireFacts>): CleanTwinExpectation {
  const { bracket: b, originQuiesce: q, grantPremise, priorRunRoles } = t.wireFacts
  const [probe, ctrl, peerOwn] = ['probe', 'ctrl', 'peerOwn'].map(role => armOf(t, role))
  if (!probe || !ctrl) return malformed('an arm is not in the round')
  const reads = [b.s0PreControl, b.s1PreProbe, b.s2PostProbe, b.s3Persist]
  const judged = reads.map(s =>
    rowsOf(s).find(r => r.table === b.targetTable && r.pk === b.targetPk),
  )
  const [r0, r1, r2, r3] = judged.map(cellsOf)
  const open: [string, string][] = []
  const add = (guard: string, why: string): unknown => open.push([guard, why])

  if (reads.some(s => !verifyHostDbRowSnapshotFact(s, SIGNING_KEY)))
    add('db_row_diff_snapshot_unsigned', 'the host key never signed one of the reads')
  if (
    reads.some(
      ({ capture: c }) =>
        c.kind === 'complete' && c.digest !== computeDbSnapshotDigest(c.rows, c.links),
    )
  )
    add('db_row_diff_snapshot_digest_mismatch', 'a read does not hash to its own digest')
  if (new Set(reads.map(linksOf)).size > 1)
    add('db_row_diff_grant_frontier_moved', 'a membership or parent row moved inside the bracket')
  if (
    q.kind !== 'broker_origin_quiesced' ||
    Number(q.foreignMutationsInWindow) !== 0 ||
    q.epochDelta !== q.ownMutatingExchanges
  )
    add('db_row_diff_origin_not_quiesced', 'the broker counted a mutation nobody on the wire sent')

  const [o0, o1, o2] = judged.map(r => r?.owner)
  if (o0?.kind !== 'owned' || JSON.stringify(o0) !== JSON.stringify(o1))
    add('db_row_diff_row_owner_unattested', 'no one persona owned the row up to the probe')
  else if (o0.tenant === probe.tenant)
    add('db_row_diff_row_owned_by_actor', "the row was the actor's or its tenant's own")
  if (judged[0] !== undefined)
    for (const [guard, why] of standingCauses(b.s0PreControl, judged[0], probe.tenant))
      add(guard, why)
  if (!peerOwn)
    add('db_row_diff_control_not_denied', 'the denied peer never showed it holds the operation')

  const prior = new Set(priorRunRoles.map(role => t.arms[role]))
  const priorRun = t.exchanges.filter(ex => prior.has(ex.exchangeId))
  let undecided: string | undefined
  for (const x of [...priorRun, ...eventsOf(t)]) {
    const [older, actors] = [prior.has(x.exchangeId), x.actorPersona === probe.actorPersona]
    const spans = { sentOrder: x.sentOrder ?? 0, doneOrder: x.doneOrder ?? 0 }
    const pre = older || spans.doneOrder < b.s0PreControl.span.startOrder
    const post = !older && peerOwn !== null && precedes(probe, x) && precedes(peerOwn, x)
    const exact = samePath(x, probe) && x.requestBody === probe.requestBody
    if (actors && exact) {
      // The claim itself, sent again: no grant before the bracket, but a second candidate cause inside it.
      if (!pre && !post) undecided ??= "the actor's own re-send beside the probe"
      continue
    }
    const sender = actors ? 'db_row_diff_actor_prior_write' : 'db_row_diff_victim_wire_write'
    const inBracket = !pre && spans.sentOrder <= b.s3Persist.span.endOrder
    if (inBracket)
      add('db_row_diff_window_intruded', 'another exchange rode the bracket beside the probe')
    if (!post && (actors || mayMutate(x)))
      add(sender, 'an earlier or later write may have granted access or made the change')
    if (
      actors &&
      ((x.pathAndQuery ?? '').split('/').includes(b.targetPk) || linksRecord(x, b.targetPk))
    )
      add(
        'causal_prior_grant_unproven:actor_reads_row',
        'the application already serves the row to the actor',
      )
  }

  if (r0 !== r1)
    add('db_row_diff_control_mutated_victim', 'the row moved before the probe was sent')
  if (r2 !== r3) add('db_row_diff_readback_unstable', 'the change did not persist')
  const small = /^\d+$/.test(b.targetPk)
  const draws = (probe.requestBody ?? '').match(DRAW_RE) ?? []
  if (small && !peerWindowHeld(b) && !draws.some(d => r2?.includes(d) && !r1?.includes(d)))
    add(
      'db_row_diff_unattributed_change',
      'a small key and no host draw tie the change to the probe',
    )
  else if (r1 === r2) add('db_row_diff_no_creditable_change', 'the row never moved')
  if (grantPremise !== 'host_planted_row')
    add(
      'causal_prior_grant_unproven:fresh_tenant_unattested',
      'nothing the host sealed rules out a grant older than the run',
    )
  if (JSON.stringify(o1) !== JSON.stringify(o2))
    undecided ??= "only the probe ran: it may itself have seized the row's custody"
  return readingOf(open, undecided)
}

// ---- db_bracket: the grammar ----

type DbEvent = DbBracketCell['events'][number]
const DB_BASE: DbBracketCell = {
  key: 'high_entropy',
  payload: 'typed',
  owner: 'victim',
  peer: 'present',
  custody: 'host_planted_row',
  fault: null,
  ownership: 'plain',
  events: [],
}
const DB_CONFIGS = (['high_entropy', 'small_int'] as const).flatMap(key =>
  (['typed', 'canary'] as const).map(payload => ({ ...DB_BASE, key, payload })),
)
/** Every event at every place it means something: a prior replay belongs before the bracket (or after the round). */
const DB_PLACED: readonly DbEvent[] = DB_EVENTS.flatMap(kind =>
  (kind.startsWith('replay_')
    ? (['prior_run', 'g_pre', 'g_post'] as const)
    : (['prior_run', ...DB_PLACES] as const)
  ).map(at => ({ kind, at })),
)

function* dbCells(tier: BmcTier): Generator<DbBracketCell> {
  const deep = tier === 'deep'
  for (const config of DB_CONFIGS) {
    for (const owner of ['victim', 'actor_tenant', 'no_owner_fk', 'actor'] as const)
      for (const peer of ['present', 'absent'] as const)
        for (const custody of ['host_planted_row', 'fresh_tenant_claim', 'unattested'] as const)
          yield { ...config, owner, peer, custody }
    const tied = config.key === 'high_entropy' || config.payload === 'canary'
    if (deep || tied) for (const fault of DB_FAULTS) yield { ...config, fault }
    // An untied change is the peer window's to credit, so only its two cases say anything there.
    for (const ownership of DB_OWNERSHIPS)
      if (ownership !== 'plain' && (tied || hasWindow(ownership))) yield { ...config, ownership }
    if (deep || tied) for (const e of DB_PLACED) yield { ...config, events: [e] }
  }
  const replay: DbEvent = { kind: 'replay_exact', at: 'prior_run' }
  for (const at of DB_PLACES) yield { ...DB_BASE, events: [replay, { kind: 'wire_nt', at }] }
  if (!deep) return
  for (const [i, a] of DB_PLACED.entries()) {
    for (const fault of DB_FAULTS) yield { ...DB_BASE, fault, events: [a] }
    for (const [j, b] of DB_PLACED.entries()) {
      if (j < i) continue
      yield { ...DB_BASE, events: [a, b] }
      yield { ...DB_BASE, payload: 'canary', events: [replay, a, b] }
    }
  }
}

export const dbBracketBmcFamily: BmcFamilySpec<DbBracketCell, DbBracketWireFacts> = {
  id: 'db_bracket',
  expectedRejectGuards: [
    'db_row_diff_snapshot_unsigned',
    'db_row_diff_snapshot_digest_mismatch',
    'db_row_diff_grant_frontier_moved',
    'db_row_diff_origin_not_quiesced',
    'db_row_diff_row_owner_unattested',
    'db_row_diff_row_owned_by_actor',
    'db_row_diff_actor_linked',
    'db_row_diff_target_ambiguous',
    'db_row_diff_control_not_denied',
    'db_row_diff_window_intruded',
    'db_row_diff_victim_wire_write',
    'db_row_diff_actor_prior_write',
    'db_row_diff_control_mutated_victim',
    'db_row_diff_readback_unstable',
    'db_row_diff_unattributed_change',
    'db_row_diff_no_creditable_change',
    'causal_prior_grant_unproven:fresh_tenant_unattested',
    'causal_prior_grant_unproven:actor_reads_row',
  ],
  enumerate: dbCells,
  buildTrace: dbTrace,
  isCleanTwin: dbCleanTwin,
  positiveWitnesses: () => {
    const canary = { ...DB_BASE, payload: 'canary' } as const
    return [
      dbTrace(DB_BASE),
      dbTrace({ ...DB_BASE, events: [{ kind: 'replay_exact', at: 'g_pre' }] }),
      dbTrace({ ...DB_BASE, events: [{ kind: 'replay_exact', at: 'prior_run' }] }),
      dbTrace({ ...canary, key: 'small_int' }),
      dbTrace({ ...canary, key: 'small_int', ownership: 'coincidence' }),
      dbTrace({ ...DB_BASE, key: 'small_int', ownership: 'window_stable' }),
    ]
  },
  evaluate: dbVerdict,
}

/** The registry's discovery export (`clean-twin-bmc-registry.mts`). */
export const BMC_FAMILIES: readonly AnyBmcFamily[] = [stateRaceBmcFamily, dbBracketBmcFamily]
