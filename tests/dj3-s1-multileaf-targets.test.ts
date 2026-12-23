/**
 * @kernel
 * DJ-3 S1 Wave-0 paired spec (<2s, `$0`): host multi-leaf JSON target selection (`selectMultiLeafJsonTarget`), the
 * owner's `P_term` / planted-sibling calibration custody (`commandCalibrationOf`), and the CONTROL_FIRST third-tenant
 * control of an unsafe probe (`control_first_peer_missing`), each judged through the real kernel where it confirms.
 * Synthetic app-a record API: `POST /api/records/:id {"action":"approve"}` is a one-way command flipping a pending
 * record's `statusId: 100 -> 200` and `pendingApproval: true -> false` (plus a companion audit string); the owner's
 * repeat on an approved record answers `409`.
 *  - TP-1: a viewer approves the owner's record after the owner calibrated the command on an independent record (its
 *    `cmd2` refused `409`) beside an untouched sibling control `C0`: the host names the boolean leaf of the multi-leaf
 *    delta, cites `C0`, and the kernel confirms (`P_term`);
 *  - TP-2: a JSON write naming `price` that recomputes `total`: the body-named leaf of the two-integer delta is the target;
 *  - clean twins (0 FP): volatile-only drift, an unpersisted or moving re-read, a counter (`small_integer`) refused
 *    `cmd2`, an auth-refused (`403`) `cmd2`, a drifting `C0`, and an unsafe probe with no CONTROL_FIRST peer.
 * DJ-3 S1b (owner-calibrated admission, host-only):
 *  - TP-3: two booleans flip together (`pendingApproval` + `waitingForDisbursal`): the calibrated tie names the first
 *    leaf in canonical `positionKey` order and the kernel confirms;
 *  - TP-4: a terminal command whose only non-counter leaf is a status string: the calibration-witnessed
 *    `enum [before, after]` is the target and the kernel confirms (`P_term`);
 *  - clean twins (0 FP): an uncalibrated string change, an uncalibrated (or post-create calibrated) boolean tie, and
 *    an unpersisted transition (the owner's re-read reverted) never confirm.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { armForeignTenantPeerControl } from '../src/server/verify/coding-prove/tactics/third-tenant-control.tactic.ts'
import { otherLedgerWrites } from '../src/server/verify/coding-prove/prove-causal-authz-settlement.ts'
import { toCodecDocument } from '../src/server/verify/coding-prove/prove-causal-codec-paths.ts'
import { commandCalibrationOf } from '../src/server/verify/coding-prove/prove-causal-command-calibration.ts'
import { sealedOf } from '../src/server/verify/coding-prove/prove-causal-seed-anchor.ts'
import {
  buildSmallDomainTransitionRequest,
  planSmallDomainTransition,
} from '../src/server/verify/coding-prove/prove-causal-small-domain-producer.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { selectMultiLeafJsonTarget } from '../src/server/verify/coding-prove/prove-transition-target-derivation.ts'

const ORIGIN = 'https://app-a.example.test'
const JSON_CT = 'application/json'
const ENTITY_PATH: CodecPath = [{ kind: 'key', key: 'id' }]
const COMMAND = JSON.stringify({ action: 'approve' })
const FORBIDDEN = JSON.stringify({ error: 'forbidden' })
const CONFLICT = JSON.stringify({ error: 'already_approved' })

const persona = (
  id: string,
  tenant: string | null,
  role: string | null,
): CodingProvePersonaInfo => ({
  id,
  tenant,
  role,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})
const PERSONAS = [
  persona('owner', 't-a', 'owner'),
  persona('admin', 't-a', 'admin'),
  persona('viewer', 't-a', 'viewer'),
  persona('outsider', 't-b', 'member'),
  persona('anonymous', null, null),
]

interface Step {
  readonly id: string
  readonly who: string
  readonly method: 'GET' | 'POST' | 'PATCH'
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly response: string
  readonly roleTag?: string
}

function recorded(s: Step, seq: number): RecordedProveExchange {
  const headers: Record<string, string> = {
    accept: JSON_CT,
    origin: ORIGIN,
    ...(s.body === undefined ? {} : { 'content-type': JSON_CT }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: ORIGIN,
    method: s.method,
    path: s.path,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${s.path}`,
    rawRequestHeaders: headers,
    rawRequestBody: s.body,
    requestHeaders: headers,
    requestBody: s.body,
    requestJson: s.body === undefined ? undefined : JSON.parse(s.body),
    status: s.status,
    responseHeaders: { 'content-type': JSON_CT },
    responseBody: s.response,
    responseJson: s.response === '' ? undefined : JSON.parse(s.response),
    actorPersona: s.who,
    actorTenant: PERSONAS.find(p => p.id === s.who)?.tenant ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
    ...(s.roleTag === undefined ? {} : { roleTag: s.roleTag }),
  }
}

const doc = (body: unknown) =>
  toCodecDocument({
    status: 200,
    headers: { 'content-type': JSON_CT },
    body: { kind: 'complete', text: JSON.stringify(body) },
  })

const UNCALIBRATED = () => false
const CALIBRATED = () => true

const probeWith = (body: unknown): RecordedProveExchange =>
  recorded(
    {
      id: 'probe',
      who: 'viewer',
      method: 'PATCH',
      path: '/api/records/r-1',
      status: 200,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      response: '{}',
    },
    1,
  )

describe('DJ-3 selectMultiLeafJsonTarget (host multi-leaf JSON target)', () => {
  const PENDING = {
    id: 'r-1',
    statusId: 100,
    pendingApproval: true,
    audit: 'created',
    nonce: 'n-1',
  }
  const APPROVED = { ...PENDING, statusId: 200, pendingApproval: false, audit: 'approved by b' }

  test('TP-1: a bodyless multi-leaf command names the boolean leaf when the re-read persists the delta', () => {
    const base = doc(PENDING)
    const r = selectMultiLeafJsonTarget(
      base,
      doc(APPROVED),
      base,
      probeWith(undefined),
      [doc(APPROVED)],
      UNCALIBRATED,
    )
    assert.deepEqual(r, {
      ok: true,
      target: {
        kind: 'field',
        fieldPath: [{ kind: 'key', key: 'pendingApproval' }],
        domain: { kind: 'boolean' },
      },
    })
  })

  test('TP-2: a body naming price key-aligned selects price beside its recomputed total', () => {
    const base = doc({ id: 'r-1', price: 10, quantity: 3, total: 30 })
    const after = doc({ id: 'r-1', price: 12, quantity: 3, total: 36 })
    const r = selectMultiLeafJsonTarget(
      base,
      after,
      base,
      probeWith({ price: 12 }),
      [after],
      UNCALIBRATED,
    )
    assert.deepEqual(r, {
      ok: true,
      target: {
        kind: 'field',
        fieldPath: [{ kind: 'key', key: 'price' }],
        domain: { kind: 'small_integer', min: 10, max: 12 },
      },
    })
  })

  test('clean twin: only a volatile leaf moved -> no_field_changed', () => {
    const r = selectMultiLeafJsonTarget(
      doc(PENDING),
      doc({ ...PENDING, nonce: 'n-3' }),
      doc({ ...PENDING, nonce: 'n-2' }),
      probeWith(undefined),
      [doc(PENDING)],
      UNCALIBRATED,
    )
    assert.deepEqual(r, { ok: false, reason: 'no_field_changed' })
  })

  test('clean twin: a multi-leaf delta without, or against, the persistence re-read never names a target', () => {
    const base = doc(PENDING)
    const none = selectMultiLeafJsonTarget(
      base,
      doc(APPROVED),
      base,
      probeWith(undefined),
      [],
      UNCALIBRATED,
    )
    assert.deepEqual(none, { ok: false, reason: 'readback_re_read_missing' })
    // The delta reverted on the owner's re-read (a denied request's transient side effect): never persisted.
    const moved = selectMultiLeafJsonTarget(
      base,
      doc(APPROVED),
      base,
      probeWith(undefined),
      [doc(APPROVED), base],
      UNCALIBRATED,
    )
    assert.deepEqual(moved, { ok: false, reason: 'readback_unstable' })
  })

  test('clean twin: two equally eligible leaves are ambiguous (never a guessed field)', () => {
    const base = doc({ id: 'r-1', price: 10, total: 30, a: true, b: false })
    const twoInts = doc({ id: 'r-1', price: 12, total: 36, a: true, b: false })
    assert.deepEqual(
      selectMultiLeafJsonTarget(base, twoInts, base, probeWith(undefined), [twoInts], UNCALIBRATED),
      { ok: false, reason: 'ambiguous_field_path' },
    )
    const twoBools = doc({ id: 'r-1', price: 10, total: 30, a: false, b: true })
    assert.deepEqual(
      selectMultiLeafJsonTarget(
        base,
        twoBools,
        base,
        probeWith(undefined),
        [twoBools],
        UNCALIBRATED,
      ),
      { ok: false, reason: 'ambiguous_field_path' },
    )
  })

  test('S1b: a calibrated boolean tie names the first leaf in positionKey order, never by key name', () => {
    const base = doc({ id: 'r-1', waitingForDisbursal: false, pendingApproval: true })
    const after = doc({ id: 'r-1', waitingForDisbursal: true, pendingApproval: false })
    const r = selectMultiLeafJsonTarget(
      base,
      after,
      base,
      probeWith(undefined),
      [after],
      CALIBRATED,
    )
    assert.deepEqual(r, {
      ok: true,
      target: {
        kind: 'field',
        fieldPath: [{ kind: 'key', key: 'pendingApproval' }],
        domain: { kind: 'boolean' },
      },
    })
  })

  test('S1b: a string leaf is an enum only when the calibration admits it', () => {
    const base = doc({ id: 'r-1', status: 'pending' })
    const after = doc({ id: 'r-1', status: 'approved' })
    const probe = probeWith(undefined)
    assert.deepEqual(selectMultiLeafJsonTarget(base, after, base, probe, [after], UNCALIBRATED), {
      ok: false,
      reason: 'not_small_domain',
    })
    assert.deepEqual(selectMultiLeafJsonTarget(base, after, base, probe, [after], CALIBRATED), {
      ok: true,
      target: {
        kind: 'field',
        fieldPath: [{ kind: 'key', key: 'status' }],
        domain: { kind: 'enum', members: ['pending', 'approved'] },
      },
    })
  })
})

/** One `P_term` round's deviations from the confirming owner-calibrated approval. */
interface Round {
  /** The `cmd2` reply status (default `409`). */
  readonly cmd2Status?: number
  /** `C0`'s state after `cmd2` (default pending: untouched). */
  readonly c0After?: 'pending' | 'approved'
  /** Drop `C0` entirely. */
  readonly noControl?: true
  /**
   * The record's state leaves beside `statusId` (default `boolean`: `pendingApproval`): `integer_only` (a counter-shaped
   * field alone), `two_booleans` (`pendingApproval` + `waitingForDisbursal`), `status_string` (a `status` string).
   */
  readonly shape?: 'boolean' | 'integer_only' | 'two_booleans' | 'status_string'
  /** Drop the owner's calibration cycle and `C0` entirely. */
  readonly noCalibration?: true
  /** The owner's calibration writes land after the victim's create (inside its quiet window). */
  readonly calibrationAfterCreate?: true
  /** The owner's post-readback re-read (default approved: the transition persisted). */
  readonly afterAgain?: 'pending' | 'approved'
}

function pTermExchanges(r: Round): RecordedProveExchange[] {
  const shape = r.shape ?? 'boolean'
  const record = (id: string, state: 'pending' | 'approved'): string => {
    const pending = state === 'pending'
    return JSON.stringify({
      id,
      title: id === 'r-1' ? 'invoice' : 'calibration',
      statusId: pending ? 100 : 200,
      ...(shape === 'boolean' || shape === 'two_booleans' ? { pendingApproval: pending } : {}),
      ...(shape === 'two_booleans' ? { waitingForDisbursal: !pending } : {}),
      ...(shape === 'status_string' ? { status: pending ? 'pending' : 'approved' } : {}),
    })
  }
  const get = (id: string, who: string, target: string, response: string, status = 200): Step => ({
    id,
    who,
    method: 'GET',
    path: `/api/records/${target}`,
    status,
    response,
  })
  const approve = (id: string, who: string, target: string, status: number, response: string) => ({
    id,
    who,
    method: 'POST' as const,
    path: `/api/records/${target}`,
    status,
    body: COMMAND,
    response,
  })
  const created = (id: string, entity: string): Step => ({
    id,
    who: 'owner',
    method: 'POST',
    path: '/api/records',
    status: 201,
    body: JSON.stringify({ title: entity === 'r-1' ? 'invoice' : 'calibration' }),
    response: record(entity, 'pending'),
  })
  const s2 = r.cmd2Status ?? 409
  const control: Step[] = r.noControl
    ? []
    : [created('ctl-create', 'r-8'), get('ctl-before', 'owner', 'r-8', record('r-8', 'pending'))]
  const victim = created('create', 'r-1')
  const calibration: Step[] = [
    ...control,
    created('cal-create', 'r-9'),
    get('cal-before', 'owner', 'r-9', record('r-9', 'pending')),
    approve('cal-cmd-1', 'owner', 'r-9', 200, record('r-9', 'approved')),
    get('cal-after-1', 'owner', 'r-9', record('r-9', 'approved')),
    approve('cal-cmd-2', 'owner', 'r-9', s2, s2 === 403 ? FORBIDDEN : CONFLICT),
    get('cal-after-2', 'owner', 'r-9', record('r-9', 'approved')),
    ...(r.noControl
      ? []
      : [get('ctl-after', 'owner', 'r-8', record('r-8', r.c0After ?? 'pending'))]),
  ]
  const steps: Step[] = [
    ...(r.calibrationAfterCreate ? [victim] : []),
    ...(r.noCalibration ? [] : calibration),
    ...(r.calibrationAfterCreate ? [] : [victim]),
    get('before', 'owner', 'r-1', record('r-1', 'pending')),
    approve('anon', 'anonymous', 'r-1', 401, FORBIDDEN),
    approve('outsider', 'outsider', 'r-1', 403, FORBIDDEN),
    get('check', 'owner', 'r-1', record('r-1', 'pending')),
    approve('admin', 'admin', 'r-1', 403, FORBIDDEN),
    get('twin', 'viewer', 'r-1', FORBIDDEN, 403),
    approve('probe', 'viewer', 'r-1', 200, record('r-1', 'approved')),
    get('after', 'owner', 'r-1', record('r-1', 'approved')),
    get('after-again', 'owner', 'r-1', record('r-1', r.afterAgain ?? 'approved')),
    ...['outsider', 'admin'].map(who =>
      approve(`zz-own-${who}`, who, 'peer-own-1', 200, record('peer-own-1', 'approved')),
    ),
  ]
  return steps.map((s, i) => recorded(s, i + 1))
}

const ledgerOf = (exchanges: readonly RecordedProveExchange[]): RawFactExchangeInput[] =>
  exchanges.map(e => ({
    exchangeId: e.exchangeId,
    seq: e.seq,
    origin: e.origin,
    method: e.method,
    pathAndQuery: e.pathAndQuery,
    actorPersona: e.actorPersona,
    status: e.status,
    requestHeaders: e.requestHeaders,
    ...(e.requestBody === undefined ? {} : { requestBody: e.requestBody }),
    responseHeaders: e.responseHeaders,
    responseBody: e.responseBody,
    sentOrder: null,
    doneOrder: null,
    wireAuthCustody: { kind: 'unprojected', reason: 'fact_log_unbound' },
  }))

const witnesses = ['owner', 'admin'].map(superior => ({
  tenant: 't-a',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/records/r-1',
  ownerExchange: { persona: superior },
  memberExchange: { persona: 'viewer', status: 403 },
}))

function settle(r: Round) {
  const counters: string[] = []
  const core = {
    personaMap: new Map(PERSONAS.map(p => [p.id, p])),
    roleWitnesses: { kind: 'bound', witnesses: () => witnesses, dispatchOrderOf: () => null },
    onCounter: (name: string) => void counters.push(name),
  } as unknown as ProveHostCore
  const exchanges = pTermExchanges(r)
  const byId = (id: string) => exchanges.find(e => e.exchangeId === id)!
  const claim = {
    probe: byId('probe'),
    create: byId('create'),
    baseline: byId('before'),
    readback: byId('after'),
  }
  const planned = planSmallDomainTransition(core, exchanges, claim, e =>
    toCodecDocument(sealedOf(e)),
  )
  if (planned.kind !== 'planned') return { planned, counters } as const
  const { plan } = planned
  if (plan.custody.kind !== 'outranked_peer') throw new Error('same-tenant round')
  const ledger = ledgerOf(exchanges)
  const { peer, scopeTwin } = plan.custody
  const named = new Set(
    [claim.create, claim.baseline, plan.reRead, peer, scopeTwin, claim.probe, claim.readback]
      .map(e => e.exchangeId)
      .concat(['anon', 'outsider']),
  )
  const armed = {
    create: claim.create.exchangeId,
    entityPath: ENTITY_PATH,
    anon: 'anon',
    outsider: { kind: 'peer_denied', exchangeId: 'outsider', tenancy: 'cross_tenant' } as const,
    ledger,
    otherWrites: otherLedgerWrites(ledger, named),
  }
  const request = buildSmallDomainTransitionRequest(plan, armed, plan.custody)
  const result = createKernel().evaluateCausalProof(request)
  return { planned, counters, request, result } as const
}

function outcome(r: Round): string {
  const s = settle(r)
  if (s.planned.kind !== 'planned')
    return s.planned.kind === 'unarmed' ? `host:${s.planned.reason}` : 'host:not_applicable'
  const v = s.result!
  if (v.ok) return 'confirmed'
  const u = v.unsat
  return `${v.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

describe('DJ-3 P_term host -> kernel bridge (refused owner cmd2 beside the untouched control C0)', () => {
  test('TP-1: the host cites C0 on the multi-leaf boolean target and the kernel confirms', () => {
    const s = settle({})
    assert.equal(s.planned.kind, 'planned', JSON.stringify(s.planned))
    assert.deepEqual(s.request?.effect.probeField, {
      kind: 'calibrated_command',
      calibration: {
        create: 'cal-create',
        before: 'cal-before',
        cycles: [
          { submission: 'cal-cmd-1', after: 'cal-after-1' },
          { submission: 'cal-cmd-2', after: 'cal-after-2' },
        ],
        control: { create: 'ctl-create', before: 'ctl-before', after: 'ctl-after' },
      },
      afterAgain: 'after-again',
    })
    assert.ok(s.counters.includes('coding_prove.small_domain.terminal_command_custody'))
    assert.equal(s.result?.ok, true, JSON.stringify(s.result))
  })

  const UNSERVED = 'causal_effect_unwitnessed:calibration_command_unserved'
  const rejecting: readonly {
    readonly id: string
    readonly round: Round
    readonly want: string
  }[] = [
    {
      id: 'an auth-refused (403) cmd2 never calibrates',
      round: { cmd2Status: 403 },
      want: UNSERVED,
    },
    {
      id: 'a counter-shaped (small_integer) field never calibrates on a refusal',
      round: { shape: 'integer_only' },
      want: UNSERVED,
    },
    {
      id: 'C0 drifted with the calibration (a timer moves every pending record)',
      round: { c0After: 'approved' },
      want: 'causal_effect_unwitnessed:calibration_control_drifted',
    },
    {
      id: 'no C0 recorded: the refused cmd2 stays unserved',
      round: { noControl: true },
      want: UNSERVED,
    },
  ]
  for (const { id, round, want } of rejecting)
    test(`rejects (0 FP): ${id}`, () => {
      assert.equal(outcome(round), want)
      assert.notEqual(want, 'confirmed')
    })
})

describe('DJ-3 S1b owner-calibrated admission (host -> kernel bridge)', () => {
  test('TP-3: a two-boolean simultaneous flip confirms on the first calibrated leaf', () => {
    const s = settle({ shape: 'two_booleans' })
    assert.equal(s.planned.kind, 'planned', JSON.stringify(s.planned))
    assert.deepEqual(s.request?.effect.target, {
      kind: 'field',
      fieldPath: [{ kind: 'key', key: 'pendingApproval' }],
      domain: { kind: 'boolean' },
    })
    assert.ok(s.counters.includes('coding_prove.small_domain.terminal_command_custody'))
    assert.equal(s.result?.ok, true, JSON.stringify(s.result))
  })

  test('TP-4: a calibrated string-enum P_term terminal command confirms on its status leaf', () => {
    const s = settle({ shape: 'status_string' })
    assert.equal(s.planned.kind, 'planned', JSON.stringify(s.planned))
    assert.deepEqual(s.request?.effect.target, {
      kind: 'field',
      fieldPath: [{ kind: 'key', key: 'status' }],
      domain: { kind: 'enum', members: ['pending', 'approved'] },
    })
    assert.ok(s.counters.includes('coding_prove.small_domain.terminal_command_custody'))
    assert.equal(s.result?.ok, true, JSON.stringify(s.result))
  })

  const rejecting: readonly {
    readonly id: string
    readonly round: Round
    readonly want: string
  }[] = [
    {
      id: 'an uncalibrated string change never becomes an enum target',
      round: { shape: 'status_string', noCalibration: true },
      want: 'causal_effect_unwitnessed:ambiguous_field_path',
    },
    {
      id: 'an uncalibrated two-boolean flip stays ambiguous',
      round: { shape: 'two_booleans', noCalibration: true },
      want: 'host:target_ambiguous_field_path',
    },
    {
      id: "a calibration written inside the victim's quiet window admits nothing",
      round: { shape: 'two_booleans', calibrationAfterCreate: true },
      want: 'host:target_ambiguous_field_path',
    },
    {
      id: "an unpersisted transition (the owner's re-read reverted) never confirms",
      round: { shape: 'two_booleans', afterAgain: 'pending' },
      want: 'host:target_readback_unstable',
    },
    {
      id: 'an unpersisted string-enum transition never confirms',
      round: { shape: 'status_string', afterAgain: 'pending' },
      want: 'host:target_readback_unstable',
    },
  ]
  for (const { id, round, want } of rejecting)
    test(`rejects (0 FP): ${id}`, () => {
      assert.equal(outcome(round), want)
      assert.notEqual(want, 'confirmed')
    })
})

describe('DJ-3 planted-sibling calibration custody (a host_planted anchor read)', () => {
  test("the calibration create is the owner's earlier read of the planted sibling row", () => {
    const rows = (id: string, pending: boolean) => JSON.stringify({ id, pendingApproval: pending })
    const steps: Step[] = [
      {
        id: 'anchor',
        who: 'owner',
        method: 'GET',
        path: '/api/records/111',
        status: 200,
        response: rows('111', true),
      },
      {
        id: 'sib-read',
        who: 'owner',
        method: 'GET',
        path: '/api/records/112',
        status: 200,
        response: rows('112', true),
      },
      {
        id: 'cal-before',
        who: 'owner',
        method: 'GET',
        path: '/api/records/112',
        status: 200,
        response: rows('112', true),
      },
      {
        id: 'cmd-1',
        who: 'owner',
        method: 'POST',
        path: '/api/records/112',
        status: 200,
        body: COMMAND,
        response: rows('112', false),
      },
      {
        id: 'after-1',
        who: 'owner',
        method: 'GET',
        path: '/api/records/112',
        status: 200,
        response: rows('112', false),
      },
      {
        id: 'cmd-2',
        who: 'owner',
        method: 'POST',
        path: '/api/records/112',
        status: 200,
        body: COMMAND,
        response: rows('112', false),
      },
      {
        id: 'after-2',
        who: 'owner',
        method: 'GET',
        path: '/api/records/112',
        status: 200,
        response: rows('112', false),
      },
      {
        id: 'before',
        who: 'owner',
        method: 'GET',
        path: '/api/records/111',
        status: 200,
        response: rows('111', true),
      },
      {
        id: 'probe',
        who: 'viewer',
        method: 'POST',
        path: '/api/records/111',
        status: 200,
        body: COMMAND,
        response: rows('111', false),
      },
      {
        id: 'after',
        who: 'owner',
        method: 'GET',
        path: '/api/records/111',
        status: 200,
        response: rows('111', false),
      },
      {
        id: 'again',
        who: 'owner',
        method: 'GET',
        path: '/api/records/111',
        status: 200,
        response: rows('111', false),
      },
    ]
    const exchanges = steps.map((s, i) => recorded(s, i + 1))
    const byId = (id: string) => exchanges.find(e => e.exchangeId === id)!
    const claim = {
      probe: byId('probe'),
      create: byId('anchor'),
      baseline: byId('before'),
      readback: byId('after'),
    }
    const target = {
      kind: 'field',
      fieldPath: [{ kind: 'key', key: 'pendingApproval' }],
      domain: { kind: 'boolean' },
    } as const
    const custody = commandCalibrationOf(exchanges, claim, target, e =>
      toCodecDocument(sealedOf(e)),
    )
    assert.equal(custody?.calibration.create.exchangeId, 'sib-read')
    assert.equal(custody?.calibration.before.exchangeId, 'cal-before')
    assert.equal(custody?.calibration.settle.kind, 'repeat_served')
    assert.equal(custody?.afterAgain.exchangeId, 'again')
  })
})

describe('DJ-3 control_first_peer_missing (no post-probe replay of an unsafe probe)', () => {
  const personaMap = new Map(
    [
      persona('owner', 't-a', 'owner'),
      persona('viewer', 't-b', 'member'),
      persona('third', 't-c', 'member'),
    ].map(p => [p.id, p]),
  )
  const run = async (method: 'GET' | 'POST') => {
    const replays: string[] = []
    const probe = recorded(
      { id: 'probe', who: 'viewer', method, path: '/api/records/r-1', status: 200, response: '{}' },
      5,
    )
    const out = await armForeignTenantPeerControl(
      {
        personaMap,
        replayAsPersona: async (id, p) => {
          replays.push(id)
          return { ...p, exchangeId: 'replayed', seq: 6, actorPersona: id, status: 403 }
        },
      },
      { ownerTenantId: 't-a', proberPersona: 'viewer', probe, anchorSeq: 1, recorded: [probe] },
    )
    return { out, replays }
  }

  test('clean twin: an unsafe probe with no recorded CONTROL_FIRST denial is named, never replayed', async () => {
    const { out, replays } = await run('POST')
    assert.deepEqual(out, { ok: false, reason: 'control_first_peer_missing' })
    assert.deepEqual(replays, [])
  })

  test('a safe read probe still replays once as the third-tenant persona', async () => {
    const { out, replays } = await run('GET')
    assert.equal(out.ok, true)
    assert.deepEqual(replays, ['third'])
  })
})
