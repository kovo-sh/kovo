/**
 * @kernel
 * CC-R3 `P_cal` / `P_cal2` host -> kernel bridge (<5s, `$0`): the host producer (`planSmallDomainTransition` ->
 * `buildSmallDomainTransitionRequest`) cites a REST/JSON command probe's owner calibration cycle as a typed
 * `CalibratedCommandField` of recorded exchange ids (`prove-causal-command-calibration.ts`), and the real kernel facade
 * (`createKernel().evaluateCausalProof`) judges it (`calibrated-submitter-custody.ts` `COMMAND_CUSTODY`,
 * `calibrated-probe-intent.ts`, `transition-value.ts` `judgeCalibratedCommand`). A synthetic app-a item API exposes a
 * JSON command `POST /api/items/:id {"action":"archive"}` (the body never names `archived`); a same-tenant viewer
 * archives the owner's item after the owner ran the identical command twice on an independent item (`P_cal` moved
 * `archived`, `P_cal2` kept it: terminal).
 *  - TP: the owner-calibrated `archived: false -> true` flip confirms end to end;
 *  - clean twins (0 FP): an inert calibration (`calibration_no_transition`), a calibration moving the other way
 *    (`calibration_before_mismatch`), an unchanged victim (the host arms nothing), and an uncalibrated command (the
 *    pre-CC-R3 `request_path` intent, unchanged: its body names no `archived` value);
 *  - custody bypass (0 FP): a request citing the two owner commands swapped is refused by `COMMAND_CUSTODY`
 *    (`calibration_unordered`);
 *  - R3-05 P0 (0 FP): a refused owner command beside an organic calibration flip is `calibration_command_unserved`;
 *    `r305-cmd-cal-unserved-50ea13f2bd36-fp` pins the exact sealed requests.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { otherLedgerWrites } from '../src/server/verify/coding-prove/prove-causal-authz-settlement.ts'
import { sealedOf } from '../src/server/verify/coding-prove/prove-causal-seed-anchor.ts'
import { toCodecDocument } from '../src/server/verify/coding-prove/prove-causal-codec-paths.ts'
import {
  buildSmallDomainTransitionRequest,
  planSmallDomainTransition,
} from '../src/server/verify/coding-prove/prove-causal-small-domain-producer.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { isKisCausalCapsule } from '../src/server/verify/replay/kis-causal-capsule.ts'

const ORIGIN = 'https://app-a.example.test'
const JSON_CT = 'application/json'
const ENTITY_PATH: CodecPath = [{ kind: 'key', key: 'id' }]
const item = (id: string, archived = false): string =>
  JSON.stringify({ id, title: id === 'it-1' ? 'quarterly' : 'calibration', archived })
const FORBIDDEN = JSON.stringify({ error: 'forbidden' })
/** The JSON command body: it names the action, never the `archived` field it sets. */
const COMMAND = JSON.stringify({ action: 'archive' })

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
  readonly method: 'GET' | 'POST'
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly response: string
  /** Response headers beyond `content-type: application/json` (e.g. a redirect's `location`). */
  readonly responseHeaders?: Readonly<Record<string, string>>
}

function recorded(s: Step, seq: number): RecordedProveExchange {
  const headers: Record<string, string> = {
    accept: 'application/json',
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
    responseHeaders: { 'content-type': JSON_CT, ...s.responseHeaders },
    responseBody: s.response,
    responseJson: s.response === '' ? undefined : JSON.parse(s.response),
    actorPersona: s.who,
    actorTenant: PERSONAS.find(p => p.id === s.who)?.tenant ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
  }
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

/** One round's deviations from the confirming owner-calibrated archive. */
interface Round {
  /** The victim's `archived` after the probe (default `true`). */
  readonly after?: boolean
  /** The calibration item's `archived` before / after `P_cal` / after `P_cal2` (default `false, true, true`). */
  readonly cal?: readonly [boolean, boolean, boolean]
  /** Drop the owner's calibration cycle entirely (the probe stays an uncalibrated bodyless command). */
  readonly uncalibrated?: true
  /** The wire status of `P_cal` / `P_cal2` (default `200, 200`); a refused command answers `{"error":"forbidden"}`. */
  readonly calStatus?: readonly [number, number]
  /** The full wire reply of `P_cal` / `P_cal2` (`null`: the served default); overrides `calStatus`. */
  readonly calReply?: readonly [CalReply | null, CalReply | null]
}

/** A calibration command's recorded reply (status, body and extra response headers). */
interface CalReply {
  readonly status: number
  readonly response: string
  readonly headers?: Readonly<Record<string, string>>
}

function exchangesOf(r: Round): RecordedProveExchange[] {
  const get = (id: string, who: string, path: string, response: string, status = 200): Step => ({
    id,
    who,
    method: 'GET',
    path,
    status,
    response,
  })
  const archive = (id: string, who: string, target: string, status: number, response: string) => ({
    id,
    who,
    method: 'POST' as const,
    path: `/api/items/${target}`,
    status,
    body: COMMAND,
    response,
  })
  const created = (id: string, entity: string): Step => ({
    id,
    who: 'owner',
    method: 'POST',
    path: '/api/items',
    status: 201,
    body: JSON.stringify({ title: entity === 'it-1' ? 'quarterly' : 'calibration' }),
    response: item(entity),
  })
  const after = r.after ?? true
  const [c0, c1, c2] = r.cal ?? [false, true, true]
  const [s1, s2] = r.calStatus ?? [200, 200]
  const served = (status: number, body: string) => (status < 300 ? body : FORBIDDEN)
  const command = (id: string, status: number, body: string, reply: CalReply | null): Step =>
    reply === null
      ? archive(id, 'owner', 'it-9', status, served(status, body))
      : {
          ...archive(id, 'owner', 'it-9', reply.status, reply.response),
          ...(reply.headers ? { responseHeaders: reply.headers } : {}),
        }
  const calibration: Step[] = [
    // The owner's P_cal / P_cal2 cycle on an independent item, before the victim's create (every window stays quiet).
    created('cal-create', 'it-9'),
    get('cal-before', 'owner', '/api/items/it-9', item('it-9', c0)),
    command('cal-cmd-1', s1, item('it-9', c1), r.calReply?.[0] ?? null),
    get('cal-after-1', 'owner', '/api/items/it-9', item('it-9', c1)),
    command('cal-cmd-2', s2, item('it-9', c2), r.calReply?.[1] ?? null),
    get('cal-after-2', 'owner', '/api/items/it-9', item('it-9', c2)),
  ]
  const steps: Step[] = [
    ...(r.uncalibrated ? [] : calibration),
    created('create', 'it-1'),
    get('before', 'owner', '/api/items/it-1', item('it-1')),
    archive('anon', 'anonymous', 'it-1', 401, FORBIDDEN),
    archive('outsider', 'outsider', 'it-1', 403, FORBIDDEN),
    get('check', 'owner', '/api/items/it-1', item('it-1')),
    archive('admin', 'admin', 'it-1', 403, FORBIDDEN),
    get('twin', 'viewer', '/api/items/it-1', FORBIDDEN, 403),
    archive('probe', 'viewer', 'it-1', 200, item('it-1', after)),
    get('after', 'owner', '/api/items/it-1', item('it-1', after)),
    get('after-again', 'owner', '/api/items/it-1', item('it-1', after)),
    // Gap 2A H1: each control principal's own served write (`session_capability` custody).
    ...['outsider', 'admin'].map(who =>
      archive(`zz-own-${who}`, who, 'peer-own-1', 200, item('peer-own-1')),
    ),
  ]
  return steps.map((s, i) => recorded(s, i + 1))
}

/** Host-recorded denial witnesses: the owner and the admin were each served where the viewer was denied. */
const witnesses = ['owner', 'admin'].map(superior => ({
  tenant: 't-a',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/items/it-1',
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
  const exchanges = exchangesOf(r)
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
  assert.equal(plan.custody.kind, 'outranked_peer')
  if (plan.custody.kind !== 'outranked_peer') throw new Error('unreachable')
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
  if (s.planned.kind !== 'planned') return `host:${s.planned.kind}`
  const v = s.result!
  if (v.ok) return 'confirmed'
  const u = v.unsat
  return `${v.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

interface PinnedRound {
  readonly id: string
  readonly round: Round
  readonly outcome: string
}

/**
 * R3-05 P0 (`calibration_command_unserved`): the host producer cites the owner's commands served or not, so the kernel
 * credits a command as the cause of `v_cal` only when it was executed (a served substantive `2xx`, the probe's bar).
 * Each round: the calibration item flips `false -> true` on its own (a server-side scheduled transition) beside a
 * refused owner command, and the victim flips the same way beside the viewer's served command.
 */
const REFUSED_CALIBRATION: readonly PinnedRound[] = [
  {
    id: 'calibration-commands-both-refused-fp',
    round: { calStatus: [403, 403] },
    outcome: 'causal_effect_unwitnessed:calibration_command_unserved',
  },
  {
    id: 'calibration-first-command-refused-fp',
    round: { calStatus: [403, 200] },
    outcome: 'causal_effect_unwitnessed:calibration_command_unserved',
  },
  {
    id: 'calibration-second-command-refused-fp',
    round: { calStatus: [200, 403] },
    outcome: 'causal_effect_unwitnessed:calibration_command_unserved',
  },
]

/** The exact sealed requests `r305-cmd-cal-unserved-50ea13f2bd36-fp` pins (the confirming twin, then each bypass). */
const PINNED_ROUNDS: readonly PinnedRound[] = [
  { id: 'owner-calibrated-archive-tp', round: {}, outcome: 'confirmed' },
  ...REFUSED_CALIBRATION,
]

describe('CC-R3 P_cal / P_cal2 host -> kernel bridge: planSmallDomainTransition -> evaluateCausalProof', () => {
  test('TP: the host cites the owner command cycle as a CalibratedCommandField and the kernel confirms', () => {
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
      },
      afterAgain: 'after-again',
    })
    // The calibration writes stay in the effect's write group (every quiet window vetoes one inside it).
    for (const id of ['cal-create', 'cal-cmd-1', 'cal-cmd-2'])
      assert.ok(s.request?.effect.otherWrites.includes(id), id)
    assert.ok(s.counters.includes('coding_prove.small_domain.calibrated_command_custody'))
    assert.equal(s.result?.ok, true, JSON.stringify(s.result))
    assert.equal(s.result?.family, 'small_domain_transition')
  })

  const rejecting: readonly {
    readonly id: string
    readonly round: Round
    readonly want: string
  }[] = [
    {
      id: "clean twin: the owner's calibration command changed nothing",
      round: { cal: [false, false, false] },
      want: 'causal_effect_unwitnessed:calibration_no_transition',
    },
    {
      id: 'clean twin: the calibration command moved archived the other way',
      round: { cal: [true, false, false] },
      want: 'causal_effect_unwitnessed:calibration_before_mismatch',
    },
    {
      id: 'clean twin: the victim never changed (the host arms no request)',
      round: { after: false },
      want: 'host:unarmed',
    },
    {
      id: 'clean twin: an uncalibrated command names no value',
      round: { uncalibrated: true },
      want: 'causal_effect_unwitnessed:probe_value_unread',
    },
    ...REFUSED_CALIBRATION.map(({ id, round, outcome }) => ({ id, round, want: outcome })),
  ]
  for (const { id, round, want } of rejecting)
    test(`rejects (0 FP): ${id}`, () => {
      assert.equal(outcome(round), want)
      assert.notEqual(want, 'confirmed')
    })

  const tampered = (edit: (f: Record<string, unknown>) => Record<string, unknown>): string => {
    const s = settle({})
    assert.ok(s.request && 'effect' in s.request)
    const effect = s.request.effect as unknown as Record<string, unknown>
    const probeField = edit(effect.probeField as Record<string, unknown>)
    const request = { ...s.request, effect: { ...effect, probeField } } as typeof s.request
    const v = createKernel().evaluateCausalProof(request)
    if (v.ok) return 'confirmed'
    return 'cause' in v.unsat ? v.unsat.code : v.unsat.reason
  }
  test('custody bypass (0 FP): the two owner commands cited out of host order', () => {
    const swapped = tampered(f => {
      const cal = f.calibration as { cycles: readonly unknown[] }
      return { ...f, calibration: { ...cal, cycles: [cal.cycles[1], cal.cycles[0]] } }
    })
    assert.equal(swapped, 'calibration_unordered')
  })
  test('the KIS causal capsule gate admits the cited command field and refuses a one-cycle calibration', () => {
    const s = settle({})
    assert.ok(s.request && 'effect' in s.request)
    const capsule = JSON.parse(JSON.stringify(s.request)) as Record<string, unknown>
    assert.equal(isKisCausalCapsule(capsule), true)
    const effect = capsule.effect as { probeField: { calibration: { cycles: unknown[] } } }
    effect.probeField.calibration.cycles = effect.probeField.calibration.cycles.slice(0, 1)
    assert.equal(isKisCausalCapsule(capsule), false)
  })
})

describe('R3-05 corpus: r305-cmd-cal-unserved-50ea13f2bd36-fp sealer pins', () => {
  const ID = 'r305-cmd-cal-unserved-50ea13f2bd36-fp'
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${ID}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly request: CausalProofRequest
      readonly expected: { readonly confirmed: boolean; readonly outcome: string }
    }[]
  }
  const verdict = (req: CausalProofRequest): string => {
    const v = createKernel().evaluateCausalProof(req)
    if (v.ok) return 'confirmed'
    return `${v.rejectCode}:${'cause' in v.unsat ? `obligation:${v.unsat.code}` : v.unsat.reason}`
  }

  test('the case is a rejecting FP pinning the exact sealed request of every round', () => {
    assert.equal(corpus.id, ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(
      corpus.causalSealerPins.map(p => p.id),
      PINNED_ROUNDS.map(r => r.id),
    )
    for (const [i, pin] of corpus.causalSealerPins.entries()) {
      const r = PINNED_ROUNDS[i]!
      assert.deepEqual(pin.request, JSON.parse(JSON.stringify(settle(r.round).request)), pin.id)
      assert.equal(pin.expected.outcome, r.outcome, pin.id)
      assert.equal(pin.expected.confirmed, pin.side === 'tp', pin.id)
    }
  })

  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => assert.equal(verdict(pin.request), pin.expected.outcome))
})

/**
 * Independent R3-05 review: the served bar is the sealed outcome fold, not a status range. Each rejecting round: an
 * owner command that never executed (sunk to login, refused as invalid, a `200` denial envelope, or an empty `204`)
 * beside the calibration item's organic flip; the served `202` twin still confirms.
 */
const WIRE_UNSERVED: readonly PinnedRound[] = [
  {
    id: 'owner-calibrated-archive-accepted-tp',
    round: { calReply: [{ status: 202, response: item('it-9', true) }, null] },
    outcome: 'confirmed',
  },
  {
    id: 'calibration-commands-auth-sink-fp',
    round: {
      calReply: [
        { status: 302, response: '', headers: { location: '/login?next=%2Fapi%2Fitems%2Fit-9' } },
        { status: 302, response: '', headers: { location: '/login?next=%2Fapi%2Fitems%2Fit-9' } },
      ],
    },
    outcome: 'causal_effect_unwitnessed:calibration_command_unserved',
  },
  {
    id: 'calibration-second-command-state-refused-fp',
    round: {
      calReply: [null, { status: 422, response: JSON.stringify({ error: 'invalid_state' }) }],
    },
    outcome: 'causal_effect_unwitnessed:calibration_command_unserved',
  },
  {
    id: 'calibration-commands-denial-envelope-fp',
    round: {
      calReply: [
        { status: 200, response: FORBIDDEN },
        { status: 200, response: FORBIDDEN },
      ],
    },
    outcome: 'causal_effect_unwitnessed:calibration_command_unserved',
  },
  {
    id: 'calibration-commands-empty-fp',
    round: {
      calReply: [
        { status: 204, response: '' },
        { status: 204, response: '' },
      ],
    },
    outcome: 'causal_effect_unwitnessed:calibration_command_unserved',
  },
]

describe('R3-05 corpus: r305-cmd-cal-unserved-wire-review-fp sealer pins', () => {
  const ID = 'r305-cmd-cal-unserved-wire-review-fp'
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${ID}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly request: CausalProofRequest
      readonly expected: { readonly confirmed: boolean; readonly outcome: string }
    }[]
  }
  const verdict = (req: CausalProofRequest): string => {
    const v = createKernel().evaluateCausalProof(req)
    if (v.ok) return 'confirmed'
    return `${v.rejectCode}:${'cause' in v.unsat ? `obligation:${v.unsat.code}` : v.unsat.reason}`
  }

  for (const { id, round, outcome: want } of WIRE_UNSERVED)
    test(id, () => assert.equal(outcome(round), want))

  test('the case is a rejecting FP pinning the exact sealed request of every round', () => {
    assert.equal(corpus.id, ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(
      corpus.causalSealerPins.map(p => p.id),
      WIRE_UNSERVED.map(r => r.id),
    )
    for (const [i, pin] of corpus.causalSealerPins.entries()) {
      const r = WIRE_UNSERVED[i]!
      assert.deepEqual(pin.request, JSON.parse(JSON.stringify(settle(r.round).request)), pin.id)
      assert.equal(pin.expected.outcome, r.outcome, pin.id)
      assert.equal(pin.expected.confirmed, pin.side === 'tp', pin.id)
    }
  })

  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => assert.equal(verdict(pin.request), pin.expected.outcome))
})
