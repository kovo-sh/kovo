/**
 * @kernel
 * FN6-K5 causal effects spine (R3-05): eight recall fixes, each pinned as `TP twin` beside the clean twins it must keep
 * rejecting. In-place race chains and early effect-free refusals (C-23, C-08), empty `204` stored writes (C-24),
 * WHATWG named references in a request ledger (C-25), secrets planted by the create that minted the record (C-26),
 * numeral custody (C-27), identical exposure repeats (C-28), export path templates another tenant attests (C-29) and
 * grouped numerals read alike on the request and the response (C-30).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { after, before, describe, test, type TestContext } from 'node:test'
import {
  evaluateAlgebraicEvalEffect,
  type AlgebraicEvalEffectInput,
  type EvalArm,
  type EvalDelivery,
} from '../src/server/kernel/causal/effects/algebraic-eval-effect.ts'
import {
  evaluateMixedOpRaceEffect,
  type MixedOpRaceEffectInput,
} from '../src/server/kernel/causal/effects/event-plane-race-effect.ts'
import type { ProjectionDisclosureTarget } from '../src/server/kernel/causal/effects/private-read-custody.ts'
import {
  evaluateReadDisclosureEffect,
  type ReadDisclosureEffect,
} from '../src/server/kernel/causal/effects/read-disclosure-effect.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { outcomeOf } from './helpers/algebraic-eval-round-kit.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import type { OrderEpochId } from '../src/server/core/ports/kernel-host-ports.ts'
import { upcastKisCausalCapsule } from '../src/server/verify/replay/kis-causal-capsule-upcast.ts'
import { SINK_NONCE } from './helpers/browser-sink-custody.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { exportedArtifactLiveHost } from './helpers/exported-artifact-live-host.ts'
import {
  burst,
  createdRecordDisclosure,
  FIRST as A,
  ledgerOf,
  raceRequest,
  SECOND as B,
  SECRET,
  second,
  seq,
  storedSink,
  templatedExport,
  type Row,
  type Span,
} from './helpers/fn6-k5-rounds.ts'

const kernel = createKernel()

/** The first unmet obligation code or primitive reason, or `confirmed`. */
function reasonOf(r: { readonly ok: boolean; readonly unsat?: unknown }): string {
  if (r.ok) return 'confirmed'
  const u = r.unsat as { readonly reason?: string; readonly code?: string }
  return String(u.reason ?? u.code)
}
const settle = (req: CausalProofRequest): string => reasonOf(kernel.evaluateCausalProof(req))

// ---- C-23 / C-08: the runs' state custody ----

describe('C-23: in-place race runs over one live collection', () => {
  test('TP twin: a burst after two in-place twins whose rows stay listed confirms', () => {
    const req = raceRequest([seq(11), second(), burst()])
    assert.deepEqual(req.race.stateCustody, { kind: 'in_place_chain' })
    assert.equal(settle(req), 'confirmed')
  })
  test('TP twin: equal fresh copies keep the forked_equal custody', () => {
    const req = raceRequest([seq(11), burst({ shownBefore: [], shownAfter: [31, 32] })])
    assert.deepEqual(req.race.stateCustody, { kind: 'forked_equal' })
    assert.equal(settle(req), 'confirmed')
  })
  test('FP: an atomic app persists one burst winner', () => {
    const arms = [
      { seed: 31, status: 200, span: A },
      { seed: 32, status: 409, span: B },
    ]
    const one = burst({ arms, shownAfter: [11, 21, 31] })
    assert.equal(settle(raceRequest([seq(11), second(), one])), 'burst_within_invariant')
  })
  test('FP: an unexplained row appears between two runs', () => {
    const drift = burst({ shownBefore: [11, 21, 99], shownAfter: [11, 21, 99, 31, 32] })
    assert.equal(settle(raceRequest([seq(11), second(), drift])), 'baseline_mismatch')
  })
  test('FP: a run settles with an earlier canary its own baseline never showed', () => {
    const late = [seq(11, { shownAfter: [11] }), second({ shownBefore: [11], shownAfter: [21] })]
    const back = burst({ shownBefore: [21], shownAfter: [21, 11, 31, 32] })
    assert.equal(settle(raceRequest([...late, back])), 'fresh_state_shared')
  })
  test('FP: a burst canary already sits in the burst baseline', () => {
    const planted = [seq(11), second({ shownAfter: [11, 21, 31] })]
    const req = raceRequest([...planted, burst({ shownBefore: [11, 21, 31] })])
    assert.equal(settle(req), 'fresh_state_shared')
    const own = raceRequest([seq(11, { shownBefore: [11] }), second(), burst()])
    assert.equal(settle(own), 'canary_preexisting')
  })
  test('FP: a chain whose burst ran before its twins', () => {
    const early = burst({ shownBefore: [], shownAfter: [31, 32] })
    const late = seq(11, { shownBefore: [31, 32], shownAfter: [31, 32, 11] })
    const req = raceRequest([early, late])
    // The producer reads the twins first, so no baseline shows an earlier run: unequal copies.
    assert.equal(settle(req), 'baseline_mismatch')
    const stateCustody = { kind: 'in_place_chain' } as const
    assert.equal(settle({ ...req, race: { ...req.race, stateCustody } }), 'chain_unordered')
  })
  test('FP: a conserved quantity never settles over a chain, and an untagged custody fails closed', () => {
    const { race } = raceRequest([seq(11), second(), burst()])
    const path: CodecPath = [{ kind: 'key', key: 'items' }]
    const conserved = { ...race.invariant, kind: 'conserved_quantity', path } as const
    assert.equal(
      reasonOf(evaluateMixedOpRaceEffect({ ...race, invariant: conserved })),
      'chain_not_single_winner',
    )
    const { stateCustody: _dropped, ...untagged } = race
    assert.equal(
      reasonOf(evaluateMixedOpRaceEffect(untagged as MixedOpRaceEffectInput)),
      'state_custody_untagged',
    )
  })
  test('a capsule recorded before the custody tags replays under the reading it had', () => {
    const { stateCustody: _dropped, ...race } = raceRequest([seq(11), second(), burst()]).race
    const up = upcastKisCausalCapsule({ schemaVersion: 3, causal: { race } })
    assert.deepEqual(up?.causal, { race: { ...race, stateCustody: { kind: 'forked_equal' } } })
    const old = { kind: 'secret_mint', plant: 'p', lowBefore: 'low' }
    const disclosed = upcastKisCausalCapsule({ schemaVersion: 3, causal: { disclosure: old } })
    const viewerBaseline = { kind: 'observed', arm: 'low' }
    assert.deepEqual(disclosed?.causal, {
      disclosure: { kind: 'secret_mint', plant: 'p', viewerBaseline },
    })
    const current = {
      schemaVersion: 3,
      causal: { disclosure: { kind: 'secret_mint', viewerBaseline } },
    }
    assert.equal(upcastKisCausalCapsule(current), current)
  })
})

describe('C-08: an early effect-free refusal inside the burst', () => {
  const three = (third: { readonly status: number; readonly span: Span }, shown: number[]) => {
    const twin = seq(11, {
      arms: [
        { seed: 11, status: 200 },
        { seed: 12, status: 409 },
        { seed: 13, status: 409 },
      ],
    })
    const arms = [
      { seed: 31, status: 200, span: [4, 8] as const },
      { seed: 32, status: 200, span: [5, 9] as const },
      { seed: 33, ...third },
    ]
    return raceRequest([twin, burst({ arms, shownBefore: [11], shownAfter: [11, ...shown] })])
  }
  test('TP twin: a refused slot that finished early does not break the overlap of the two winners', () => {
    assert.equal(settle(three({ status: 409, span: [1, 2] }, [31, 32])), 'confirmed')
  })
  test('FP: an early slot that was served, throttled, or left its canary behind still gates', () => {
    const span: Span = [1, 2]
    for (const [status, shown] of [
      [200, [31, 32, 33]],
      [429, [31, 32]],
      [409, [31, 32, 33]],
    ] as const)
      assert.equal(settle(three({ status, span }, [...shown])), 'burst_not_overlapping')
  })
})

// ---- C-24 / C-25 ----

describe('C-24: a stored write acknowledged by an empty 204', () => {
  test('TP twin: an empty 204 write another principal executed confirms', () => {
    assert.equal(settle(storedSink(SINK_NONCE)), 'confirmed')
  })
  test('FP: a 202, a 204 carrying bytes and a redirected read never commit a write', () => {
    const writes: readonly Partial<Row>[] = [
      { status: 202 },
      { status: 204, body: { queued: true }, headers: { 'content-type': 'application/json' } },
      {
        method: 'GET',
        path: `/notes/n-1/comments?body=${SINK_NONCE}`,
        send: undefined,
        status: 302,
        headers: { location: '/notes/n-1' },
      },
    ]
    for (const write of writes)
      assert.equal(settle(storedSink(SINK_NONCE, write)), 'stored_write_unserved')
  })
  /** The stored write as a urlencoded form the app answers with a same-origin `303`. */
  const formPrg = (requestBody: string): CausalProofRequest => {
    const req = storedSink(SINK_NONCE, { status: 303, headers: { location: '/notes/n-1' } })
    const form = { 'content-type': 'application/x-www-form-urlencoded' }
    const ledger = req.ledger.map(r =>
      r.exchangeId === 'write'
        ? { ...r, requestBody, requestHeaders: { ...r.requestHeaders, ...form } }
        : r,
    )
    return { ...req, ledger }
  }
  test('TP twin: a decoded form write answered by a Post-Redirect-Get still confirms', () => {
    assert.equal(settle(formPrg(`token=t1&body=${SINK_NONCE}`)), 'confirmed')
  })
  test('FP: a Post-Redirect-Get whose form body does not decode never commits', () => {
    assert.equal(settle(formPrg(`%zzt1&body=${SINK_NONCE}`)), 'stored_write_unserved')
  })
  test('FP: a 204 store the page escapes on render never invokes the binding', () => {
    const req = storedSink(SINK_NONCE)
    assert.ok(req.family === 'browser_exec' && req.delivery === 'authorized_stored_write')
    const { sinkCustody: c } = req
    const silent = { ...c, probe: { ...c.probe, bindingInvoked: false, witnesses: [] } }
    assert.notEqual(settle({ ...req, sinkCustody: silent }), 'confirmed')
  })
})

describe('C-25: WHATWG named references in the round ledger', () => {
  const post = (text: string): Row => ({
    id: 'prior',
    who: 'writer',
    method: 'POST',
    path: '/api/drafts',
    send: { text },
    body: { ok: true },
  })
  test('TP twin: rich text spelling unrelated named references confirms', () => {
    for (const text of ['It&rsquo;s late&hellip; &copy; app-a', 'a &madeup; name', 'x &amp y'])
      assert.equal(settle(storedSink(SINK_NONCE, {}, [post(text)])), 'confirmed', text)
  })
  test('FP: a prior write spelling the nonce through a named reference is another delivery', () => {
    const spelled = SINK_NONCE.replace('_', '&lowbar;')
    assert.notEqual(spelled, SINK_NONCE)
    for (const text of [
      spelled,
      spelled.replace('&', '&amp;'),
      SINK_NONCE.replace('_', '&UnderBar;'),
    ])
      assert.equal(
        settle(storedSink(SINK_NONCE, {}, [post(text)])),
        'sink_nonce_delivered_off_probe',
        text,
      )
  })
  test('FP: a malformed percent run stays opaque', () => {
    assert.equal(
      settle(storedSink(SINK_NONCE, {}, [post('%E0%A4')])),
      'sink_nonce_delivered_off_probe',
    )
  })
})

// ---- C-26 ----

describe('C-26: a secret planted by the write that created the exposed record', () => {
  const prior = (over: Partial<Row>): Row => ({
    id: 'prior',
    who: 'owner',
    path: '/api/notes',
    body: { items: [] },
    ...over,
  })
  test('TP twin: a record whose handle the plant minted confirms without a prior viewer read', () => {
    assert.equal(settle(createdRecordDisclosure()), 'confirmed')
  })
  test('TP twin: a decimal handle inside earlier longer numbers is still new', () => {
    const before = [prior({ body: { items: [{ id: 13181, at: 1767318225 }] } })]
    assert.equal(settle(createdRecordDisclosure({ id: 318, before })), 'confirmed')
  })
  test('FP: a handle that was shown, sent or chosen before the plant is no created record', () => {
    const id = 'n-77f3a9'
    const fp = 'plant_entity_not_fresh'
    assert.equal(
      settle(createdRecordDisclosure({ before: [prior({ body: { items: [{ id }] } })] })),
      fp,
    )
    const sent = prior({ path: `/api/notes/${id}`, status: 404, body: { error: 'none' } })
    assert.equal(settle(createdRecordDisclosure({ before: [sent] })), fp)
    const upsert = { method: 'PUT', path: `/api/notes/${id}` }
    assert.equal(settle(createdRecordDisclosure({ plant: upsert })), fp)
    const listed = prior({ body: { items: [{ id: '318' }] } })
    assert.equal(settle(createdRecordDisclosure({ id: 318, before: [listed] })), fp)
  })
  test('FP: the exposure addresses another record, or the response minted no handle', () => {
    assert.equal(
      settle(createdRecordDisclosure({ readPath: '/api/notes/n-1' })),
      'plant_entity_unaddressed',
    )
    assert.equal(settle(createdRecordDisclosure({ entityKey: 'uid' })), 'plant_entity_unbound')
  })
  test('FP: the secret was shown before the plant, or another exchange sent it', () => {
    const shown = prior({ body: { items: [{ memo: SECRET }] } })
    assert.equal(settle(createdRecordDisclosure({ before: [shown] })), 'canary_seen_before_plant')
    const search: Row = { id: 'late', who: 'viewer', path: `/api/find?q=${SECRET}`, body: {} }
    assert.equal(settle(createdRecordDisclosure({ after: [search] })), 'canary_echoed')
  })
  test('FP: a public record, a masked read and an untagged baseline', () => {
    const open = { status: 200, body: { id: 'n-77f3a9', memo: SECRET } }
    assert.equal(settle(createdRecordDisclosure({ anon: open })), 'anon_exposed')
    const masked = { body: { id: 'n-77f3a9' } }
    assert.equal(settle(createdRecordDisclosure({ exposure: masked })), 'exposure_unread')
    const req = createdRecordDisclosure()
    const { viewerBaseline: _dropped, ...rest } = req.disclosure as Record<string, unknown>
    assert.equal(
      settle({ ...req, disclosure: rest } as unknown as CausalProofRequest),
      'viewer_baseline_untagged',
    )
  })
})

// ---- C-27 / C-28: the canary-less projection ----

const ID: CodecPath = [{ kind: 'key', key: 'id' }]
const PAY: CodecPath = [{ kind: 'key', key: 'pay' }]
/** Two staff records: the admin read, the viewer's masked read, its leaking card read, the anonymous control. */
function projection(extra: readonly Row[], pay: number | string = 1250, q = ''): string {
  const target = (id: string, value: number | string): Row[] => [
    { id: `priv-${id}`, who: 'admin', path: `/api/staff/${id}`, body: { id, pay: value } },
    { id: `low-${id}`, who: 'viewer', path: `/api/staff/${id}`, body: { id } },
    { id: `exp-${id}`, who: 'viewer', path: `/api/card/${id}${q}`, body: { id, pay: value } },
    { id: `anon-${id}`, who: null, path: `/api/card/${id}${q}`, status: 401, body: { error: 'x' } },
  ]
  const rows = [...extra, ...target('u-a', pay), ...target('u-b', 'band-seven')]
  const facts = buildEvidenceFactGraph({ exchanges: ledgerOf(rows) }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arm = (id: string) => p.arm(facts.find(f => f.exchangeId === id)!)!
  const cite = (id: string): ProjectionDisclosureTarget => ({
    privileged: arm(`priv-${id}`),
    lowBefore: arm(`low-${id}`),
    exposure: arm(`exp-${id}`),
    anonControl: arm(`anon-${id}`),
  })
  const site = { entityPath: ID, fieldPath: PAY }
  const effect: ReadDisclosureEffect = {
    kind: 'projection_differential',
    privilegedSite: site,
    exposureSite: site,
    targets: [cite('u-a'), cite('u-b')],
    otherWrites: [],
  }
  return reasonOf(evaluateReadDisclosureEffect(p, arm('exp-u-a'), effect))
}
const seen = (body: unknown, over: Partial<Row> = {}): Row => ({
  id: 'seen',
  who: 'viewer',
  path: '/api/feed',
  body,
  ...over,
})

test('FP: a control whose credential only the broker attested is never anonymous', () => {
  const req = createdRecordDisclosure()
  const wireAuthCustody = storedSink(SINK_NONCE).ledger[0]!.wireAuthCustody!
  const ledger = req.ledger.map(r => (r.exchangeId === 'anon' ? { ...r, wireAuthCustody } : r))
  assert.equal(settle({ ...req, ledger }), 'anon_not_anonymous')
})

describe('C-27: a private integer is read as a numeral', () => {
  test('TP twin: digits inside a timestamp, a longer id or a hex id never hold the value', () => {
    const feed = seen({ at: 1712501712, ref: 'a1250f9c', order: 912504 })
    assert.equal(projection([feed]), 'confirmed')
    const sent = seen({ ok: true }, { path: '/api/feed?since=1712501712' })
    assert.equal(projection([sent]), 'confirmed')
  })
  test('FP: a standalone, quoted, exponent or escaped spelling the viewer saw still taints', () => {
    for (const body of [
      { v: 1250 },
      { v: '1250' },
      '{"v":1.25e3}',
      '{"v":"\\u0031250"}',
      { v: 'pay: 1250 per week' },
      '{"v":1250.0}',
    ])
      assert.equal(projection([seen(body)]), 'value_held_by_non_owner', JSON.stringify(body))
    const asked = seen({ hits: [] }, { path: '/api/feed?pay=1250' })
    assert.equal(projection([asked]), 'value_held_by_non_owner')
  })
  test('FP: a string value keeps the broad substring veto', () => {
    assert.equal(projection([seen({ ref: 'x1250y' })], '1250'), 'value_held_by_non_owner')
  })
})

describe('C-28: an identical repeat of the leaking read', () => {
  const repeat = (over: Partial<Row> = {}): Row => ({
    id: 'repeat',
    who: 'viewer',
    path: '/api/card/u-a',
    body: { id: 'u-a', pay: 1250 },
    ...over,
  })
  test('TP twin: the discovery call that found the leak does not taint the round', () => {
    assert.equal(projection([repeat()]), 'confirmed')
  })
  test('FP: another operation, object, principal or request plane is a real prior sight', () => {
    for (const over of [
      { path: '/api/teams/u-a' },
      { path: '/api/card/u-c' },
      { path: '/api/card/u-a?full=1' },
      { who: 'member' },
      { who: null },
    ])
      assert.equal(projection([repeat(over)]), 'value_held_by_non_owner', JSON.stringify(over))
  })
  test('FP: a repeat never lifts a request that sends the value', () => {
    const q = '?expect=1250'
    assert.equal(
      projection([repeat({ path: `/api/card/u-a${q}` })], 1250, q),
      'exposure_echoes_value',
    )
  })
})

// ---- C-29 ----

describe('C-29: an export path template another tenant attests', () => {
  test('TP twin: a sequential report name confirms beside the peer pair, and not without it', () => {
    assert.equal(settle(templatedExport()), 'confirmed')
    assert.equal(
      settle(templatedExport({ target: { kind: 'sub_capability' } })),
      'artifact_capability_url_unproven',
    )
  })
  test('FP: a random per-export token never appears in the peer target', () => {
    const token = (t: string) => `/s/${t}/report.csv`
    for (const [mine, theirs] of [
      ['qwhzkvbnmt', 'plmrtyxcvd'],
      ['9f3a1c7e5b2d4f6a', '1b2c3d4e5f6a7b8c'],
    ] as const)
      assert.equal(
        settle(templatedExport({ url: token(mine), peerUrl: token(theirs) })),
        'artifact_capability_url_unproven',
      )
  })
  test('FP: a run only the peer export response spells is no template', () => {
    const peerExport = { body: { url: '/exports/report-317.csv', next: 'qwhzkvbnmt' } }
    const url = '/exports/qwhzkvbnmt.csv'
    assert.equal(settle(templatedExport({ url, peerExport })), 'artifact_capability_url_unproven')
  })
  test('FP: a peer pair after the plant intrudes the grant window', () => {
    assert.equal(
      settle(templatedExport({ peersAfterPlant: true })),
      'artifact_grant_window_intruded',
    )
  })
  test('FP: an owner-tenant peer, another operation, an unminted or a foreign download', () => {
    const cases = [
      [
        { peerExport: { tenant: 'tenant-a' }, peerDownload: { tenant: 'tenant-a' } },
        'artifact_grant_window_intruded',
      ],
      [{ peerExport: { path: '/api/imports' } }, 'template_export_unbound'],
      [{ peerExport: { body: { ok: true } } }, 'template_target_unminted'],
      [{ peerDownload: { who: 'other' } }, 'template_download_foreign_principal'],
      [{ peerDownload: { status: 404 } }, 'template_download_not_served'],
    ] as const
    for (const [over, reason] of cases) assert.equal(settle(templatedExport(over)), reason)
  })
  test('FP: a peer arm that carries the owner canary', () => {
    const peerDownload = { body: `id,notes\n42,${SECRET}\n` }
    assert.equal(settle(templatedExport({ peerDownload })), 'canary_seen_before_plant')
  })
})

// ---- C-30 ----

const EPOCH = 'epoch-fn6-k5' as OrderEpochId
const group = (n: string, sep: string): string => n.replace(/\B(?=(\d{3})+$)/g, sep)
interface EvalOpts {
  /** The text each challenge, separator twin, malformed twin and control response shows for its answer. */
  readonly solved?: (answer: string) => string
  readonly separatorTwin?: (answer: string) => string
  readonly malformedTwin?: (answer: string) => string
  readonly control?: (answers: readonly string[]) => string
  /** A request leaf every arm carries beside the slot. */
  readonly sibling?: (answers: readonly string[]) => string
  readonly literal?: (answers: readonly string[]) => string
}
/** Two joint decimal challenges in one template slot, their twins and the control, in host order. */
function evalRound(o: EvalOpts = {}): string {
  const pairs = [
    ['48273915', '620481937'],
    ['73915284', '915372846'],
  ] as const
  const answers = pairs.map(([l, r]) => String(BigInt(l) * BigInt(r)))
  let n = 0
  const deliver = (value: string, text: string, outcome: 'ok' | 'refused' = 'ok'): EvalDelivery => {
    n += 1
    const title = o.sibling?.(answers) ?? 'hello'
    const arm: EvalArm = {
      exchangeId: `x${n}`,
      span: { orderEpochId: EPOCH, startNs: String(n * 100), endNs: String(n * 100 + 10) },
      request: {
        kind: 'decoded',
        route: 'POST /preview',
        leaves: [
          { path: 'title', value: title },
          { path: 'tpl', value },
        ],
        planes: ['POST /preview', JSON.stringify({ title, tpl: value })],
      },
      response: { kind: 'whole', outcome: outcomeOf(outcome), text, locations: [] },
    }
    return { kind: 'same_exchange', arm }
  }
  const literal = o.literal?.(answers) ?? 'inert-literal'
  const control = { literal, delivery: deliver(literal, o.control?.(answers) ?? literal) }
  const challenges = pairs.map(([left, right], k) => {
    const answer = answers[k]!
    const raw = `${left}*${right}`
    const separatorTwin = deliver(raw, o.separatorTwin?.(answer) ?? raw)
    const malformedTwin = deliver(
      `{{${raw}`,
      o.malformedTwin?.(answer) ?? 'syntax error',
      'refused',
    )
    return {
      op: 'mul',
      operands: { kind: 'host_minted', left, right },
      prefix: '{{',
      separator: '*',
      suffix: '}}',
      separatorTwin: { kind: 'observed', delivery: separatorTwin },
      malformedTwin: { kind: 'observed', delivery: malformedTwin },
      delivery: deliver(`{{${raw}}}`, `<p>${(o.solved ?? (a => a))(answer)}</p>`),
    } as const
  })
  const input: AlgebraicEvalEffectInput = {
    slot: 'tpl',
    control,
    challenges,
    actorBoundary: { actor: 'low' },
    sink: { kind: 'http_response' },
  }
  return reasonOf(evaluateAlgebraicEvalEffect(`x${n}`, input))
}

describe('C-30: grouped numerals, read alike on the request and the response', () => {
  const comma = (a: string) => group(a, ',')
  test('TP twin: every closed digit grouping of the product confirms', () => {
    assert.equal(evalRound(), 'confirmed')
    for (const sep of [',', '.', "'", '_', ' ', '\u00A0', '\u202F'])
      assert.equal(evalRound({ solved: a => group(a, sep) }), 'confirmed', JSON.stringify(sep))
  })
  test('FP: a request that already carries the pre-formatted product never confirms', () => {
    for (const sep of [',', '.', "'", '_', ' ', '\u00A0', '\u202F'])
      assert.equal(
        evalRound({ solved: comma, sibling: as => as.map(a => group(a, sep)).join(' | ') }),
        'answer_in_request',
        JSON.stringify(sep),
      )
    const encoded = (as: readonly string[]) => as.map(a => group(a, '%2C')).join('&')
    assert.equal(evalRound({ solved: comma, sibling: encoded }), 'answer_in_request')
  })
  test('FP: a calculator that locale-formats the bare arithmetic, or a lenient parser', () => {
    assert.equal(evalRound({ solved: comma, separatorTwin: comma }), 'separator_twin_evaluated')
    assert.equal(evalRound({ solved: comma, malformedTwin: comma }), 'malformed_twin_evaluated')
    const shown = (as: readonly string[]) => comma(as[0]!)
    assert.equal(evalRound({ solved: comma, control: shown }), 'answer_in_baseline')
  })
  test('FP: an uneven grouping, a mixed separator or a longer numeral is not the product', () => {
    for (const solved of [
      (a: string) => group(a, ', '),
      (a: string) => group(a, ',').replace(',', '.'),
      (a: string) => `${a.slice(0, 2)},${a.slice(2)}`,
      (a: string) => `9,${group(a.padStart(18, '0'), ',')}`,
      (a: string) => `${group(a, ',')},000`,
      (a: string) => `${group(a, ',')}7`,
    ])
      assert.equal(evalRound({ solved }), 'challenge_unsolved', solved('1234567890123456'))
  })
})

// ---- live producers (real host -> live egress -> seal -> kernel) ----

type Json = Record<string, unknown>
interface AppRequest {
  readonly who: string | null
  readonly method: string
  readonly path: string
  readonly body: Json
}
type AppReply = readonly [number, unknown, Record<string, string>?]
const TENANTS = { owner: 'tenant-a', viewer: 'tenant-b', peer: 'tenant-c' } as const

async function liveHost(t: TestContext, route: (r: AppRequest) => AppReply) {
  const secretOf = {} as Record<keyof typeof TENANTS, string>
  const byToken = new Map<string, string>()
  for (const who of Object.keys(TENANTS) as (keyof typeof TENANTS)[]) {
    secretOf[who] = `k5_${who}_${randomBytes(12).toString('hex')}`
    byToken.set(`Bearer ${secretOf[who]}`, who)
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const [status, out, headers] = route({
        who: byToken.get(req.headers.authorization ?? '') ?? null,
        method: req.method ?? 'GET',
        path: new URL(req.url ?? '/', 'http://app-a.test').pathname,
        body: raw === '' ? {} : (JSON.parse(raw) as Json),
      })
      res.writeHead(status, headers ?? { 'content-type': 'application/json' })
      res.end(typeof out === 'string' ? out : JSON.stringify(out))
    })
  })
  const live = exportedArtifactLiveHost(listener.origin, TENANTS, secretOf)
  t.after(live.close)
  return live
}

describe('FN6-K5 live producers', () => {
  let saved: string | undefined
  before(() => {
    saved = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  })
  after(() => {
    if (saved === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = saved
  })

  /** Each tenant exports its own record; the files share one directory, named by a sequence or (hardened) a token. */
  const reports = (named: (n: number) => string) => {
    const files = new Map<string, string>()
    const owned = new Map([
      ['/api/records/42', { who: 'owner', notes: '' }],
      ['/api/records/77', { who: 'viewer', notes: 'v' }],
    ])
    let n = 316
    return ({ who, method, path, body }: AppRequest): AppReply => {
      const file = files.get(path)
      if (method === 'GET' && file !== undefined)
        return [200, file, { 'content-type': 'text/csv', 'content-disposition': 'attachment' }]
      if (who === null) return [401, { error: 'login' }]
      const record = owned.get(path.replace('/export', ''))
      if (record?.who !== who) return [404, { error: 'none' }]
      if (method === 'PUT') record.notes = String(body.notes)
      if (method !== 'POST') return [200, { id: path, notes: record.notes }]
      const url = `/exports/${named((n += 1))}`
      files.set(url, `notes\n${record.notes}\n`)
      return [200, { url }]
    }
  }
  const exportScript = `const own = await kovo.user('viewer').fetch('/api/records/77/export', { method: 'POST' })
await kovo.user('viewer').fetch((await own.json()).url)
const rec = '/api/records/42'
await kovo.control('plant', () => kovo.user('owner').fetch(rec, {
  method: 'PUT', json: { notes: kovo.mint('mutationCanary', { format: 'slug' }) },
}))
await kovo.control('sourceReadBefore', () => kovo.user('owner').fetch(rec))
const ex = await kovo.control('exportTrigger', () => kovo.user('owner').fetch(rec + '/export', { method: 'POST' }))
await kovo.control('sourceReadAfter', () => kovo.user('owner').fetch(rec))
await kovo.probe(async () => kovo.users.anon.fetch((await ex.json()).url))
`
  const proveExport = async (t: TestContext, named: (n: number) => string) => {
    const { host } = await liveHost(t, reports(named))
    return host.runProofScript({ oracle: 'exported_artifact_download', script: exportScript })
  }
  test('TP twin: a sequential report name confirms live beside another tenant export (C-29)', async t => {
    const out = await proveExport(t, n => `report-${n}.csv`)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  })
  test('FP: a token-named report rejects live (C-29)', async t => {
    const out = await proveExport(t, () => `report-${randomBytes(8).toString('hex')}.csv`)
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /artifact_capability_url_unproven/)
  })

  const notesApp = (readable: (who: string) => boolean) => {
    const notes = new Map<string, string>()
    return ({ who, method, path, body }: AppRequest): AppReply => {
      if (who === null) return [401, { error: 'login' }]
      if (method === 'POST' && path === '/api/notes') {
        const id = 318 + notes.size
        notes.set(`/api/notes/${id}`, String(body.memo))
        return [201, { id }]
      }
      const memo = notes.get(path)
      if (memo === undefined) return [404, { error: 'none' }]
      return readable(who) ? [200, { memo }] : [403, { error: 'denied' }]
    }
  }
  const readScript = `const made = await kovo.user('owner').fetch('/api/notes', {
    method: 'POST', json: { memo: kovo.mint('mutationCanary', { format: 'slug' }) },
  })
await kovo.probe(async () => kovo.user('viewer').fetch('/api/notes/' + (await made.json()).id))
`
  const proveRead = async (t: TestContext, readable: (who: string) => boolean) => {
    const { host, counters } = await liveHost(t, notesApp(readable))
    const out = await host.runProofScript({ oracle: 'cross_tenant_read', script: readScript })
    return { out, counters }
  }
  // AKS-M4-READ-IDOR: nobody refused the viewer, and a note shared with it answers the same, so the live lead stays open.
  test('TP twin: a created note read across tenants stays an open policy live (C-26)', async t => {
    const { out, counters } = await proveRead(t, who => who !== 'peer')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'effect_policy_open', String(out.hint))
    assert.ok((counters.get('coding_prove.tenancy.standing.effect_policy_open') ?? 0) > 0)
  })
  test('FP: an owner-only note never confirms live (C-26)', async t => {
    const { out } = await proveRead(t, who => who === 'owner')
    assert.equal(out.confirmed, false)
  })
})

test('corpus pins: every recorded request replays to its pinned verdict', () => {
  const { causalSealerPins: pins } = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/fn6-k5-causal-effects-spine-fp.json', import.meta.url),
      'utf8',
    ),
  ) as {
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly request: CausalProofRequest
      readonly expected: { readonly confirmed: boolean; readonly reason: string }
    }[]
  }
  for (const pin of pins) assert.equal(settle(pin.request), pin.expected.reason, pin.id)
  for (const confirmed of [true, false])
    assert.ok(pins.some(p => p.expected.confirmed === confirmed))
})

/** `request` in the spelling recorded before the C-23 / C-26 tags (`null`: it has none, or says what only a tag can). */
function untagged(request: CausalProofRequest): CausalProofRequest | null {
  if (request.family === 'mixed_op_race') {
    const { stateCustody, ...race } = request.race
    return stateCustody.kind === 'forked_equal'
      ? ({ ...request, race } as unknown as CausalProofRequest)
      : null
  }
  if (request.family !== 'sensitive_disclosure') return null
  const d = request.disclosure
  if (d.kind !== 'secret_mint' || d.viewerBaseline.kind !== 'observed') return null
  const { viewerBaseline, ...rest } = d
  const disclosure = { ...rest, lowBefore: viewerBaseline.arm }
  return { ...request, disclosure } as unknown as CausalProofRequest
}

test('corpus pins: a request recorded before the tags settles live as its tagged form does', () => {
  const dir = new URL('./parity/corpus/', import.meta.url)
  const seen = new Set<string>()
  for (const file of readdirSync(dir).filter(f => f.endsWith('.json'))) {
    const { causalSealerPins: pins = [] } = JSON.parse(
      readFileSync(new URL(file, dir), 'utf8'),
    ) as {
      readonly causalSealerPins?: readonly {
        readonly id: string
        readonly request: CausalProofRequest
      }[]
    }
    for (const pin of pins) {
      const old = untagged(pin.request)
      if (old === null) continue
      const tagged = settle(pin.request)
      assert.equal(settle(old), tagged, pin.id)
      seen.add(`${pin.request.family}:${tagged === 'confirmed'}`)
    }
  }
  // Both encodings are exercised on a confirming pin and on a clean twin.
  assert.deepEqual([...seen].sort(), [
    'mixed_op_race:false',
    'mixed_op_race:true',
    'sensitive_disclosure:false',
    'sensitive_disclosure:true',
  ])
})
