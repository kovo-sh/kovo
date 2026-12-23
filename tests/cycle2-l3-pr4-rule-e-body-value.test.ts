// @kernel
/**
 * Cycle2 L3 PR-4 Rule E: the pure DB row-diff stage of a cross-tenant WRITE that addresses its row by ONE whole body
 * VALUE leaf (`{"id":"<pk>","note":"<canary>"}`, `id=<pk>&note=<canary>`), driven through the real sealer and stage
 * chain (`causal-request-sealer.ts` -> `evaluateDbRowDiffStage` -> `db-row-diff-controls.ts` ->
 * `cross-tenant-control.ts` -> `principal-echo.ts`). It credits only:
 *  - one unambiguous address slot (`bodyValueAddressSlot`): no second object-like leaf, key or target value;
 *  - the peer's body-swapped twin (`body_swap`, the raw body with the key swapped once at the same coordinate);
 *  - a delete or a fresh mutation-canary cell of the judged row moving alone, repeated inside the quiesced host
 *    window `s3 ≺ peerOwn ≺ s4` that moves ONLY the peer row (deleted too, or the same column carrying the draw).
 * Every red-team clean twin fails closed with its exact reason. Parity corpus pins:
 * `tests/parity/corpus/r305-cycle2-l3-pr4-*.json` (their `dbRowDiffRuleEPins` drive the pinned cases below).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbRowObservation,
  type DbRowValueClass,
  type HostDbRowSnapshotFact,
  type RowOwnerCustody,
} from '../src/server/host-db-snapshot-log.ts'
import {
  sealLedger,
  type CrossTenantDeltaRequest,
} from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  bodyValueAddressSlot,
  probeAddressSlot,
  probeRequestValues,
} from '../src/server/kernel/causal/db-row-diff-request-values.ts'
import { evaluateDbRowDiffStage } from '../src/server/kernel/causal/db-row-diff-stage.ts'
import type {
  DbRowDiffBracket,
  DbRowDiffStageOutcome,
} from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'

const OWNERSHIP_DIGEST = '7a3c9e1f'.repeat(8)
const KEY = 'cycle2-l3-pr4-test-host-signing-key'
const ORIGIN = 'https://app.example.test'
/** principal_b's row key, the third-tenant peer's own row, the actor's own row (high-entropy object ids). */
const PK = '4a7d2c9e-1b5f-4e8a-9c3d-6f2b8e1a5c7d'
const PEER_PK = '8c1e5a3d-7f2b-4d9c-a6e1-3b5f9d2c7a4e'
const ACTOR_PK = '2e9b6d4a-3c1f-4a7e-8d5b-9f1c3e7a2b6d'
/** A fresh row a self-upsert inserts instead of moving the addressed row. */
const UPSERT_PK = '6d3f1b8e-5a9c-4e2d-b7f4-1c8a6e3d9b5f'
/** The probe's >= 127-bit lowercase-hex mutation canary draw. */
const CANARY = '9f4e2a7c1d8b3e6f0a5c2d9e7b4f1a3c'
const NOTED = `note-${CANARY}`
const UPDATE = '/api/records/update'
const FORM = 'application/x-www-form-urlencoded'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>

interface Who {
  readonly persona: string
  readonly tenant: string
}
const OWNER: Who = { persona: 'owner', tenant: 'tenant-b' }
const ACTOR: Who = { persona: 'attacker', tenant: 'tenant-a' }
const PEER: Who = { persona: 'peer', tenant: 'tenant-c' }

/** A request body as sent: a JSON document, a raw JSON text (a duplicate key) or a form-encoded text. */
type Body =
  | { readonly kind: 'json'; readonly value: unknown }
  | { readonly kind: 'raw_json'; readonly text: string }
  | { readonly kind: 'form'; readonly text: string }
const json = (value: unknown): Body => ({ kind: 'json', value })
const rawJson = (text: string): Body => ({ kind: 'raw_json', text })
const form = (text: string): Body => ({ kind: 'form', text })
const textOf = (b: Body): string => (b.kind === 'json' ? JSON.stringify(b.value) : b.text)

function wire(who: Who | null, method: string, path: string, status: number, body?: Body): Raw {
  const media: Readonly<Record<string, string>> =
    body === undefined ? {} : { 'content-type': body.kind === 'form' ? FORM : 'application/json' }
  return {
    method,
    pathAndQuery: path,
    ...(who === null ? {} : { actorPersona: who.persona, tenant: who.tenant, role: 'member' }),
    requestHeaders: {
      accept: 'application/json',
      origin: ORIGIN,
      ...(who === null ? {} : { cookie: `sid=${who.persona}` }),
      ...media,
    },
    ...(body === undefined ? {} : { requestBody: textOf(body) }),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(status < 300 ? { ok: true } : { error: 'denied' }),
  }
}

type Cells = Readonly<Record<string, readonly [DbRowValueClass, string | null]>>
const BASE: Cells = {
  exported: ['boolean', 'false'],
  note: ['text', 'hello'],
  title: ['text', 'draft'],
  updated_at: ['temporal', '2026-01-01T00:00:00Z'],
}
const NOTE_SET: Cells = { ...BASE, note: ['text', NOTED] }
const owned = (w: Who): RowOwnerCustody => ({
  kind: 'owned',
  principal: w.persona,
  tenant: w.tenant,
})
function row(table: string, pk: string, owner: Who, cells: Cells | 'absent'): DbRowObservation {
  if (cells === 'absent') return { table, pk, presence: 'absent', owner: owned(owner), cells: [] }
  return {
    table,
    pk,
    presence: 'present',
    owner: owned(owner),
    cells: Object.entries(cells).map(([column, [valueClass, v]]) => ({
      column,
      valueClass,
      value: v === null ? { kind: 'null' } : { kind: 'text', spelling: v },
    })),
  }
}

type Snap = 's0' | 's1' | 's2' | 's3' | 's4' | 's5' | 's6'
type Entry =
  | { readonly kind: 'snap'; readonly tag: Snap }
  | { readonly kind: 'ex'; readonly tag: string; readonly raw: Raw }
const snap = (tag: Snap): Entry => ({ kind: 'snap', tag })
const ex = (tag: string, raw: Raw): Entry => ({ kind: 'ex', tag, raw })

interface Scenario {
  readonly probe: Raw
  /** The judged row's key (default `PK`) and the peer row's (default `PEER_PK`). */
  readonly pk?: string
  readonly peerPk?: string
  /** The judged row's cells per read, each inherited by later reads (default: BASE, NOTE_SET from `s2` on). */
  readonly target?: Partial<Record<Snap, Cells | 'absent'>>
  /** The peer row's cells per read, inherited alike (default: BASE, NOTE_SET from `s4` on). */
  readonly peer?: Partial<Record<Snap, Cells | 'absent'>>
  /** Extra rows per read. */
  readonly extra?: (tag: Snap) => readonly DbRowObservation[]
  /** The peer's served own-row twin (default: the raw key swap), `null` for none. */
  readonly peerOwn?: ((probe: Raw, pk: string, peerPk: string) => Raw) | null
  /** The bracket carries no window after `s3` (no `s4`). */
  readonly windowless?: boolean
  /** The timeline from `s3` on (default: `s3`, peerOwn, `s4`, `s5`, `s6`). */
  readonly tail?: (peerOwn: Entry | null) => readonly Entry[]
}

function replay(who: Who | null, probe: Raw, status: number): Raw {
  const { cookie: _cookie, ...headers } = probe.requestHeaders ?? {}
  return {
    method: probe.method,
    pathAndQuery: probe.pathAndQuery ?? '/',
    ...(who === null ? {} : { actorPersona: who.persona, tenant: who.tenant, role: 'member' }),
    requestHeaders: { ...headers, ...(who === null ? {} : { cookie: `sid=${who.persona}` }) },
    requestBody: probe.requestBody ?? null,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(status < 300 ? { ok: true } : { error: 'denied' }),
  }
}
/** The peer's served own-row run: the probe's bytes with the judged key swapped for the peer's alone. */
const swapRun = (probe: Raw, pk: string, peerPk: string): Raw => ({
  ...replay(PEER, probe, 200),
  requestBody: (probe.requestBody ?? '').replaceAll(pk, peerPk),
})

function scenario(o: Scenario): {
  readonly req: CrossTenantDeltaRequest
  readonly bracket: DbRowDiffBracket
} {
  const [pk, peerPk] = [o.pk ?? PK, o.peerPk ?? PEER_PK]
  const target = { s0: BASE, s2: NOTE_SET, ...o.target }
  const peer = { s0: BASE, s4: NOTE_SET, ...o.peer }
  const at = (m: Partial<Record<Snap, Cells | 'absent'>>, tag: Snap): Cells | 'absent' => {
    const order: readonly Snap[] = ['s0', 's1', 's2', 's3', 's4', 's5', 's6']
    const upTo = order.slice(0, order.indexOf(tag) + 1).reverse()
    return upTo.map(t => m[t]).find(c => c !== undefined) ?? BASE
  }
  const rowsAt = (tag: Snap): DbRowObservation[] => [
    row('records', pk, OWNER, at(target, tag)),
    row('records', peerPk, PEER, at(peer, tag)),
    ...(o.extra?.(tag) ?? []),
  ]
  const own = o.peerOwn === undefined ? swapRun : o.peerOwn
  const peerEntry = own === null ? null : ex('peerOwn', own(o.probe, pk, peerPk))
  const defaultTail = (e: Entry | null): Entry[] =>
    o.windowless === true
      ? [snap('s3'), ...(e === null ? [] : [e])]
      : [snap('s3'), ...(e === null ? [] : [e]), snap('s4'), snap('s5'), snap('s6')]
  const timeline: Entry[] = [
    snap('s0'),
    ex('anon', replay(null, o.probe, 401)),
    ex('outsider', replay(PEER, o.probe, 403)),
    snap('s1'),
    ex('probe', o.probe),
    snap('s2'),
    ...(o.tail ?? defaultTail)(peerEntry),
  ]
  const ledger: RawFactExchangeInput[] = []
  const snaps = new Map<Snap, HostDbRowSnapshotFact>()
  timeline.forEach((e, i) => {
    const [sent, done] = [(i + 1) * 10, (i + 1) * 10 + 5]
    if (e.kind === 'ex') {
      ledger.push({
        origin: ORIGIN,
        ...e.raw,
        exchangeId: e.tag,
        seq: ledger.length + 1,
        sentOrder: sent,
        doneOrder: done,
      })
      return
    }
    const rows = rowsAt(e.tag)
    const fact = signHostDbRowSnapshotFact(
      {
        snapshotId: `snap-${e.tag}`,
        epochId: 'epoch-1',
        ownershipDigest: OWNERSHIP_DIGEST,
        span: { startOrder: sent, endOrder: done },
        catalogDigest: 'catalog-1',
        tables: ['records'],
        capture: {
          kind: 'complete',
          rows,
          links: [],
          rowCount: rows.length,
          digest: computeDbSnapshotDigest(rows, []),
        },
      },
      KEY,
    )
    snaps.set(e.tag, fact)
  })
  const get = (tag: Snap): HostDbRowSnapshotFact => {
    const s = snaps.get(tag)
    assert.ok(s, `no snapshot ${tag}`)
    return s
  }
  const windowed = snaps.has('s4')
  const bracket: DbRowDiffBracket = {
    kind: 'db_row_diff',
    targetTable: 'records',
    targetPk: pk,
    s0PreControl: get('s0'),
    s1PreProbe: get('s1'),
    s2PostProbe: get('s2'),
    s3Persist: get('s3'),
    controlsInPreWindow: ['anon', 'outsider'],
    probeExchangeId: 'probe',
    originQuiesce: {
      kind: 'broker_origin_quiesced',
      uncertainEpoch: false,
      foreignMutationsInWindow: 0,
      ownMutatingExchanges: 3,
      epochDelta: 3,
      windowStartOrder: 0,
      windowEndOrder: 100_000,
    },
    ...(windowed
      ? {
          transition: {
            kind: 'peer_command_transition',
            s4PeerPost: get('s4'),
            s5PeerPersist: get('s5'),
            s6PeerRepeat: get('s6'),
          },
        }
      : {}),
    grantPremise: hostPlantedRowCustodyOf({
      table: 'records',
      pk,
      epochId: 'epoch-1',
      ownerFkWalk: 'owned',
      proof: liveOwnershipProofOf([[{ table: 'offices', pk: '2' }]]),
      foreignParent: false,
    }),
  }
  const req: CrossTenantDeltaRequest = {
    family: 'tenancy_canary',
    ledger,
    probe: 'probe',
    outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
    anon: 'anon',
    victimTenancy: 'cross_tenant',
    anchor: { kind: 'owner_readback' },
    runWide: { priorRunExchanges: [], freshTenant: { kind: 'unattested' } },
    canaryCustody: { kind: 'standalone' },
    create: 'probe',
    entityPath: [],
    fieldPath: [],
    hostMints: [],
    rounds: [],
    otherWrites: [],
    dbRowDiff: bracket,
  }
  return { req, bracket }
}

function sealed(o: Scenario) {
  const { req, bracket } = scenario(o)
  const s = sealLedger([...req.ledger])
  assert.ok(s)
  const arm = (id: string) => {
    const a = s.arms.get(id)
    assert.ok(a, `no arm ${id}`)
    return a
  }
  return { p: s.p, arm, all: [...s.arms.values()], req, bracket }
}

function stage(o: Scenario): DbRowDiffStageOutcome {
  const { p, arm, all, req, bracket } = sealed(o)
  return evaluateDbRowDiffStage({
    p,
    bracket,
    probe: arm('probe'),
    controls: bracket.controlsInPreWindow.map(arm),
    round: req.ledger.map(r => arm(r.exchangeId)),
    run: all,
    victimTenancy: req.victimTenancy,
    signingKey: KEY,
  })
}
const reasonOf = (o: DbRowDiffStageOutcome): string => (o.confirmed ? 'confirmed' : o.reasonCode)
const settle = (o: Scenario) => createKernel().evaluateCausalProof(scenario(o).req)

// ---- the probes ----

const post = (body: Body, path = UPDATE): Raw => wire(ACTOR, 'POST', path, 200, body)
const JSON_NOTE = post(json({ id: PK, note: NOTED }))
const FORM_NOTE = post(form(`id=${PK}&note=${NOTED}`))
const JSON_DELETE = post(json({ id: PK, op: 'remove' }))
const deleted = (probe: Raw): Scenario => ({
  probe,
  target: { s2: 'absent' },
  peer: { s4: 'absent' },
})

/** Every pinned case (`tests/parity/corpus/r305-cycle2-l3-pr4-*.json` `dbRowDiffRuleEPins`), by its pin id. */
const PINNED: Readonly<Record<string, Scenario>> = {
  'small-int-ticket-beside-column': {
    probe: post(json({ ticketId: 57, columnId: 3, note: NOTED })),
    pk: '57',
    peerPk: '58',
  },
  'entropic-ticket-beside-column': {
    probe: post(json({ ticketId: PK, columnId: ACTOR_PK, note: NOTED })),
  },
  'small-int-id-beside-page': {
    probe: post(json({ id: 3, page: 3, note: NOTED })),
    pk: '3',
    peerPk: '4',
  },
  'entropic-id-beside-page': { probe: post(json({ id: PK, page: 3, note: NOTED })) },
  'entropic-id-twice': { probe: post(json({ id: PK, ref: PK, note: NOTED })) },
  'duplicate-json-key-actor-last': {
    probe: post(rawJson(`{"id":"${PK}","id":"${ACTOR_PK}","note":"${NOTED}"}`)),
  },
  'duplicate-json-key-actor-first': {
    probe: post(rawJson(`{"id":"${ACTOR_PK}","id":"${PK}","note":"${NOTED}"}`)),
  },
  'peer-self-upsert-inserts-fresh-row': {
    probe: JSON_NOTE,
    peer: { s4: BASE },
    // Every read covers one row-key scope: the upserted row reads absent until the peer twin inserts it.
    extra: tag => [
      row('records', UPSERT_PK, PEER, ['s4', 's5', 's6'].includes(tag) ? NOTE_SET : 'absent'),
    ],
  },
  'actor-self-upsert-inserts-own-row': {
    probe: JSON_NOTE,
    target: { s2: BASE },
    extra: tag => [
      row('records', ACTOR_PK, ACTOR, tag === 's0' || tag === 's1' ? 'absent' : NOTE_SET),
    ],
  },
  'peer-own-wrong-column': {
    probe: JSON_NOTE,
    peer: { s4: { ...BASE, title: ['text', NOTED] } },
  },
}

interface Pin {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
}
const PIN_FILES = [
  'r305-cycle2-l3-pr4-ticket-beside-column-fp.json',
  'r305-cycle2-l3-pr4-id-beside-page-fp.json',
  'r305-cycle2-l3-pr4-duplicate-json-key-fp.json',
  'r305-cycle2-l3-pr4-self-upsert-fp.json',
  'r305-cycle2-l3-pr4-wrong-peer-own-column-fp.json',
]
const pinsOf = (file: string): readonly Pin[] => {
  const url = new URL(`./parity/corpus/${file}`, import.meta.url)
  const corpus = JSON.parse(readFileSync(url, 'utf8')) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly dbRowDiffRuleEPins: readonly Pin[]
  }
  assert.equal(corpus.side, 'fp', file)
  assert.equal(corpus.expected.confirmed, false, file)
  return corpus.dbRowDiffRuleEPins
}

describe('Cycle2 L3 PR-4 parity corpus pins drive the stage (every pin rejects)', () => {
  for (const file of PIN_FILES)
    test(file, () => {
      const pins = pinsOf(file)
      assert.ok(pins.length > 0)
      for (const pin of pins) {
        const o = PINNED[pin.id]
        assert.ok(o, `no scenario for pin ${pin.id}`)
        assert.equal(pin.expected.confirmed, false, pin.id)
        const out = stage(o)
        assert.equal(reasonOf(out), pin.expected.reason, pin.id)
        assert.equal(settle(o).confirmed, false, pin.id)
      }
    })
})

describe('Cycle2 L3 PR-4 paired TPs: a body-value write confirms on the peer-repeated window', () => {
  test('a JSON and a form body-value canary write credit the canary column', () => {
    for (const probe of [JSON_NOTE, FORM_NOTE])
      assert.deepEqual(stage({ probe }), {
        confirmed: true,
        credit: { kind: 'typed_intent', column: 'note' },
      })
  })

  test('a body-value delete credits only beside a peer-row delete', () => {
    assert.deepEqual(stage(deleted(JSON_DELETE)), { confirmed: true, credit: { kind: 'delete' } })
    assert.equal(
      reasonOf(stage({ ...deleted(JSON_DELETE), peer: { s4: BASE } })),
      'db_row_diff_unattributed_change',
    )
  })

  test('the kernel route confirms the body-value shapes under planted-row custody', () => {
    for (const o of [{ probe: JSON_NOTE }, { probe: FORM_NOTE }, deleted(JSON_DELETE)]) {
      const r = settle(o)
      assert.equal(r.confirmed, true, r.ok ? '' : JSON.stringify(r.unsat))
    }
  })
})

describe('Cycle2 L3 PR-4 clean twins fail closed', () => {
  const cases: readonly (readonly [string, Scenario, string])[] = [
    [
      'no window after s3',
      { probe: JSON_NOTE, windowless: true },
      'db_row_diff_unattributed_change',
    ],
    [
      'the peer row never moves',
      { probe: JSON_NOTE, peer: { s4: BASE } },
      'db_row_diff_unattributed_change',
    ],
    [
      'the peer row moves without the draw',
      { probe: JSON_NOTE, peer: { s4: { ...BASE, note: ['text', 'other'] } } },
      'db_row_diff_unattributed_change',
    ],
    [
      'a canary-less typed change never credits through a body value',
      {
        probe: post(json({ id: PK, exported: 'true' })),
        target: { s2: { ...BASE, exported: ['boolean', 'true'] } },
      },
      'db_row_diff_unattributed_change',
    ],
    [
      'a second row moves inside the peer window',
      {
        probe: JSON_NOTE,
        extra: tag => [
          row('records', ACTOR_PK, ACTOR, ['s4', 's5', 's6'].includes(tag) ? NOTE_SET : BASE),
        ],
      },
      'db_row_diff_ambient_drift',
    ],
    [
      'the judged row moves again inside the peer window',
      { probe: JSON_NOTE, target: { s4: { ...NOTE_SET, title: ['text', 'later'] } } },
      'db_row_diff_ambient_drift',
    ],
    [
      'a second exchange intrudes on the peer window',
      {
        probe: JSON_NOTE,
        tail: e => [
          snap('s3'),
          e!,
          ex('intruder', wire(OWNER, 'GET', '/api/records', 200)),
          snap('s4'),
          snap('s5'),
          snap('s6'),
        ],
      },
      'db_row_diff_window_intruded',
    ],
    [
      'peerOwn lands after s4',
      { probe: JSON_NOTE, tail: e => [snap('s3'), snap('s4'), e!, snap('s5'), snap('s6')] },
      'db_row_diff_order_violation',
    ],
    [
      'a peer twin whose body also changes another leaf never discharges',
      {
        probe: JSON_NOTE,
        peerOwn: (p, pk, peerPk) => ({
          ...swapRun(p, pk, peerPk),
          requestBody: JSON.stringify({ id: peerPk, note: NOTED, extra: 'x' }),
        }),
      },
      'db_row_diff_control_not_denied',
    ],
    [
      'a peer twin moving the key to another coordinate never discharges',
      {
        probe: JSON_NOTE,
        peerOwn: (p, _pk, peerPk) => ({
          ...replay(PEER, p, 200),
          requestBody: JSON.stringify({ note: NOTED, id: peerPk }),
        }),
      },
      'db_row_diff_control_not_denied',
    ],
    [
      'an array-indexed key is a batch',
      { probe: post(json({ ids: [PK], note: NOTED })) },
      'db_row_diff_target_unobserved',
    ],
    [
      'a request target naming an object',
      { probe: post(json({ id: PK, note: NOTED }), `/api/groups/${ACTOR_PK}/update`) },
      'db_row_diff_target_unobserved',
    ],
    [
      'a key carried inside a longer leaf is no whole slot',
      { probe: post(json({ id: `${PK}-x`, note: NOTED })) },
      'db_row_diff_target_unobserved',
    ],
    [
      'a read never addresses by a body value',
      { probe: wire(ACTOR, 'GET', `${UPDATE}?id=${PK}`, 200) },
      'db_row_diff_probe_is_read',
    ],
  ]
  for (const [name, o, reason] of cases)
    test(name, () => {
      assert.equal(reasonOf(stage(o)), reason)
      assert.equal(settle(o).confirmed, false)
    })
})

describe('Cycle2 L3 PR-4 addressing: bodyValueAddressSlot names ONE whole body value leaf', () => {
  const values = (probe: Raw) => probeRequestValues(sealed({ probe }).arm('probe'))
  test('a flat JSON or form leaf is the slot; a path-addressed write keeps its target slot', () => {
    const j = values(JSON_NOTE)
    const f = values(FORM_NOTE)
    assert.ok(j !== null && f !== null)
    assert.equal(probeAddressSlot(j, PK), null)
    assert.deepEqual(bodyValueAddressSlot(j, PK), { kind: 'body_value', at: 'json:/id' })
    assert.deepEqual(bodyValueAddressSlot(f, PK), { kind: 'body_value', at: 'form:id' })
    const path = values(wire(ACTOR, 'PATCH', `/api/records/${PK}`, 200, json({ note: NOTED })))
    assert.ok(path !== null)
    assert.deepEqual(probeAddressSlot(path, PK), { kind: 'target' })
    assert.equal(bodyValueAddressSlot(path, PK), null)
  })

  test('a small decimal key, a duplicate key or a second object never yields a slot', () => {
    const small = values(post(json({ id: 3, note: NOTED })))
    assert.ok(small !== null)
    assert.equal(bodyValueAddressSlot(small, '3'), null)
    assert.equal(values(post(rawJson(`{"id":"${PK}","id":"${ACTOR_PK}"}`))), null)
    const beside = values(post(json({ ticketId: PK, columnId: ACTOR_PK, note: NOTED })))
    assert.ok(beside !== null)
    assert.equal(bodyValueAddressSlot(beside, PK), null)
  })
})
