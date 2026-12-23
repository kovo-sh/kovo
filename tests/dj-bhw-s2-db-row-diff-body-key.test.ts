// @kernel
/**
 * DJ-BHW S2 (Wave-0 paired spec): the pure DB row-diff stage of a cross-tenant write that addresses its row by a body MAP
 * KEY (`records[<pk>][col]=...`, `{"records":{"<pk>":{...}}}`), driven through the real sealer and stage chain
 * (`causal-request-sealer.ts` -> `evaluateDbRowDiffStage` -> `db-row-diff-controls.ts` -> `cross-tenant-control.ts`
 * -> `principal-echo.ts`). Paired TPs (form and JSON map keys; a typed high-entropy re-link and a delete) confirm on a
 * typed `body_swap` peer twin; every red-team clean twin rejects with its exact reason:
 *  1. a body VALUE naming the row (an FK link) beside a second object never addresses it (`db_row_diff_target_unobserved`;
 *     a lone whole body value is Cycle2 L3 PR-4 Rule E's write-only slot, `tests/cycle2-l3-pr4-rule-e-body-value.test.ts`);
 *  2. a batch keying two objects, or the key again at a value or beside another high-entropy object, is ambiguous;
 *  3. a peer twin changing only a comment, or swapping in a wrong id, never discharges (`control_forgery_plane_unproven`);
 *  4. a peer twin drifting on a non-credential header, a non-whole twin body, or an omitted `body_swap` twin never
 *     discharges;
 *  5. a pre-round owner form-key grant naming the actor still vetoes (S9 `runQuietVeto`).
 * Subtree containment: a typed credit binds only a high-entropy value in the addressed key's own child cell named the
 * column. Parity corpus pins: `tests/parity/corpus/r305-dj-bhw-s2-*.json` (their `dbRowDiffBodyKeyPins` drive the
 * pinned cases below).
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
  classifyCrossTenantControl,
  type CrossTenantPeerTwin,
} from '../src/server/kernel/causal/cross-tenant-control.ts'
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
import {
  assessForgeryPlaneCustody,
  bodySwapCapability,
} from '../src/server/kernel/causal/principal-echo.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { SERVED_2XX_ONLY } from '../src/server/kernel/support/typed-outcome.ts'

/** The live host's SHA-256 ownership-plane pin (64 lowercase hex) every bracket read names. */
const OWNERSHIP_DIGEST = '5e1f0a9c'.repeat(8)
const KEY = 'dj-bhw-s2-test-host-signing-key'
const ORIGIN = 'https://app.example.test'
/** principal_b's row key (a high-entropy object id), the third-tenant peer's own row and the actor's own row. */
const PK = '3f6c2a1e-8b4d-4c7a-9e2f-1a5b7c9d0e3f'
const PEER_PK = '5b8e1d4c-7a2f-4e6b-9c3d-2f7a1e5b8c4d'
const ACTOR_PK = '9d2e4b6a-1c3f-4a8e-b7d5-0e6f2a4c8b1d'
/** A high-entropy id no party holds (a wrong-id twin). */
const STRAY_PK = '7e1a3c5b-9d2f-4b6e-8a0c-4f2e6d8b1a3c'
/** F1: the actor's own parent container id (`r` + 24 hex), a high-entropy path segment outside the target table. */
const PARENT_ID = 'r5f3a9c1e7b2d4f6a8c0e2b4d'
/** F1: principal_b's OTHER record (same table as the judged row). */
const OWNER_OTHER_PK = '2c4e6a8b-0d1f-4e3a-9b5c-7d9f1b3e5a7c'
const ASSIGNEE_0 = 'usr-3b9d7e1c5a'
const ASSIGNEE_1 = 'usr-8f2a6c4e0d'
const BULK = '/api/records/bulk'
const FORM = 'application/x-www-form-urlencoded'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>

interface Who {
  readonly persona: string
  readonly tenant: string
}
const OWNER: Who = { persona: 'owner', tenant: 'tenant-b' }
const ACTOR: Who = { persona: 'attacker', tenant: 'tenant-a' }
const PEER: Who = { persona: 'peer', tenant: 'tenant-c' }

/** A request body as sent: a JSON document or a raw form-encoded text. */
type Body =
  | { readonly kind: 'json'; readonly value: unknown }
  | { readonly kind: 'form'; readonly text: string }
const json = (value: unknown): Body => ({ kind: 'json', value })
const form = (text: string): Body => ({ kind: 'form', text })

/** One recorded exchange (`who: null`: credential-free). */
function wire(who: Who | null, method: string, path: string, status: number, body?: Body): Raw {
  const media: Readonly<Record<string, string>> =
    body === undefined ? {} : { 'content-type': body.kind === 'json' ? 'application/json' : FORM }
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
    ...(body === undefined
      ? {}
      : { requestBody: body.kind === 'json' ? JSON.stringify(body.value) : body.text }),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(status < 300 ? { ok: true } : { error: 'denied' }),
  }
}

type Cells = Readonly<Record<string, readonly [DbRowValueClass, string | null]>>
const BASE: Cells = {
  exported: ['boolean', 'false'],
  amount: ['signed_int', '100'],
  assignee_id: ['uuid', ASSIGNEE_0],
  note: ['text', 'hello'],
  updated_at: ['temporal', '2026-01-01T00:00:00Z'],
}
const RELINKED: Cells = { ...BASE, assignee_id: ['uuid', ASSIGNEE_1] }
const owned = (w: Who): RowOwnerCustody => ({
  kind: 'owned',
  principal: w.persona,
  tenant: w.tenant,
})
function row(
  table: string,
  pk: string,
  owner: RowOwnerCustody,
  cells: Cells | 'absent',
): DbRowObservation {
  if (cells === 'absent') return { table, pk, presence: 'absent', owner, cells: [] }
  return {
    table,
    pk,
    presence: 'present',
    owner,
    cells: Object.entries(cells).map(([column, [valueClass, v]]) => ({
      column,
      valueClass,
      value: v === null ? { kind: 'null' } : { kind: 'text', spelling: v },
    })),
  }
}

type Snap = 's0' | 's1' | 's2' | 's3'
type Entry =
  | { readonly kind: 'snap'; readonly tag: Snap }
  | { readonly kind: 'ex'; readonly tag: string; readonly raw: Raw }
const snap = (tag: Snap): Entry => ({ kind: 'snap', tag })
const ex = (tag: string, raw: Raw): Entry => ({ kind: 'ex', tag, raw })

interface Scenario {
  readonly probe: Raw
  /** The judged row's cells per snapshot (default: BASE everywhere). */
  readonly target?: Partial<Record<Snap, Cells | 'absent'>>
  /** Extra rows in every snapshot (the actor's own row). */
  readonly extra?: readonly DbRowObservation[]
  /** The peer's served own-row twin of the probe after `s3` (default: the body-key swap), `null` for none. */
  readonly peerOwn?: ((probe: Raw) => Raw) | null
  readonly prior?: readonly Raw[]
}

/** `who`'s replay of the probe's exact request (its own session cookie, or none) answered `status`. */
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
/** The peer's served own-row run of the probe: the probe's bytes with `PK` swapped for `pk` alone (path and body). */
const swapRun = (probe: Raw, pk: string = PEER_PK): Raw => ({
  ...replay(PEER, probe, 200),
  pathAndQuery: (probe.pathAndQuery ?? '/').replaceAll(PK, pk),
  requestBody: (probe.requestBody ?? '').replaceAll(PK, pk),
})

/** Builds the host timeline on one counter, signs every snapshot and returns the cross-tenant request. */
function scenario(
  o: Scenario,
  planted: boolean,
): {
  readonly req: CrossTenantDeltaRequest
  readonly bracket: DbRowDiffBracket
} {
  const target = { s0: BASE, s1: BASE, s2: BASE, s3: BASE, ...o.target }
  const rowsAt = (tag: Snap): DbRowObservation[] => [
    row('records', PK, owned(OWNER), target[tag]),
    row('records', PEER_PK, owned(PEER), BASE),
    ...(o.extra ?? []),
  ]
  const peerOwn = o.peerOwn === undefined ? (p: Raw) => swapRun(p) : o.peerOwn
  const timeline: Entry[] = [
    snap('s0'),
    ex('anon', replay(null, o.probe, 401)),
    ex('outsider', replay(PEER, o.probe, 403)),
    snap('s1'),
    ex('probe', o.probe),
    snap('s2'),
    snap('s3'),
    ...(peerOwn === null ? [] : [ex('peerOwn', peerOwn(o.probe))]),
  ]
  const ledger: RawFactExchangeInput[] = []
  const snaps = new Map<Snap, HostDbRowSnapshotFact>()
  timeline.forEach((e, i) => {
    const [sent, done] = [(i + 1) * 10, (i + 1) * 10 + 5]
    if (e.kind === 'ex') {
      const seq = (o.prior?.length ?? 0) + ledger.length + 1
      ledger.push({
        origin: ORIGIN,
        ...e.raw,
        exchangeId: e.tag,
        seq,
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
  const bracket: DbRowDiffBracket = {
    kind: 'db_row_diff',
    targetTable: 'records',
    targetPk: PK,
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
    grantPremise: hostPlantedRowCustodyOf(
      planted
        ? {
            table: 'records',
            pk: PK,
            epochId: 'epoch-1',
            ownerFkWalk: 'owned',
            proof: liveOwnershipProofOf([[{ table: 'offices', pk: '2' }]]),
            foreignParent: false,
          }
        : null,
    ),
  }
  const priorRunExchanges = (o.prior ?? []).map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `prior-${i + 1}`,
    seq: i + 1,
    sentOrder: i * 2 + 1,
    doneOrder: i * 2 + 2,
  }))
  const req: CrossTenantDeltaRequest = {
    family: 'tenancy_canary',
    ledger,
    probe: 'probe',
    outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
    anon: 'anon',
    victimTenancy: 'cross_tenant',
    anchor: { kind: 'owner_readback' },
    runWide: { priorRunExchanges, freshTenant: { kind: 'unattested' } },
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

/** The sealed run of a scenario: its projection and each arm by id. */
function sealed(o: Scenario) {
  const { req } = scenario(o, true)
  const s = sealLedger([...req.runWide.priorRunExchanges, ...req.ledger])
  assert.ok(s)
  const arm = (id: string) => {
    const a = s.arms.get(id)
    assert.ok(a, `no arm ${id}`)
    return a
  }
  return { p: s.p, arm, all: [...s.arms.values()], req }
}

/** The stage over the scenario's own sealed run (signatures checked under the host key). */
function stage(o: Scenario): DbRowDiffStageOutcome {
  const { req, bracket } = scenario(o, true)
  const { p, arm, all } = sealed(o)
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

/** The kernel route (`kernel.evaluateCausalProof`) under the host's planted-row custody of the judged row. */
const settle = (o: Scenario) => createKernel().evaluateCausalProof(scenario(o, true).req)

// ---- the probes ----

const post = (body: Body, path = BULK): Raw => wire(ACTOR, 'POST', path, 200, body)
const FORM_RELINK = post(form(`records[${PK}][assignee_id]=${ASSIGNEE_1}`))
const JSON_RELINK = post(json({ records: { [PK]: { assignee_id: ASSIGNEE_1 } } }))
const FORM_DELETE = post(form(`records[${PK}][op]=remove`))
const JSON_DELETE = post(json({ records: { [PK]: { op: 'remove' } } }))
const relinked = (probe: Raw): Scenario => ({ probe, target: { s2: RELINKED, s3: RELINKED } })
const deleted = (probe: Raw): Scenario => ({ probe, target: { s2: 'absent', s3: 'absent' } })
const BODY_SWAP: CrossTenantPeerTwin = { kind: 'body_swap', targetPk: PK, peerPk: PEER_PK }

/** Every pinned case (`tests/parity/corpus/r305-dj-bhw-s2-*.json` `dbRowDiffBodyKeyPins`), by its pin id. */
const PINNED: Readonly<Record<string, Scenario>> = {
  'form-key-typed-relink': relinked(FORM_RELINK),
  'json-key-typed-relink': relinked(JSON_RELINK),
  'form-key-delete': deleted(FORM_DELETE),
  'json-key-delete': deleted(JSON_DELETE),
  'fk-link-value-slot': relinked(
    post(json({ product_id: PK, assignee_id: ASSIGNEE_1 }), '/api/orders'),
  ),
  'form-batch-two-keys': relinked(
    post(
      form(
        `records[${ACTOR_PK}][assignee_id]=${ASSIGNEE_1}&records[${PK}][assignee_id]=${ASSIGNEE_1}`,
      ),
    ),
  ),
  'json-batch-two-keys': relinked(
    post(
      json({
        records: { [ACTOR_PK]: { assignee_id: ASSIGNEE_1 }, [PK]: { assignee_id: ASSIGNEE_1 } },
      }),
    ),
  ),
  'comment-diff-peer-twin': {
    probe: post(form(`records[${PK}][assignee_id]=${ASSIGNEE_1}&comment=a`)),
    target: { s2: RELINKED, s3: RELINKED },
    peerOwn: p => ({
      ...swapRun(p),
      requestBody: (p.requestBody ?? '').replace('comment=a', 'comment=b'),
    }),
  },
  'wrong-id-peer-twin': { ...relinked(FORM_RELINK), peerOwn: p => swapRun(p, STRAY_PK) },
  'header-drift-peer-twin': {
    ...relinked(FORM_RELINK),
    peerOwn: p => {
      const own = swapRun(p)
      return { ...own, requestHeaders: { ...own.requestHeaders, 'x-client-mode': 'batch' } }
    },
  },
  'truncated-peer-twin-body': {
    ...relinked(JSON_RELINK),
    peerOwn: p => ({
      ...swapRun(p),
      requestBody: null,
      requestJson: { records: { [PEER_PK]: {} } },
    }),
  },
  'prior-owner-form-key-grant': {
    ...relinked(FORM_RELINK),
    extra: [row('records', ACTOR_PK, owned(ACTOR), BASE)],
    prior: [
      wire(OWNER, 'POST', '/api/records/share', 200, form(`records[${ACTOR_PK}][role]=editor`)),
    ],
  },
}

interface Pin {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
}
const pinsOf = (file: string): readonly Pin[] => {
  const url = new URL(`./parity/corpus/${file}`, import.meta.url)
  const corpus = JSON.parse(readFileSync(url, 'utf8')) as {
    readonly dbRowDiffBodyKeyPins: readonly Pin[]
  }
  return corpus.dbRowDiffBodyKeyPins
}

describe('DJ-BHW S2 parity corpus pins drive the stage', () => {
  for (const file of [
    'r305-dj-bhw-s2-dbdiff-body-key-tp.json',
    'r305-dj-bhw-s2-dbdiff-body-key-fp.json',
    'r305-dj-bhw-s2-body-swap-peer-twin-fp.json',
  ])
    test(file, () => {
      const pins = pinsOf(file)
      assert.ok(pins.length > 0)
      for (const pin of pins) {
        const o = PINNED[pin.id]
        assert.ok(o, `no scenario for pin ${pin.id}`)
        const out = stage(o)
        assert.equal(out.confirmed, pin.expected.confirmed, pin.id)
        assert.equal(reasonOf(out), pin.expected.reason, pin.id)
      }
    })
})

describe('DJ-BHW S2 paired TPs: body-keyed blind writes confirm on the body_swap peer twin', () => {
  test('form and JSON map-key FK re-links credit typed_intent at the stage', () => {
    for (const probe of [FORM_RELINK, JSON_RELINK]) {
      const out = stage(relinked(probe))
      assert.deepEqual(out, {
        confirmed: true,
        credit: { kind: 'typed_intent', column: 'assignee_id' },
      })
    }
  })

  test('form and JSON map-key deletes credit the row going absent', () => {
    for (const probe of [FORM_DELETE, JSON_DELETE])
      assert.deepEqual(stage(deleted(probe)), { confirmed: true, credit: { kind: 'delete' } })
  })

  test('the kernel route confirms every body-keyed shape under planted-row custody', () => {
    for (const o of [
      relinked(FORM_RELINK),
      relinked(JSON_RELINK),
      deleted(FORM_DELETE),
      deleted(JSON_DELETE),
    ]) {
      const r = settle(o)
      assert.equal(r.confirmed, true, r.ok ? '' : JSON.stringify(r.unsat))
      assert.equal(r.ok && r.evidence.effect, 'typed_state_delta')
    }
  })

  test('the kernel route still fails closed without the planted-row premise', () => {
    const r = createKernel().evaluateCausalProof(scenario(relinked(FORM_RELINK), false).req)
    assert.equal(r.confirmed, false)
  })

  test('the cross-tenant classifier discharges the peer control on the typed body_swap twin', () => {
    const { p, arm } = sealed(relinked(FORM_RELINK))
    const control = {
      kind: 'canonical_op_denied',
      ctrl: arm('outsider'),
      peerOwn: arm('peerOwn'),
      tenancy: 'cross_tenant',
    } as const
    const v = classifyCrossTenantControl(p, control, arm('probe'), SERVED_2XX_ONLY, BODY_SWAP)
    assert.deepEqual(v, { kind: 'discharged', control: 'canonical_op_denied' })
    assert.equal(
      assessForgeryPlaneCustody(p, arm('outsider'), arm('probe'), BODY_SWAP).kind,
      'session_plane',
    )
  })
})

describe('DJ-BHW S2 addressing: only a unique high-entropy body map key addresses (probeAddressSlot)', () => {
  const slotOf = (probe: Raw, pk: string = PK) => {
    const { arm } = sealed({ probe })
    // A request side that is not whole (a duplicate form key) never decodes: it addresses nothing either.
    const values = probeRequestValues(arm('probe'))
    return values === null ? null : probeAddressSlot(values, pk)
  }

  test('a path-addressed write keeps the target slot; form and JSON keys carry their carrier and child keys', () => {
    assert.deepEqual(
      slotOf(wire(ACTOR, 'PATCH', `/api/records/${PK}`, 200, json({ exported: true }))),
      { kind: 'target' },
    )
    assert.deepEqual(slotOf(FORM_RELINK), {
      kind: 'body_key',
      carrier: { plane: 'form_key', containerKey: 'records', keyIndex: 1 },
      childKeys: ['assignee_id'],
    })
    assert.deepEqual(slotOf(JSON_RELINK), {
      kind: 'body_key',
      carrier: { plane: 'body_json_key', parentPointer: '/records' },
      childKeys: ['assignee_id'],
    })
  })

  test('a small decimal key, a query bracket key or a duplicate key plane never addresses', () => {
    assert.equal(slotOf(post(form('records[42][assignee_id]=x')), '42'), null)
    assert.equal(slotOf(post(form('op=remove'), `${BULK}?records[${PK}][op]=remove`)), null)
    assert.equal(slotOf(post(form(`records[${PK}][op]=a&records[${PK}][op]=b`))), null)
  })

  test('clean twin: the key again at a value, or beside a second high-entropy object, is ambiguous', () => {
    const again = relinked(post(form(`records[${PK}][assignee_id]=${ASSIGNEE_1}&ref=${PK}`)))
    assert.equal(reasonOf(stage(again)), 'db_row_diff_target_ambiguous')
    const beside = relinked(
      post(form(`records[${PK}][assignee_id]=${ASSIGNEE_1}&list_id=${ACTOR_PK}`)),
    )
    assert.equal(reasonOf(stage(beside)), 'db_row_diff_target_ambiguous')
    const linked = relinked(post(form(`product_id=${PK}&assignee_id=${ASSIGNEE_1}`), '/api/orders'))
    assert.equal(reasonOf(stage(linked)), 'db_row_diff_target_unobserved')
  })

  test('Rule E: a lone whole body value addresses (bodyValueAddressSlot) yet a canary-less relink never credits', () => {
    const lone = post(form(`product_id=${PK}`), '/api/orders')
    const { arm } = sealed({ probe: lone })
    const values = probeRequestValues(arm('probe'))
    assert.ok(values !== null)
    assert.equal(probeAddressSlot(values, PK), null)
    assert.deepEqual(bodyValueAddressSlot(values, PK), {
      kind: 'body_value',
      at: 'form:product_id',
    })
    assert.equal(reasonOf(stage(relinked(lone))), 'db_row_diff_unattributed_change')
    const linked = post(form(`product_id=${PK}&assignee_id=${ASSIGNEE_1}`), '/api/orders')
    const beside = probeRequestValues(sealed({ probe: linked }).arm('probe'))
    assert.ok(beside !== null)
    assert.equal(bodyValueAddressSlot(beside, PK), null)
  })

  test('clean twin: a child cell naming another tenant row in s0 is ambiguous (subtree scan)', () => {
    const intoPeer: Cells = { ...BASE, assignee_id: ['uuid', PEER_PK] }
    const o: Scenario = {
      probe: post(form(`records[${PK}][assignee_id]=${PEER_PK}`)),
      target: { s2: intoPeer, s3: intoPeer },
    }
    assert.equal(reasonOf(stage(o)), 'db_row_diff_target_ambiguous')
  })
})

describe('DJ-BHW S2 subtree containment: a typed credit binds only the addressed key own child cell', () => {
  const AMOUNT: Cells = { ...BASE, amount: ['signed_int', '250'] }

  test('clean twin: a top-level sibling field never credits the keyed row', () => {
    const o: Scenario = {
      probe: post(form(`records[${PK}][note]=x&amount=250`)),
      target: { s2: AMOUNT, s3: AMOUNT },
    }
    assert.equal(reasonOf(stage(o)), 'db_row_diff_unattributed_change')
  })

  test('clean twin: a low-entropy value in the addressed child cell never credits alone', () => {
    const o: Scenario = {
      probe: post(form(`records[${PK}][amount]=250`)),
      target: { s2: AMOUNT, s3: AMOUNT },
    }
    assert.equal(reasonOf(stage(o)), 'db_row_diff_unattributed_change')
  })

  test('clean twin: a high-entropy value under another child name never credits the changed column', () => {
    const o = relinked(post(form(`records[${PK}][reviewer_id]=${ASSIGNEE_1}`)))
    assert.equal(reasonOf(stage(o)), 'db_row_diff_unattributed_change')
  })
})

describe('DJ-BHW S2 principal-echo: the body_swap twin custody fails closed on every forgery-plane spoof', () => {
  const custodyOf = (o: Scenario, twin?: CrossTenantPeerTwin) => {
    const { p, arm } = sealed(o)
    const control = {
      kind: 'canonical_op_denied',
      ctrl: arm('outsider'),
      peerOwn: arm('peerOwn'),
      tenancy: 'cross_tenant',
    } as const
    const v =
      twin === undefined
        ? classifyCrossTenantControl(p, control, arm('probe'), SERVED_2XX_ONLY)
        : classifyCrossTenantControl(p, control, arm('probe'), SERVED_2XX_ONLY, twin)
    const custody = assessForgeryPlaneCustody(p, arm('outsider'), arm('probe'), twin)
    return { verdict: v, custody }
  }
  const rejectedWith = (v: ReturnType<typeof custodyOf>['verdict']): string =>
    v.kind === 'rejected' ? v.reject.reason : v.kind

  test('(a) a same-path twin changing only a comment, or swapping a wrong id, is control_forgery_plane_unproven', () => {
    for (const id of ['comment-diff-peer-twin', 'wrong-id-peer-twin']) {
      const { verdict, custody } = custodyOf(PINNED[id]!, BODY_SWAP)
      assert.equal(rejectedWith(verdict), 'control_forgery_plane_unproven', id)
      assert.deepEqual(
        custody,
        { kind: 'unproven', code: 'control_forgery_plane_unproven', carrier: null },
        id,
      )
    }
  })

  test('(b) a same-path body_swap twin on another non-credential header plane is control_replays_probe_echo', () => {
    const { verdict, custody } = custodyOf(PINNED['header-drift-peer-twin']!, BODY_SWAP)
    assert.equal(rejectedWith(verdict), 'control_replays_probe_echo')
    assert.equal(custody.kind === 'unproven' && custody.code, 'control_replays_probe_echo')
  })

  test('(c) a non-whole twin body, or an omitted body_swap twin, is control_forgery_plane_unproven', () => {
    const lossy = custodyOf(PINNED['truncated-peer-twin-body']!, BODY_SWAP)
    assert.equal(rejectedWith(lossy.verdict), 'control_forgery_plane_unproven')
    for (const twin of [undefined, { kind: 'path' } as const]) {
      const omitted = custodyOf(relinked(FORM_RELINK), twin)
      assert.equal(rejectedWith(omitted.verdict), 'control_forgery_plane_unproven')
      assert.equal(
        omitted.custody.kind === 'unproven' && omitted.custody.code,
        'control_forgery_plane_unproven',
      )
    }
  })

  test('a body_swap twin naming one id twice, or a low-entropy id, never proves custody', () => {
    // F1: each peer twin really swaps in the twin's own `peerPk`, so the distinct / valid-id guard is the one judged.
    for (const peerPk of [PK, '42']) {
      const o: Scenario = { ...relinked(FORM_RELINK), peerOwn: p => swapRun(p, peerPk) }
      const twin = { kind: 'body_swap', targetPk: PK, peerPk } as const
      assert.equal(rejectedWith(custodyOf(o, twin).verdict), 'control_forgery_plane_unproven')
      const { p, arm } = sealed(o)
      assert.equal(
        bodySwapCapability(p, arm('peerOwn'), arm('probe'), arm('outsider'), twin),
        false,
      )
    }
    // The low-entropy twin differs from a confirming one ONLY in the id: every other guard holds on its bytes.
    const low = sealed({ ...relinked(FORM_RELINK), peerOwn: p => swapRun(p, '42') })
    const raw = (id: string) =>
      low.p.view.read(low.p.view.rawBodyText(low.arm(id).ref, 'request') as never)
    assert.equal(raw('peerOwn'), String(raw('probe')).replaceAll(PK, '42'))
  })

  test('a body_swap peerOwn on another request target never stands for the twin', () => {
    const o: Scenario = {
      ...relinked(FORM_RELINK),
      peerOwn: p => ({ ...swapRun(p), pathAndQuery: `${BULK}?v=2` }),
    }
    assert.equal(reasonOf(stage(o)), 'db_row_diff_control_not_denied')
    assert.equal(rejectedWith(custodyOf(o, BODY_SWAP).verdict), 'control_forgery_plane_unproven')
  })
})

describe('DJ-BHW F1 P1-3: every body_swap guard rejects on its own (non-short-circuited)', () => {
  const CSRF = `[redacted:csrf:peer:x-csrf-token#sha256-${'a'.repeat(64)}]`
  const swap = (o: Scenario, ctrl = 'outsider'): boolean => {
    const { p, arm } = sealed(o)
    return bodySwapCapability(p, arm('peerOwn'), arm('probe'), arm(ctrl), BODY_SWAP)
  }
  const custody = (o: Scenario, ctrl: string): string => {
    const { p, arm } = sealed(o)
    const c = assessForgeryPlaneCustody(p, arm(ctrl), arm('probe'), BODY_SWAP)
    return c.kind === 'unproven' ? c.code : c.kind
  }
  // `prior-1`: the peer's denied PUT of the bulk route; `prior-2`: principal_b's denied POST of it.
  const ctrls: Scenario = {
    ...relinked(FORM_RELINK),
    prior: [
      wire(PEER, 'PUT', BULK, 403, form(`records[${PEER_PK}][assignee_id]=${ASSIGNEE_1}`)),
      wire(OWNER, 'POST', BULK, 403, form(`records[${PEER_PK}][assignee_id]=${ASSIGNEE_1}`)),
    ],
  }

  test('positive control: the unmodified twin satisfies every guard', () => {
    assert.equal(swap(relinked(FORM_RELINK)), true)
    assert.equal(swap(ctrls), true)
    assert.equal(custody(relinked(FORM_RELINK), 'outsider'), 'session_plane')
  })

  test('(1) a broker CSRF placeholder on the peer write is control_forgery_plane_unproven', () => {
    const o: Scenario = {
      ...relinked(FORM_RELINK),
      peerOwn: p => {
        const own = swapRun(p)
        return { ...own, requestHeaders: { ...own.requestHeaders, 'x-csrf-token': CSRF } }
      },
    }
    assert.equal(swap(o), false)
    assert.equal(custody(o, 'outsider'), 'control_forgery_plane_unproven')
  })

  test('(2) a control of another method than the peer write is control_forgery_plane_unproven', () => {
    assert.equal(swap(ctrls, 'prior-1'), false)
    assert.equal(custody(ctrls, 'prior-1'), 'control_forgery_plane_unproven')
  })

  test('(3) a control of another principal than the peer write is control_forgery_plane_unproven', () => {
    assert.equal(swap(ctrls, 'prior-2'), false)
    assert.equal(custody(ctrls, 'prior-2'), 'control_forgery_plane_unproven')
  })

  test('(4) an unserved peer write is control_forgery_plane_unproven', () => {
    const o: Scenario = {
      ...relinked(FORM_RELINK),
      peerOwn: p => ({ ...swapRun(p), status: 403, responseBody: '{"error":"denied"}' }),
    }
    assert.equal(swap(o), false)
    assert.equal(custody(o, 'outsider'), 'control_forgery_plane_unproven')
  })

  test('(5) occurrence parity: a probe already spelling the peer id never swaps one-for-one', () => {
    const o: Scenario = {
      ...relinked(post(form(`records[${PK}][assignee_id]=${ASSIGNEE_1}&ref=${PEER_PK}`))),
    }
    assert.equal(swap(o), false)
  })
})

describe('DJ-BHW F1 P1-1: a high-entropy parent path segment beside a body key', () => {
  const underParent = (pathId: string): Raw =>
    wire(
      ACTOR,
      'PATCH',
      `/api/containers/${pathId}`,
      200,
      json({ records: { [PK]: { assignee_id: ASSIGNEE_1 } } }),
    )
  const slotOf = (probe: Raw) => {
    const values = probeRequestValues(sealed({ probe }).arm('probe'))
    return values === null ? null : probeAddressSlot(values, PK)
  }

  test('TP: an actor-owned parent container id in the path keeps the body_key slot and confirms', () => {
    assert.deepEqual(slotOf(underParent(PARENT_ID)), {
      kind: 'body_key',
      carrier: { plane: 'body_json_key', parentPointer: '/records' },
      childKeys: ['assignee_id'],
    })
    assert.deepEqual(stage(relinked(underParent(PARENT_ID))), {
      confirmed: true,
      credit: { kind: 'typed_intent', column: 'assignee_id' },
    })
    const r = settle(relinked(underParent(PARENT_ID)))
    assert.equal(r.confirmed, true, r.ok ? '' : JSON.stringify(r.unsat))
  })

  test('clean twin: the path naming the actor own record of the target table is db_row_diff_target_ambiguous', () => {
    const o: Scenario = {
      ...relinked(underParent(ACTOR_PK)),
      extra: [row('records', ACTOR_PK, owned(ACTOR), BASE)],
    }
    assert.equal(reasonOf(stage(o)), 'db_row_diff_target_ambiguous')
  })

  test('clean twin: the path naming principal_b OTHER record of the target table is db_row_diff_target_ambiguous', () => {
    const o: Scenario = {
      ...relinked(underParent(OWNER_OTHER_PK)),
      extra: [row('records', OWNER_OTHER_PK, owned(OWNER), BASE)],
    }
    assert.equal(reasonOf(stage(o)), 'db_row_diff_target_ambiguous')
  })

  test('clean twin: a high-entropy QUERY or body value beside the key still breaks single-object uniqueness', () => {
    const q = wire(
      ACTOR,
      'PATCH',
      `/api/containers?list=${PARENT_ID}`,
      200,
      json({ records: { [PK]: { assignee_id: ASSIGNEE_1 } } }),
    )
    assert.equal(slotOf(q), null)
    assert.equal(reasonOf(stage(relinked(q))), 'db_row_diff_target_ambiguous')
  })
})
