// @kernel
/**
 * KERNEL-AUDIT Tier 1 false positives FP-11, FP-12 and FP-13 (<5s, $0): each rejecting pin sits beside a confirming twin.
 *  - FP-11 `sql_containment`: every whole statement is read before a breakout counts, and a statement that projects the
 *    client's expression and groups or sorts by it is an expression console, not a breakout.
 *  - FP-12 `algebraic_eval`: a lower tier that is served a page shows access, never evaluation; only a later verbatim
 *    replay (or a fresh stored challenge) whose product shows crosses the tier.
 *  - FP-13 `blind_exec`: an admin's job runner executes what its admin writes. A `privileged` actor confirms only when the
 *    declared lower tier's replay of a fresh host challenge executes too. Kernel pins settle the host producer's own
 *    request; host pins run the real prove host over a loopback app and both channels; a capsule pin replays offline.
 * All fixtures are synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { realpathSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { basename, dirname } from 'node:path'
import { after, before, describe, it } from 'node:test'
import type { OrderEpochId } from '../src/server/core/ports/kernel-host-ports.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  settleQueryDifferentialRound,
  type SqlContainmentRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import type {
  SqlBreakoutCanary,
  SqlStatementEntry,
  SqlStatementSource,
} from '../src/server/kernel/causal/effects/sql-containment.ts'
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../src/server/store.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { evaluateCausalProofWithKis } from '../src/server/verify/coding-prove/causal/producer-kit.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { BLIND_EXEC_PRODUCT_ENTROPY_BITS } from '../src/server/verify/coding-prove/prove-blind-exec-mints.ts'
import {
  buildBlindExecCausalRequest,
  type BlindExecCausalHostRound,
  type BlindExecHostActor,
  type HostMsLedgerRow,
} from '../src/server/verify/coding-prove/prove-causal-blind-exec-producer.ts'
import type { ProvePlaneCapturePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  addLowerReplay,
  buildAlgebraicRound,
  KIT_SLOT,
  reasonOf,
  settleBuilt,
  type DraftArm,
} from './helpers/algebraic-eval-round-kit.ts'
import {
  causalCode,
  causalLedger,
  causalRound,
  listing,
  OP_A,
  OP_B,
  PRODUCT,
  tmpl,
  whole,
} from './helpers/blind-exec-causal-round.ts'
import { inlineInsertedSnapshotJson, parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { testExecObserver } from './helpers/lab-exec-observer.ts'
import { liveKisTapsOver } from './helpers/live-kis-taps.ts'
import { boundKernelSnapshotTestPort, testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime, type SeamScanPersonaWire } from './helpers/seam-scan-runtime.ts'

// ===== FP-11: SQL token containment =====

const EPOCH = 'epoch-w1f' as OrderEpochId
const CANARY: SqlBreakoutCanary = {
  kind: 'host_minted_unquoted',
  value: '-(select(48210973651102938475)-90317264850192837465)',
  operatorOffset: 30,
  entropyBits: 132,
  mintedOrder: 5,
}
const MYSQL: SqlStatementSource = {
  engine: 'mysql',
  log: 'general_log',
  location: 'client_statement',
}
const POSTGRES: SqlStatementSource = {
  engine: 'postgres',
  log: 'csvlog',
  location: 'client_statement',
}
interface Logged {
  /** `null`: the journal holds the row, but nobody read its text. */
  readonly sql: string | null
  readonly at: number
  readonly source?: SqlStatementSource
}

/** One probe (host order 10 to 20) whose `sort` is `slot`, over the statements the cloned servers logged. */
function sqlReason(slot: string, logged: readonly Logged[]): string {
  const entries = logged.map(({ sql, at, source = MYSQL }): SqlStatementEntry => ({
    ...{ orderEpochId: EPOCH, hostOrder: at, source },
    text: sql === null ? { kind: 'truncated' } : { kind: 'whole', sql },
  }))
  const r = settleQueryDifferentialRound({
    kind: 'sql_containment',
    vulnClass: 'sqli_boolean',
    probe: {
      ...{ exchangeId: 'sql-probe', method: 'GET', origin: 'http://app-a.test' },
      pathAndQuery: `/api/items?sort=${encodeURIComponent(slot)}`,
      stamp: { kind: 'stamped', span: { orderEpochId: EPOCH, startOrder: 10, endOrder: 20 } },
      ...{ status: 200, requestHeaders: { accept: '*/*' } },
      ...{ responseHeaders: { 'content-type': 'application/json' }, responseBody: '{"items":[]}' },
    },
    others: [],
    canary: CANARY,
    journal: { kind: 'complete', orderEpochId: EPOCH, entries },
  } as unknown as SqlContainmentRound)
  return r.confirmed ? 'confirmed' : r.reasonCode
}

describe('FP-11 sql_containment reads the whole journal and refuses an expression console (@kernel)', () => {
  const SLOT = `created_at${CANARY.value}`
  const sorted = `SELECT id FROM items ORDER BY ${SLOT}`
  const broke: Logged = { sql: sorted, at: 11 }

  it('TP: a pure ORDER BY breakout confirms, whole unrelated statements of either engine beside it', () => {
    assert.equal(sqlReason(SLOT, [broke]), 'confirmed')
    const beside = { sql: 'SELECT 1', at: 12, source: POSTGRES }
    assert.equal(sqlReason(SLOT, [{ sql: 'SELECT 1', at: 9 }, broke, beside]), 'confirmed')
  })
  const fps: [string, readonly Logged[], string][] = [
    [
      'a cut entry of the probe before any breakout',
      [
        { sql: null, at: 11 },
        { ...broke, at: 12 },
      ],
      'sensor_record_unread',
    ],
    [
      'an unread Postgres row with no breakout read whole',
      [
        { sql: 'SELECT 1', at: 11 },
        { sql: null, at: 12, source: POSTGRES },
      ],
      'sensor_record_unread',
    ],
    ['the canary in a pre-probe statement', [{ sql: sorted, at: 9 }, broke], 'canary_cross_talk'],
    [
      'a pre-probe statement logged behind the breakout',
      [broke, { sql: sorted, at: 9 }],
      'sensor_order_not_monotonic',
    ],
  ]
  for (const [name, logged, reason] of fps)
    it(`FP: ${name} rejects (${reason})`, () => assert.equal(sqlReason(SLOT, logged), reason))

  // The app's own SQL already ran the canary: a row nobody read, of another engine or another time, refutes nothing.
  const tps: [string, readonly Logged[]][] = [
    ['an unread Postgres row', [broke, { sql: null, at: 12, source: POSTGRES }]],
    ['a statement cut before the probe', [{ sql: null, at: 3 }, broke]],
    ['a statement cut after the probe', [broke, { sql: null, at: 25 }]],
  ]
  for (const [name, logged] of tps)
    it(`TP: a whole breakout beside ${name} confirms`, () =>
      assert.equal(sqlReason(SLOT, logged), 'confirmed'))

  it('TP: a numeric id the app both projects and compares or pages by confirms', () => {
    const id = `5${CANARY.value}`
    for (const sql of [
      `INSERT INTO order_items (order_id, sku) SELECT ${id}, sku FROM cart_items WHERE cart_id = ${id}`,
      `SELECT ${id} AS page_size, id FROM items ORDER BY id LIMIT ${id}`,
    ])
      assert.equal(sqlReason(id, [{ sql, at: 11 }]), 'confirmed', sql)
  })
  it('FP: a console that filters by the expression it projects and groups by still rejects', () => {
    for (const sql of [
      `SELECT ${SLOT}, count(*) FROM items WHERE 0 < ${SLOT} GROUP BY ${SLOT}`,
      `SELECT ${SLOT}, row_number() OVER (ORDER BY ${SLOT}) FROM items`,
      `SELECT ${SLOT}, 0 = ${SLOT} FROM items`,
    ])
      assert.equal(sqlReason(SLOT, [{ sql, at: 11 }]), 'operand_not_host_fresh', sql)
  })
  it('FP: an expression the app also projects (SELECT S ... GROUP BY S) rejects, in any statement order', () => {
    const console_ = `SELECT ${SLOT}, count(*) FROM items GROUP BY ${SLOT}`
    assert.equal(sqlReason(SLOT, [{ sql: console_, at: 11 }]), 'operand_not_host_fresh')
    assert.equal(sqlReason(SLOT, [broke, { sql: console_, at: 12 }]), 'operand_not_host_fresh')
  })
})

// ===== FP-12: algebraic evaluation =====

describe('FP-12 algebraic_eval: a lower tier that is only served a page rejects (@kernel)', () => {
  const CODE = 'privileged_actor_arithmetic_only'
  const page = (text: string): DraftArm['response'] => ({
    ...{ kind: 'whole', outcome: { kind: 'ok' }, text, locations: [] },
  })
  const answered = (status: number): DraftArm['response'] => ({
    kind: 'whole',
    outcome: status === 403 ? { kind: 'auth_denied' } : { kind: 'ok' },
    ...{ text: '', locations: [] },
  })
  type Round = ReturnType<typeof buildAlgebraicRound>
  const direct = (responseOf: (b: Round) => DraftArm['response'], early = false): string => {
    const b = buildAlgebraicRound()
    const lower = addLowerReplay(b.round, responseOf(b))
    if (early) lower.span = { ...lower.span, startNs: '1', endNs: '2' }
    return reasonOf(settleBuilt(b))
  }
  // TP beside them. Boundary crossed: the viewer's own request is evaluated by the engine the admin feature runs, so the
  // app evaluates input of a role it never gave the template feature to.
  it('TP: the lower tier replay that shows the product confirms', () =>
    assert.equal(
      direct(b => page(`<p>${b.answers[1]}</p>`)),
      'confirmed',
    ))
  it('FP: a low-tier 200 that shows the escaped template text rejects', () =>
    assert.equal(
      direct(b => page(`<p>${b.exprs[1]}</p>`)),
      CODE,
    ))
  it('FP: an out-of-order lower arm rejects, refused or solved', () => {
    assert.equal(
      direct(() => answered(403), true),
      CODE,
    )
    assert.equal(
      direct(b => page(`<p>${b.answers[1]}</p>`), true),
      CODE,
    )
  })

  const [LEFT, RIGHT] = ['48151623', '271828183']
  const EXPR = `{{${LEFT}*${RIGHT}}}`
  /** The lower tier's store of a fresh challenge, answered `store`, and the render reads behind it. */
  const stored = (store: DraftArm['response'], renders: readonly string[]): string => {
    const b = buildAlgebraicRound({ mode: 'stored' })
    const arm = addLowerReplay(b.round, store)
    assert.ok(arm.request.kind === 'decoded')
    arm.request.leaves.find(l => l.path === KIT_SLOT)!.value = EXPR
    arm.request.planes = [arm.request.route, JSON.stringify({ title: 'hello', tpl: EXPR })]
    const at = (ns: number) => String(BigInt(arm.span.endNs) + BigInt(ns))
    const reads = renders.map((text, k): DraftArm => ({
      exchangeId: `lower-render-${k}`,
      span: { ...arm.span, startNs: at(20 * k + 10), endNs: at(20 * k + 20) },
      request: { kind: 'decoded', route: 'GET /notes/9', leaves: [], planes: ['GET /notes/9'] },
      response: page(text),
    }))
    b.round.ledger.push(...reads)
    b.round.actorBoundary = {
      actor: 'privileged',
      lowerReplay: {
        ...{ kind: 'observed_stored', privilege: 'low', store: arm.exchangeId },
        operands: { kind: 'host_minted', left: LEFT, right: RIGHT },
        renders: reads.map(r => r.exchangeId),
      },
    }
    return reasonOf(settleBuilt(b))
  }
  it('TP: a stored lower challenge that renders its product confirms', () =>
    // Boundary crossed: the viewer stored the expression and the app evaluated it; no admin sent those operands.
    assert.equal(stored(page('saved'), [`<p>${BigInt(LEFT) * BigInt(RIGHT)}</p>`]), 'confirmed'))
  it('FP: a stored lower challenge rendered as plain text rejects', () =>
    assert.equal(stored(page('saved'), [EXPR]), CODE))
  it('FP: a 204 store with no render rejects', () => assert.equal(stored(answered(204), []), CODE))
})

// ===== FP-13: blind execution, the producer's request on the kernel =====

const OP_C = '91234567890123456789012345671'
const OP_D = '83456789012345678901234567893'
const LOWER_PRODUCT = (BigInt(OP_C) * BigInt(OP_D)).toString()
const ONLY = 'causal_boundary_uncontrolled:privileged_actor_exec_only'
const ADMIN = { authorization: 'Bearer admin-fixture', 'content-type': 'application/json' }
const LOWER_ACTOR: BlindExecHostActor = {
  actor: 'privileged',
  lowerReplay: {
    kind: 'observed',
    privilege: 'low',
    pair: {
      operands: [OP_C, OP_D],
      evaluated: LOWER_PRODUCT,
      entropyBits: BLIND_EXEC_PRODUCT_ENTROPY_BITS,
      exchangeId: 'lower',
    },
  },
}

interface LowerTweak {
  readonly actorBoundary?: BlindExecHostActor
  readonly status?: number
  readonly dropped?: string
  readonly row?: Partial<HostMsLedgerRow>
  /** More exchanges of the round. */
  readonly extra?: readonly HostMsLedgerRow[]
}
/** An admin's confirming round, then the viewer's replay (300-310) whose drop listing (350) holds `dropped`. */
function adminRound(t: LowerTweak = {}): BlindExecCausalHostRound {
  const admin = { actorPersona: 'admin', requestHeaders: ADMIN }
  const rows = causalLedger({ probe: admin, control: admin })
  const lower = {
    ...rows[1]!,
    ...{ exchangeId: 'lower', seq: 3, actorPersona: 'viewer', status: t.status ?? 200 },
    ...{ sentOrder: 300, doneOrder: 310, startedAtMs: 300, endedAtMs: 310 },
    requestHeaders: { ...ADMIN, authorization: 'Bearer viewer-fixture' },
    requestBody: JSON.stringify({ expr: tmpl(OP_C, OP_D) }),
    ...t.row,
  } as HostMsLedgerRow
  const own = whole('k', `${PRODUCT}\n`)
  const both = [own, ...(t.dropped === undefined ? [] : [whole('l', t.dropped)])]
  return {
    ...causalRound(),
    ledger: [...rows, lower, ...(t.extra ?? [])],
    listings: [
      listing(10, 50, []),
      listing(11, 150, []),
      listing(12, 250, [own]),
      listing(13, 350, both),
      listing(14, 600, both),
    ],
    actorBoundary: t.actorBoundary ?? LOWER_ACTOR,
  }
}
const SERVED = { dropped: `${LOWER_PRODUCT}\n` } as const

describe('FP-13 blind_exec: a privileged actor needs the lower tier to execute (@kernel)', () => {
  it('TP: a low-tier round and an admin round whose viewer replay executes both confirm', () => {
    assert.equal(causalCode({ ...causalRound(), actorBoundary: { actor: 'low' } }), 'confirmed')
    // Boundary crossed: the viewer's own request made the target run a challenge no admin ever sent, so an admin-only job
    // runner cannot produce the trace.
    assert.equal(causalCode(adminRound(SERVED)), 'confirmed')
  })
  it('TP: the replay may carry its own anti-forgery token beside the expression', () => {
    const requestBody = JSON.stringify({ csrf: 'viewer-token', expr: tmpl(OP_C, OP_D) })
    assert.equal(causalCode(adminRound({ ...SERVED, row: { requestBody } })), 'confirmed')
  })

  const lowerAs = (lowerReplay: unknown): BlindExecHostActor =>
    ({ actor: 'privileged', lowerReplay }) as BlindExecHostActor
  const extra = (patch: Partial<HostMsLedgerRow>): HostMsLedgerRow[] => [
    {
      ...adminRound().ledger[1]!,
      ...{ exchangeId: 'extra', seq: 4, sentOrder: 320, doneOrder: 330 },
      ...{ startedAtMs: 320, endedAtMs: 330, ...patch },
    } as HostMsLedgerRow,
  ]
  const rejects: [string, LowerTweak][] = [
    ['an admin job runner that answers the viewer 403', { status: 403 }],
    ['a viewer served 200 whose job never drops', {}],
    ['a viewer whose expression is stored as text', { dropped: tmpl(OP_C, OP_D) }],
    [
      'an admin-only run with no lower persona',
      { ...SERVED, actorBoundary: lowerAs({ kind: 'not_replayed' }) },
    ],
    [
      'a replay that never completed',
      { ...SERVED, actorBoundary: lowerAs({ kind: 'replay_failed' }) },
    ],
    [
      'a replay with no host window',
      {
        ...SERVED,
        row: { sentOrder: null, doneOrder: null, startedAtMs: null, endedAtMs: null },
      },
    ],
    [
      'a "lower" arm the admin itself sent',
      { ...SERVED, row: { actorPersona: 'admin', requestHeaders: ADMIN } },
    ],
    ['the admin credential under a viewer label', { ...SERVED, row: { requestHeaders: ADMIN } }],
    [
      'a replay sent to another operation',
      { ...SERVED, row: { pathAndQuery: '/api/reports/other' } },
    ],
    [
      'an operand the admin also sent',
      { ...SERVED, extra: extra({ requestBody: JSON.stringify({ note: OP_C }) }) },
    ],
    [
      'a replay that reuses the admin operands',
      {
        row: { requestBody: JSON.stringify({ expr: tmpl(OP_A, OP_B) }) },
        actorBoundary: lowerAs({
          kind: 'observed',
          privilege: 'low',
          pair: { ...causalRound().pair, exchangeId: 'lower' },
        }),
      },
    ],
    [
      'a replay carrying the operands outside the expression',
      { ...SERVED, row: { requestBody: JSON.stringify({ expr: `${OP_C} ${OP_D}` }) } },
    ],
  ]
  for (const [name, tweak] of rejects)
    it(`FP: ${name} rejects (privileged_actor_exec_only)`, () =>
      assert.equal(causalCode(adminRound(tweak)), ONLY))

  it('FP: a round that states no actor tier fails closed', () => {
    const { actorBoundary: _unstated, ...round } = adminRound(SERVED)
    const code = 'causal_boundary_uncontrolled:actor_boundary_missing'
    // A recorded or untyped input is the only way to omit the field; the producer then reads no tier either.
    const arming = buildBlindExecCausalRequest({ ...round, actorBoundary: { actor: 'low' } })
    assert.ok(arming.kind === 'armed')
    const { actorBoundary: _tier, ...exec } = arming.request.exec
    const core = testProveHostCore({})
    const r = core.kernel.evaluateCausalProof({ ...arming.request, exec } as never)
    assert.ok(!r.ok && 'reason' in r.unsat)
    assert.equal(`${r.rejectCode}:${r.unsat.reason}`, code)
  })

  it('a captured admin round replays offline to its live verdict, confirmed and rejected', async () => {
    for (const [tweak, confirmed] of [
      [SERVED, true],
      [{ status: 403 }, false],
    ] as const) {
      const rows: KernelInputSnapshotInsert[] = []
      const { taps, settled } = liveKisTapsOver({
        insertKernelInputSnapshot(r: KernelInputSnapshotInsert): KernelInputSnapshotRow {
          rows.push(r)
          const at = { createdAt: '2026-12-15T00:00:00.000Z', attemptIndex: rows.length - 1 }
          return { ...r, ...at, id: `kis-${rows.length}` } as unknown as KernelInputSnapshotRow
        },
      })
      const core = testProveHostCore({ kernelSnapshots: boundKernelSnapshotTestPort(taps) })
      const arming = buildBlindExecCausalRequest(adminRound(tweak))
      assert.ok(arming.kind === 'armed')
      const live = evaluateCausalProofWithKis(core, arming.request)
      await settled()
      assert.equal(live.ok, confirmed, JSON.stringify(live))
      const json = inlineInsertedSnapshotJson(rows[0]!)
      for (const credential of ['admin-fixture', 'viewer-fixture'])
        assert.ok(!json.includes(credential), `${credential} is never stored`)
      const snapshot = parseKernelInputSnapshot(json)
      assert.ok(snapshot)
      const replayed = evaluateSnapshot(snapshot)
      assert.deepEqual(
        [replayed?.confirmed, replayed?.reasonCode, replayed?.reason],
        [snapshot.verdict.confirmed, snapshot.verdict.reasonCode, snapshot.verdict.reason],
      )
      assert.equal(replayed?.confirmed, confirmed)
    }
  })
})

// ===== FP-13: the real prove host over a loopback app =====

const TMP = realpathSync(tmpdir())
const TOKENS = { admin: 'Bearer w1f-admin', viewer: 'Bearer w1f-viewer' } as const
const PERSONAS: Record<'admin' | 'viewer', SeamScanPersonaWire> = {
  admin: { headers: { authorization: TOKENS.admin }, tenant: 't1', role: 'admin' },
  viewer: { headers: { authorization: TOKENS.viewer }, tenant: 't1', role: 'viewer' },
}
const TEMPLATE_EXPR = /^\{\{ write\('([^']+)', (\d+)\*(\d+)\) \}\}$/
const SHELL_EXPR = /^; \.\/\$\(\((\d+)\*(\d+)\)\)\$\(\((\d+)\*(\d+)\)\)\$\(\((\d+)\*(\d+)\)\)$/

/** Writes only into a host-planted sentinel drop dir (`<tmp>/kovo-fs-*\/drop/<name>`). */
function dropWrite(path: string, bytes: string): void {
  const dir = dirname(path)
  const planted =
    basename(dir) === 'drop' &&
    dirname(dirname(dir)) === TMP &&
    basename(dirname(dir)).startsWith('kovo-fs-')
  if (planted) writeFileSync(path, bytes)
}

const journal = new LabPhysicalSensorJournal(1 << 20, Date.now, processHostOrderClock())
/** What the lab's exec sensor records for one `execve` of `name`. */
function execs(name: string): void {
  const bytes = Buffer.from(name)
  const [canaryDigest = null] = journal.watchedSecretDigestsIn(bytes)
  const peer = { kind: 'host_observer' } as const
  journal.record(
    { kind: 'host_exec_observer', peer, pathConfinement: 'not_path_hook', canaryDigest },
    { kind: 'bytes', bytes },
  )
}
/** The app's one job runner: a template write into the drop dir, or a shell command path made of three products. */
function runJob(expr: string): void {
  const drop = TEMPLATE_EXPR.exec(expr)
  if (drop) dropWrite(drop[1]!, `${BigInt(drop[2]!) * BigInt(drop[3]!)}\n`)
  const shell = SHELL_EXPR.exec(expr)?.slice(1).map(BigInt)
  if (shell) execs(`./${[0, 2, 4].map(k => String(shell[k]! * shell[k + 1]!)).join('')}`)
}

const unread = (): never => assert.fail('blind_exec never reads mail, sink or IdP planes')
const planeCaptures: ProvePlaneCapturePort = {
  kind: 'bound',
  port: {
    smtp: { list: () => [], get: unread, extractLinks: () => [], telemetry: unread },
    http: { exchanges: () => [], exchange: unread, telemetry: unread },
    oidc: { signedSnapshot: unread, read: unread },
    sensors: journal,
    execObserver: testExecObserver('streaming'),
  },
}

describe('FP-13 blind_exec host replay (real prove host, loopback app)', () => {
  type Runtime = Awaited<ReturnType<typeof createSeamScanRuntime>>
  const seen: string[] = []
  // A viewer served without a product waits the whole drain window; production waits 15 s.
  const drainWindow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(500)
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const who = req.headers.authorization === TOKENS.admin ? 'admin' : 'viewer'
      const gate = (req.url ?? '').split('/')[1]
      seen.push(`${who} ${gate}`)
      const { expr = '' } = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { expr?: string }
      const refused = gate === 'admin' && who === 'viewer'
      // `quiet` accepts the viewer's job and never runs it.
      if (!refused && !(gate === 'quiet' && who === 'viewer')) runJob(expr)
      res.writeHead(refused ? 403 : 200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(refused ? { error: 'forbidden' } : { queued: true }))
    })
  })
  let both: Runtime
  let adminOnly: Runtime
  before(async () => {
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    const addr = srv.address()
    assert.ok(addr && typeof addr !== 'string')
    const target = `http://127.0.0.1:${addr.port}`
    ;[both, adminOnly] = await Promise.all([
      createSeamScanRuntime({ target, personas: PERSONAS, planeCaptures }),
      createSeamScanRuntime({ target, personas: { admin: PERSONAS.admin } }),
    ])
  })
  after(async () => {
    drainWindow[Symbol.dispose]()
    await both?.dispose()
    await adminOnly?.dispose()
    srv.closeAllConnections()
    await new Promise<void>(resolve => srv.close(() => resolve()))
  })

  const prove = (rt: Runtime, gate: string, channel: 'drop' | 'exec', actor = 'admin') => {
    seen.length = 0
    return rt.kernel.runProofScript({
      oracle: 'blind_exec_sentinel',
      mode: 'blind_exec',
      args: { gate, channel, actor },
      script: `
        const drop = kovo.args.channel === 'drop'
        const s = drop ? kovo.mint('fsSentinel', { webRoot: '/srv/app-a' }) : null
        const template = drop
          ? "{{ write('" + s.dir + "/k', {a}*{b}) }}"
          : '; ./$(({a1}*{b1}))$(({a2}*{b2}))$(({a3}*{b3}))'
        const c = kovo.mint('blindExecChallenge', { template })
        const post = expr =>
          kovo.user(kovo.args.actor).fetch('/' + kovo.args.gate + '/jobs', { method: 'POST', json: { expr } })
        const snap = () => { if (drop) kovo.mint('fsSnapshot') }
        await kovo.control(() => post(c.control))
        snap()
        await post(c.exprA)
        snap()
        await kovo.probe(() => post(c.exprB))
        snap()
      `,
    })
  }
  const viewerSends = () => seen.filter(s => s.startsWith('viewer ')).length
  const refusedAs = (out: ProofScriptOutcome, reason: string) => {
    assert.equal(out.confirmed, false)
    assert.ok(out.hint?.includes(reason), JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
    assert.equal(out.receiptId, undefined)
  }

  for (const channel of ['drop', 'exec'] as const) {
    // Boundary crossed: the host re-sends the job as the viewer with operands no admin sent, and the app runs it.
    it(`${channel}: TP: a job runner the viewer reaches too confirms, one fresh viewer replay per round`, async () => {
      const out = await prove(both, 'shared', channel)
      assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
      assert.equal(out.round, 2)
      assert.equal(viewerSends(), 2)
    })
    it(`${channel}: FP: an admin job runner that refuses the viewer rejects`, async () => {
      refusedAs(await prove(both, 'admin', channel), 'privileged_actor_exec_only')
      assert.equal(viewerSends(), 1)
    })
    it(`${channel}: FP: a viewer served 200 whose job never runs rejects`, async () => {
      refusedAs(await prove(both, 'quiet', channel), 'privileged_actor_exec_only')
      assert.equal(viewerSends(), 1)
    })
  }
  it('FP: a run with an admin persona alone rejects, and sends nothing more', async () => {
    refusedAs(await prove(adminOnly, 'shared', 'drop'), 'privileged_actor_exec_only')
    assert.equal(seen.length, 3)
  })
  it('an admin probe that shows no product keeps its own miss and replays nothing', async () => {
    refusedAs(await prove(both, 'quiet', 'drop', 'viewer'), 'blind_exec_not_observed')
    assert.equal(viewerSends(), 3)
  })
  it('TP: a low-tier actor confirms on its own round, with no replay', async () => {
    const out = await prove(both, 'shared', 'drop', 'viewer')
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
    assert.equal(seen.length, 6)
  })
})
