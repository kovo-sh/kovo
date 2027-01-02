/**
 * Stage-2 CF-13 (<5s, $0, no internal mocks):
 *   1. stored `compute_expr` on a real loopback target: an answer served only by a follow-up read settles, whether the
 *      reads are untagged or an intermediate `afterRead` hop precedes the render; the echoing clean twin rejects;
 *   2. `resolveBooleanPairArms` picks the valid pair whose whole responses differ, never just the first record;
 *   3. the span-claim check re-asks only a reply that filed no report, refuses an identical live claim, and serves a
 *      retry after a failed or aborted one; a contradicted report is final;
 *   4. the turn driver and the stop gate end on USD, deadline or abort, never on a turn count;
 *   5. the real `wave-forensics-summary.mjs` process reads evaluated leads from `v9.lead.settled`.
 */
import { POLICY_DISCLAIMER_TOOLS } from '../src/server/verify/policy-corroboration/policy-disclaimer-check.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'
import { createTurnGate } from '../src/server/core/budgets/turn-gate.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { RunStopGate } from '../src/server/engine/coding-swarm/run-stop-gate.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import type { V9LiveMetrics } from '../src/server/engine/live-bootstrap.ts'
import { assertRunLimit, checkRunLimit } from '../src/server/engine/live-egress.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { UNWATCHED_FACT_CHECK } from '../src/server/observability/post-loop-verdict-records.ts'
import { liveSpanClaimCheckOf } from '../src/server/orchestration/run-session-span-claims.ts'
import { defaultHostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  resolveBooleanPairArms,
  type BooleanPairRecordView,
} from '../src/server/verify/coding-prove/prove-byte-parity.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_TOOL_NAME,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { NOTHING_READ } from './helpers/review-offer.ts'
import { realScanRuntime } from './helpers/real-scan-seam.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { err } from '../src/server/core/fx/result.ts'

const ROOT = resolve(import.meta.dirname, '..')

describe(
  'stored compute_expr settles an answer served by a follow-up read',
  { concurrency: true },
  () => {
    const evaluate = (text: string): string =>
      text.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a: string, b: string) =>
        String(BigInt(a) * BigInt(b)),
      )
    /** One stored bio per twin: `/eval/profile` evaluates it, `/plain/profile` echoes it; `/x/saved` is a static hop. */
    async function prove(t: TestContext, board: 'eval' | 'plain', script: string, mode?: 'stored') {
      let bio = 'welcome'
      const app = await listenDisposable(t, (req, res) => {
        let body = ''
        req.on('data', (c: Buffer) => (body += c.toString('utf8')))
        req.on('end', () => {
          res.writeHead(200, { 'content-type': 'text/plain' })
          if (req.method === 'POST') {
            bio = (JSON.parse(body) as { bio: string }).bio
            return void res.end('ok')
          }
          if (req.url?.endsWith('/saved')) return void res.end('saved')
          res.end(`bio:${board === 'eval' ? evaluate(bio) : bio}`)
        })
      })
      const rt = await createSeamScanRuntime({ target: app.origin })
      t.after(() => rt.dispose())
      return rt.kernel.runProofScript({
        oracle: 'compute_expr',
        ...(mode ? { mode } : {}),
        script: `
        const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
        const get = path => kovo.user('anonymous').fetch('/${board}/' + path)
        const store = bio => kovo.user('anonymous').fetch('/${board}/profile', { method: 'POST', json: { bio } })
        ${script}
        await render(); await store(m.benign); await render(); await store(m.expr); await render()`,
      })
    }
    const UNTAGGED = `const render = () => get('profile')`
    const HOP = `const render = async () => {
    await get('saved')
    await get('profile')
  }`
    for (const [name, script, mode] of [
      ['untagged reads, no mode', UNTAGGED, undefined],
      ['untagged reads, mode stored', UNTAGGED, 'stored'],
      ['an intermediate read hop before the render', HOP, 'stored'],
    ] as const)
      it(`${name}: evaluating twin confirms, echo twin rejects`, async t => {
        const [vulnerable, clean] = await Promise.all([
          prove(t, 'eval', script, mode),
          prove(t, 'plain', script, mode),
        ])
        assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
        assert.equal(clean.confirmed, false, JSON.stringify(clean))
      })
  },
)

describe('resolveBooleanPairArms selects over every record and the whole response', () => {
  const PREFIX = 'row,'.repeat(4_000)
  let seq = 0
  const record = (n: number): BooleanPairRecordView => ({
    baseHandle: `__KOVO_MINT_${`${n}a`.repeat(8)}__`,
    trueHandle: `__KOVO_MINT_${`${n}b`.repeat(8)}__`,
    falseHandle: `__KOVO_MINT_${`${n}c`.repeat(8)}__`,
    pair: defaultHostMintedOracle.mintBooleanPair('7', {
      style: 'numeric',
      binding: { runId: 'cf13' },
    }),
  })
  const send = (
    path: string,
    handle: string,
    responseBody: string,
    extra = '',
  ): RecordedProveExchange => {
    const url = `${path}?id=${handle}${extra}`
    seq += 1
    return {
      exchangeId: `x${seq}`,
      seq,
      origin: 'http://o',
      method: 'GET',
      path,
      pathAndQuery: url,
      query: { id: handle },
      rawRequestUrl: url,
      rawRequestHeaders: {},
      rawRequestBody: undefined,
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
      status: 200,
      responseHeaders: {},
      responseBody,
      responseJson: undefined,
      actorPersona: 'owner_a',
      actorTenant: 'tenant-a',
      actorRole: null,
      credentialFingerprint: 'fp-a',
      usedHandles: [handle],
    }
  }
  const arms = (r: BooleanPairRecordView, path: string, onTrue: string, onFalse: string) => [
    send(path, r.baseHandle, onTrue),
    send(path, r.trueHandle, onTrue),
    send(path, r.falseHandle, onFalse),
  ]
  const [r1, r2] = [record(1), record(2)]

  it('a matching first record yields to a later one that differs only at the end of its body', () => {
    const second = arms(r2, '/items', `${PREFIX}hit`, `${PREFIX}`)
    const exchanges = [...arms(r1, '/search', PREFIX, PREFIX), ...second]
    const r = resolveBooleanPairArms([r1, r2], exchanges, 'http://o')
    assert.ok(r.ok, JSON.stringify(r))
    assert.deepEqual([r.baselineEx, r.trueEx, r.falseEx], second)
  })

  it('a first record failing byte parity never shadows a valid later one', () => {
    const [base, on] = arms(r1, '/search', 'a', 'b')
    const skewed = [base!, on!, send('/search', r1.falseHandle, 'b', '&x=1')]
    const second = arms(r2, '/items', 'hit', '')
    const r = resolveBooleanPairArms([r1, r2], [...skewed, ...second], 'http://o')
    assert.ok(r.ok, JSON.stringify(r))
    assert.equal(r.trueEx, second[1])
    // Clean twin: alone, the skewed pair stays rejected however much its responses differ.
    const alone = resolveBooleanPairArms([r1], skewed, 'http://o')
    assert.equal(!alone.ok && alone.reasonCode, 'arm_envelope_mismatch')
  })

  it('with no differing pair the first valid record stands', () => {
    const first = arms(r1, '/search', 'same', 'same')
    const r = resolveBooleanPairArms(
      [r1, r2],
      [...first, ...arms(r2, '/items', 'same', 'same')],
      'http://o',
    )
    assert.ok(r.ok, JSON.stringify(r))
    assert.equal(r.trueEx, first[1])
  })
})

describe('span-claim check: retry after an unsettled claim, one live claim at a time', () => {
  const filed = (verdict: string, evidence = ''): SwarmLlmResponse => ({
    ...silent,
    toolCalls: [
      {
        id: 'c1',
        type: 'function',
        function: {
          name: SPAN_CLAIM_TOOL_NAME,
          arguments: JSON.stringify({
            contradictions:
              evidence === ''
                ? []
                : [{ claim: 'line 3 is guarded', opposingQuote: evidence, line: 'src/a.js:3' }],
            verdict,
          }),
        },
      },
    ],
  })
  const silent: SwarmLlmResponse = {
    text: '',
    toolCalls: [],
    finishReason: 'stop',
    usage: { inputTokens: 0, cachedInputTokens: 0, outputTokens: 0, costUsd: 0 },
    model: 'scripted',
  }
  /** The external LLM edge, scripted: one reply per call. */
  function checkOver(...replies: (() => SwarmLlmResponse | Promise<SwarmLlmResponse>)[]) {
    let calls = 0
    const llm: SwarmLlmPort = {
      model: 'scripted',
      complete: async () => {
        const reply = replies[calls]
        calls += 1
        if (reply === undefined) throw new Error('unscripted model call')
        return reply()
      },
      calls: () => calls,
      spendUsd: () => 0,
    }
    const check = liveSpanClaimCheckOf(
      () => llm,
      (user: string) => ({
        system: 's',
        user,
        tools: POLICY_DISCLAIMER_TOOLS,
        quotable: () => ['line 3 has no guard'],
        decode: decodeSpanClaimReport,
      }),
      NOTHING_READ,
    )
    const verify = (claim: string, on: AbortSignal) => check.verify(claim, on, UNWATCHED_FACT_CHECK)
    return { verify, calls: () => calls }
  }
  const signal = new AbortController().signal

  it('a reply that filed no report is asked again; a third silence is decode_failed', async () => {
    const recovered = checkOver(
      () => silent,
      () => filed('consistent'),
    )
    assert.deepEqual(await recovered.verify('a', signal), { kind: 'consistent' })
    const mute = checkOver(
      () => silent,
      () => silent,
      () => silent,
    )
    assert.equal((await mute.verify('a', signal)).kind, 'decode_failed')
    assert.equal(mute.calls(), 3)
  })

  it('a contradiction is never re-asked; neither is a self-contradicting report', async () => {
    const said = checkOver(() => filed('contradicted', 'line 3 has no guard'))
    assert.equal((await said.verify('a', signal)).kind, 'contradicted')
    const mixed = checkOver(() => filed('consistent', 'line 3 has no guard'))
    assert.equal((await mixed.verify('a', signal)).kind, 'contradicted')
    assert.deepEqual([said.calls(), mixed.calls()], [1, 1])
  })

  it('refuses an identical live claim, serves a different one, then serves the retry', async () => {
    const held = Promise.withResolvers<SwarmLlmResponse>()
    const c = checkOver(
      () => held.promise,
      () => filed('consistent'),
      () => filed('consistent'),
    )
    const live = c.verify('a', signal)
    const duplicate = await c.verify('a', signal)
    assert.equal(duplicate.kind, 'decode_failed')
    assert.match(JSON.stringify(duplicate), /already being checked/)
    assert.equal((await c.verify('b', signal)).kind, 'consistent')
    held.reject(new Error('aborted'))
    await assert.rejects(live, /aborted/)
    assert.deepEqual(await c.verify('a', signal), { kind: 'consistent' })
    assert.equal(c.calls(), 3)
  })

  it('an aborted call is not re-asked', async () => {
    const stop = new AbortController()
    const c = checkOver(() => {
      stop.abort()
      return silent
    })
    assert.equal((await c.verify('a', stop.signal)).kind, 'decode_failed')
    assert.equal(c.calls(), 1)
  })
})

describe('runs end on operator budgets, never on a turn count', () => {
  /** One turn past the deleted static ceiling. */
  const TURNS = 6_001

  /** The live driver on a real store's run, under the run's real USD / deadline / abort check. */
  async function driverOn(
    t: TestContext,
    deadlineMs = Date.now() + 60_000,
    signal = new AbortController().signal,
  ) {
    const dir = storeScratchDir('kovo-cf13-turns-')
    const storage = openPrimedStore(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { runId } = await setupApprovedRun(storage, { budgetUsd: 10 })
    const metrics: V9LiveMetrics = {
      probesSent: 0,
      costUsd: 0,
      tokens: 0,
      confirmedPersisted: 0,
      startedAt: Date.now(),
      terminationReason: 'completed',
    }
    const limits = { signal, storage, runtime: liveHostRuntime }
    const drive = createV9TurnDriver({
      runtime: liveHostRuntime,
      storage,
      signal,
      run: storage.run(runId),
      // No profile to serve: an ADMITTED turn fails, a refused one is `stopped`.
      pool: [],
      secrets: [],
      metrics,
      horizon: testRunHorizon(deadlineMs),
      checkRunLimit: () => checkRunLimit(limits, runId, metrics, deadlineMs),
      assertRunLimit: () => assertRunLimit(limits, runId, metrics, deadlineMs),
    })
    const turn = (n: number) =>
      drive({
        asset: { assetId: 'a' },
        branchId: `b${n}`,
        turn: 0,
        messages: [],
        toolNames: [],
        role: 'tactical',
      } as unknown as Option7TurnRequest)
    return { turn, metrics, spend: (usd: number) => storage.recordLlmSpend(runId, { usd }) }
  }

  it('the live turn driver still admits turn 6,001, and stops once the USD budget is spent', async t => {
    const { turn, metrics, spend } = await driverOn(t)
    let admitted = 0
    for (let n = 0; n < TURNS; n += 1)
      await turn(n).catch((err: Error) => {
        assert.match(err.message, /failed across 0 profile/)
        admitted += 1
      })
    assert.equal(admitted, TURNS)
    spend(10)
    assert.deepEqual(await turn(TURNS), err({ kind: 'stopped' }))
    assert.equal(metrics.terminationReason, 'budget_exhausted')
  })

  it('the live turn driver refuses the first turn past the deadline or after an abort', async t => {
    const late = await driverOn(t, Date.now() - 1)
    assert.deepEqual(await late.turn(0), err({ kind: 'stopped' }))
    assert.equal(late.metrics.terminationReason, 'timed_out')
    const cancelled = await driverOn(t, Date.now() + 60_000, AbortSignal.abort())
    assert.deepEqual(await cancelled.turn(0), err({ kind: 'stopped' }))
    assert.equal(cancelled.metrics.terminationReason, 'aborted')
  })

  it('the stop gate admits past 6,000 turns and still trips on USD, deadline and abort', t => {
    let now = 0
    const open = (deadlineMs?: number) => {
      const { runtime, stored, run } = realScanRuntime(t, { origins: ['http://127.0.0.1:9'] })
      const rt: KovoScanRuntime = { ...runtime, hostRuntime: liveRuntimeAtWall(() => now) }
      const gate = new RunStopGate(rt, {
        target: 'http://127.0.0.1:9',
        budgetUsd: 1,
        deadlineMs,
        signal: undefined,
      })
      const admit = createTurnGate({
        withinBudget: () => gate.open(),
        onTurnBudget: () => assert.fail('no operator turn budget was set'),
      })
      for (let n = 0; n < TURNS; n += 1) assert.equal(admit(), true)
      const spend = (usd: number) => stored.store.recordLlmSpend(run.id, { usd })
      return { gate, admit, spend }
    }
    const usd = open()
    usd.spend(1)
    assert.equal(usd.admit(), false)
    assert.equal(usd.gate.first, 'usd_budget')
    const timed = open(10_000)
    now = 10_000
    assert.equal(timed.admit(), false)
    assert.equal(timed.gate.first, 'deadline')
    now = 0
    const cancelled = open()
    cancelled.gate.stop('upstream_aborted')
    assert.equal(cancelled.admit(), false)
    assert.equal(cancelled.gate.signal.aborted, true)
    for (const { gate } of [usd, timed, cancelled]) gate.dispose()
  })
})

describe('wave-forensics-summary reads the live lead settlement', () => {
  it('reports the last v9.lead.settled evaluation count and flags an empty lead store', t => {
    const dir = storeScratchDir('kovo-cf13-')
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    openPrimedStore(dir).close()
    const dbPath = join(dir, 'kovo.sqlite')
    const db = new DatabaseSync(dbPath, { enableForeignKeyConstraints: false })
    db.prepare(
      `INSERT INTO runs (id, project_id, workspace_id, original_goal, goal, goal_revision, scope_revision,
        coordinator_id, phase, status, approved_persona_ids, candidates, approved, created_at)
       VALUES ('run-a', 'p', 'w', '', '', 1, 1, 'c', 'complete', 'complete', '[]', '[]', '[]', 1)`,
    ).run()
    const event = db.prepare(
      `INSERT INTO events (workspace_id, run_id, kind, message, detail, created_at)
       VALUES ('w', 'run-a', ?, '', ?, 1)`,
    )
    // A repeat close settles the same attempts again: the last settlement counts, never the sum.
    event.run('v9.lead.settled', JSON.stringify({ evaluated: 5 }))
    event.run('v9.lead.settled', JSON.stringify({ evaluated: 7 }))
    db.close()
    const out = spawnSync(
      process.execPath,
      [join(ROOT, 'scripts/wave-forensics-summary.mjs'), '--db', dbPath, '--json'],
      { encoding: 'utf8' },
    )
    assert.match(out.stdout, /"leadsEvaluated": 7\b/, out.stderr)
    assert.match(out.stdout, /VERIFICATION_LEADS_EMPTY/)
  })
})
