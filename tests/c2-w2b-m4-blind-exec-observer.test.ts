/**
 * Rung-1 (<5s, $0) Council 2 Wave 2B (Move M4, Seam Edge `E7`): mountless `blind_exec_sentinel` over the lab eBPF
 * `host_exec_observer` channel, end to end through the REAL runtime (`createSeamScanRuntime` -> `CodingProveHost` ->
 * `kovo.mint('blindExecChallenge')` with NO `fsSentinel` -> broker -> loopback wire -> `preparations/blind-exec-sentinel.ts`
 * (ringbuf-drain fence) -> its builder -> `buildBlindExecObserverRequest` -> the untouched kernel `blind_exec` leaf).
 *
 * The run's sensors are the production `openRunSensorJournal` -> `LabRunSensors` -> `LabEbpfSensorCollector` over a
 * loopback AF_UNIX `kovo-sensor-bpf` daemon (`tests/helpers/kovo-sensor-bpf-loopback.ts`) recording into a real
 * `LabPhysicalSensorJournal` on the process host order clock. Fakes sit only at the outer edges: the `127.0.0.1`
 * target, the daemon socket (the target's handler writes the `execve` frames a kernel would emit) and Docker's pid
 * lookup. The target simulates one `sh -c "convert <file>"` sink:
 *   - vuln: the shell evaluates the three `$((a*b))` products and execs their concatenation (`-ENOENT`) -> CONFIRMS.
 *   - echo: the value is argv data of `convert` (operands only, never a product) -> not observed.
 *   - argv_product: the products are computed but passed as `convert` argv data (no exec of them) -> not observed.
 *   - foreign: the product exec happens in a cgroup the run never watched (another PID / container) -> not observed.
 *   - late: the product exec is committed only after the probe's response (delivered at the fence) -> not observed.
 *   - literal_at_fence: vuln, plus the literal control's exec delivered only at the drain fence -> literal fired.
 *     Without the awaited fence this round would CONFIRM: the pin proves the fence is awaited before settlement.
 *   - drop_before_fence: vuln, but the daemon disconnects after the probe's exec -> the channel is unattested.
 *   - no daemon at mint: the mint itself refuses, before any request is sent.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage } from 'node:http'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { testExecObserver } from './helpers/lab-exec-observer.ts'
import { loopbackSensorDaemon, sensorFrame } from './helpers/kovo-sensor-bpf-loopback.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import {
  openRunSensorJournal,
  type LabRunSensors,
} from '../src/server/runtime/lab/lab-runner-sensors.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import {
  BLIND_EXEC_SHELL_PRODUCT_ENTROPY_BITS,
  blindExecChallengesOf,
  mintBlindExecChallenge,
} from '../src/server/verify/coding-prove/prove-blind-exec-mints.ts'
import type { ProvePlaneCapturePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

const BUDGET = 1 << 20
const b64 = (text: string): string => Buffer.from(text).toString('base64')
/** Docker's pid lookup (outer process edge): `app-a` is THIS process, a real cgroup-v2 member. */
const docker: DockerRunner = async args => (args.at(-1) === 'app-a' ? `${process.pid}\n` : '0\n')
const unread = (): never => assert.fail('the exec channel never reads mail, sink or IdP planes')
const TEMPLATE = '; ./$(({a1}*{b1}))$(({a2}*{b2}))$(({a3}*{b3}))'
/** The fixture's one toy shell grammar: `; ./$((x*y))$((x*y))$((x*y))` after the file name. */
const SHELL_EXPR = /^; \.\/\$\(\((\d+)\*(\d+)\)\)\$\(\((\d+)\*(\d+)\)\)\$\(\((\d+)\*(\d+)\)\)$/

type Mode =
  | 'vuln'
  | 'echo'
  | 'argv_product'
  | 'foreign'
  | 'late'
  | 'literal_at_fence'
  | 'drop_before_fence'

async function readJson(req: IncomingMessage): Promise<Record<string, string>> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}') as Record<string, string>
}

async function until(cond: () => boolean): Promise<void> {
  while (!cond()) await new Promise(resolve => setTimeout(resolve, 2))
}

/** The three shell products, concatenated (what `sh` execs as a command name), or `null` when not the grammar. */
function shellProducts(value: string): string | null {
  const m = SHELL_EXPR.exec(value)
  if (!m) return null
  const n = m.slice(1).map(BigInt)
  return [0, 2, 4].map(k => String(n[k]! * n[k + 1]!)).join('')
}

interface LabRun {
  readonly prove: () => Promise<ProofScriptOutcome>
  readonly counters: () => Record<string, number>
  readonly fences: () => number
  /** Requests the target served. */
  readonly served: () => number
  readonly journal: LabPhysicalSensorJournal
}

/** One real seam runtime over a loopback target whose sink behaves per `mode`, with the run's real lab sensors. */
async function labRun(t: TestContext, mode: Mode, daemonUp = true): Promise<LabRun> {
  const journal = new LabPhysicalSensorJournal(BUDGET, Date.now, processHostOrderClock())
  let onFence: (socket: Socket) => void = () => undefined
  const daemon = await loopbackSensorDaemon(t, {
    before: (request, socket) => {
      if (request.op === 'fence') onFence(socket)
    },
  })
  const socketPath = daemonUp
    ? daemon.socketPath
    : join(tmpdir(), `kovo-c2w2b-absent-${randomBytes(4).toString('hex')}.sock`)
  const sensors: LabRunSensors = await openRunSensorJournal(
    testRunSensorJournal(journal, socketPath),
    {
      containers: ['app-a'],
      docker,
      fsSentinelRoots: [],
      attachDbWireJournal: () => () => undefined,
    },
  )
  t.after(() => sensors.close())
  const client = daemonUp ? await daemon.client : null
  const seen = (): number => {
    const s = sensors.status()
    if (!('telemetry' in s)) return 0
    const x = s.telemetry
    return x.recorded + x.unwatchedDropped + x.foreignCgroupDropped
  }
  /** The kernel's `execve` frame for this process's cgroup (or a foreign one), awaited into the collector. */
  const exec = async (filename: string, argv: readonly string[], foreign = false) => {
    if (client === null) return
    const before = seen()
    const cgroupId = foreign
      ? String(BigInt(client.watchAdd.cgroupIds[0]!) + 7n)
      : client.watchAdd.cgroupIds[0]
    const frame = {
      type: 'execve',
      cgroupId,
      filename: b64(filename),
      argv: argv.map(b64),
      ret: -2,
      truncated: false,
    }
    client.socket.write(sensorFrame(frame))
    await until(() => seen() > before)
  }
  let lastLiteral: string | null = null
  let lateProducts: string[] = []
  let served = 0
  let evaluated = 0
  onFence = socket => {
    if (client === null) return
    const cgroupId = client.watchAdd.cgroupIds[0]
    const late = (name: string) =>
      socket.write(
        sensorFrame({
          type: 'execve',
          cgroupId,
          filename: b64(`/usr/bin/${name}`),
          argv: [],
          ret: -2,
          truncated: false,
        }),
      )
    if (mode === 'late') for (const p of lateProducts.splice(0)) late(p)
    if (mode === 'literal_at_fence' && lastLiteral !== null) late(lastLiteral)
  }
  const srv = createServer((req, res) => {
    void (async () => {
      served += 1
      const { file = '' } = await readJson(req)
      const products = shellProducts(file)
      if (products === null) lastLiteral = file
      await exec('/usr/bin/convert', [
        'convert',
        mode === 'argv_product' && products ? products : file,
      ])
      if (products !== null) {
        if (mode === 'vuln' || mode === 'literal_at_fence' || mode === 'drop_before_fence')
          await exec(`./${products}`, [products])
        if (mode === 'foreign') await exec(`./${products}`, [products], true)
        if (mode === 'late') lateProducts.push(products)
        evaluated += 1
        if (mode === 'drop_before_fence' && evaluated === 2) {
          client?.socket.destroy()
          await until(() => sensors.status().kind === 'disconnected')
        }
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{"ok":true}')
    })()
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  const planeCaptures: ProvePlaneCapturePort = {
    kind: 'bound',
    port: {
      smtp: { list: () => [], get: unread, extractLinks: () => [], telemetry: unread },
      http: { exchanges: () => [], exchange: unread, telemetry: unread },
      oidc: { signedSnapshot: unread, read: unread },
      sensors: journal,
      execObserver: sensors,
    },
  }
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${addr.port}`,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer c2w2b' } },
    },
    planeCaptures,
  })
  t.after(() => rt.dispose())
  const script = `
    const c = kovo.mint('blindExecChallenge', { template: ${JSON.stringify(TEMPLATE)} })
    const convert = file => kovo.user('member').fetch('/convert', { method: 'POST', json: { file } })
    await kovo.control(() => convert(c.control))
    await convert(c.exprA)
    await kovo.probe(() => convert(c.exprB))
  `
  return {
    prove: () =>
      rt.kernel.runProofScript({ oracle: 'blind_exec_sentinel', mode: 'blind_exec', script }),
    counters: () => rt.counters(),
    fences: () => daemon.requests.filter(r => r.op === 'fence').length,
    served: () => served,
    journal,
  }
}

function assertRefuted(out: ProofScriptOutcome, code: string, locus: string): void {
  assert.equal(out.confirmed, false, 'a clean twin never confirms (0 FP)')
  assert.equal(out.reasonCode, code, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
  assert.ok(out.hint?.includes(`(${locus})`), JSON.stringify(out.hint))
  assert.equal(out.receiptId, undefined, 'no receipt for a rejection')
}

describe('C2 W2B M4: mountless blind_exec over the lab host_exec_observer (real runtime, untouched kernel)', () => {
  it('vulnerable: the exec of the 3x(31x31-bit) product confirms across both rounds with no fsSentinel mount', async t => {
    const run = await labRun(t, 'vuln')
    const out = await run.prove()
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
    assert.equal(out.round, 2, 'confirmation is replayed across both isolated rounds')
    assert.equal(out.reasonCode, 'expression_eval_exec')
    assert.ok(out.receiptId, 'the confirmed receipt is persisted')
    const counters = run.counters()
    assert.ok(
      (counters['coding_prove.blind_exec.confirmed.host_exec_observer'] ?? 0) > 0,
      JSON.stringify(counters),
    )
    assert.ok(
      (counters['coding_prove.blind_exec.fence.drained'] ?? 0) >= 2,
      'each round awaited its drain fence',
    )
    assert.ok(run.fences() >= 2, 'the daemon answered one fence per settled round')
    const credited = run.journal
      .envelopeFor('host_exec_observer')
      .records.filter(r => r.canaryDigest !== null)
    assert.equal(credited.length, 4, 'one exec naming each evaluated value, two per round')
  })

  it('clean twin: an operand echoed as argv data (never a product) rejects', async t => {
    assertRefuted(
      await (await labRun(t, 'echo')).prove(),
      'causal_effect_unwitnessed',
      'primitive:blind_exec_not_observed',
    )
  })

  it('clean twin: the product as argv data of a fixed binary (no exec of it) rejects', async t => {
    const out = await (await labRun(t, 'argv_product')).prove()
    assertRefuted(out, 'causal_effect_unwitnessed', 'primitive:blind_exec_not_observed')
  })

  it('clean twin: the product exec in an unwatched cgroup (another PID / container) rejects', async t => {
    assertRefuted(
      await (await labRun(t, 'foreign')).prove(),
      'causal_effect_unwitnessed',
      'primitive:blind_exec_not_observed',
    )
  })

  it('clean twin: a product exec committed after the probe completed (delivered at the fence) rejects', async t => {
    const run = await labRun(t, 'late')
    assertRefuted(
      await run.prove(),
      'causal_effect_unwitnessed',
      'primitive:blind_exec_not_observed',
    )
    assert.ok(
      run.journal.envelopeFor('host_exec_observer').records.some(r => r.canaryDigest !== null),
      'the late exec WAS journaled (the fence drained it), only outside the probe bracket',
    )
  })

  it('the drain fence is awaited: a literal-control exec delivered only at the fence vetoes the round', async t => {
    const run = await labRun(t, 'literal_at_fence')
    assertRefuted(
      await run.prove(),
      'causal_boundary_uncontrolled',
      'primitive:blind_exec_literal_control_fired',
    )
    assert.ok(run.fences() >= 1)
  })

  it('no sensor daemon: the mint refuses with the exact reason before any request is sent', async t => {
    const run = await labRun(t, 'vuln', false)
    const out = await run.prove()
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out.hint))
    assert.match(out.hint ?? '', /fsSentinel.*no lab exec observer.*bpf_daemon_absent/s)
    assert.equal(out.receiptId, undefined)
    assert.equal(run.served(), 0, 'no proof round is spent on a channel nobody watches')
  })

  it('a daemon streaming at mint that drops before the fence leaves the channel unattested (fail closed)', async t => {
    const run = await labRun(t, 'drop_before_fence')
    const out = await run.prove()
    assertRefuted(out, 'causal_spec_malformed', 'primitive:blind_exec_channel_unattested')
    assert.equal(run.served(), 3, 'the observer was streaming at mint, so the round ran')
    assert.ok((run.counters()['coding_prove.blind_exec.fence.disconnected'] ?? 0) > 0)
  })
})

describe('C2 W2B M4: the mountless shell-safe challenge mint', () => {
  /** The mint's host custody (`runId` + the run's capture planes): a bound journal, or no lab sensors. */
  const custody = (planeCaptures: ProvePlaneCapturePort) => ({
    runId: 'run-c2w2b-mint',
    planeCaptures,
  })
  const boundPlanes = (journal: LabPhysicalSensorJournal): ProvePlaneCapturePort => ({
    kind: 'bound',
    port: {
      smtp: { list: () => [], get: unread, extractLinks: () => [], telemetry: unread },
      http: { exchanges: () => [], exchange: unread, telemetry: unread },
      oidc: { signedSnapshot: unread, read: unread },
      sensors: journal,
      execObserver: testExecObserver('streaming'),
    },
  })
  const roundState = (): RoundState =>
    ({
      ...{ round: 1, explore: true, mints: new Map(), canaries: [], mathChallenges: [] },
      ...{ booleanPairs: [], booleanOperands: [], exchanges: [], deferred: [], oobMints: [] },
      ...{ seq: 10, notes: new Map(), session: 'c2w2b-mint' },
      signal: new AbortController().signal,
    }) as unknown as RoundState

  it('draws three 31-bit pairs per expression (64-bit shell safe), >= 128-bit values, watched on the journal', () => {
    const journal = new LabPhysicalSensorJournal(BUDGET, Date.now, processHostOrderClock())
    const state = roundState()
    const mint = (opts: Record<string, unknown>) =>
      mintBlindExecChallenge(custody(boundPlanes(journal)), state, opts)
    assert.throws(() => mint({ template: '{a}*{b}' }), /exactly once/)
    const handles = mint({ template: TEMPLATE })
    const rec = blindExecChallengesOf(state).at(-1)!
    assert.equal(rec.channel.kind, 'host_exec_observer')
    assert.ok(BLIND_EXEC_SHELL_PRODUCT_ENTROPY_BITS >= 128, 'the kernel host-minted floor')
    const ops = rec.pairs.flatMap(p => [...p.operands])
    assert.equal(new Set(ops).size, 12, 'twelve distinct operands')
    for (const o of ops) assert.ok(BigInt(o) >= 1n << 30n && BigInt(o) < 1n << 31n, o)
    for (const p of rec.pairs) {
      assert.equal(p.entropyBits, BLIND_EXEC_SHELL_PRODUCT_ENTROPY_BITS)
      const parts = [0, 2, 4].map(k => BigInt(p.operands[k]!) * BigInt(p.operands[k + 1]!))
      for (const x of parts)
        assert.ok(x < 1n << 62n, 'each product fits signed 64-bit shell arithmetic')
      assert.equal(p.evaluated, parts.join(''))
      assert.equal(p.evaluated.length, 57, 'three 19-digit products: an injective concatenation')
      assert.equal(
        shellProducts(p.expr.slice(0)),
        p.evaluated,
        'the rendered template evaluates to it',
      )
      assert.ok(!p.operands.some(o => p.evaluated.includes(o)), 'operands disjoint from the value')
    }
    if (rec.channel.kind === 'host_exec_observer') {
      const digests = journal.watchedSecretDigestsIn(
        Buffer.from(rec.pairs.map(p => p.evaluated).join(' ') + rec.controlLiteral),
      )
      assert.deepEqual(
        [...digests].sort(),
        [...rec.channel.watch.watchedDigests].sort(),
        'all three values watched',
      )
      assert.equal(rec.channel.watch.watchedDigests.length, 3)
    }
    assert.ok(
      !Object.values(handles).some(h => ops.some(o => h.includes(o))),
      'operands never reach the script',
    )
    for (const d of state.deferred.splice(0)) d()
    assert.equal(blindExecChallengesOf(state).length, 0, 'round close disposes the ledger')
  })

  it('no fsSentinel and no bound lab sensors: the mint refuses (names both ways to arm it)', () => {
    const unbound = custody({ kind: 'unavailable', reason: 'no_lab' })
    assert.throws(
      () => mintBlindExecChallenge(unbound, roundState(), { template: TEMPLATE }),
      /fsSentinel.*no lab exec observer/s,
    )
  })
})
