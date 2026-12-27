/**
 * Rung-1 (<5s, $0): a truncated, unmatched exec frame BEFORE the mountless `blind_exec` watch opened (a startup exec in
 * the watched cgroup whose argv exceeded the BPF argv bound) must not reject this and every later round. The journal's
 * loss is sticky run-wide, but a loss stamped before the watch's `from` lost only pre-watch execs: the watch close reads
 * `envelopeSince('host_exec_observer', from)`, so only a loss inside the watch truncates the round.
 *
 * Real runtime end to end (`createSeamScanRuntime` -> `CodingProveHost` -> mint -> `preparations/blind-exec-sentinel.ts`
 * drain fence -> `buildBlindExecObserverRequest` -> untouched kernel) over the production `openRunSensorJournal` ->
 * `LabEbpfSensorCollector` on a loopback `kovo-sensor-bpf` daemon; fakes only at the `127.0.0.1` target, the daemon
 * socket and Docker's pid lookup.
 *   - TP twin: pre-watch gap + a shell sink that execs the products -> CONFIRMS (rejected `truncated` before the fix).
 *   - clean twin: pre-watch gap + the products only as argv data of a fixed binary -> not observed (0 FP).
 *   - clean twin: no pre-watch gap, a truncated unmatched frame on the control arm (inside the watch) -> truncated.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { loopbackSensorDaemon, sensorFrame } from './helpers/kovo-sensor-bpf-loopback.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'
import type {
  HostOrderClock,
  HostOrderStamp,
  OrderEpochId,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { openRunSensorJournal } from '../src/server/runtime/lab/lab-runner-sensors.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import type { ProvePlaneCapturePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'

const BUDGET = 1 << 20
const b64 = (text: string): string => Buffer.from(text).toString('base64')
const docker: DockerRunner = async args => (args.at(-1) === 'app-a' ? `${process.pid}\n` : '0\n')
const unread = (): never => assert.fail('the exec channel never reads mail, sink or IdP planes')
const TEMPLATE = '; $(({a1}*{b1}))$(({a2}*{b2}))$(({a3}*{b3}))'
const SHELL_EXPR = /^; \$\(\((\d+)\*(\d+)\)\)\$\(\((\d+)\*(\d+)\)\)\$\(\((\d+)\*(\d+)\)\)$/

type Sink = 'exec_products' | 'argv_products'
interface Scenario {
  readonly sink: Sink
  /** A truncated unmatched startup exec frame journaled before the script (and its watch) starts. */
  readonly gapBeforeWatch: boolean
  /** A truncated unmatched exec frame on the control arm (inside the watch). */
  readonly truncatedControl: boolean
}

async function readJson(req: IncomingMessage): Promise<Record<string, string>> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  return JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, string>
}

async function until(cond: () => boolean): Promise<void> {
  while (!cond()) await new Promise(resolve => setTimeout(resolve, 2))
}

function shellProducts(value: string): string | null {
  const m = SHELL_EXPR.exec(value)
  if (m === null) return null
  const n = m.slice(1).map(BigInt)
  return [0, 2, 4].map(k => (n[k]! * n[k + 1]!).toString()).join('')
}

async function prove(t: TestContext, s: Scenario): Promise<ProofScriptOutcome> {
  const journal = new LabPhysicalSensorJournal(BUDGET, Date.now, processHostOrderClock())
  const daemon = await loopbackSensorDaemon(t, {})
  const sensors = await openRunSensorJournal(testRunSensorJournal(journal, daemon.socketPath), {
    containers: ['app-a'],
    docker,
    fsSentinelRoots: [],
    attachDbWireJournal: () => () => undefined,
  })
  t.after(() => sensors.close())
  const client = await daemon.client
  const cgroupId = client.watchAdd.cgroupIds[0]
  const seen = (): number => {
    const st = sensors.status()
    if (!('telemetry' in st)) return 0
    const x = st.telemetry
    return x.recorded + x.unwatchedDropped + x.foreignCgroupDropped
  }
  const gapped = () => journal.status('host_exec_observer') === 'truncated'
  const exec = async (filename: string, argv: readonly string[]) => {
    const before = seen()
    const frame = { type: 'execve', cgroupId, filename: b64(filename), argv: argv.map(b64) }
    client.socket.write(sensorFrame({ ...frame, ret: -2, truncated: false }))
    await until(() => seen() > before)
  }
  /** An argv over the BPF argv bound: the frame is cut, carries no watched match, and is journaled as a gap. */
  const truncatedExec = async () => {
    const argv = ['sh', '-c', ...Array.from({ length: 7 }, (_, i) => `arg${i}`)].map(b64)
    client.socket.write(
      sensorFrame({
        type: 'execve',
        cgroupId,
        filename: b64('/bin/sh'),
        argv,
        ret: 0,
        truncated: true,
      }),
    )
    await until(gapped)
  }
  if (s.gapBeforeWatch) await truncatedExec()
  const srv = createServer((req, res) => {
    void (async () => {
      const { file = '' } = await readJson(req)
      const products = shellProducts(file)
      if (products === null && s.truncatedControl) await truncatedExec()
      await exec('/usr/bin/convert', [
        'convert',
        s.sink === 'argv_products' && products ? products : file,
      ])
      if (products !== null && s.sink === 'exec_products')
        await exec(`/usr/bin/${products}`, [products])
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
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer sticky-gap' } },
    },
    planeCaptures,
  })
  t.after(() => rt.dispose())
  const script = `
    const c = kovo.mint('blindExecChallenge', { template: ${JSON.stringify(TEMPLATE)} })
    const post = async (json, role) => {
      const res = await kovo.user('member').fetch('/convert', { method: 'POST', json })
      kovo.bind({ [role]: res })
    }
    await post({ file: c.control }, 'control')
    for (const e of [c.exprA, c.exprB]) await post({ file: e }, 'probe')
  `
  const out = await rt.kernel.runProofScript({
    oracle: 'blind_exec_sentinel',
    mode: 'blind_exec',
    script,
  })
  assert.equal(gapped(), s.gapBeforeWatch || s.truncatedControl, 'the run-wide status stays sticky')
  return out
}

function assertRefuted(out: ProofScriptOutcome, code: string, locus: string): void {
  assert.equal(out.confirmed, false, 'a clean twin never confirms (0 FP)')
  assert.equal(out.reasonCode, code, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
  assert.ok(out.hint?.includes(`(${locus})`), JSON.stringify(out.hint))
}

describe('mountless blind_exec: a pre-watch exec gap never poisons the watch (sticky status scoped)', () => {
  it('TP twin: a truncated unmatched startup exec before the watch, then the product exec, confirms', async t => {
    const out = await prove(t, {
      sink: 'exec_products',
      gapBeforeWatch: true,
      truncatedControl: false,
    })
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
    assert.equal(out.round, 2, 'both rounds settle past the run-wide sticky gap')
    assert.equal(out.reasonCode, 'expression_eval_exec')
  })

  it('clean twin: the same pre-watch gap over an argv-only sink rejects (not observed)', async t => {
    assertRefuted(
      await prove(t, { sink: 'argv_products', gapBeforeWatch: true, truncatedControl: false }),
      'causal_effect_unwitnessed',
      'primitive:blind_exec_not_observed',
    )
  })

  it('clean twin: a truncated unmatched frame on the control arm (inside the watch) still truncates', async t => {
    const out = await prove(t, {
      sink: 'exec_products',
      gapBeforeWatch: false,
      truncatedControl: true,
    })
    assert.equal(out.confirmed, false, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
    assert.equal(out.reasonCode, 'causal_effect_unwitnessed', JSON.stringify(out.hint))
    assert.ok(out.hint?.includes('truncated'), JSON.stringify(out.hint))
  })
})

describe('LabPhysicalSensorJournal.envelopeSince: a loss truncates only a watch it may have cut', () => {
  const clock = (epoch: string): HostOrderClock => {
    const orderEpochId = epoch as OrderEpochId
    let ns = 1_000n
    return {
      orderEpochId,
      stamp: (): HostOrderStamp => ({ orderEpochId, monotonicNs: String((ns += 7n)) }),
    }
  }
  const execDraft = {
    kind: 'host_exec_observer',
    peer: { kind: 'host_observer' },
    pathConfinement: 'not_path_hook',
    canaryDigest: null,
  } as const
  const observed = { kind: 'bytes', bytes: Buffer.from('/usr/bin/x') } as const
  const KIND = 'host_exec_observer'

  it('a gap before the watch is scoped out; one at or after it truncates; other epochs stay sticky', () => {
    const c = clock('epoch-gap')
    const j = new LabPhysicalSensorJournal(BUDGET, Date.now, c)
    assert.equal(j.envelopeSince(KIND, c.stamp()).status, 'complete')
    j.recordSensorGap(1, [KIND])
    const from = c.stamp()
    assert.equal(j.envelopeFor(KIND).status, 'truncated', 'run-wide status is sticky')
    assert.equal(j.envelopeSince(KIND, from).status, 'complete')
    const foreign = { orderEpochId: 'epoch-other' as OrderEpochId, monotonicNs: from.monotonicNs }
    assert.equal(j.envelopeSince(KIND, foreign).status, 'truncated')
    assert.equal(j.envelopeSince(KIND, { ...from, monotonicNs: '0x9' }).status, 'truncated')
    j.recordSensorGap(1, [KIND])
    assert.equal(j.envelopeSince(KIND, from).status, 'truncated', 'an in-watch gap truncates')
  })

  it('a ring eviction stamps at the evicting append: before the watch is scoped out, inside it truncates', () => {
    const c = clock('epoch-ring')
    const j = new LabPhysicalSensorJournal(1_200, Date.now, c)
    while (j.telemetry().evictedEntries === 0) j.record(execDraft, observed)
    const from = c.stamp()
    assert.equal(j.envelopeSince(KIND, from).status, 'complete')
    const evicted = j.telemetry().evictedEntries
    while (j.telemetry().evictedEntries === evicted) j.record(execDraft, observed)
    assert.equal(j.envelopeSince(KIND, from).status, 'truncated')
  })
})
