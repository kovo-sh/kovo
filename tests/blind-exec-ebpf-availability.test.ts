/**
 * Rung-1 (<5s, $0): `kovo.mint('blindExecChallenge')` reads the exec observer's live status before it arms the mountless
 * channel. An observer that witnesses nothing refuses the mint with its exact reason and points at the drop dir; a
 * writable `fsSentinel` proves over `fs_sentinel_drop` whatever the observer does.
 *
 * The settlement half (an observer streaming at mint that drops before the fence) runs over the real collector in
 * `c2-w2b-m4-blind-exec-observer.test.ts`.
 */
import assert from 'node:assert/strict'
import { realpathSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, sep } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { LabRunExtServices } from '../src/server/runtime/lab/lab-run-ext-services.ts'
import { openRunSensorJournal } from '../src/server/runtime/lab/lab-runner-sensors.ts'
import type { LabExecObserverPort } from '../src/server/runtime/lab/lab-runner-sensors.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { blindExecChallengesOf } from '../src/server/verify/coding-prove/prove-blind-exec-mints.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import type {
  ProveFsSentinelPort,
  ProvePlaneCapturePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { testExecObserver, type TestExecObserverState } from './helpers/lab-exec-observer.ts'
import { loopbackSensorDaemon } from './helpers/kovo-sensor-bpf-loopback.ts'
import { NO_CLONE_HOST, testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const SHELL_TEMPLATE = '; ./$(({a1}*{b1}))$(({a2}*{b2}))$(({a3}*{b3}))'
const WEB_ROOT = '/srv/fixture-blind-exec'
const WRITABLE: ProveFsSentinelPort = { kind: 'host_local_tmp', reason: 'test_colocated_target' }
const READ_ONLY: ProveFsSentinelPort = {
  kind: 'mounted_lab_read_only',
  mount: {
    hostDir: '/nonexistent/kovo-sentinel',
    readPath: '/kovo-sentinel/read',
    writeDir: '/kovo-sentinel/write',
    readSecret: 'a'.repeat(64),
  },
}
const DOWN = [
  'bpf_daemon_absent',
  'cgroup_unmapped',
  'non_linux',
  'detached',
  'disconnected',
  'closed',
] as const satisfies readonly TestExecObserverState[]
const unread = (): never => assert.fail('the exec channel never reads mail, sink or IdP planes')

/** The run's bound planes over `execObserver`, and how many values joined the journal's watch list. */
function planesOver(execObserver: LabExecObserverPort) {
  const journal = new LabPhysicalSensorJournal(1 << 20, Date.now, processHostOrderClock())
  const watched: string[] = []
  const planeCaptures: ProvePlaneCapturePort = {
    kind: 'bound',
    port: {
      smtp: { list: () => [], get: unread, extractLinks: () => [], telemetry: unread },
      http: { exchanges: () => [], exchange: unread, telemetry: unread },
      oidc: { signedSnapshot: unread, read: unread },
      sensors: {
        envelopeFor: kind => journal.envelopeFor(kind),
        envelopeSince: (kind, from) => journal.envelopeSince(kind, from),
        status: kind => journal.status(kind),
        telemetry: () => journal.telemetry(),
        watchSecret: secret => {
          const digest = journal.watchSecret(secret)
          watched.push(digest)
          return digest
        },
      },
      execObserver,
    },
  }
  return { planeCaptures, watched }
}

function roundState(t: TestContext): RoundState {
  const state = {
    ...newRoundExecLedgers(),
    ...{ round: 1, explore: true, mints: new Map(), canaries: [], mathChallenges: [] },
    ...{ booleanPairs: [], booleanOperands: [], exchanges: [], deferred: [], oobMints: [] },
    ...{ seq: 10, notes: new Map(), session: 'blind-exec-availability' },
    signal: new AbortController().signal,
  } as unknown as RoundState
  t.after(() => {
    for (const close of state.deferred.splice(0)) close()
  })
  return state
}

/** One round's `kovo.mint` over an observer in `observer` state and a sentinel port. */
function round(t: TestContext, observer: TestExecObserverState, fsSentinels = WRITABLE) {
  const { planeCaptures, watched } = planesOver(testExecObserver(observer))
  const state = roundState(t)
  const core = testProveHostCore({ runId: 'run-availability', fsSentinels, planeCaptures })
  return { mint: roundMintApi(core, state, new Set(), 'blind_exec'), state, watched }
}

/** The misuse a mint throws. */
function refusalOf(mint: () => unknown): ProveSandboxApiMisuseError {
  try {
    mint()
  } catch (err) {
    assert.ok(err instanceof ProveSandboxApiMisuseError, String(err))
    return err
  }
  return assert.fail('the mint must refuse')
}

describe('blindExecChallenge with no fsSentinel follows the exec observer', () => {
  it('a streaming observer arms host_exec_observer and watches both values and the literal', t => {
    const { mint, state, watched } = round(t, 'streaming')
    mint('blindExecChallenge', { template: SHELL_TEMPLATE })
    assert.equal(blindExecChallengesOf(state).at(-1)?.channel.kind, 'host_exec_observer')
    assert.equal(watched.length, 3)
  })

  for (const observer of DOWN)
    it(`${observer}: refuses with that reason, points at fsSentinel and watches nothing`, t => {
      const { mint, state, watched } = round(t, observer)
      const err = refusalOf(() => mint('blindExecChallenge', { template: SHELL_TEMPLATE }))
      assert.equal(err.reasonCode, 'sandbox_api_misuse')
      assert.match(err.message, /mint kovo\.mint\('fsSentinel', \{ webRoot \}\) first/)
      assert.ok(err.message.includes(`(${observer}`), err.message)
      assert.ok(!err.message.includes('{a1}'), 'the usage never offers the channel it just refused')
      assert.equal(watched.length, 0)
      assert.equal(state.mints.size, 0)
      assert.equal(blindExecChallengesOf(state).length, 0)
    })
})

describe('blindExecChallenge after a fsSentinel', () => {
  for (const observer of ['streaming', ...DOWN] as const)
    it(`${observer}: a writable sentinel keeps the drop channel`, t => {
      const { mint, state } = round(t, observer)
      mint('fsSentinel', { webRoot: WEB_ROOT })
      mint('blindExecChallenge', { template: '{{ {a}*{b} }}' })
      assert.equal(blindExecChallengesOf(state).at(-1)?.channel.kind, 'fs_sentinel_drop')
    })

  it('a read-only sentinel offers the mountless channel only while the observer streams', t => {
    const refusal = (observer: TestExecObserverState) => {
      const { mint } = round(t, observer, READ_ONLY)
      mint('fsSentinel', { webRoot: WEB_ROOT })
      const err = refusalOf(() => mint('blindExecChallenge', { template: SHELL_TEMPLATE }))
      assert.equal(err.reasonCode, 'fs_sentinel_read_only')
      return err.message
    }
    assert.match(refusal('streaming'), /before any fsSentinel to use the mountless/)
    for (const observer of DOWN) {
      const message = refusal(observer)
      assert.ok(!/mountless|\{a1\}/.test(message), message)
      assert.ok(message.includes(`(${observer}`), message)
    }
  })
})

/** A loopback target whose `/vuln` evaluates one toy expression into a host-planted drop dir; `/clean` stores it. */
async function dropTarget(t: TestContext): Promise<string> {
  const tmp = `${realpathSync(tmpdir())}${sep}kovo-fs-`
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const { expr } = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { expr: string }
      const m = /^\{\{ write\('([^']+)', (\d+)\*(\d+)\) \}\}$/.exec(expr)
      if (req.url === '/vuln' && m && dirname(m[1]!).startsWith(tmp))
        writeFileSync(m[1]!, `${BigInt(m[2]!) * BigInt(m[3]!)}\n`)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end('{"ok":true}')
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    srv.closeAllConnections()
    srv.close()
  })
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  return `http://127.0.0.1:${addr.port}`
}

const DROP_SCRIPT = `
  const s = kovo.mint('fsSentinel', { webRoot: '${WEB_ROOT}' })
  const c = kovo.mint('blindExecChallenge', { template: "{{ write('" + s.dir + "/k', {a}*{b}) }}" })
  const send = expr => kovo.user('member').fetch(kovo.args.path, { method: 'POST', json: { expr } })
  kovo.mint('fsSnapshot')
  await kovo.control(() => send(c.control))
  kovo.mint('fsSnapshot')
  await send(c.exprA)
  kovo.mint('fsSnapshot')
  await kovo.probe(() => send(c.exprB))
  kovo.mint('fsSnapshot')
`

describe('fs_sentinel_drop proves on a run whose sensor daemon is absent (real runtime and sensors)', () => {
  for (const [path, confirmed] of [
    ['/vuln', true],
    ['/clean', false],
  ] as const)
    it(`${path}: confirmed=${confirmed}`, async t => {
      const window = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
      t.after(() => window[Symbol.dispose]())
      const docker: DockerRunner = async () => `${process.pid}\n`
      const sensors = await openRunSensorJournal(testRunSensorJournal(), {
        ...{ containers: ['app-a'], docker, fsSentinelRoots: [] },
        attachDbWireJournal: () => () => undefined,
      })
      t.after(() => sensors.close())
      assert.equal(sensors.status().kind, 'unavailable')
      const rt = await createSeamScanRuntime({
        target: await dropTarget(t),
        personas: {
          member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer fixture' } },
        },
        planeCaptures: planesOver(sensors).planeCaptures,
      })
      t.after(() => rt.dispose())
      const out: ProofScriptOutcome = await rt.kernel.runProofScript({
        ...{ oracle: 'blind_exec_sentinel', mode: 'blind_exec', script: DROP_SCRIPT },
        args: { path },
      })
      assert.equal(out.confirmed, confirmed, JSON.stringify({ rc: out.reasonCode, h: out.hint }))
      assert.equal(
        out.reasonCode,
        confirmed ? 'expression_eval_write' : 'causal_effect_unwitnessed',
      )
    })
})

describe("the run registry's exec observer status", () => {
  it('reads detached until the attach settles, then streaming, then closed once the run is released', async t => {
    const daemon = await loopbackSensorDaemon(t)
    const { port } = planesOver(testExecObserver('detached')).planeCaptures as Extract<
      ProvePlaneCapturePort,
      { kind: 'bound' }
    >
    const { smtp, http, oidc, sensors } = port
    const socket = { socketPath: '/nonexistent.sock', loopback: null }
    const services = new LabRunExtServices()
    t.after(() => services.releaseAll())
    const binding = services.bind(
      'run-status',
      {
        host: NO_CLONE_HOST,
        endpoints: { oidc: socket, smtp: socket, http: socket },
        canonical: [],
        planeCaptures: { smtp, http, oidc, sensors },
        sensorJournal: testRunSensorJournal(undefined, daemon.socketPath),
        close: async () => undefined,
      },
      {
        ...{ containers: ['app-a'], docker: async () => `${process.pid}\n`, fsSentinelRoots: [] },
        attachDbWireJournal: () => () => undefined,
      },
    )
    const bound = services.planeCapturesFor('run-status')
    assert.ok(bound.kind === 'bound')
    const { execObserver } = bound.port
    assert.equal(execObserver.status().kind, 'detached')
    await binding
    assert.equal(execObserver.status().kind, 'streaming')
    await services.release('run-status')
    assert.equal(execObserver.status().kind, 'closed')
  })
})
