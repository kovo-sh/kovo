/**
 * PULSE26-5 W2 (Rung 1, hermetic, `$0`, synthetic `app-a` names only):
 *
 *   (a) `route-coverage.json` is on the plane before the Root's Turn 0, and the host sends nothing first;
 *   (b) an ATTACHED stack (no lab booted) records its health pathname from its container's declared exec-form
 *       healthcheck (`Config.Healthcheck.Test`, read through the container-engine argv edge).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import { originBootFactsOf } from '../src/server/boundary/transport/origin-recovery-probe.ts'
import { seedAttachBootFacts } from '../src/server/orchestration/run-attach-boot-facts.ts'
import { deriveHealthPathFromHealthcheck } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { EMPTY_COVERAGE } from './helpers/root-surface-host.ts'
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const TARGET = 'http://127.0.0.1:9'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tmp = (tag: string): string => {
  const d = mkdtempSync(join(tmpdir(), `kovo-p26w2-${tag}-`))
  dirs.push(d)
  return d
}

/** Every file named `name` under `root` (recursive). */
const findAll = (root: string, name: string): string[] =>
  readdirSync(root, { recursive: true, encoding: 'utf8' })
    .filter(rel => rel.split('/').at(-1) === name)
    .map(rel => join(root, rel))

/** Run the coordinator until the Root's first LLM call, recording `order` (broker sends, `llm turn0`). */
async function runToTurn0(order: string[]): Promise<unknown> {
  const runScratch = tmp('scratch')
  const ctl = new AbortController()
  let spilled: unknown = null
  const stop: SwarmLlmResponse = {
    text: 'stopping',
    toolCalls: [],
    finishReason: 'stop',
    usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
    model: 'mock',
  }
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => 0,
    spendUsd: () => 0,
    async complete() {
      order.push('llm turn0')
      const [cov] = findAll(runScratch, 'route-coverage.json')
      spilled = cov ? JSON.parse(readFileSync(cov, 'utf8')) : null
      ctl.abort()
      return stop
    },
  }
  const rt = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    runScratchDir: runScratch,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    authPaths: [],
    broker: {
      send: async (_persona: string, req: { url: string }) => {
        order.push(`send ${new URL(req.url).pathname}`)
        return { status: 404, headers: {}, body: 'not found' }
      },
      factLogCount: () => 0,
    },
    kernel: {
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
      listOracles: () => ['cross_tenant_read'],
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: () => undefined,
      spendUsd: () => 0,
      mainPartMoney: () => ({ kind: 'unlimited' }),
      elapsedSec: () => 1,
    },
  } as unknown as MinimalSwarmRuntime
  await codingSwarmEngine
    .run(rt, { target: `${TARGET}/`, budgetUsd: 5, signal: ctl.signal, deadlineMs: undefined })
    .catch(() => null) // the stop's settlement is not under test; Turn 0's view is
  return spilled
}

describe('coordinator: what exists before the Root Turn 0', () => {
  it('route-coverage.json is already spilled, and the host sent no request of its own', async () => {
    const order: string[] = []
    assert.deepEqual(await runToTurn0(order), EMPTY_COVERAGE)
    assert.deepEqual(order, ['llm turn0'])
  })
})

/** The container-engine argv edge of ONE attached container publishing `origin`'s port with `Healthcheck.Test`. */
function attachedEngine(origin: string, test: readonly string[], argvs: string[][]) {
  const port = new URL(origin).port
  return {
    run: async (argv: readonly string[]): Promise<string> => {
      argvs.push([...argv])
      if (argv[0] === 'ps') return 'c-app-a\n'
      if (argv[2] === '{{json .Config.Healthcheck}}')
        return JSON.stringify({ Test: test, Interval: 10_000_000_000 })
      const ports = { '8080/tcp': [{ HostIp: '127.0.0.1', HostPort: port }] }
      return JSON.stringify(['c-app-a', ports, { 'com.docker.compose.project': 'app-a' }]) + '\n'
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

describe('attach health path: the declared container healthcheck yields the context mount', () => {
  it('deriveHealthPathFromHealthcheck reads the final URL argument of the exec form, never shell text', () => {
    const derive = (test: string[]) => deriveHealthPathFromHealthcheck({ test })
    const exec = ['CMD', 'curl', '-fsS', 'http://localhost:8080/app-ctx/health?full=1']
    assert.equal(derive(exec), '/app-ctx/health')
    assert.equal(derive(['CMD', 'curl', '-e', 'http://ref.test/x', 'http://localhost:8080']), '/')
    assert.equal(derive(['CMD', 'nc', '-z', '127.0.0.1', '8080']), undefined)
    assert.equal(derive(['CMD-SHELL', 'curl -f http://localhost:8080/app-ctx/health']), undefined)
    assert.equal(deriveHealthPathFromHealthcheck({ test: exec, disabled: true }), undefined)
  })
})

describe('attach mode boot facts', () => {
  it("the attached container's exec-form healthcheck records its health pathname", async () => {
    const origin = 'http://127.0.0.1:18089'
    assert.equal(originBootFactsOf(origin), null, 'nothing recorded before the attach step')
    const argvs: string[][] = []
    const events: string[] = []
    const test = ['CMD', 'curl', '-f', 'http://127.0.0.1:8080/app-ctx/actuator/health']
    const outcome = await seedAttachBootFacts({
      runId: 'run-p26w2-attach',
      primaryOrigin: origin,
      labBooted: false,
      deadlineMs: Date.now() + 60_000,
      signal: new AbortController().signal,
      execFor: () => attachedEngine(origin, test, argvs),
      event: kind => void events.push(kind),
    })
    assert.deepEqual(outcome, {
      kind: 'recorded',
      container: 'c-app-a',
      healthPath: '/app-ctx/actuator/health',
    })
    assert.deepEqual(events, ['lab.attach.boot_facts'])
    assert.deepEqual(originBootFactsOf(origin), {
      healthPath: '/app-ctx/actuator/health',
      observedColdBootMs: 0,
    })
    assert.ok(argvs.some(a => a.includes('c-app-a') && a.includes('{{json .Config.Healthcheck}}')))
  })

  it('a booted lab or a remote origin is not attached: no engine read, nothing recorded', async () => {
    const execFor = () => {
      throw new Error('no engine read expected')
    }
    const base = {
      runId: 'r',
      deadlineMs: Date.now() + 60_000,
      signal: new AbortController().signal,
      execFor,
      event: () => undefined,
    }
    const booted = await seedAttachBootFacts({
      ...base,
      primaryOrigin: 'http://127.0.0.1:1',
      labBooted: true,
    })
    const remote = await seedAttachBootFacts({
      ...base,
      primaryOrigin: 'https://app-a.example',
      labBooted: false,
    })
    assert.deepEqual([booted, remote], [{ kind: 'not_attached' }, { kind: 'not_attached' }])
    assert.equal(originBootFactsOf('https://app-a.example'), null)
  })
})
