/**
 * Priority model-profile pool for the arena / benchmark scripts: the default is the full enabled pool
 * (`priority DESC`, breaker-`open` skipped), an explicit `--profile-filter` narrows it, and a coding-swarm Root
 * isolates a single sub-worker's upstream LLM outage.
 */
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { after, describe, test } from 'node:test'
import { buildArenaPlan, parseArenaArgs } from '../scripts/arena-race.ts'
import { parseSmokeArgs } from '../scripts/experiment-smoke.ts'
import { resolveArenaProfilePool } from '../scripts/lib/arena-run-dir.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import {
  privateModelProfiles,
  saveModelProfile,
  selectProfilePool,
  setModelProfileEnabled,
} from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

const topProfile = (dir: string, filter?: string) => resolveArenaProfilePool(dir, filter)[0] ?? null
const ROOT = resolve(import.meta.dirname, '..')
const scriptUrl = (name: string) => pathToFileURL(join(ROOT, 'scripts', name)).href
const { liftCommands } = (await import(scriptUrl('recall-factory.mjs'))) as {
  liftCommands: (opts: Record<string, unknown>) => { record: string }
}
const tempDirs: string[] = []
after(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true })
})

/** Bounded run horizon: a stalled engine loop aborts in seconds instead of hanging the file-level timeout. */
const RUN_DEADLINE_MS = 20_000
const boundedRun = (signal?: AbortSignal) => {
  const deadline = AbortSignal.timeout(RUN_DEADLINE_MS)
  return { signal: signal ? AbortSignal.any([signal, deadline]) : deadline }
}
const AZURE_ENDPOINT = 'https://pool-azure.invalid/openai/v1'
const OPENROUTER_ENDPOINT = 'https://pool-openrouter.invalid/api/v1'

const baseProfile = {
  protocol: 'responses' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}

/** Data dir with Azure (400), OpenRouter (200), a disabled 500 and a breaker-open 450 profile. */
async function seedPoolDataDir(): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-priority-pool-'))
  tempDirs.push(dir)
  const storage = new Store(dir, { autoRecover: false })
  try {
    const save = (name: string, endpoint: string, model: string, priority: number) =>
      saveModelProfile(
        { ...baseProfile, name, endpoint, model, priority, key: `sk-${priority}-pool-test` },
        storage,
        { skipConnectionCheck: true },
      )
    await save('Azure GPT Pool', AZURE_ENDPOINT, 'azure-model', 400)
    await save('OpenRouter Pool', OPENROUTER_ENDPOINT, 'or/model', 200)
    const disabled = await save('Disabled Pool', 'https://pool-disabled.invalid/v1', 'off', 500)
    setModelProfileEnabled(disabled.id, false, storage)
    const open = await save('Breaker Open Pool', 'https://pool-open.invalid/v1', 'tripped', 450)
    storage.modelProfileRows.setHealth(open.id, {
      healthState: 'open',
      cooldownUntil: Date.now() + 3_600_000,
    })
  } finally {
    storage.close()
  }
  return dir
}

describe('arena resolveArenaProfilePool priority pool', () => {
  test('defaults to the highest-priority enabled healthy profile; explicit filter narrows', async () => {
    const dir = await seedPoolDataDir()
    const pool = resolveArenaProfilePool(dir)
    assert.deepEqual(
      pool.map(p => p.model),
      ['azure-model', 'or/model'],
      'disabled (500) and breaker-open (450) profiles are skipped; order is priority DESC',
    )
    assert.equal(topProfile(dir)?.endpoint, AZURE_ENDPOINT)
    assert.equal(topProfile(dir, '')?.model, 'azure-model')
    assert.equal(topProfile(dir, 'OpenRouter')?.model, 'or/model')
    assert.equal(
      topProfile(dir, 'no-such-provider'),
      null,
      'an explicit filter that matches nothing fails closed instead of binding another provider',
    )
  })

  test('selectProfilePool orders loaded profiles and drops enabled=0 / health_state=open', async () => {
    const dir = await seedPoolDataDir()
    const storage = new Store(dir, { autoRecover: false })
    try {
      const loaded = privateModelProfiles(storage)
      const withDisabled = [
        ...loaded,
        { ...loaded[0]!, name: 'Forced Off', priority: 999, enabled: false },
      ]
      const shuffled = [...withDisabled].reverse()
      assert.deepEqual(
        selectProfilePool(shuffled).map(p => p.name),
        ['Azure GPT Pool', 'OpenRouter Pool'],
      )
      assert.deepEqual(
        selectProfilePool(shuffled, 'openrouter').map(p => p.name),
        ['OpenRouter Pool'],
      )
    } finally {
      storage.close()
    }
  })

  test('missing kovo.sqlite yields an empty pool', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-priority-pool-empty-'))
    tempDirs.push(dir)
    assert.deepEqual(resolveArenaProfilePool(dir), [])
    assert.equal(topProfile(dir), null)
  })
})

describe('coding-swarm Root isolates single sub-worker upstream LLM outages', () => {
  const TARGET = 'http://app.test'
  const AREAS = ['svc/api', 'svc/web', 'svc/jobs']
  const call = (name: string, args: unknown, i: number) => ({
    id: `c${i}`,
    type: 'function' as const,
    function: { name, arguments: JSON.stringify(args) },
  })
  const done = (): SwarmLlmResponse => ({
    text: 'done',
    toolCalls: [],
    finishReason: 'stop',
    usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
    model: 'mock',
  })

  /**
   * A scripted Universal Root Agent spawns one `verify` sub-worker per area, waits until every child settled, then
   * calls finish_scan (repeated: the first call on `proves_run === 0` gets one raw-fact reflection). `fail(id, area)`
   * picks the conversation that throws (`area` is `null` for the Root itself).
   */
  function swarmRuntime(fail: (area: string | null) => Error | null) {
    const counters = new Map<string, number>()
    let settled = 0
    const llm: SwarmLlmPort = {
      model: 'mock',
      calls: () => 0,
      spendUsd: () => 0,
      async complete(r) {
        if (r.conversation?.id === 'coordinator') {
          const rootErr = fail(null)
          if (rootErr) throw rootErr
          const tools =
            r.conversation.turn === 0
              ? AREAS.map((area, i) =>
                  call('spawn_worker', { mode: 'verify', area, brief: 'reads' }, i),
                )
              : settled < AREAS.length
                ? [call('wait_for_workers', { waitSec: 0.05 }, 0)]
                : [call('finish_scan', { disposition: 'inconclusive', summary: 'done' }, 0)]
          return { ...done(), text: '', toolCalls: tools, finishReason: 'tool_calls' }
        }
        const brief = r.messages.find(m => m.content?.includes('[root brief for '))?.content ?? ''
        const err = fail(/, area (\S+)\]/.exec(brief)?.[1] ?? '?')
        settled += 1
        if (err) throw err
        return done()
      },
    }
    let sends = 0
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      allowedOrigins: [TARGET],
      llm,
      personas: [
        { id: 'alice', authenticated: true, tenant: null, role: null },
        { id: 'anonymous', authenticated: false, tenant: null, role: null },
      ],
      broker: {
        send: async () => ({
          status: 200,
          headers: { 'x-kovo-exchange-id': `ex-${++sends}` },
          body: '{}',
        }),
        factLogCount: () => sends,
      },
      kernel: testKernelPort({
        prove: async i => ({
          confirmed: false,
          oracle: i.oracle,
          reasonCode: 'insufficient_evidence',
        }),
        listOracles: () => ['bola'],
      }),
      vault: { listTemplates: () => [], roleDenialCount: () => 0 },
      browser: { navigate: async () => ({ status: 200 }) },
      repo: {
        rootDir: '/repo',
        readSlice: async () => '',
        listFiles: async () => ['svc/api/a.ts', 'svc/web/b.ts', 'svc/jobs/c.ts'],
      },
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: {
        recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
        spendUsd: () => 0,
        elapsedSec: () => 1,
      },
      surface: { read: () => null },
    }
    return { rt, counters }
  }
  const c = (m: Map<string, number>, k: string) => m.get(`coding_swarm.${k}`)
  /** Root + three operator-pinned sub-worker lanes (`max_children === 3`). */
  const run = (rt: MinimalSwarmRuntime) =>
    withEnv({ KOVO_WORKER_CONCURRENCY: String(AREAS.length + 1) }, () =>
      codingSwarmEngine.run(rt, { target: TARGET, budgetUsd: 1, ...boundedRun() }),
    )

  test('one worker hitting a pool-exhausted 429 is retired alone; the run degrades, not fails', async () => {
    const f = swarmRuntime(area =>
      area?.endsWith('svc/web')
        ? new ProviderFailureError('HTTP 429', { kind: 'rate_limited', status: 429 })
        : null,
    )
    await run(f.rt)
    assert.equal(c(f.counters, 'worker.started'), 3, 'one Root-spawned sub-worker per area')
    assert.equal(c(f.counters, 'llm.failure.isolated'), 1)
    assert.equal(c(f.counters, 'worker.failed_isolated.http_429'), 1)
    assert.equal(c(f.counters, 'worker.stop.failed_isolated'), 1)
    assert.equal(c(f.counters, 'stop.finished'), 1)
    assert.equal(c(f.counters, 'stop.worker_failed'), undefined)
  })

  test('a total upstream outage (the Root itself) and a non-failover HTTP 400 still fail the run closed', async () => {
    const outage = swarmRuntime(
      () => new ProviderFailureError('HTTP 503', { kind: 'server', status: 503 }),
    )
    await assert.rejects(
      run(outage.rt),
      (e: unknown) =>
        e instanceof AggregateError &&
        e.errors.length === 1 &&
        e.errors[0] instanceof ProviderFailureError,
    )
    assert.equal(c(outage.counters, 'stop.root_failed'), 1)
    assert.equal(c(outage.counters, 'worker.started'), undefined, 'no sub-worker before the Root')
    const rejected = swarmRuntime(area =>
      area?.endsWith('svc/web')
        ? new ProviderFailureError('HTTP 400', { kind: 'context_overflow', status: 400 })
        : null,
    )
    await assert.rejects(run(rejected.rt), AggregateError)
    assert.equal(c(rejected.counters, 'llm.failure.isolated'), undefined)
    assert.equal(c(rejected.counters, 'stop.worker_failed'), 1)
  })
})

describe('scripts default to the full enabled priority pool', () => {
  test('experiment-smoke --profile-filter is optional and narrows only when passed', () => {
    const base = ['--engine', 'default', '--dry-run']
    assert.equal(parseSmokeArgs(base).profileFilter, null)
    assert.equal(parseSmokeArgs([...base, '--profile-filter', 'Azure']).profileFilter, 'Azure')
    assert.throws(() => parseSmokeArgs([...base, '--profile-filter']), /needs a value/)
  })

  test('arena-race defaults profileFilter to unset and only forwards an explicit filter', () => {
    const base = ['--engines', 'default', '--apps', 'app-a', '--local']
    const defaults = parseArenaArgs(base)
    assert.equal(defaults.profileFilter, '')
    const topo = {} as Parameters<typeof buildArenaPlan>[1]
    assert.ok(!buildArenaPlan(defaults, topo, {})[0]!.benchCmd!.includes('--profile-filter'))
    const narrowed = parseArenaArgs([...base, '--profile-filter', 'Azure'])
    assert.equal(narrowed.profileFilter, 'Azure')
    const cmd = buildArenaPlan(narrowed, topo, {})[0]!.benchCmd!
    assert.deepEqual(cmd.slice(cmd.indexOf('--profile-filter')), ['--profile-filter', 'Azure'])
  })

  test('recall-factory no longer hardcodes a provider filter', () => {
    assert.doesNotMatch(liftCommands({}).record, /--profile-filter/)
  })

  const PRINT_IDENTITY = 'echo "$MODEL_NAME|$MODEL_ENDPOINT|$MODEL_ID|$MODEL_PROTOCOL|$KEY_FILE"'
  const hasSqlite = spawnSync('sqlite3', ['-version']).status === 0
  test(
    'release-smoke-vm discovers the highest-priority enabled healthy profile',
    { skip: !hasSqlite },
    () => {
      const dataDir = mkdtempSync(join(tmpdir(), 'kovo-smoke-pool-'))
      tempDirs.push(dataDir)
      mkdirSync(join(dataDir, 'credentials'), { mode: 0o700 })
      for (const id of ['cred-azure', 'cred-or', 'cred-open']) {
        writeFileSync(join(dataDir, 'credentials', id), 'redacted-test-value\n')
        chmodSync(join(dataDir, 'credentials', id), 0o600)
      }
      const sql = [
        'CREATE TABLE model_profiles (name TEXT, endpoint TEXT, model TEXT, protocol TEXT, credential_id TEXT,',
        " enabled INTEGER, health_state TEXT NOT NULL DEFAULT 'closed', priority INTEGER, updated_at INTEGER);",
        "INSERT INTO model_profiles VALUES ('Azure Pool', 'https://pool-azure.invalid/openai/v1/', 'azure-model',",
        " 'chat-completions', 'cred-azure', 1, 'closed', 400, 1);",
        "INSERT INTO model_profiles VALUES ('OpenRouter Pool', 'https://pool-openrouter.invalid/api/v1', 'or/model',",
        " 'responses', 'cred-or', 1, 'closed', 200, 1);",
        "INSERT INTO model_profiles VALUES ('Open Pool', 'https://pool-open.invalid/v1', 'tripped', 'responses',",
        " 'cred-open', 1, 'open', 450, 1);",
        "INSERT INTO model_profiles VALUES ('Off Pool', 'https://pool-off.invalid/v1', 'off', 'responses',",
        " 'cred-open', 0, 'closed', 500, 1);",
      ].join('')
      assert.equal(spawnSync('sqlite3', [join(dataDir, 'kovo.sqlite'), sql]).status, 0)
      const run = (args: string) =>
        spawnSync(
          'bash',
          [
            '-c',
            `set -euo pipefail; source "$1"; ${args}; discover_key_file; ${PRINT_IDENTITY}`,
            'h',
            join(ROOT, 'scripts', 'release-smoke-vm.sh'),
          ],
          {
            encoding: 'utf8',
            env: {
              PATH: process.env.PATH ?? '/usr/bin:/bin',
              HOME: dataDir,
              KOVO_DATA_DIR: dataDir,
            },
          },
        )
      const auto = run('true')
      assert.equal(auto.status, 0, auto.stderr)
      assert.equal(
        auto.stdout.trim(),
        `Azure Pool|https://pool-azure.invalid/openai/v1|azure-model|chat-completions|${join(dataDir, 'credentials', 'cred-azure')}`,
      )
      assert.doesNotMatch(auto.stdout + auto.stderr, /redacted-test-value/)
      const byModel = run('MODEL_OVERRIDE=or/model')
      assert.equal(byModel.status, 0, byModel.stderr)
      assert.match(
        byModel.stdout,
        /^OpenRouter Pool\|https:\/\/pool-openrouter\.invalid\/api\/v1\|or\/model\|responses\|/,
      )
      const explicit = run(`KEY_FILE=${join(dataDir, 'credentials', 'cred-or')}`)
      assert.equal(explicit.status, 0, explicit.stderr)
      assert.match(
        explicit.stdout,
        /^OpenRouter DeepSeek V4\.1 Flash\|https:\/\/openrouter\.ai\/api\/v1\|/,
        '--key-file keeps the default identity',
      )
    },
  )
})
