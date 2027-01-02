/**
 * C57 Rung-3 lab seams: cold-boot HTTP discovery waits scale with the operator timeout (bounded by the registered
 * physical ceiling) and a discovery timeout carries the primary container's state + a byte-bounded log tail; a
 * stack-private named volume may sit below the `/usr/src/app` image WORKDIR while system paths and host binds stay
 * rejected; `NODE_OPTIONS` is admitted only as numeric heap sizing; and `kovo seed synthesize --json` reports why the
 * loop stopped plus the last clean-room replay drift.
 */
import assert from 'node:assert/strict'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { ok } from '../src/server/core/fx/result.ts'
import { runSeedCli, type SeedCliDeps, type SeedLabStack } from '../src/server/app/cli/seed-cli.ts'
import { parseAndSanitizeComposeYaml } from '../src/server/lab-proxy.ts'
import {
  LAB_BOOT_LOG_TAIL_LINES,
  LAB_COLD_BOOT_DISCOVERY_MAX_MS,
  resolveLabColdBootDiscoveryMs,
} from '../src/server/run-safety-budgets.ts'
import { buildSyntheticEnvArgs } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import { validateEnvMap } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { proveLabRuntime } from '../src/server/runtime/lab/lab-runner-boot.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { SeedSynthToolCall } from '../src/server/runtime/lab/seed-synthesizer.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { ok } from '../src/server/core/fx/result.ts'

/** Mirrors the module-private `LAB_EXIT_DIAGNOSTIC_BYTES` byte bound in `lab-runner-base.ts`. */
const LAB_EXIT_DIAGNOSTIC_BYTES = 4_096

const PIN = {
  baseTreeSha256: 'a'.repeat(64),
  composeSha256: 'b'.repeat(64),
  registryBaseImageDigests: {},
}

async function scratch(t: TestContext): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'kovo-rung3-boot-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  return root
}

/** A loopback origin that never finishes booting (every probe answers 503). */
async function bootingOrigin(t: TestContext): Promise<string> {
  const server = await listenDisposable(t, (_req: IncomingMessage, res: ServerResponse) => {
    res.writeHead(503).end('migrating')
  })
  return server.origin
}

describe('lab cold-boot HTTP discovery wait', () => {
  it('scales with the operator timeout up to the registered physical ceiling', () => {
    assert.equal(LAB_COLD_BOOT_DISCOVERY_MAX_MS, 300_000)
    assert.equal(resolveLabColdBootDiscoveryMs(null), LAB_COLD_BOOT_DISCOVERY_MAX_MS)
    assert.equal(resolveLabColdBootDiscoveryMs(1_800_000), LAB_COLD_BOOT_DISCOVERY_MAX_MS)
    assert.equal(resolveLabColdBootDiscoveryMs(180_000), 180_000)
    // A short explicit operator timeout bounds discovery to itself (no invented floor past the operator budget).
    assert.equal(resolveLabColdBootDiscoveryMs(2_000), 2_000)
  })

  it('a discovery timeout carries the container state and a byte-bounded log tail', async t => {
    const root = await scratch(t)
    const origin = await bootingOrigin(t)
    const calls: string[][] = []
    const noisyLine = 'x'.repeat(200)
    const docker = async (args: string[]): Promise<string> => {
      assertSandboxRuleArgv(args, 'lab')
      calls.push(args)
      if (args[0] === 'inspect')
        return JSON.stringify({ Status: 'running', ExitCode: 0, OOMKilled: false })
      if (args[0] === 'logs')
        return `${Array.from({ length: 60 }, (_, i) => `${noisyLine} ${i}`).join('\n')}\nmigration 42 still running\n`
      return ''
    }
    const startedMs = Date.now()
    await assert.rejects(
      proveLabRuntime(
        docker,
        { runId: 'run-1', environment: 'local-lab', repoDir: root },
        {
          proxyDir: root,
          primary: {
            containerName: 'kovo-lab-app-abc',
            containerId: 'a'.repeat(64),
            containerIp: '172.18.0.5',
            imageName: 'app:latest',
            builtImage: false,
            volumes: [],
            dbKind: null,
            recordLaunch: () => undefined,
          },
          origin,
          portCandidate: 3000,
          explicitPort: 3000,
          explicitHealthPath: '/health',
          healthTimeoutMs: 400,
        },
      ),
      (err: unknown) => {
        assert.ok(err instanceof Error)
        assert.match(err.message, /Lab HTTP endpoint discovery exhausted/)
        assert.match(err.message, /lab container kovo-lab-app-abc: status=running exitCode=0/)
        assert.match(err.message, new RegExp(`logs\\(tail ${LAB_BOOT_LOG_TAIL_LINES}, truncated: `))
        // The newest lines survive the byte bound; the oldest are dropped with a truncation marker.
        assert.match(err.message, /migration 42 still running/)
        assert.doesNotMatch(err.message, new RegExp(`${noisyLine} 0\\\\n`))
        assert.ok(err.message.length < 3 * LAB_EXIT_DIAGNOSTIC_BYTES, `${err.message.length}`)
        return true
      },
    )
    checkPerfBudget({
      file: import.meta.filename,
      name: 'lab-discovery-exhausted',
      ms: Date.now() - startedMs,
      budgetMs: 4_000,
    })
    // ONE bounded log read (stdout + stderr merged by the engine runner), never a second stdout-only read.
    assert.deepEqual(
      calls.filter(args => args[0] === 'logs'),
      [['logs', '--tail', String(LAB_BOOT_LOG_TAIL_LINES), 'kovo-lab-app-abc']],
    )
  })

  it('a failed log read is reported in the diagnostic, never swallowed', async t => {
    const root = await scratch(t)
    const origin = await bootingOrigin(t)
    const docker = async (args: string[]): Promise<string> => {
      assertSandboxRuleArgv(args, 'lab')
      if (args[0] === 'logs') throw new Error('Docker command failed (logs): no such container')
      if (args[0] === 'inspect') throw new Error('Docker command failed (inspect): gone')
      return ''
    }
    await assert.rejects(
      proveLabRuntime(
        docker,
        { runId: 'run-2', environment: 'local-lab', repoDir: root },
        {
          proxyDir: root,
          primary: {
            containerName: 'kovo-lab-app-def',
            containerId: 'b'.repeat(64),
            containerIp: '172.18.0.6',
            imageName: 'app:latest',
            builtImage: false,
            volumes: [],
            dbKind: null,
            recordLaunch: () => undefined,
          },
          origin,
          portCandidate: 3000,
          explicitPort: 3000,
          explicitHealthPath: '/health',
          healthTimeoutMs: 300,
        },
      ),
      /state unavailable: .*gone; logs unavailable: .*no such container/,
    )
  })

  it('the SANDBOX-RULE grammar admits only a bounded single-container log tail', () => {
    assert.equal(assertSandboxRuleArgv(['logs', '--tail', '40', 'c'], 'lab'), 'logs')
    for (const argv of [
      ['logs', '--follow', 'c'],
      ['logs', '--tail', 'all', 'c'],
      ['logs', '--tail', '40', 'a', 'b'],
      ['logs', '--tail', '40'],
    ])
      assert.throws(
        () => assertSandboxRuleArgv(argv, 'lab'),
        /SANDBOX-RULE violation/,
        argv.join(' '),
      )
    assert.throws(
      () => assertSandboxRuleArgv(['logs', '--tail', '40', 'relay'], 'relay'),
      /relay container logs are never read/,
    )
  })
})

describe('stack-private volume below the /usr/src/app WORKDIR', () => {
  const compose = (volumes: string): string =>
    `services:\n  app:\n    image: node:24\n    volumes:\n${volumes}`

  it('admits /usr/src/app/<dir> while the WORKDIR itself, /usr, system files and host binds stay rejected', () => {
    const [service] = parseAndSanitizeComposeYaml(compose('      - app-cache:/usr/src/app/cache\n'))
    assert.deepEqual(service?.namedVolumes, [
      { name: 'app-cache', target: '/usr/src/app/cache', readOnly: false },
    ])
    for (const entry of [
      'c:/usr/src/app',
      'c:/usr/src',
      'c:/usr/lib/node',
      'c:/usr/src/other/cache',
      'c:/usr/src/app/../../bin',
      'c:/etc/passwd',
      'c:/var/run/docker.sock',
      'c:/proc/x',
      'c:/sys/x',
      'c:/dev/x',
      'c:/',
    ]) {
      assert.throws(
        () => parseAndSanitizeComposeYaml(compose(`      - ${entry}\n`)),
        /volume target|volume directive/,
        entry,
      )
    }
    assert.throws(
      () => parseAndSanitizeComposeYaml(compose('      - /srv/cache:/usr/src/app/cache\n')),
      /no host bind mounts/,
    )
  })
})

describe('NODE_OPTIONS lab env admission', () => {
  it('admits only numeric heap-sizing flags; every code-loading or inspector flag stays rejected', () => {
    for (const value of [
      '--max-old-space-size=4096',
      '--max-old-space-size=4096 --max-semi-space-size=64',
    ]) {
      validateEnvMap({ NODE_OPTIONS: value }, 'service "app"')
      assert.ok(
        buildSyntheticEnvArgs(3000, { NODE_OPTIONS: value }).includes(`NODE_OPTIONS=${value}`),
      )
    }
    for (const value of [
      '--require /tmp/x.js',
      '-r /tmp/x.js',
      '--import data:text/javascript,1',
      '--loader ./l.mjs',
      '--experimental-loader ./l.mjs',
      '--eval 1',
      '-e 1',
      '--inspect=0.0.0.0:9229',
      '--openssl-config=/tmp/o.cnf',
      '--max-old-space-size=4096 --require /tmp/x.js',
      '--max-old-space-size=4096;--require=/x',
      '--max-old-space-size=big',
      '',
    ]) {
      assert.throws(
        () => validateEnvMap({ NODE_OPTIONS: value }, 'service "app"'),
        /Forbidden unsafe environment variable key "NODE_OPTIONS".*numeric/,
        value,
      )
      assert.throws(() => buildSyntheticEnvArgs(3000, { NODE_OPTIONS: value }), /Forbidden/, value)
    }
    // Every other loader key stays banned whatever its value.
    assert.throws(
      () => validateEnvMap({ LD_PRELOAD: '--max-old-space-size=1' }, 'service "app"'),
      /Forbidden unsafe environment/,
    )
  })
})

// ------------------------------------------------------------------------------------------------ synthesize --json

const DRAFT = {
  boot: { env: {} },
  personas: ['alice', 'bob'].map((handle, i) => ({
    handle,
    roleLabel: 'member',
    authKind: 'cookie',
    tenantRef: i === 0 ? 'acme' : 'globex',
    privilege: 'member',
    whoami: {
      method: 'GET',
      path: '/me',
      expectStatus: 200,
      principalIdCapture: { pointer: '/id', capture: `${handle}.principal` },
    },
  })),
  objects: [],
}

let callSeq = 0
const call = (tool: string, args: Record<string, unknown>): SeedSynthToolCall => ({
  kind: 'call',
  callId: `call_${++callSeq}`,
  tool,
  arguments: args,
})

async function synthesizeJson(t: TestContext, turns: SeedSynthToolCall[][]) {
  const root = await scratch(t)
  const composePath = join(root, 'compose.yaml')
  await writeFile(composePath, 'services: {}\n')
  const discovery: number[] = []
  const stdout: string[] = []
  const stack = (): SeedLabStack => ({
    baseOrigin: 'http://127.0.0.1:9',
    origins: new Map(),
    bootGenerationId: 'boot-1',
    exec: {
      run: async () => {
        throw new Error('container exec is not offered in this test')
      },
    },
    browser: { kind: 'unavailable', reason: 'no browser hook in loopback test' },
    dbPlant: { kind: 'unavailable', reason: 'no lab DB in loopback test' },
    dispose: async () => undefined,
  })
  const deps: SeedCliDeps = {
    lab: {
      observePin: async () => PIN,
      bootFresh: async req => {
        discovery.push(req.discoveryTimeoutMs)
        return ok(stack())
      },
      attach: async () => stack(),
    },
    synth: {
      kind: 'available',
      driver: async req => {
        const calls = turns[req.turn - 1]
        if (calls === undefined) throw new Error(`script exhausted at turn ${req.turn}`)
        return ok({ text: '', calls, spendUsd: 0.01 })
      },
      explore: () => ({
        runStep: async () => {
          throw new Error('explore is not part of this script')
        },
      }),
    },
    ext: {
      seed: { issuer: 'http://idp.lab.test/', tokenLifetimeSec: 300, captureBudgetBytes: 1 << 20 },
      socketBaseDir: tmpdir(),
      socketAccess: { kind: 'owner_only' },
    },
    signal: AbortSignal.timeout(4_000),
    nowMs: () => Date.now(),
    stdout: line => stdout.push(line),
    stderr: line => stdout.push(`stderr: ${line}`),
  }
  const code = await runSeedCli(
    [
      'synthesize',
      '--repo',
      root,
      '--compose-file',
      composePath,
      '--out-dir',
      join(root, 'out'),
      '--budget-usd',
      '5',
      '--timeout-sec',
      '20',
      '--json',
    ],
    deps,
  )
  const report = JSON.parse(stdout.at(-1) ?? '{}') as Record<string, unknown>
  return { code, report, discovery }
}

describe('kovo seed synthesize --json stop diagnostics', () => {
  it('ended_without_recipe after a clean_replay_drift reports stopReason and the structured lastDrift', async t => {
    const { code, report, discovery } = await synthesizeJson(t, [
      [call('set_draft', DRAFT), call('propose_recipe', { stepIds: ['never-recorded'] })],
      [],
      [],
    ])
    assert.equal(code, 1, JSON.stringify(report))
    assert.equal(report.ok, false)
    assert.deepEqual(report.outcome, { kind: 'ended_without_recipe' })
    assert.equal(report.stopReason, 'model_settled_without_tool_call')
    const counters = report.counters as Record<string, number>
    assert.equal(counters['seed.synthesize.clean_replay_drift'], 1)
    const lastDrift = report.lastDrift as Record<string, string>
    assert.equal(lastDrift.stage, 'step')
    assert.equal(lastDrift.reason, 'RECIPE_SCHEMA_INVALID')
    assert.equal(lastDrift.path, '$.stepIds[0]')
    assert.match(lastDrift.message, /unknown recorded step id/)
    // The dirty exploratory boot waits for HTTP within the operator's --timeout-sec (20s), not a fixed 30s.
    assert.deepEqual(discovery, [20_000])
  })

  it('a run that never drifted reports stopReason with a null lastDrift', async t => {
    const { report } = await synthesizeJson(t, [[], []])
    assert.deepEqual(report.outcome, { kind: 'ended_without_recipe' })
    assert.equal(report.stopReason, 'model_settled_without_tool_call')
    assert.equal(report.lastDrift, null)
  })
})
