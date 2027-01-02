/**
 * Login + run-page gate of `scripts/release-smoke-vm.sh`, run on the real driver text the script ships into the VM.
 * Only the process edges are faked: a `docker` PATH shim, and a loopback server that leaves the UI open.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { extractCodeRoutesDelta } from '../src/server/discovery/providers/code-routes.ts'
import { resolveProfilePricing } from '../src/server/provider-runtime-policy.ts'
import { privateModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { maxCallCostUsd } from '../src/server/runtime/llm/provider-core-options.ts'
import { Store } from '../src/server/store.ts'
import { finishReply } from './helpers/engine-chaos-harness.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'
import { spawnAsync, startForTest } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(REPO_ROOT, 'scripts/release-smoke-vm.sh')

/** Without `input` stdin is `/dev/null`: a pipe to a child that never reads it (`bash -n`) races its exit (`EPIPE`). */
function bash(t: TestContext, args: string[], env: NodeJS.ProcessEnv = {}, input?: string) {
  return spawnAsync(t, 'bash', args, {
    cwd: REPO_ROOT,
    env: { ...process.env, ...env },
    ...(input === undefined ? {} : { input }),
    signal: t.signal,
  })
}

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-release-smoke-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Write the driver exactly as `run_vm_smoke` ships it, plus its function-only prelude. */
async function shippedDriver(
  t: TestContext,
  dir: string,
): Promise<{ driver: string; prelude: string; text: string }> {
  const {
    status: code,
    stdout: text,
    stderr,
  } = await bash(t, ['-c', 'source "$1"; vm_driver_sh', 'bash', SCRIPT])
  assert.equal(code, 0, stderr)
  const end = text.indexOf('\nset -euo pipefail\n')
  assert.ok(end > 0, 'driver prelude ends at its own `set -euo pipefail`')
  const driver = join(dir, 'driver.sh')
  const prelude = join(dir, 'prelude.sh')
  writeFileSync(driver, text)
  writeFileSync(prelude, text.slice(0, end + 1))
  return { driver, prelude, text }
}

function closeAfter(t: TestContext, server: Server): void {
  t.after(async () => {
    server.closeAllConnections()
    await new Promise<void>(done => server.close(() => done()))
  })
}

async function sessionCheck(
  t: TestContext,
  dir: string,
  prelude: string,
  port: number,
  secretPath: string,
): ReturnType<typeof bash> {
  const bin = join(dir, 'bin')
  mkdirSync(bin, { recursive: true })
  // `docker exec <container> <cmd...>` runs <cmd...> locally.
  writeFileSync(
    join(bin, 'docker'),
    '#!/usr/bin/env bash\n[[ "$1" == exec ]] || exit 64\nshift 2\nexec "$@"\n',
  )
  chmodSync(join(bin, 'docker'), 0o755)
  const program =
    'set -euo pipefail; source "$1"; say() { printf "%s\\n" "$*" >&2; }; ui_session_check kovo "$2" "$3"'
  return bash(t, ['-c', program, 'bash', prelude, String(port), secretPath], {
    PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
    COOKIE_JAR: join(dir, 'cookies.txt'),
  })
}

const passing = {
  budgetUsd: 0.5,
  healthHttp: 200,
  uiUnauthHttp: 401,
  uiHttp: 200,
  modelProfileSeeded: true,
  status: 'complete',
  cliExit: 0,
  runId: 'run_1',
  runUiHttp: 200,
  costUsd: 0.1,
  composeTopologyOk: true,
  dockerProxyExecBlocked: true,
  workerCount: 1,
  workerContainersStarted: 1,
  workerImageHandshakeOk: true,
  zeroInternalProviderStrings: true,
  browserSandboxOk: true,
  providerStringScan: { settingsHttp: 200, jsBundles: 1, hits: [] },
  turnsUsed: 1,
  durableTranscriptTurns: 1,
  phase0Completed: true,
  endpointsCount: 1,
  errors: {
    workerContainerCrashes: 0,
    serverRestarts: 0,
    serverState: 'running',
    fatalLogMarkers: 0,
  },
}

test('release-smoke script and the driver it ships both parse, and the driver ends on the shared gate', async t => {
  const { driver, text } = await shippedDriver(t, scratch(t))
  for (const file of [SCRIPT, driver]) {
    const { status: code, stderr } = await bash(t, ['-n', file])
    assert.equal(code, 0, stderr)
  }
  assert.ok(
    text.endsWith('\ninvariants_hold <<<"$summary"\n'),
    'the gate decides the driver exit code',
  )
})

test('signed-out GET /: the real server answers 401 and bootstraps to 200; an open UI never counts as a session', async t => {
  const dir = scratch(t)
  const { prelude } = await shippedDriver(t, dir)
  const data = join(dir, 'data')
  const { local, port } = await listenOnFreePort(p =>
    createKovoLocalServer({
      app: { fetch: () => new Response('ok') },
      directory: data,
      port: p,
    }),
  )
  closeAfter(t, local.server)
  const secretPath = join(dir, 'secret')
  writeFileSync(secretPath, local.bootstrapSecret, { mode: 0o600 })

  const guarded = await sessionCheck(t, dir, prelude, port, secretPath)
  assert.equal(guarded.stdout, '401 200\n', guarded.stderr)

  const open = await listenOnFreePort(() => ({
    server: createServer((_req, res) => res.end('open')),
  }))
  closeAfter(t, open.local.server)
  const wideOpen = await sessionCheck(t, dir, prelude, open.port, secretPath)
  assert.equal(wideOpen.stdout, '200 0\n')
  assert.match(wideOpen.stderr, /answered 200, expected 401/)
})

test('hard gate: requires signed-out 401, a runId and run page 200, and fails closed on a bad scorecard', async t => {
  const { prelude } = await shippedDriver(t, scratch(t))
  const gate = (input: string) =>
    bash(t, ['-c', 'set -euo pipefail; source "$1"; invariants_hold', 'bash', prelude], {}, input)

  const ok = await gate(JSON.stringify(passing))
  assert.equal(ok.status, 0, ok.stderr)

  const { runId: _runId, ...withoutRunId } = passing
  const rejected: Record<string, string> = {
    'signed-out 200': JSON.stringify({ ...passing, uiUnauthHttp: 200 }),
    'signed-out unreachable': JSON.stringify({ ...passing, uiUnauthHttp: 0 }),
    'null runId': JSON.stringify({ ...passing, runId: null, runUiHttp: 0 }),
    'null runId with page 200': JSON.stringify({ ...passing, runId: null }),
    'absent runId': JSON.stringify(withoutRunId),
    'run page 404': JSON.stringify({ ...passing, runUiHttp: 404 }),
    'run page never fetched': JSON.stringify({ ...passing, runUiHttp: 0 }),
    'unrelated invariant': JSON.stringify({ ...passing, browserSandboxOk: false }),
    'empty scorecard': '',
    'malformed scorecard': '{',
  }
  for (const [name, input] of Object.entries(rejected)) {
    assert.notEqual((await gate(input)).status, 0, `${name} must fail the smoke gate`)
  }
})

test('hard gate: any missing durable transcript fails, even when other transcripts were recorded', async t => {
  const { prelude } = await shippedDriver(t, scratch(t))
  const gate = (fields: Record<string, unknown>) =>
    bash(t, [
      '-c',
      'set -euo pipefail; source "$1"; print_invariants <<<"$2"; invariants_hold <<<"$2"',
      'bash',
      prelude,
      JSON.stringify({ ...passing, ...fields }),
    ])
  const recorded = { turnsUsed: 5, durableTranscriptTurns: 5 }

  for (const fields of [
    recorded,
    { ...recorded, transcriptsMissing: 0 },
    { ...recorded, transcriptsMissing: null },
  ]) {
    const r = await gate(fields)
    assert.equal(r.status, 0, `${JSON.stringify(fields)} must pass: ${r.stdout}${r.stderr}`)
  }
  for (const fields of [
    { ...recorded, transcriptsMissing: 1 },
    { turnsUsed: 0, durableTranscriptTurns: 0, transcriptsMissing: 1 },
  ]) {
    const r = await gate(fields)
    assert.notEqual(r.status, 0, `${JSON.stringify(fields)} must fail the smoke gate`)
    const failed = r.stdout.split('\n').filter(line => line.startsWith('  [FAIL] '))
    assert.equal(failed.length, 1, r.stdout)
    assert.match(
      failed[0] ?? '',
      /durable transcripts .*transcriptsMissing == 0.*transcriptsMissing=1$/,
    )
  }
})

test('hard gate: a scan that never called the model fails, and each thing it lacks is named', async t => {
  const { prelude } = await shippedDriver(t, scratch(t))
  const failedRows = async (fields: Record<string, unknown>): Promise<string[]> => {
    const r = await bash(t, [
      '-c',
      'set -euo pipefail; source "$1"; print_invariants <<<"$2"; invariants_hold <<<"$2"',
      'bash',
      prelude,
      JSON.stringify({ ...passing, ...fields }),
    ])
    const failed = r.stdout.split('\n').filter(line => line.startsWith('  [FAIL] '))
    assert.equal(r.status === 0, failed.length === 0, r.stdout + r.stderr)
    return failed
  }
  // The counters of the v0.0.7-rc.3 scorecard, which printed `SMOKE: PASS`.
  const rc3 = {
    turnsUsed: 0,
    durableTranscriptTurns: 0,
    transcriptsMissing: 0,
    costUsd: 0,
    endpointsCount: 0,
    phase0Completed: true,
  }
  const all = await failedRows(rc3)
  assert.equal(all.length, 3, all.join('\n'))
  assert.match(all[0]!, /cost .*costUsd > 0.*: costUsd=0 budgetUsd=0\.5$/)
  assert.match(
    all[1]!,
    /turnsUsed > 0, .*: turnsUsed=0 durableTranscriptTurns=0 transcriptsMissing=0$/,
  )
  assert.match(all[2]!, /endpointsCount >= 1.*: endpointsCount=0 phase0Completed=true$/)

  // Each one alone is enough.
  for (const fields of [
    { turnsUsed: 0 },
    { durableTranscriptTurns: 0 },
    { costUsd: 0 },
    { costUsd: 0.51 },
    { endpointsCount: 0 },
  ])
    assert.equal((await failedRows(fields)).length, 1, JSON.stringify(fields))
  assert.deepEqual(await failedRows({ costUsd: 0.5, phase0Completed: false }), [])
})

test('the seeded profile carries the prices and limits of the host profile, so one call fits the smoke budget', async t => {
  const dir = scratch(t)
  const host = join(dir, 'host-data')
  mkdirSync(host, { mode: 0o700 })
  const limits = { contextWindow: 1_048_576, maxTokens: 8192, thinkingLevel: 'medium' } as const
  const prices = { inputCostPerMtok: 0.25, cachedInputCostPerMtok: 0.004, outputCostPerMtok: 0.75 }
  const priced = { ...limits, ...prices }
  // No list price is known for this deployment name, as for a custom one on Azure.
  const model = 'team-deployment-7'
  const save = async (store: Store, name: string, priority: number, rates: typeof prices) =>
    saveModelProfile(
      {
        ...{ name, endpoint: `https://${name}.example.test/v1`, model, protocol: 'responses' },
        ...{ key: `sk-synth-${name}-0123456789`, priority, enabled: true, ...priced, ...rates },
      },
      store,
      { skipConnectionCheck: true },
    )
  const store = new Store(host)
  await save(store, 'custom', 100, prices)
  // Its scan would report no cost, which the gate rejects.
  const free = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
  await save(store, 'free', 200, free)
  store.close()

  // `ssh` runs the last command (the driver's start) here; `sudo env K=V... bash driver.sh` only records its variables.
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const shims = {
    ssh: 'last="${!#}"\nif [[ "$last" == "sudo env "* ]]; then exec bash -c "$last"; fi\ncat >/dev/null',
    sudo: 'shift\nwhile [[ "$1" == *=* ]]; do printf "%s\\n" "$1"; shift; done > "$SEED_ENV"\necho "KOVO_SMOKE_SUMMARY={}"',
  }
  for (const [name, body] of Object.entries(shims))
    writeFileSync(join(bin, name), `#!/usr/bin/env bash\n${body}\n`, { mode: 0o755 })
  const seedEnvPath = join(dir, 'seed.env')
  const started = await bash(
    t,
    [
      '-c',
      `source "$1"; discover_key_file; SSH_OPTS=(-p 1); SSH_PORT=1
       KOVO_IMAGE=server WORKER_IMAGE=worker COMPOSE_BASE_URL=https://compose.example.test
       run_vm_smoke`,
      'bash',
      SCRIPT,
    ],
    {
      KOVO_DATA_DIR: host,
      SEED_ENV: seedEnvPath,
      PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
    },
  )
  assert.equal(started.status, 0, started.stderr)
  assert.match(started.stderr, /skipping model profile 'free': it is priced at 0/)
  const sent = new Map(
    readFileSync(seedEnvPath, 'utf8')
      .trim()
      .split('\n')
      .map(line => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]),
  )
  assert.equal(sent.get('SMOKE_MODEL_NAME'), 'custom')

  // Only the variables the driver names reach the container.
  const { text } = await shippedDriver(t, dir)
  const named = [...text.matchAll(/-e (SMOKE_MODEL_\w+)/g)].map(m => m[1]!)
  assert.deepEqual(named.sort(), [...sent.keys()].sort())

  const llm = await createSynthLlmServer({
    policy: { id: 'scripted', plan: () => finishReply('done') },
    seed: 'release-smoke-seed',
  })
  t.after(() => llm.close())
  const seeder = await bash(t, ['-c', 'source "$1"; seed_profile_js', 'bash', SCRIPT])
  const seeded = join(dir, 'seeded')
  const seed = await spawnAsync(
    t,
    process.execPath,
    ['--input-type=module', '-e', seeder.stdout.replaceAll(`'/app/`, `'${REPO_ROOT}/`)],
    {
      cwd: REPO_ROOT,
      env: hermeticHostEnv(join(dir, 'sandbox'), {
        ...Object.fromEntries(named.map(name => [name, sent.get(name)!])),
        SMOKE_MODEL_ENDPOINT: llm.baseUrlFor('default'),
        SMOKE_DATA_DIR: seeded,
        KOVO_ALLOW_LOCAL_MODEL: '1',
      }),
      input: 'sk-synth-0123456789',
      signal: t.signal,
    },
  )
  assert.equal(seed.status, 0, seed.stdout + seed.stderr)

  const result = new Store(seeded)
  t.after(() => result.close())
  const [profile] = privateModelProfiles(result)
  assert.ok(profile)
  const { contextWindow, maxTokens, thinkingLevel } = profile
  const { inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok } = profile
  const rates = { inputCostPerMtok, cachedInputCostPerMtok, outputCostPerMtok }
  assert.deepEqual({ contextWindow, maxTokens, thinkingLevel, ...rates }, priced)
  const dearest = (p: typeof profile) => maxCallCostUsd(p, contextWindow, maxTokens, null)
  assert.ok(dearest(profile) < 0.5, `a full window is set aside at $${dearest(profile)}`)
  // What the seeder left out before: the same call at the prices of a model Kovo knows nothing about.
  assert.ok(dearest({ ...profile, ...resolveProfilePricing({ model }) }) > 0.5)
})

test('the login fixture: Kovo finds its routes in the source, and the server answers every one', async t => {
  const dir = scratch(t)
  const { prelude } = await shippedDriver(t, dir)
  const fixture = join(dir, 'login-fixture.cjs')
  const home = join(dir, 'scan-home')
  const written = await bash(t, [
    '-c',
    'set -euo pipefail; (source "$1"; login_fixture_js) > "$3"; source "$2"; write_scan_home "$4" "$3"',
    'bash',
    SCRIPT,
    prelude,
    fixture,
    home,
  ])
  assert.equal(written.status, 0, written.stderr)
  const source = readFileSync(join(home, 'login-app', 'server.cjs'), 'utf8')
  assert.equal(source, readFileSync(fixture, 'utf8'))

  const loopback = `const { Server } = require('node:net'), { listen } = Server.prototype
Server.prototype.listen = function (port) {
  return listen.call(this, port, '127.0.0.1', () => console.log('port=' + this.address().port))
}
`
  const app = startForTest(t, process.execPath, ['-e', loopback + source, '0', 'user', 'pass'], {
    cwd: dir,
    env: process.env,
  })
  while (!app.output().includes('port=')) {
    assert.equal(app.child.exitCode, null, app.output())
    await delay(10)
  }
  const origin = `http://127.0.0.1:${/port=(\d+)/.exec(app.output())![1]}`

  const { endpoints, truncations } = extractCodeRoutesDelta(
    { root: join(home, 'login-app') },
    [origin],
    { canRead: () => true },
    t.signal,
  )
  assert.deepEqual(truncations, [])
  const found = endpoints.map(e => `${e.method.toUpperCase()} ${e.routeTemplate}`).sort()
  assert.deepEqual(found, ['GET /', 'GET /dashboard', 'GET /health', 'GET /login', 'POST /login'])

  const send = (path: string, init: RequestInit = {}) =>
    fetch(origin + path, { redirect: 'manual', ...init })
  for (const e of endpoints) {
    const { status } = await send(e.routeTemplate, { method: e.method })
    assert.notEqual(status, 404, `${e.method} ${e.routeTemplate}`)
  }
  const signIn = (password: string) =>
    send('/login', { method: 'POST', body: new URLSearchParams({ username: 'user', password }) })
  assert.equal((await send('/health')).status, 200)
  assert.equal((await send('/')).headers.get('location'), '/login')
  assert.match(await (await send('/login')).text(), /<form method="post" action="\/login">/)
  assert.equal((await signIn('wrong')).status, 401)
  const signedIn = await signIn('pass')
  assert.equal(signedIn.status, 303)
  const cookie = signedIn.headers.get('set-cookie')!.split(';')[0]!
  assert.equal((await send('/dashboard')).status, 302)
  assert.equal((await send('/dashboard', { headers: { cookie } })).status, 200)
  const state = (await (await send('/__smoke/state')).json()) as Record<string, number>
  assert.deepEqual(state, { loginPosts: 3, logins: 1, authedDashboard: 1 })
})

test('a child that exits without reading its input settles on its exit status, never on EPIPE', async t => {
  const r = await bash(t, ['-c', 'exec 0<&-; exit 7'], {}, 'x'.repeat(4 << 20))
  assert.equal(r.status, 7)
})
