/**
 * Login + run-page gate of `scripts/release-smoke-vm.sh`, run on the real driver text the script ships into the VM.
 * Only the process edges are faked: a `docker` PATH shim, and a loopback server that leaves the UI open.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import { tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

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

test('a child that exits without reading its input settles on its exit status, never on EPIPE', async t => {
  const r = await bash(t, ['-c', 'exec 0<&-; exit 7'], {}, 'x'.repeat(4 << 20))
  assert.equal(r.status, 7)
})
