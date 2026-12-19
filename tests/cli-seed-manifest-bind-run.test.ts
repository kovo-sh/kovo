/**
 * `kovo scan --seed-manifest`: the run binds the generation's rehydrated ext host to its LabRunner
 * (`CliLabSeed.bindRun -> LabRunner.bindExternalServices`), and a refused binding fails the scan closed with the shared
 * idempotent ext-host teardown leaving no listener socket dir or fixture snapshot behind.
 *
 * Real process: spawns `scripts/cli.ts` end to end over a hand-built published generation. The only stubs are a
 * `docker` PATH shim answering the loopback boot observation (`ps --filter publish=<port>` + `inspect`) and an
 * `--import` preload replacing `Execution.start` (it records the run's split-horizon resolver map, then settles the
 * run `complete`). The refusal is real: a persisted issuer whose host is not an allowlisted lab alias.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const dir = mkdtempSync(join(tmpdir(), 'kovo-cli-seed-'))
after(() => rmSync(dir, { recursive: true, force: true }))

/** `scripts/cli.ts`'s shebang flags (`hardenCliProcess` refuses to start without them). */
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]
const LAB_PORT = 43_917
const ORIGIN = `http://127.0.0.1:${LAB_PORT}`
const CONTAINER_ID = 'c'.repeat(64)
const STARTED_AT = '2026-01-01T00:00:00.000000000Z'
const BOOT_ID = `docker-boot:${createHash('sha256').update(`${CONTAINER_ID}\0${STARTED_AT}`).digest('hex')}`
const RECIPE_SHA = '9'.repeat(64)

const src = (path: string): string => pathToFileURL(join(REPO_ROOT, path)).href

/** The loopback boot observation's Docker CLI: one container publishing the lab port; every other argv is empty. */
const binDir = join(dir, 'bin')
mkdirSync(binDir)
writeFileSync(
  join(binDir, 'docker'),
  `#!/bin/sh
case "$*" in
  *"ps -q --no-trunc --filter publish=${LAB_PORT}"*) echo ${CONTAINER_ID} ;;
  *"inspect --format"*" ${CONTAINER_ID}"*) echo '["${CONTAINER_ID}","${STARTED_AT}",null]' ;;
esac
exit 0
`,
  { mode: 0o755 },
)

const preload = join(dir, 'engine-preload.mjs')
writeFileSync(
  preload,
  `
import { Execution } from ${JSON.stringify(src('src/server/execution.ts'))}
import { getSharedLabRunner } from ${JSON.stringify(src('src/server/lab-runner.ts'))}
Execution.prototype.start = async function () {
  const [run] = this.storage.runnable()
  const bindings = getSharedLabRunner().extResolverFor(run.id).bindings()
  console.error('KOVO_TEST_BOUND ' + JSON.stringify(bindings.map(b => ({ alias: b.alias, service: b.service, port: b.canonicalPort }))))
  this.storage.event(run.id, 'v9.option7.completed', 'completed', { stopReason: 'finished' })
  this.storage.updateRun(run.id, { phase: 'complete', status: 'complete' })
}
`,
)

/** A published generation (custody + manifest + ext-host state) seeded on `ORIGIN`'s observed boot. */
async function publishGeneration(name: string, issuer: string): Promise<string> {
  const gen = join(dir, name, 'gen')
  mkdirSync(gen, { recursive: true })
  const personas = [
    ['principal_a', 'org_a', 'u1'],
    ['principal_b', 'org_b', 'u2'],
  ] as const
  const custody = {
    version: 1,
    bootGenerationId: BOOT_ID,
    recipeSha256: RECIPE_SHA,
    personas: personas.map(([handle]) => ({
      handle,
      origin: ORIGIN,
      cookies: [{ name: 'sid', value: `${handle}-session-cookie-value` }],
      headers: {},
    })),
    canaries: [],
  }
  const manifest = {
    version: 1,
    bootGenerationId: BOOT_ID,
    recipeSha256: RECIPE_SHA,
    pin: { scope: 'lab_inputs', composeSha256: 'b'.repeat(64), registryBaseImageDigests: {} },
    personas: personas.map(([handle, tenantRef, principalId]) => ({
      handle,
      roleLabel: 'member',
      authKind: 'cookie',
      tenantRef,
      privilege: 'member',
      principalId,
    })),
    objects: [],
    counters: {},
  }
  writeFileSync(join(gen, 'personas.json'), JSON.stringify(custody), { mode: 0o600 })
  chmodSync(join(gen, 'personas.json'), 0o600)
  writeFileSync(join(gen, 'seed-manifest.json'), JSON.stringify(manifest), { mode: 0o600 })
  const statePath = join(gen, 'ext-host-state.json')
  const host = await LabExternalServicesHost.create(
    { issuer, tokenLifetimeSec: 300, captureBudgetBytes: 256 * 1024 },
    { statePath, socketDir: join(dir, name), loopback: 'disabled', nowMs: () => Date.now() },
  )
  await host.persist()
  chmodSync(statePath, 0o600)
  return gen
}

interface CliResult {
  readonly code: number | null
  readonly stderr: string
  readonly home: string
  readonly out: string
}

function runSeededScan(t: TestContext, name: string, gen: string): Promise<CliResult> {
  // A short HOME: the seed's ext-host socket dirs live under `$HOME/.cache/kovo/s` and must fit AF_UNIX `sun_path`.
  const home = mkdtempSync('/tmp/kcs-')
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const out = join(dir, name, 'out')
  const args = [
    ...CLI_NODE_FLAGS,
    '--import',
    preload,
    'scripts/cli.ts',
    '--local-lab',
    '--origin',
    ORIGIN,
    '--seed-manifest',
    gen,
    '--no-llm',
    '--timeout-sec',
    '5',
    '--output-dir',
    out,
  ]
  const env = {
    ...process.env,
    HOME: home,
    PATH: `${binDir}:${process.env.PATH ?? ''}`,
    DOCKER_HOST: `unix://${join(dir, 'docker.sock')}`,
    KOVO_ALLOW_LOCAL_LAB: '1',
    NODE_TEST_CONTEXT: '',
  }
  return new Promise((resolve, reject) => {
    const { child } = spawnDisposable(t, process.execPath, args, {
      cwd: REPO_ROOT,
      env,
      stdio: ['ignore', 'ignore', 'pipe'],
    })
    let stderr = ''
    child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
    child.on('error', reject)
    child.on('close', code => resolve({ code, stderr, home, out }))
  })
}

/** Nothing the seed opened outlives the process: no fixture snapshot, no ext-host socket dir. */
function assertSeedReleased(home: string): void {
  for (const sub of ['fixture-snapshots', 's']) {
    const root = join(home, '.cache', 'kovo', sub)
    assert.deepEqual(existsSync(root) ? readdirSync(root) : [], [], `${sub} left behind`)
  }
}

test(
  'scan CLI --seed-manifest: bindRun hands the rehydrated IdP alias to the run, refusal fails closed',
  { timeout: 30_000 },
  async t => {
    const [boundGen, refusedGen] = await Promise.all([
      publishGeneration('bound', 'http://mock-idp:8080'),
      publishGeneration('refused', 'http://idp.lab.test:8080'),
    ])
    const [bound, refused] = await Promise.all([
      runSeededScan(t, 'bound', boundGen),
      runSeededScan(t, 'refused', refusedGen),
    ])

    assert.equal(bound.code, 0, bound.stderr)
    const boundLine = bound.stderr.split('\n').find(l => l.startsWith('KOVO_TEST_BOUND '))
    assert.ok(boundLine, `engine never started: ${bound.stderr}`)
    assert.deepEqual(JSON.parse(boundLine.slice('KOVO_TEST_BOUND '.length)), [
      { alias: 'mock-idp', service: 'oidc', port: 8080 },
    ])
    const summary = JSON.parse(readFileSync(join(bound.out, 'summary.json'), 'utf8')) as {
      fixtureSnapshot: { oidc: { issuer: string; jwksKeys: number }; restored: number }
    }
    assert.equal(summary.fixtureSnapshot.oidc.issuer, 'http://mock-idp:8080')
    assert.ok(summary.fixtureSnapshot.oidc.jwksKeys > 0)
    assert.equal(summary.fixtureSnapshot.restored, 0)
    assertSeedReleased(bound.home)

    assert.equal(refused.code, 1, refused.stderr)
    assert.match(refused.stderr, /Scan failed: .*not an allowlisted lab external alias/)
    assert.ok(
      !refused.stderr.includes('KOVO_TEST_BOUND'),
      'a refused binding never reaches the engine',
    )
    assert.ok(!existsSync(join(refused.out, 'summary.json')))
    assert.doesNotMatch(
      refused.stderr,
      /Seed fixture restore/,
      'the shared idempotent teardown never double-fails',
    )
    assertSeedReleased(refused.home)
    // The published generation stays byte-intact on both paths.
    for (const gen of [boundGen, refusedGen])
      assert.deepEqual(readdirSync(gen).sort(), [
        'ext-host-state.json',
        'personas.json',
        'seed-manifest.json',
      ])
  },
)
