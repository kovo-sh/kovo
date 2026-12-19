/**
 * worker-gate `test_needs_build` (via the real `--print-build-consumers`, the predicate the sharded-gate coordinator
 * pins to shard 1 and the background prebuild holds back) matches real build/ readers only: `build/server|client`
 * paths, the `'build', 'server'|'client'` join form, `npm run build`, and the tests/ui-type dirs. A bare quoted
 * 'build' token is no reader. < 5s.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const WORKER_GATE_SH = join(ROOT, 'scripts/worker-gate.sh')

function buildConsumers(cwd: string, files: readonly string[]): string[] {
  const r = spawnSync('bash', [WORKER_GATE_SH, '--print-build-consumers'], {
    cwd,
    input: `${files.join('\n')}\n`,
    encoding: 'utf8',
    env: { ...process.env, KOVO_GATE_SLICED: '1' },
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.split('\n').filter(Boolean)
}

/**
 * Every file the retired `['"]build['"]` alternative classified as a build consumer, and why none reads build/.
 * Unblocked by this change: they no longer wait for the vite prebuild nor pin to gate shard 1.
 */
const NO_LONGER_CONSUMERS: Record<string, string> = {
  // 'build' is a docker / compose verb in a stubbed argv; the suites never spawn a real build or read build/.
  'tests/container-supervisor-zero-leak.test.ts': 'docker argv stub',
  'tests/discovery-and-module-split-architecture.test.ts': 'docker argv stub',
  'tests/docker-proxy-verb-allowlist.test.ts': 'docker verb allowlist row',
  'tests/domain-lab-runner-and-smoke-battery.test.ts': 'docker argv stub',
  'tests/group-sandbox-isolation-hardening.test.ts': 'docker argv stub',
  'tests/lab-boot-plan-compose.test.ts': 'compose argv literal',
  'tests/lab-cutover-runner.test.ts': 'docker argv predicate',
  'tests/lab-dockerfile-heredoc-stage-alias.test.ts': 'docker argv assertion',
  'tests/lab-sandbox-rule-and-launcher-hardening.test.ts': 'docker argv assertion',
  'tests/lab-seed-rung3-prebuilt-image-user-logs-volumes.test.ts': 'docker argv predicate',
  'tests/sandbox-rule-argv-monitor.test.ts': 'docker argv admit/reject table',
  'tests/untrusted-compute-pool.test.ts': 'docker argv stub',
  // 'build' is the Next.js RSC flight build id ("b":"build") inside a synthetic wire body.
  'tests/autorize-multi-protocol-fixtures.test.ts': 'RSC flight envelope',
  'tests/codec-parity-rsc-rest.test.ts': 'RSC flight envelope',
  'tests/coding-prove-diagnostics.test.ts': 'RSC flight envelope',
  'tests/helpers/quirk-kit/quirks-protocol-ext.ts': 'RSC flight envelope',
  'tests/kernel-wire-leaves-and-impact-oracles.test.ts': 'RSC flight envelope',
  'tests/next-flight-decoder.test.ts': 'RSC flight envelope',
  'tests/vs-fix-5b-ws-and-codecs.test.ts': 'RSC flight envelope',
  // 'build' is plain data: a DAG node id, a pipeline stage, an HTML meta name, a volatile-key list entry.
  'tests/fleet-metrics.test.ts': 'DAG node id',
  'tests/fixtures/multihop-compat/apps/shipforge/src/service-api.ts': 'fixture pipeline stage name',
  'tests/kernel-handle-veto-run-read-own-cred.test.ts': 'HTML meta name',
  'tests/volatile-state-keys-k2.test.ts': 'volatile key list entry',
  'tests/recall-canary-and-tight-loop.test.ts': 'walk skip-dir name (never descends into build/)',
  // 'build' is a directory the suite creates inside its own temp fixture repo, never the checkout's bundle.
  'tests/layering-and-static-analysis-architecture.test.ts': 'temp fixture repo build/ dir',
  'tests/merge-batch.test.ts': 'temp fixture repo build/ stamp',
  'tests/remote-build-stamp-and-bundle-fetch.test.ts': 'temp fixture repo build/ dirs',
  // Helper: names the bundle path for a pinned suite id; the reader is that suite (classified on its own text).
  'tests/helpers/slow-split-pre-enqueue-bundle.ts': 'bundle path constant for another suite',
}

/** Suites that really read the checkout's build/ (or boot the built server): they stay build consumers. */
const REAL_READERS = [
  'tests/arch-u1u4-ui-scale.test.ts', // join(REPO_ROOT, 'build', 'client', 'assets')
  'tests/tw4-foundation.test.ts', // join(ROOT, 'build', 'client', 'assets')
]

test('a bare quoted build token no longer marks a suite as a build consumer; each flipped file is safe', () => {
  const listed = Object.keys(NO_LONGER_CONSUMERS).filter(f => existsSync(join(ROOT, f)))
  assert.ok(listed.length > 0)
  assert.deepEqual(buildConsumers(ROOT, listed), [], 'none of the flipped files reads build/')
  const readers = REAL_READERS.filter(f => existsSync(join(ROOT, f)))
  assert.deepEqual(buildConsumers(ROOT, readers), readers, 'join-form readers stay build consumers')
})

test('test_needs_build: path, join form, npm run build and ui dirs match; bare build tokens do not', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-build-consumers-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  assert.equal(spawnSync('git', ['init', '-q'], { cwd: dir }).status, 0)
  const cases: Record<string, [string, boolean]> = {
    'tests/path.test.ts': ["readFileSync('build/server/server.js')", true],
    'tests/client-path.test.ts': ['const dir = "build/client/assets"', true],
    'tests/join.test.ts': ["join(ROOT, 'build', 'client', 'assets')", true],
    'tests/join-dq.test.ts': ['join(ROOT, "build","server")', true],
    'tests/npm.test.ts': ["execSync('npm run build')", true],
    'tests/ui/panel.test.ts': ['export {}', true],
    'tests/ui-shell.test.ts': ['export {}', true],
    'tests/docker.test.ts': ["const argv = ['build', '--pull=false']", false],
    'tests/rsc.test.ts': ['const body = \'0:{"a":"$@1","b":"build"}\'', false],
    'tests/fixture-dir.test.ts': ["mkdirSync(join(tmp, 'build'))", false],
  }
  for (const [file, [body]] of Object.entries(cases)) {
    mkdirSync(dirname(join(dir, file)), { recursive: true })
    writeFileSync(join(dir, file), `${body}\n`)
  }
  const files = Object.keys(cases)
  assert.deepEqual(
    buildConsumers(dir, files),
    files.filter(f => cases[f]![1]),
  )
})
