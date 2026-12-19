/**
 * Gate-runner toolchain attestation (scripts/lib/gate-toolchain-attestation.mts): run-fast-tests.sh self-reports the
 * Node / TypeScript environment of its verdict as one `Fast-test toolchain:` text line (kept by
 * `gh run view --log-failed` with the failed step) and as the `--json` report's `toolchain`, so ci-auto-heal's
 * CI_ONLY rung can require the local re-runs to match the failing CI job's environment. The installed-dependency
 * digest is never attested (a different worker install is no reason to lock main).
 * Hermetic: a shadow checkout (scripts + node_modules symlinked) running the real runner on one tiny suite, under a
 * temp HOME / XDG cache (never the host ~/.cache/kovo). The text and --json runs overlap, each with its own state.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'
import {
  attestRunnerToolchain,
  formatToolchainAttestation,
  parseToolchainAttestationLine,
  reportToolchain,
  toolchainMismatch,
} from '../scripts/lib/gate-toolchain-attestation.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

const TC = { node: 'v26.14.0', ts: '5.9.3' }

describe('toolchain attestation codec', () => {
  it('round-trips an attested toolchain; unknown / malformed attestations name no toolchain', () => {
    const line = formatToolchainAttestation({ kind: 'attested', toolchain: TC })
    assert.deepEqual(parseToolchainAttestationLine(`  ${line}\r`), TC)
    const unknown = formatToolchainAttestation({ kind: 'unknown', reason: 'bad manifest' })
    assert.equal(parseToolchainAttestationLine(unknown), null)
    assert.equal(parseToolchainAttestationLine(line.replace(/ts=\S+/, 'ts=')), null)
    // A pre-change line carrying the deleted deps= field is not this codec's attestation (no fallback parse).
    assert.equal(parseToolchainAttestationLine(`${line} deps=${'a'.repeat(64)}`), null)
    assert.deepEqual(reportToolchain({ kind: 'attested', toolchain: TC }), TC)
    for (const bad of [
      null,
      {},
      { kind: 'unknown', reason: 'x' },
      { kind: 'attested', toolchain: { ...TC, node: '' } },
    ])
      assert.equal(reportToolchain(bad), null, JSON.stringify(bad))
  })

  it('names every differing field', () => {
    assert.deepEqual(toolchainMismatch(TC, TC), [])
    const other = { node: 'v24.23.0', ts: '5.8.0' }
    assert.deepEqual(toolchainMismatch(TC, other), ['node:v26.14.0!=v24.23.0', 'ts:5.9.3!=5.8.0'])
  })
})

describe('run-fast-tests.sh attests its toolchain (real process)', () => {
  it('prints the attestation line in text mode and the same toolchain in the --json report', async t => {
    const root = mkdtempSync(join(tmpdir(), 'gate-toolchain-'))
    roots.push(root)
    const shadow = join(root, 'shadow')
    const testsDir = join(shadow, 'tests')
    mkdirSync(testsDir, { recursive: true })
    symlinkSync(join(REPO_ROOT, 'scripts'), join(shadow, 'scripts'), 'dir')
    symlinkSync(join(REPO_ROOT, 'node_modules'), join(shadow, 'node_modules'), 'dir')
    writeFileSync(
      join(testsDir, 'ok.test.ts'),
      "import { test } from 'node:test'\ntest('ok', () => {})\n",
    )
    const qPath = join(root, 'QUARANTINE.json')
    writeFileSync(qPath, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
    const home = join(root, 'home')
    mkdirSync(home)
    // One private state/cache root per run, so the two overlapping runners never share a lock or a report file.
    const gate = (mode: string, ...extra: string[]) => {
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        HOME: home,
        XDG_CACHE_HOME: join(home, '.cache'),
        XDG_CONFIG_HOME: join(home, '.config'),
        KOVO_FAST_TEST_BATCH_SIZE: '0',
        KOVO_FAST_TEST_TIMINGS: '0',
        KOVO_AFFECTED_FIRST: '0',
        KOVO_NO_FLAKE_RETRY: '1',
        KOVO_POOL_OFF: '1',
        KOVO_STATE_DIR: join(root, `runner-state-${mode}`),
        KOVO_CACHE_DIR: join(root, `runner-cache-${mode}`),
      }
      delete env.NODE_TEST_CONTEXT
      const args = [
        '--suites-only',
        '--jobs',
        '1',
        '--tests-dir',
        testsDir,
        '--quarantine',
        qPath,
        ...extra,
      ]
      // Bound by the case's own signal: the runner's budget is the clock, never a fixed cap per sequential run.
      return spawnAsync(t, 'bash', [join(shadow, 'scripts/run-fast-tests.sh'), ...args], {
        cwd: shadow,
        env,
        signal: t.signal,
      })
    }
    const [text, json] = await Promise.all([gate('text'), gate('json', '--json')])
    assert.equal(text.status, 0, `${text.stdout}\n${text.stderr}`)
    const lines = text.stdout.split('\n')
    const at = lines.findIndex(l => l.startsWith('Fast-test toolchain:'))
    assert.ok(at >= 0 && lines[at + 1]?.startsWith('Fast-test summary'), text.stdout)
    const attested = parseToolchainAttestationLine(lines[at]!)
    assert.ok(attested, lines[at])
    const own = attestRunnerToolchain(shadow)
    assert.equal(own.kind, 'attested')
    assert.equal(attested.ts, (own as { toolchain: typeof TC }).toolchain.ts)
    assert.deepEqual(Object.keys(attested).sort(), ['node', 'ts'])

    assert.equal(json.status, 0, `${json.stdout}\n${json.stderr}`)
    const report = JSON.parse(json.stdout) as { toolchain: unknown }
    assert.deepEqual(reportToolchain(report.toolchain), attested)
  })
})
