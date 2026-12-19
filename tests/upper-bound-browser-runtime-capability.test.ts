// @isolated: spawns the real oracle-upper-bound runner
/**
 * Upper-bound browser-runtime capability gate. A `browser_exec` route settles only on a host-minted real-browser
 * attestation; the `stub` verifier pins Chromium discovery off, so such a case is a structured skip
 * (`browser_runtime_required`) under stub, never a spoofed witness and never a scored refutation, and a run whose
 * every case skipped never exits green. `docker` keeps the operator's Playwright Chromium discovery.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { harnessEnvFor } from '../scripts/lib/synth-llm/execution-harness.ts'
import { PROOF_GT_CASE_SCHEMA } from '../scripts/lib/upper-bound-external-case.ts'
import {
  browserRuntimeRequired,
  verifierCapabilitySkip,
} from '../scripts/lib/upper-bound-runtime-capabilities.ts'
import type { UpperBoundScorecard } from '../scripts/oracle-upper-bound.ts'
import { SIM_GATE_NO_CHROMIUM } from './sim/cassette-replay-harness.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')

test('browser_exec routes need a browser runtime; stub skips them, docker runs them on real Chromium discovery', () => {
  for (const route of ['xss_stored', 'xss_reflected', 'xss_dom'])
    assert.equal(browserRuntimeRequired(route), true, route)
  for (const route of ['tenancy_canary', 'oob_custody', 'cors_credentialed_read'])
    assert.equal(browserRuntimeRequired(route), false, route)
  assert.equal(verifierCapabilitySkip('xss_dom', 'stub'), 'browser_runtime_required')
  assert.equal(verifierCapabilitySkip('xss_dom', 'docker'), null)
  assert.equal(verifierCapabilitySkip('tenancy_canary', 'stub'), null)
  assert.equal(harnessEnvFor('stub').PLAYWRIGHT_BROWSERS_PATH, SIM_GATE_NO_CHROMIUM)
  assert.equal('PLAYWRIGHT_BROWSERS_PATH' in harnessEnvFor('docker'), false)
  assert.equal(
    harnessEnvFor('docker').KOVO_WORKER_CONCURRENCY,
    '1',
    'the rest of the harness env holds',
  )
})

function runCli(t: TestContext, args: readonly string[]) {
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  const { child } = spawnDisposable(t, process.execPath, [RUNNER, ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env,
  })
  return new Promise<{ code: number | null; stdout: string }>((done, fail) => {
    let stdout = ''
    child.stdout?.on('data', c => (stdout += String(c)))
    child.on('error', fail)
    child.on('close', code => done({ code, stdout }))
  })
}

test('real process: --external-case xss_stored under --verifier stub is a browser_runtime_required skip, never green', async t => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-browser-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  writeFileSync(join(dir, 'personas.json'), JSON.stringify({ personas: {} }), { mode: 0o600 })
  const file = join(dir, 'case.json')
  writeFileSync(
    file,
    JSON.stringify({
      schema: PROOF_GT_CASE_SCHEMA,
      id: 'stored-note',
      app: 'bx',
      oracleRoute: 'xss_stored',
      protocol: 'rest',
      proveScript: 'await kovo.browser.visit("alice", "/notes")\n',
      // Unreachable on purpose: the capability gate decides before any target is resolved or dialed.
      targetOrigin: 'http://127.0.0.1:9',
      cleanOrigin: 'http://127.0.0.1:9',
      personasFile: 'personas.json',
    }),
  )
  const { code, stdout } = await runCli(t, ['--external-case', file, '--verifier', 'stub'])
  assert.equal(code, 1, 'zero ran cases never exits green')
  const card = JSON.parse(stdout) as UpperBoundScorecard
  assert.deepEqual(
    card.cases.map(c => [c.id, c.outcome, c.skipReason, c.confirmed]),
    [
      ['stored-note-vuln', 'skipped', 'browser_runtime_required', false],
      ['stored-note-clean', 'skipped', 'browser_runtime_required', false],
    ],
  )
  assert.equal(card.aggregate.totalCases, 0)
  assert.equal(card.aggregate.cleanTwinFp, 0)
})
