/**
 * Benchmark cohort integrity (scripts/lib/benchmark-cohort-integrity.mts): matched-cohort Live/Gate-0 conversion never
 * divides incompatible cohorts, decoys split into explicit clean-twin rejections vs unresolved dispositions, and the
 * fail-closed quarantine disposition codes reach the real `oracle-upper-bound.ts` scorecard as their own outcome
 * (never ran, never skipped, never an unmodeled-transport miss).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  decoyDispositions,
  decoyDispositionsOfJson,
  matchedCohortConversion,
  parseQuarantineDisposition,
  QUARANTINE_DISPOSITIONS,
  quarantineTally,
  renderCohortConversion,
  renderDecoyDispositions,
} from '../scripts/lib/benchmark-cohort-integrity.mts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { PROOF_GT_CASE_SCHEMA } from '../scripts/lib/upper-bound-external-case.ts'
import type { UpperBoundScorecard } from '../scripts/oracle-upper-bound.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')

test('conversion divides only matched cohorts; mismatched app counts are unavailable', () => {
  const gate0 = { provable0fp: 2, ceilingPct: 50, apps: 2 }
  const live = { exact: 9, expected: 289, apps: 45 }
  assert.equal(
    renderCohortConversion(matchedCohortConversion(live, gate0)),
    'unavailable (incompatible cohorts: live 45 apps vs Gate-0 2 apps)',
  )
  assert.equal(
    renderCohortConversion(matchedCohortConversion({ ...live, apps: 2 }, gate0)),
    '6% (3.1% / 50.0%)',
  )
  assert.equal(
    renderCohortConversion(matchedCohortConversion(null, gate0)),
    'n/a (no live org-bench Exact)',
  )
  assert.equal(
    renderCohortConversion(
      matchedCohortConversion({ ...live, apps: 2 }, { ...gate0, provable0fp: 0 }),
    ),
    'n/a (Gate-0 ceiling 0.0%)',
  )
})

test('decoys split into explicit clean-twin rejections vs unresolved; inconsistent counts fail closed', () => {
  assert.deepEqual(decoyDispositions(3, 5), { kind: 'ok', rejected: 3, unresolved: 2 })
  assert.equal(decoyDispositions(6, 5).kind, 'invalid')
  assert.deepEqual(decoyDispositionsOfJson({}), { kind: 'unreported' })
  assert.equal(decoyDispositionsOfJson({ decoysRejected: 1 }).kind, 'invalid')
  assert.equal(decoyDispositionsOfJson({ decoysRejected: -1, decoyTotal: 2 }).kind, 'invalid')
  assert.equal(
    renderDecoyDispositions({ kind: 'ok', rejected: 3, unresolved: 2 }),
    ' · 3 clean-twin rejected · 2 decoys unresolved',
  )
  assert.equal(renderDecoyDispositions({ kind: 'unreported' }), '')
})

test('quarantine codes: absent is null, known codes parse, anything else fails closed; tally zero-fills', () => {
  assert.deepEqual(parseQuarantineDisposition(undefined), { ok: true, value: null })
  for (const code of QUARANTINE_DISPOSITIONS)
    assert.deepEqual(parseQuarantineDisposition(code), { ok: true, value: code })
  assert.equal(parseQuarantineDisposition('unmodeled_transport').ok, false)
  assert.equal(parseQuarantineDisposition(null).ok, false)
  assert.deepEqual(
    quarantineTally([
      { quarantine: 'async_sink_unattested' },
      { quarantine: null },
      { quarantine: 'async_sink_unattested' },
    ]),
    { markup_inert_under_csp: 0, policy_premise_off_wire: 0, async_sink_unattested: 2 },
  )
})

function runCli(t: TestContext, args: readonly string[]) {
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  const { child } = spawnDisposable(t, process.execPath, [RUNNER, ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env,
  })
  return new Promise<{ code: number | null; stdout: string; stderr: string }>((done, fail) => {
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', c => (stdout += String(c)))
    child.stderr?.on('data', c => (stderr += String(c)))
    child.on('error', fail)
    child.on('close', code => done({ code, stdout, stderr }))
  })
}

const quarantinedCase = (quarantine: unknown) => ({
  schema: PROOF_GT_CASE_SCHEMA,
  id: 'csp-inert-markup',
  app: 'micro-csp',
  oracleRoute: 'tenancy_canary',
  protocol: 'rest',
  proveScript: 'const r = await kovo.http("outsider", "GET", "/x")\n',
  // Never contacted: a quarantined case is reported before any target resolution.
  targetOrigin: 'http://127.0.0.1:9/app',
  cleanOrigin: 'http://127.0.0.1:9',
  personasFile: 'personas.json',
  quarantine,
})

test('real process: a quarantined external case is its own outcome, outside ran/skipped, and never green', async t => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'c107-quarantine-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = join(dir, 'case.json')
  writeFileSync(file, JSON.stringify(quarantinedCase('markup_inert_under_csp')))
  const { code, stdout } = await runCli(t, ['--external-case', file])
  const card = JSON.parse(stdout) as UpperBoundScorecard
  assert.deepEqual(
    card.cases.map(c => [c.id, c.outcome, c.quarantine, c.skipReason, c.confirmed]),
    [
      ['csp-inert-markup-vuln', 'quarantined', 'markup_inert_under_csp', null, false],
      ['csp-inert-markup-clean', 'quarantined', 'markup_inert_under_csp', null, false],
    ],
  )
  assert.equal(card.aggregate.totalCases, 0)
  assert.equal(card.aggregate.skipped, 0)
  assert.deepEqual(card.aggregate.quarantined, {
    markup_inert_under_csp: 2,
    policy_premise_off_wire: 0,
    async_sink_unattested: 0,
  })
  assert.equal(code, 1, 'an all-quarantined run is never green')

  writeFileSync(file, JSON.stringify(quarantinedCase('unmodeled_transport')))
  const bad = await runCli(t, ['--external-case', file])
  assert.equal(bad.code, 2)
  assert.match(
    bad.stderr,
    /`quarantine` must be markup_inert_under_csp\|policy_premise_off_wire\|async_sink_unattested/,
  )
})
