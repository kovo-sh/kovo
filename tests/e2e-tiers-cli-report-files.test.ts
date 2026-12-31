/**
 * What a real `kovo scan` process leaves for a pipeline after a proven finding ($0, no Docker, no browser, no network): exit
 * code 2, a valid SARIF 2.1.0 file where `--sarif` says, a Markdown report and `summary.json` in `--output-dir`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { buildSarifLog } from '../src/server/sarif-export.ts'
import { scanFamily, TENANT_CAST, type Family } from './helpers/e2e-7family-helpers.ts'
import { validateSarif21 } from './v3-fullstack-lab/sarif-validate.ts'
import { makeTempDir } from './v4-tier-helpers.ts'

/** A preview that evaluates the template expressions its caller typed. */
const PREVIEW: Family = {
  cast: TENANT_CAST,
  seed: 'CREATE TABLE previews (id INTEGER PRIMARY KEY, text TEXT NOT NULL);',
  routes: `
const evaluated = text =>
  text.replace(/\\{\\{(\\d+)\\*(\\d+)\\}\\}/g, (_all, a, b) => String(BigInt(a) * BigInt(b)))
on('POST', '/api/preview', (_user, _params, body) => {
  const text = String(body.text)
  GUARD
  return [200, { preview }]
})`,
  guard: { vulnerable: 'const preview = evaluated(text)', clean: 'const preview = text' },
  route: 'POST /api/preview',
  oracle: 'compute_expr',
  explore: `const init = { method: 'POST', json: { text: 'hello' } }
return (await kovo.user('ann').fetch('/api/preview', init)).status`,
  prove: `const m = kovo.mint('mathChallenge')
const show = text => kovo.user('ann').fetch('/api/preview', { method: 'POST', json: { text } })
await kovo.control(() => show(m.benign))
await kovo.probe(() => show(m.expr))`,
  violation: 'The preview evaluates template expressions the caller typed.',
  reviewRead: null,
}

const jsonOf = (path: string): Record<string, unknown> => JSON.parse(readFileSync(path, 'utf8'))

test('a proven finding: exit 2, valid SARIF at --sarif, a Markdown report and summary.json', async t => {
  const sarif = join(makeTempDir(t, 'kovo-cli-report-'), 'reports', 'kovo.sarif')
  const args = ['--sarif', sarif, '--fail-on', 'low']
  const scan = await scanFamily(t, PREVIEW, 'vulnerable', args)
  assert.equal(scan.exitCode, 2, scan.report)
  assert.deepEqual(validateSarif21(jsonOf(sarif)), [])
  const [run] = jsonOf(sarif)['runs'] as { results: { kind?: string }[] }[]
  assert.equal(run?.results.filter(({ kind }) => kind === undefined || kind === 'fail').length, 1)
  const files = readdirSync(scan.out)
  assert.ok(
    !files.some(name => name.endsWith('.sarif')),
    'the SARIF file is only where it was asked for',
  )
  assert.equal(files.filter(name => name.endsWith('.md')).length, 1, files.join())
  const summary = jsonOf(join(scan.out, 'summary.json'))
  assert.deepEqual([summary['confirmedCount'], summary['exitCode']], [1, 2])
  assert.equal(summary['sarifPath'], sarif)
})

test('a SARIF log holds no secret of the run, not even one a finding quotes', () => {
  const secret = 'SARIF_COOKIE_SECRET_ZZZ888'
  const log = buildSarifLog({
    ...{ runId: randomUUID(), reportVersion: 1, goal: 'test', capabilityTier: 2 },
    ...{ scopeRevision: 1, goalRevision: 0, approvedOrigins: ['http://127.0.0.1:9'] },
    findings: [
      {
        ...{ id: randomUUID(), origin: 'http://127.0.0.1:9', title: 'Session Leak' },
        ...{ status: 'confirmed', severity: 'high', reason: `Cookie observed: ${secret}` },
        ...{ remediation: 'Fix cookie flags', evidenceIds: [], scopeRevision: 1 },
        ...{ category: 'auth-identity', cwe: 'CWE-614' },
      },
    ],
    secrets: [{ placeholder: '[redacted]', value: secret }],
  })
  const text = JSON.stringify(log)
  assert.ok(text.includes('Cookie observed: ') && !text.includes(secret))
})
