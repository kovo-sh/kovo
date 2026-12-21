/**
 * QA bug hunt d73a24064 item 2: `kovo-dispatch-greening.mjs` wrote its micro-repair prompts (which quote raw
 * worker-gate tail lines) with a plain `writeFile`, so a home-path stack frame and a secret-shaped token reached the
 * prompt file. Real process: the CLI runs on a gate log quoting both; every prompt comes out masked, mode 0o600, and
 * clean under the real brief lint (`hardcoded-home-repo-path`). Static half:
 * scripts/static-invariants/generated-brief-writer.mts (loop bindings over a prompt collection).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const CLI = fileURLToPath(new URL('../scripts/kovo-dispatch-greening.mjs', import.meta.url))
const LINT = fileURLToPath(new URL('../scripts/check-worker-brief.mjs', import.meta.url))
const TOKEN = `ghp_${'A1b2C3d4E5'.repeat(3)}`
const HOME_FRAME = join(homedir(), 'guardian/tests/app-a-widget.test.ts:41:7')

const lintIds = (file: string): string[] => {
  const r = spawnSync(process.execPath, [LINT, file, '--json'], { encoding: 'utf8' })
  return (JSON.parse(r.stdout) as { findings: Array<{ id: string }> }).findings.map(f => f.id)
}

test('greening prompts quoting a home-path frame and a token are written masked and lint-clean', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-greening-redact-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const gateLog = join(dir, 'gate.log')
  writeFileSync(
    gateLog,
    [
      '-- FAIL fast tests (last 3 log lines)',
      `   | Error: expected 200 at Object.<anonymous> (${HOME_FRAME})`,
      `   | env dump GITHUB_TOKEN=${TOKEN}`,
      '   | not ok 1 - app-a widget',
      'worker-gate: FAILED_PHASES=fast tests',
      '',
    ].join('\n'),
  )
  const out = join(dir, 'out', 'dag.json')
  const r = spawnSync(process.execPath, [CLI, '--gate-log', gateLog, '--out', out], {
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)

  const prompts = readdirSync(join(dir, 'out')).filter(f => f.endsWith('.md'))
  assert.ok(prompts.length > 0, 'the CLI wrote at least one prompt')
  const homeRoot = homedir().split('/').slice(0, 3).join('/') + '/'
  for (const name of prompts) {
    const file = join(dir, 'out', name)
    const text = readFileSync(file, 'utf8')
    assert.ok(!text.includes(TOKEN), `${name}: the secret-shaped token is masked`)
    assert.ok(text.includes('[redacted]'), `${name}: the token line is still quoted`)
    assert.ok(!text.includes(homeRoot), `${name}: the home prefix is rewritten`)
    assert.ok(
      text.includes('~/guardian/tests/app-a-widget.test.ts:41:7'),
      `${name}: frame stays readable`,
    )
    assert.equal(statSync(file).mode & 0o777, 0o600)
    assert.ok(!lintIds(file).includes('hardcoded-home-repo-path'))
  }
  assert.deepEqual(
    readdirSync(join(dir, 'out')).filter(f => f.endsWith('.tmp')),
    [],
    'no temp file is left behind',
  )
})
