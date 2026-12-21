/**
 * Generated worker briefs go through the one redacting writer (`writeGeneratedBrief`, scripts/lib/log-redact.mts):
 * a repair brief quoting a gate log with a devbox home-path stack frame and a secret-shaped token passes the real
 * brief lint CLI (`hardcoded-home-repo-path`), the token is masked, and the file is mode 0o600. The static half
 * (every prompt / brief write in scripts/** routes here) is scripts/static-invariants/generated-brief-writer.mts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { buildRepairPrompt } from '../scripts/lib/kovo-dispatch-repair-brief.mts'
import { writeGeneratedBrief } from '../scripts/lib/log-redact.mts'
import { formatGatePhaseTails } from '../scripts/lib/merge-gate-phases.mts'

const LINT = new URL('../scripts/check-worker-brief.mjs', import.meta.url).pathname
const TOKEN = `ghp_${'A1b2C3d4E5'.repeat(3)}`
const HOME_FRAME = '/home/devbox/guardian/tests/app-a-widget.test.ts:41:7'

const GATE_LOG = [
  '-- FAIL fast tests (last 3 log lines)',
  `   | Error: expected 200 at Object.<anonymous> (${HOME_FRAME})`,
  `   | env dump GITHUB_TOKEN=${TOKEN}`,
  '   | not ok 1 - app-a widget',
  'worker-gate: FAILED_PHASES=fast tests',
].join('\n')

test('a repair brief quoting a home-path frame and a token is written lint-clean and masked', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-generated-brief-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const phaseTails = formatGatePhaseTails(GATE_LOG)
  assert.ok(
    phaseTails.includes(HOME_FRAME) && phaseTails.includes(TOKEN),
    'fixture quotes raw log text',
  )
  const prompt = buildRepairPrompt({
    stream: 'app-a-widget',
    branch: 'agents/app-a-widget',
    reason: 'fast-test',
    summary: `fast tests failed: ${HOME_FRAME}`,
    phaseTails,
    rebase: { conflict: false, note: 'rebased cleanly' },
    attempt: 1,
    attempts: 2,
    touchesKernel: false,
  })
  const file = join(dir, 'repair-1.prompt.md')
  writeGeneratedBrief(file, prompt)

  const text = readFileSync(file, 'utf8')
  assert.ok(!text.includes(TOKEN), 'the secret-shaped token is masked')
  assert.ok(text.includes('[redacted]'))
  assert.ok(!text.includes('/home/devbox/'), 'the devbox home prefix is rewritten')
  assert.ok(text.includes('~/guardian/tests/app-a-widget.test.ts:41:7'), 'the frame stays readable')
  assert.equal(statSync(file).mode & 0o777, 0o600)
  assert.deepEqual(readdirSync(dir), ['repair-1.prompt.md'], 'no temp file is left behind')

  const lint = spawnSync(process.execPath, [LINT, file, '--json'], { encoding: 'utf8' })
  const ids = (JSON.parse(lint.stdout) as { findings: Array<{ id: string }> }).findings.map(
    f => f.id,
  )
  assert.ok(!ids.includes('hardcoded-home-repo-path'), `lint findings: ${ids.join(',')}`)

  // Negative control: the unredacted brief is exactly what the lint refuses.
  const raw = join(dir, 'raw.md')
  writeFileSync(raw, prompt)
  const rawLint = spawnSync(process.execPath, [LINT, raw, '--json'], { encoding: 'utf8' })
  const rawIds = (JSON.parse(rawLint.stdout) as { findings: Array<{ id: string }> }).findings.map(
    f => f.id,
  )
  assert.ok(rawIds.includes('hardcoded-home-repo-path'))
})
