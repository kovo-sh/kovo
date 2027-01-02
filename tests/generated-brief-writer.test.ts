/**
 * Generated worker briefs go through the one redacting writer (`writeGeneratedBrief`, scripts/lib/log-redact.mts):
 * a repair brief quoting a gate log with a devbox home-path stack frame and a secret-shaped token passes the real
 * brief lint CLI (`hardcoded-home-repo-path`), the token is masked, and the file is mode 0o600. The static half
 * (every prompt / brief write in scripts/** routes here) is scripts/static-invariants/generated-brief-writer.mts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { buildRepairPrompt } from '../scripts/lib/kovo-dispatch-repair-brief.mts'
import { writeGeneratedBrief } from '../scripts/lib/log-redact.mts'
import { formatGatePhaseTails } from '../scripts/lib/merge-gate-phases.mts'
// @ts-expect-error -- untyped .mjs CLI
import { main as babysitterMain } from '../scripts/run-babysitter.mjs'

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
    autoSalvage: null,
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

test('the babysitter brief names the timestamped run log that exists on disk', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-generated-brief-'))
  const scratch = join(dir, 'cache/kovo/scratch/artifacts')
  const before = process.env.KOVO_TMPDIR
  process.env.KOVO_TMPDIR = scratch
  t.after(() => {
    if (before === undefined) delete process.env.KOVO_TMPDIR
    else process.env.KOVO_TMPDIR = before
    rmSync(dir, { recursive: true, force: true })
  })
  const tag = `brief-path-${process.pid}`
  const run = ['bash', '-c', 'exit 3']
  await babysitterMain(['--tag', tag, '--babysit-cmd', 'exit 0', '--', ...run])
  const attempt = readdirSync(scratch).find(
    n => n.startsWith(`run-babysitter-${tag}-`) && !n.endsWith('.json'),
  )
  assert.ok(attempt, 'attempt directory')
  const brief = readFileSync(join(scratch, attempt, 'babysit-brief.md'), 'utf8')
  const line = brief.split('\n').find(l => l.startsWith('- Run log (growing): ')) ?? ''
  assert.ok(line.includes(`/cache/kovo/scratch/artifacts/${attempt}/run.log`), line)
  assert.ok(existsSync(join(scratch, attempt, 'run.log')))
})
