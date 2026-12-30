// The "Kovo setup" window (packages/cli/assets/windows/resume.ps1) stays calm when setup stopped in a normal state,
// and turns red only for a real failure. PowerShell is not available here, so the script text is read;
// what setup leaves for it comes from the real setup over fakes.
import assert from 'node:assert/strict'
import { existsSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { AGENT_EXIT_CODES, agentExitCode } from '../packages/cli/src/agent-envelope.mjs'
import { acquireSetupLock } from '../packages/cli/src/setup-lock.mjs'
import { parkedWindows } from './helpers/cli-setup-harness.ts'

const ROOT = join(import.meta.dirname, '..')
const script = readFileSync(
  join(ROOT, 'packages/cli/assets/windows/resume.ps1'),
  'utf8',
).replaceAll('\r\n', '\n')
const guide = readFileSync(join(ROOT, 'docs/llms-install/guide.md'), 'utf8')

/** The text between two markers that each occur exactly once. */
function between(start, end) {
  assert.equal(script.split(start).length, 2, `expected once: ${start}`)
  const rest = script.split(start)[1]
  const stop = rest.indexOf(end)
  assert.notEqual(stop, -1, `missing after "${start}": ${end}`)
  return rest.slice(0, stop)
}

const mapping = between(
  'function Get-SetupEnding($ExitCode, [string]$Status, [bool]$Finished) {\n',
  '\n}\n',
)
const byStatus = new Map(
  [...mapping.matchAll(/^ {4}(?:'(\w+)'|default) \{ return '(\w+)' \}$/gm)].map(m => [
    m[1] ?? 'default',
    m[2],
  ]),
)
/** `Get-SetupEnding` for a run that did not record `ready`. */
function ending(status, code) {
  if (code !== 0) return 'failed'
  return status === 'ok' ? 'agent' : (byStatus.get(status) ?? byStatus.get('default'))
}

test('every status of setup has the intended ending in the setup window', () => {
  assert.ok(
    mapping.startsWith("  if ($null -eq $ExitCode -or $ExitCode -ne 0) { return 'failed' }\n"),
  )
  assert.match(
    mapping,
    /^ {4}'ok' \{ if \(\$Finished\) \{ return 'ready' \} else \{ return 'agent' \} \}$/m,
  )
  assert.deepEqual(
    [...byStatus.keys()],
    ['needs_human', 'lab_file_needed', 'default'],
    'one line for each status that is no failure',
  )
  assert.deepEqual(
    Object.fromEntries(
      Object.keys(AGENT_EXIT_CODES).map(s => [s, ending(s, agentExitCode('setup', s))]),
    ),
    {
      ok: 'agent',
      error: 'failed',
      findings_or_reproduced: 'failed',
      needs_human: 'person',
      env_missing: 'failed',
      lab_boot_failed: 'failed',
      budget_or_timeout: 'failed',
      inconclusive: 'failed',
      usage: 'failed',
      interrupted: 'failed',
      lab_file_needed: 'agent',
      rate_limited: 'failed',
    },
  )
  assert.equal(ending('', 0), 'failed', 'setup that left no answer is a failure')
})

test('the window reads the status setup left in this run, never one of an earlier run', () => {
  const name = "Join-Path $kovoHome 'run\\setup-answer.json'"
  assert.ok(script.includes(`$answerFile = ${name}\n`))
  const removed = script.indexOf('Remove-Item -LiteralPath $wayBackFile, $answerFile -Force')
  const ran = script.indexOf('& $Node $Cli setup --resume')
  const read = script.indexOf('Get-SetupEnding $code (Read-SetupStatus)')
  assert.ok(removed > 0 && removed < ran && ran < read, `${removed} ${ran} ${read}`)
})

for (const labBreaks of [false, true])
  test(`setup leaves the window the status of its last answer; the lab ${labBreaks ? 'breaks' : 'boots'}`, async t => {
    const h = parkedWindows(t)
    const answerFile = join(h.home, 'run', 'setup-answer.json')
    await h.cli(['setup', '--json', '--skip-model-key', '--app-current'])
    assert.ok(!existsSync(answerFile), 'an agent reads the envelope')
    /** What the window shows after a run of setup in it. */
    const shown = async (setup = {}) => {
      rmSync(answerFile, { force: true })
      const { code } = await h.cli(['setup', '--resume'], {
        env: { KOVO_SETUP_WINDOW: '1' },
        setup,
      })
      const { status } = JSON.parse(readFileSync(answerFile, 'utf8'))
      return [status, code, ending(status, code)]
    }
    assert.deepEqual(await shown(), ['needs_human', 0, 'person'], 'Windows has not restarted yet')
    h.state.rebooted = true
    const missing = { kind: 'lab_file_missing', path: '.kovo/lab.compose.yml', said: '' }
    assert.deepEqual(await shown({ labBoot: async () => missing }), ['lab_file_needed', 0, 'agent'])
    const lock = acquireSetupLock(h.home, Date.now(), process.ppid)
    assert.equal(lock.kind, 'acquired')
    assert.deepEqual(await shown(), ['needs_human', 0, 'person'], 'another setup is running')
    lock.release()
    if (labBreaks) {
      const broken = { kind: 'error', reason: 'The lab broke.', fixes: [] }
      const failed = ['lab_boot_failed', 5, 'failed']
      assert.deepEqual(await shown({ labBoot: async () => broken }), failed)
    } else assert.deepEqual((await shown()).slice(0, 2), ['ok', 0])
  })

test('a normal stop sends the user back to the agent in a neutral colour, without an exit code', () => {
  const calm = between("if ($ending -eq 'agent') {\n", '\n} else {\n')
  assert.equal(
    calm,
    "  $next = if ($alone) { 'Do the step above, then open a terminal and run: kovo setup' } " +
      "else { 'Go back to your coding agent to continue.' }\n" +
      '  Write-Host "  Kovo is running. $next" -ForegroundColor Gray',
  )
})

test('only a failure is red and names the exit code; a step for the user is yellow', () => {
  assert.equal(script.split("'Red'").length, 2)
  assert.ok(script.includes("$color = if ($ending -eq 'person') { 'Yellow' } else { 'Red' }"))
  assert.ok(
    script.includes(
      "$what = if ($ending -eq 'person') { '  Kovo needs you for the step above.' } else { \"  Kovo setup stopped (exit code $code).\" }",
    ),
  )
})

test('the window says ready only when this run recorded `ready`', () => {
  assert.ok(
    script.includes(
      "$ending = Get-SetupEnding $code (Read-SetupStatus) ($readyAt -ne '' -and $readyAt -ne $readyAtStart)",
    ),
  )
  assert.match(
    between("if ($ending -eq 'ready') {\n", '\n}\n'),
    /'  Done\. Kovo is ready\.' -ForegroundColor Green/,
  )
})

test('resume.ps1 is plain ASCII (Windows PowerShell 5.1 misreads UTF-8 without a BOM)', () => {
  assert.doesNotMatch(script, /[^\x00-\x7f]/)
})

test('the restart question in the install guide tells the user to save their work first', () => {
  const question = /- \*\*Restart now or later\.\*\* "([^"]+)"/
    .exec(guide)?.[1]
    .replace(/\s+/g, ' ')
  assert.match(
    question ?? '',
    /Save your work in other apps first: .*Windows restarts at once\. Restart now, or later;/,
  )
})
