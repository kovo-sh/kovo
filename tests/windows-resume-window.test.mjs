// The "Kovo setup" window (packages/cli/assets/windows/resume.ps1) stays calm when setup stopped in a normal state,
// and turns red only for a real failure. PowerShell is not available here, so the script text is read.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { AGENT_EXIT_CODES } from '../packages/cli/src/agent-envelope.mjs'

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

const mapping = between('function Get-SetupEnding($ExitCode, [bool]$Finished) {\n', '\n}\n')
const byCode = new Map(
  [...mapping.matchAll(/^ {4}(\d+|default) \{ return '(\w+)' \}$/gm)].map(m => [m[1], m[2]]),
)
const ending = code => byCode.get(String(code)) ?? byCode.get('default')

test('every CLI exit code has the intended ending in the setup window', () => {
  assert.match(
    mapping,
    /^ {4}0 \{ if \(\$Finished\) \{ return 'ready' \} else \{ return 'agent' \} \}$/m,
  )
  const { ok, ...others } = AGENT_EXIT_CODES
  assert.equal(ok, 0)
  assert.deepEqual(
    Object.fromEntries(Object.entries(others).map(([status, code]) => [status, ending(code)])),
    {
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
      rate_limited: 'agent',
    },
  )
  assert.equal(ending(255), 'failed', 'an unknown code is a failure')
  assert.match(mapping, /^ {2}if \(\$null -eq \$ExitCode\) \{ return 'failed' \}$/m)
})

test('the calm codes are exactly the ones the install guide calls "Not a failure"', () => {
  const documented = [...guide.matchAll(/^\| `(\d+)` +\| `\w+` +\| Not a failure:/gm)].map(m =>
    Number(m[1]),
  )
  const calm = Object.values(AGENT_EXIT_CODES).filter(
    code => code !== 0 && ending(code) === 'agent',
  )
  assert.deepEqual(
    documented.sort((a, b) => a - b),
    calm.sort((a, b) => a - b),
  )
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
      "$ending = Get-SetupEnding $code ($readyAt -ne '' -and $readyAt -ne $readyAtStart)",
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
