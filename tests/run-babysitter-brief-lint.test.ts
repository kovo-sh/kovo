import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const linter = join(root, 'scripts/check-worker-brief.mjs')
const babysitter = join(root, 'scripts/run-babysitter.mjs')
const { lintWorkerBrief } = (await import(pathToFileURL(linter).href)) as {
  lintWorkerBrief(text: string): { ok: boolean; findings: { matched: string }[] }
}
const { buildFixBrief } = await import(pathToFileURL(babysitter).href)
const fixtures = ['fixture-ssrf-readback,fixture-widget-xss', '--targeted=fixture-rce-control']
const command = ['node', 'scripts/benchmark.mjs', '--targeted', ...fixtures]

test('real babysitter wakes with targeted fixture IDs in the diagnostic brief', t => {
  const dir = mkdtempSync(join(root, '.test-babysitter-lint-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const child = join(dir, 'benchmark.mjs')
  const out = join(dir, 'incident.json')
  writeFileSync(child, 'process.exitCode = 7\n')
  const consult =
    'node "$LINTER" "$KOVO_BABYSIT_BRIEF" && printf \'%s\\n\' \'{"verdict":"CONTINUE"}\' > "$KOVO_BABYSIT_OUT"'
  const run = spawnSync(
    process.execPath,
    [
      babysitter,
      '--out',
      out,
      '--babysit-cmd',
      consult,
      '--',
      process.execPath,
      child,
      '--targeted',
      ...fixtures,
    ],
    {
      env: {
        ...process.env,
        PATH: `${dirname(process.execPath)}:${process.env.PATH}`,
        KOVO_TMPDIR: dir,
        LINTER: linter,
      },
      encoding: 'utf8',
      timeout: 2500,
    },
  )
  assert.equal(run.status, 7, run.stderr || String(run.error))
  const report = JSON.parse(readFileSync(out, 'utf8'))
  assert.equal(report.babysitterInvocations, 1)
  const diagnosis = report.attempts[0].babysitter
  assert.equal(diagnosis.exitCode, 0, run.stderr)
  assert.equal(diagnosis.verdict.verdict, 'CONTINUE')
  const brief = readFileSync(diagnosis.briefPath, 'utf8')
  for (const fixture of fixtures) assert.ok(brief.includes(fixture))
  assert.doesNotMatch(run.stderr, /BRIEF_LINT_FAIL/)

  writeFileSync(diagnosis.briefPath, `${brief}\nRun the SSRF check.\n`)
  const rejected = spawnSync(process.execPath, [linter, diagnosis.briefPath], {
    encoding: 'utf8',
    timeout: 2500,
  })
  assert.equal(rejected.status, 1, rejected.stderr || String(rejected.error))
  assert.match(rejected.stderr, /BRIEF_LINT_FAIL[\s\S]*\[abbrev-outbound-fetch\] "SSRF"/)
})

function fixBrief(argv: string[], rootCause = '') {
  return buildFixBrief({
    tag: 'fixture-run',
    command: argv,
    logPath: 'run.log',
    verdict: {
      verdict: 'ABORT_SYSTEMIC',
      rootCause,
      fileLine: 'scripts/benchmark.mjs:1',
      recommendedFixLease: ['scripts/benchmark.mjs'],
      fixSummary: 'Restore fixture selection.',
    },
  })
}

test('fixture slug handling applies only to targeted values and abbreviation rules', () => {
  const brief = fixBrief(command)
  assert.equal(lintWorkerBrief(brief).ok, true)
  for (const fixture of fixtures) assert.ok(brief.includes(fixture))
  const bad = fixBrief(
    [
      ...command,
      '--note',
      'fixture-ssrf-readback',
      '--targeted',
      'fixture-rce-control,raw XSS wording',
      '--targeted',
      'fixture-attacker-case',
      '--',
      '--targeted',
      'fixture-xxe-control',
    ],
    'Run the checks for SSRF and RCE separately.',
  )
  assert.deepEqual(
    lintWorkerBrief(bad)
      .findings.map(f => f.matched)
      .sort(),
    ['RCE', 'SSRF', 'XSS', 'attacker', 'ssrf', 'xxe'],
  )
  assert.equal(lintWorkerBrief('Run with `--targeted fixture-ssrf-readback`.').ok, false)
})
