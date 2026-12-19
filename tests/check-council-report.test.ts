/**
 * Council report Pino-format lint: section order, seat header, change lines with explicit `for:` seats,
 * a `**Why.**` rationale per change, and cited sign-off gates. Pure cases plus real-process CLI runs.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { lintCouncilReport } from '../scripts/check-council-report.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-council-report.mts')
const tmps: string[] = []
after(() => {
  for (const d of tmps) rmSync(d, { recursive: true, force: true })
})

const doc = (...lines: string[]): string => `${lines.join('\n')}\n`

const CHANGE_1 =
  '1. **Collapse dual retry paths** — 5 of 5 seats · for: Opus, Fable, Astra, Carbon, Neon · confidence: high'
const CHANGE_2 =
  '2. **Move turn gating into the driver** — 3 of 5 seats · for: Opus, Astra, Neon · against: Fable' +
  ' · confidence: medium · needs your sign-off (human-only-decisions.md#1)'

const report = (over: { changes?: string[]; why?: string[] } = {}): string =>
  doc(
    '## Summary',
    '',
    'The council converged on one retry path and a driver-owned turn gate.',
    '',
    '## Changes',
    '',
    '5 of 5 seats answered (Opus, Fable, Astra, Carbon, Neon) · red-team: clean',
    '',
    ...(over.changes ?? [CHANGE_1, CHANGE_2]),
    '',
    '## Why each change',
    '',
    ...(over.why ?? [
      '1. **Why.** Two retry loops drift; one primitive removes the drift.',
      '   **Example.** worker-loop retries twice per provider error.',
      '   **Data.** 14 of 30 runs hit the double retry.',
      '',
      '2. **Why.** Gating belongs to the driver that owns the turn budget.',
      '   **Dissent (Fable).** Prefers a per-lane gate.',
      '   **Caveat.** Changes a Harness Design Law — human-only-decisions.md#1.',
    ]),
    '',
    '## Execution',
    '',
    '- Wave 1: retry collapse; Wave 2: driver gate (sign-off).',
  )

const kinds = (md: string): string[] => lintCouncilReport(md).violations.map(v => v.kind)

describe('lintCouncilReport', () => {
  it('passes a valid 5-seat report', () => {
    const r = lintCouncilReport(report())
    assert.deepEqual(r.violations, [])
    assert.equal(r.ok, true)
    assert.equal(r.seatsAnswered, 5)
    assert.equal(r.changes, 2)
    assert.equal(r.whyEntries, 2)
  })

  it('rejects `(unanimous)` without an explicit for: seat list', () => {
    const md = report({
      changes: [
        '1. **Collapse dual retry paths** — 5 of 5 seats (unanimous) · confidence: high',
        CHANGE_2,
      ],
    })
    const r = lintCouncilReport(md)
    assert.equal(r.ok, false)
    const v = r.violations.find(x => x.kind === 'missing_for_seats')
    assert.ok(v, JSON.stringify(r.violations))
    assert.match(v.message, /unanimous/)
    assert.equal(v.line, 9)
  })

  it('rejects a Why entry with no **Why.** paragraph', () => {
    const md = report({
      why: [
        '1. **Why.** Two retry loops drift.',
        '2. **Example.** The driver already owns the budget.',
        '   **Caveat.** human-only-decisions.md#1.',
      ],
    })
    assert.deepEqual(kinds(md), ['missing_why'])
  })

  it('rejects an empty **Why.** paragraph', () => {
    const md = report({
      why: ['1. **Why.**', '   **Data.** 14 of 30 runs.', '2. **Why.** Driver owns the budget.'],
    })
    assert.deepEqual(kinds(md), ['empty_why'])
  })

  it('rejects mismatched change / Why counts', () => {
    const md = report({ why: ['1. **Why.** Two retry loops drift.'] })
    assert.deepEqual(kinds(md), ['why_count_mismatch'])
  })

  it('rejects an uncited needs-your-sign-off change', () => {
    const md = report({ changes: [CHANGE_1, CHANGE_2.replace(' (human-only-decisions.md#1)', '')] })
    const r = lintCouncilReport(md)
    assert.deepEqual(
      r.violations.map(v => [v.kind, v.line]),
      [['signoff_citation', 10]],
    )
    assert.match(r.violations[0].message, /^uncited:/)
  })

  it('rejects out-of-order and missing sections', () => {
    const md = report().replace('## Execution', '## Exec').replace('## Summary', '## Summary2')
    assert.deepEqual(kinds(md).sort(), ['missing_section', 'missing_section'])
    const swapped = doc(
      '## Changes',
      '',
      '## Summary',
      '',
      '## Why each change',
      '',
      '## Execution',
    )
    assert.ok(kinds(swapped).includes('section_order'))
  })

  it('rejects seat header / change seat-count drift and unknown seats', () => {
    const md = report({
      changes: [
        '1. **Collapse dual retry paths** — 4 of 5 seats · for: Opus, Fable · confidence: high',
        '2. **Move turn gating** — 1 of 5 seats · for: Mystery · confidence: low',
      ],
    })
    assert.deepEqual(kinds(md), ['seat_count_mismatch', 'unknown_seat'])
    const dropped = report().replace(
      '5 of 5 seats answered (Opus, Fable, Astra, Carbon, Neon)',
      '4 of 5 seats answered (Opus, Fable, Astra, Carbon)',
    )
    assert.ok(kinds(dropped).includes('seats_header_mismatch'))
  })

  it('ignores headings and numbered lines inside fenced code', () => {
    const md = report().replace(
      '## Execution\n',
      '## Execution\n\n```md\n## Changes\n1. **x** — 1 of 9 seats\n```\n',
    )
    assert.deepEqual(kinds(md), [])
  })
})

describe('check-council-report CLI (real process)', () => {
  const run = (args: string[], input?: string) =>
    spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', input, cwd: REPO_ROOT })
  const write = (text: string): string => {
    const dir = mkdtempSync(join(tmpdir(), 'council-report-'))
    tmps.push(dir)
    const file = join(dir, 'report.md')
    writeFileSync(file, text)
    return file
  }

  it('prints OK and exits 0 on a valid report file', () => {
    const r = run([write(report())])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /^OK check-council-report: .*2 change\(s\), 5 of 5 seats/)
  })

  it('exits 1 with line-level errors on --stdin violations', () => {
    const r = run(['--stdin'], report({ why: ['1. **Why.** Two retry loops drift.'] }))
    assert.equal(r.status, 1)
    assert.match(r.stderr, /<stdin>:\d+ why_count_mismatch: /)
  })

  it('emits a JSON report with --json', () => {
    const r = run(['--json', write(report())])
    assert.equal(r.status, 0, r.stderr)
    const parsed = JSON.parse(r.stdout) as { ok: boolean; changes: number }
    assert.equal(parsed.ok, true)
    assert.equal(parsed.changes, 2)
  })

  it('exits 2 on usage errors and missing files', () => {
    assert.equal(run([]).status, 2)
    assert.equal(run([join(REPO_ROOT, 'no-such-council-report.md')]).status, 2)
  })
})

describe('council variants (bitter-lesson-3)', () => {
  const run = (args: string[], input: string) =>
    spawnSync(process.execPath, [SCRIPT, ...args], { encoding: 'utf8', input, cwd: REPO_ROOT })
  const three = (header: string): string =>
    doc(
      '## Summary',
      '',
      'Three-seat bitter-lesson council.',
      '',
      '## Changes',
      '',
      header,
      '',
      '1. **Delete the regex extractor** — 2 of 2 seats · for: Opus, Fable · confidence: high',
      '',
      '## Why each change',
      '',
      '1. **Why.** A universal primitive replaces the wordlist.',
      '',
      '## Execution',
      '',
      '- Wave 1: delete.',
    )
  const full3 = three('3 of 3 seats answered (Opus, Fable, Astra)').replace(
    '2 of 2 seats · for: Opus, Fable',
    '3 of 3 seats · for: Opus, Fable, Astra',
  )
  const BL = { variant: 'bitter-lesson-3' }

  it('3-of-3 fails under the default standard variant', () => {
    assert.ok(kinds(full3).includes('seats_header_mismatch'))
    assert.equal(run(['--stdin'], full3).status, 1)
  })

  it('3-of-3 passes under bitter-lesson-3 (library + CLI)', () => {
    const r = lintCouncilReport(full3, BL)
    assert.deepEqual(r.violations, [])
    assert.equal(r.expectedSeats, 3)
    const cli = run(['--variant', 'bitter-lesson-3', '--stdin'], full3)
    assert.equal(cli.status, 0, cli.stderr)
    assert.match(cli.stdout, /3 of 3 seats/)
    const json = run(['--json', '--variant=bitter-lesson-3', '--stdin'], full3)
    const parsed = JSON.parse(json.stdout) as { variant: string; expectedSeats: number }
    assert.deepEqual([parsed.variant, parsed.expectedSeats], ['bitter-lesson-3', 3])
  })

  it('2-of-3 requires a dropped clause', () => {
    const bare = three('2 of 3 seats answered (Opus, Fable)')
    assert.ok(lintCouncilReport(bare, BL).violations.some(v => v.kind === 'seats_header_mismatch'))
    const withDrop = three('2 of 3 seats answered (Opus, Fable) · Astra dropped: timeout')
    assert.deepEqual(lintCouncilReport(withDrop, BL).violations, [])
    assert.equal(run(['--variant', 'bitter-lesson-3', '--stdin'], withDrop).status, 0)
  })

  it('5-of-5 fails closed under bitter-lesson-3', () => {
    assert.ok(
      lintCouncilReport(report(), BL).violations.some(v => v.kind === 'seats_header_mismatch'),
    )
    assert.equal(run(['--variant', 'bitter-lesson-3', '--stdin'], report()).status, 1)
  })

  it('unknown variant exits 2 / throws', () => {
    const r = run(['--variant', 'foo', '--stdin'], full3)
    assert.equal(r.status, 2)
    assert.match(r.stderr, /unknown --variant: foo/)
    assert.equal(run(['--variant'], full3).status, 2)
    assert.throws(() => lintCouncilReport(full3, { variant: 'foo' }), RangeError)
  })
})
