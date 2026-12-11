/**
 * Council sign-off citation lint: every sign-off gate in a council blueprint / report must cite a numbered
 * `human-only-decisions.md#1..#5` rule. Pure-function cases plus real-process CLI runs on temp files.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { checkCouncilSignoffCitations } from '../scripts/check-council-signoff-citations.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'check-council-signoff-citations.mts')
const RULES = '../room-manager/rules/human-only-decisions.md'
const tmps: string[] = []
after(() => {
  for (const d of tmps) rmSync(d, { recursive: true, force: true })
})

const doc = (...lines: string[]): string => `${lines.join('\n')}\n`

const NO_GATES = doc(
  '## Summary',
  '',
  'The council converged on a smaller retry budget; sign-off is not needed for any change.',
  '',
  '## Changes',
  '',
  '1. **Collapse dual retry paths** — 5 of 5 seats · for: Architect, Skeptic · confidence: high',
  '2. **Add a fast guard test** — 4 of 5 seats · for: Tester · against: Skeptic · confidence: medium',
)

const CITED = doc(
  '## Changes',
  '',
  '1. **Retune compaction** — 4 of 5 seats · confidence: medium · needs your sign-off',
  `   ([human-only-decisions.md#2](${RULES}#2))`,
  '2. **Delete legacy crawler** — 5 of 5 seats · confidence: high',
  '',
  '## Explicit Human Sign-Off Items',
  '',
  '- **H1** Amend Harness Design Law 3 (human-only-decisions.md#1).',
  '- **H2 (concurrency cage)** Raise the static lane cap — human-only-decisions.md#3',
  '  - nested detail line without its own citation',
  `- **H3** Flip KV-prefix policy — [rule 5](${RULES}#5).`,
)

const C54_BUG = doc(
  '## Changes',
  '',
  '1. **Collapse dual retry paths** — 5 of 5 seats · confidence: high',
  '2. **Move turn gating into the driver** — 3 of 5 seats · for: Architect · confidence: low · needs your sign-off',
  '3. **Add a fast guard test** — 4 of 5 seats · confidence: medium',
)

const H_UNCITED = doc(
  '# Council blueprint',
  '',
  '## Explicit Human Sign-Off Items',
  '',
  '- **H1** Amend Harness Design Law 3.',
  '- **H2 (concurrency)** Raise the static lane cap.',
  '- **H3** Retune compaction thresholds.',
  '  It touches the KV prefix as well.',
  '- **H4** Change the turn-phase gate.',
  '',
  '## Execution',
  '',
  '- Run the DAG in parallel.',
)

describe('checkCouncilSignoffCitations', () => {
  it('passes a report with zero sign-off gates', () => {
    const r = checkCouncilSignoffCitations(NO_GATES, 'no-gates.md')
    assert.equal(r.ok, true)
    assert.equal(r.gates, 0)
    assert.deepEqual(r.violations, [])
  })

  it('passes cited needs-your-sign-off items and Human Sign-Off section items', () => {
    const r = checkCouncilSignoffCitations(CITED, 'cited.md')
    assert.deepEqual(r.violations, [])
    assert.equal(r.ok, true)
    // change 1 + H1..H3; the nested detail bullet is part of H2, not a separate gate
    assert.equal(r.gates, 4)
  })

  it('fails an uncited needs-your-sign-off change line at its exact line (c54)', () => {
    const r = checkCouncilSignoffCitations(C54_BUG, 'c54.md')
    assert.equal(r.ok, false)
    assert.equal(r.violations.length, 1)
    const [v] = r.violations
    assert.equal(v.file, 'c54.md')
    assert.equal(v.line, 4)
    assert.equal(v.kind, 'uncited')
    assert.deepEqual(v.triggers, ['needs_your_signoff'])
  })

  it('reports every uncited H1..H4 item in a Human Sign-Off section', () => {
    const r = checkCouncilSignoffCitations(H_UNCITED, 'h.md')
    assert.equal(r.ok, false)
    assert.deepEqual(
      r.violations.map(v => [v.line, v.kind]),
      [
        [5, 'uncited'],
        [6, 'uncited'],
        [7, 'uncited'],
        [9, 'uncited'],
      ],
    )
    assert.deepEqual(r.violations[0].triggers, ['h_gate', 'signoff_section_item'])
  })

  it('scopes continuation lines to their own item only', () => {
    const r = checkCouncilSignoffCitations(
      doc(
        '- **H1** Amend Law 2',
        '  continuation cites human-only-decisions.md#1',
        '- **H2** Change compaction',
        '',
        'human-only-decisions.md#4 in a later paragraph does not count',
      ),
    )
    assert.deepEqual(
      r.violations.map(v => v.line),
      [3],
    )
  })

  it('rejects out-of-range and unnumbered citations', () => {
    const cases: [string, string, string[]][] = [
      [
        '- needs your sign-off (human-only-decisions.md#6)',
        'invalid_rule',
        ['human-only-decisions.md#6'],
      ],
      [
        '- needs your sign-off (human-only-decisions.md#0)',
        'invalid_rule',
        ['human-only-decisions.md#0'],
      ],
      [
        '- needs your sign-off (human-only-decisions.md#99)',
        'invalid_rule',
        ['human-only-decisions.md#99'],
      ],
      [
        '- needs your sign-off (human-only-decisions.md#2, human-only-decisions.md#7)',
        'invalid_rule',
        ['human-only-decisions.md#7'],
      ],
      ['- needs your sign-off (see human-only-decisions.md)', 'unnumbered_citation', []],
      [`- **H1** Amend Law 1 ([human-only-decisions.md](${RULES}))`, 'unnumbered_citation', []],
    ]
    for (const [line, kind, invalid] of cases) {
      const r = checkCouncilSignoffCitations(doc(line))
      assert.equal(r.ok, false, line)
      assert.equal(r.violations[0].kind, kind, line)
      assert.deepEqual(r.violations[0].invalidCitations, invalid, line)
    }
  })

  it('accepts a numbered link whose text is unnumbered', () => {
    const r = checkCouncilSignoffCitations(
      doc(`- needs your sign-off ([human-only-decisions.md](${RULES}#4)).`),
    )
    assert.equal(r.ok, true)
  })

  it('ignores fenced code blocks and inline code spans', () => {
    const r = checkCouncilSignoffCitations(
      doc(
        '## Format',
        '',
        '```markdown',
        '1. **Change** — 3 of 5 seats · needs your sign-off',
        '## Explicit Human Sign-Off Items',
        '- **H1** Amend Law 3',
        '```',
        '',
        '~~~',
        'humanSignOff: true',
        '~~~',
        '',
        '- Add `· needs your sign-off` to a change line when a human-only rule applies.',
      ),
    )
    assert.equal(r.ok, true)
    assert.equal(r.gates, 0)
  })

  it('treats H<n> headings and humanSignOff markers as gates', () => {
    const r = checkCouncilSignoffCitations(
      doc(
        '### H1 — Amend Law 4',
        '',
        'Body cites human-only-decisions.md#1.',
        '',
        '### H2 — Retune compaction',
        '',
        'No citation here.',
        '',
        '## Notes',
        '',
        'humanSignOff: true',
        '',
        '- item with "humanSignOff": true and human-only-decisions.md#3',
      ),
    )
    assert.deepEqual(
      r.violations.map(v => [v.line, v.triggers]),
      [
        [5, ['h_gate']],
        [11, ['human_signoff_marker']],
      ],
    )
    assert.equal(r.gates, 4)
  })

  it('ends a Human Sign-Off section at the next same-level heading', () => {
    const r = checkCouncilSignoffCitations(
      doc(
        '## Human Sign-Off',
        '',
        '- Amend Law 1 (human-only-decisions.md#1)',
        '',
        '## Execution',
        '',
        '- Run every stream in parallel.',
      ),
    )
    assert.equal(r.ok, true)
    assert.equal(r.gates, 1)
  })
})

describe('check-council-signoff-citations.mts (real process)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-council-signoff-'))
  tmps.push(dir)
  const write = (name: string, text: string): string => {
    const p = join(dir, name)
    writeFileSync(p, text)
    return p
  }
  const good = write('good.md', CITED)
  const bad = write('bad.md', C54_BUG)
  const run = (args: string[], input?: string) =>
    spawnSync(process.execPath, [SCRIPT, ...args], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 20_000,
      ...(input === undefined ? {} : { input }),
    })

  it('exits 0 on a fully cited report', () => {
    const r = run([good])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /OK 4 sign-off gate\(s\) across 1 file\(s\)/)
  })

  it('exits 1 with file:line diagnostics on an uncited gate', () => {
    const r = run([good, bad])
    assert.equal(r.status, 1)
    assert.ok(r.stderr.includes(`${bad}:4 uncited:`), r.stderr)
  })

  it('emits a JSON report with --json', () => {
    const r = run(['--json', good, bad])
    assert.equal(r.status, 1)
    const report = JSON.parse(r.stdout)
    assert.equal(report.ok, false)
    assert.equal(report.files.length, 2)
    assert.deepEqual(
      report.violations.map((v: { file: string; line: number }) => [v.file, v.line]),
      [[bad, 4]],
    )
  })

  it('reads markdown from --stdin', () => {
    const r = run(['--stdin', '--json'], H_UNCITED)
    assert.equal(r.status, 1)
    const report = JSON.parse(r.stdout)
    assert.equal(report.violations.length, 4)
    assert.equal(report.violations[0].file, '<stdin>')
    assert.equal(run(['--stdin'], NO_GATES).status, 0)
  })

  it('exits 2 on usage errors and missing files', () => {
    assert.equal(run([]).status, 2)
    assert.equal(run(['--bogus', good]).status, 2)
    const missing = run([join(dir, 'absent.md')])
    assert.equal(missing.status, 2)
    assert.match(missing.stderr, /no such file/)
  })
})
