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

const CORE_CARD = doc(
  '<pino-action tag="C54-CORE" question="Execute the non-sign-off waves?">',
  '  <option key="a" title="Execute M1 + M3 all at once" recommended>Full DAG.</option>',
  '  <option key="b">Hold</option>',
  '</pino-action>',
)
const SIGNOFF_CARD = doc(
  '<pino-action tag="C54-SIGNOFF" question="Approve change 2 (human-only-decisions.md#5)?">',
  '  <option key="a">Approve the turn-gating move</option>',
  '  <option key="b">Reject</option>',
  '</pino-action>',
)
const MIXED = doc(
  '## Changes',
  '',
  '1. **Collapse dual retry paths** — 5 of 5 seats · confidence: high',
  '2. **Move turn gating into the driver** — needs your sign-off (human-only-decisions.md#5)',
  '3. **Add a fast guard test** — 4 of 5 seats · confidence: medium',
  '',
)

describe('split-card rule (<pino-action>)', () => {
  it('passes a mixed report with a recommended core card and an unrecommended sign-off card', () => {
    const r = checkCouncilSignoffCitations(`${MIXED}${CORE_CARD}\n${SIGNOFF_CARD}`)
    assert.deepEqual(r.violations, [])
    assert.equal(r.cards, 2)
    assert.equal(r.gates, 1)
  })

  it('flags a recommended option on a sign-off card at the option line', () => {
    const recommendedSignoff = SIGNOFF_CARD.replace(
      '<option key="a">',
      '<option key="a" recommended>',
    )
    const r = checkCouncilSignoffCitations(`${MIXED}${CORE_CARD}\n${recommendedSignoff}`)
    assert.deepEqual(
      r.violations.map(v => [v.line, v.kind, v.triggers]),
      [[13, 'signoff_card_recommended', ['pino_action_card']]],
    )
  })

  it('detects sign-off cards by tag, question or option text, never by non-sign-off wording', () => {
    const card = (tag: string, question: string, option: string): string =>
      `<pino-action tag="${tag}" question="${question}"><option key="a" recommended>${option}</option></pino-action>\n`
    const flagged = [
      card('C9-SIGNOFF', 'Go?', 'Yes'),
      card('C9', 'Approve the sign-off items?', 'Yes'),
      card('C9', 'Go?', 'Approve H2 (lane cap)'),
      card('C9', 'Go?', 'Amend Law 3 per human-only-decisions.md#1'),
    ]
    for (const c of flagged)
      assert.deepEqual(
        checkCouncilSignoffCitations(c).violations.map(v => v.kind),
        ['signoff_card_recommended'],
        c,
      )
    const clean = [
      card('C9-CORE', 'Execute all non-sign-off moves?', 'Yes'),
      card('C9', 'Go?', 'Cite human-only-decisions.md#6'),
      card('C9', 'Go?', 'title mentions recommended only as text'),
    ]
    for (const c of clean) assert.deepEqual(checkCouncilSignoffCitations(c).violations, [], c)
    const titleOnly =
      '<pino-action tag="C9-SIGNOFF" question="Go?"><option key="a" title="recommended">x</option></pino-action>'
    assert.deepEqual(checkCouncilSignoffCitations(titleOnly).violations, [])
  })

  it('fails a mixed report that bundles everything into one card', () => {
    const bundledCore = checkCouncilSignoffCitations(`${MIXED}${CORE_CARD}`)
    assert.deepEqual(
      bundledCore.violations.map(v => [v.line, v.kind]),
      [[7, 'missing_signoff_card']],
    )
    // c54 shape: one unrecommended card holding back the non-sign-off work too
    const unrecommendedOnly = checkCouncilSignoffCitations(`${MIXED}${SIGNOFF_CARD}`)
    assert.deepEqual(
      unrecommendedOnly.violations.map(v => [v.line, v.kind]),
      [[7, 'missing_core_card']],
    )
    const coreWithoutRecommended = CORE_CARD.replace(' recommended>', '>')
    assert.deepEqual(
      checkCouncilSignoffCitations(
        `${MIXED}${coreWithoutRecommended}\n${SIGNOFF_CARD}`,
      ).violations.map(v => v.kind),
      ['missing_core_card'],
    )
  })

  it('accepts a single unrecommended sign-off card when every item needs sign-off', () => {
    const allSignoff = doc(
      '## Explicit Human Sign-Off Items',
      '',
      '- **H1** Amend Harness Design Law 3 (human-only-decisions.md#1).',
      '- **H2** Raise the static lane cap (human-only-decisions.md#3).',
      '',
    )
    const r = checkCouncilSignoffCitations(`${allSignoff}${SIGNOFF_CARD}`)
    assert.deepEqual(r.violations, [])
    assert.equal(r.cards, 1)
  })

  it('keeps a single recommended card valid when there are no cited sign-off gates', () => {
    const r = checkCouncilSignoffCitations(`${NO_GATES}\n${CORE_CARD}`)
    assert.deepEqual(r.violations, [])
    assert.equal(r.cards, 1)
  })

  it('ignores fenced and inline-code cards, reports unclosed ones', () => {
    const r = checkCouncilSignoffCitations(
      doc(
        MIXED,
        '```xml',
        '<pino-action tag="X-SIGNOFF" question="Go?"><option key="a" recommended>x</option></pino-action>',
        '```',
        '',
        'Emit `<pino-action tag="Y">` cards last; skip `<pino-action-close tag="Z"/>`.',
      ),
    )
    assert.deepEqual(r.violations, [])
    assert.equal(r.cards, 0)
    const unclosed = checkCouncilSignoffCitations(
      doc('<pino-action tag="A" question="Go?">', '<option key="a">x</option>'),
    )
    assert.deepEqual(
      unclosed.violations.map(v => [v.line, v.kind]),
      [[1, 'unclosed_card']],
    )
  })
})

const PROSE =
  'Today a reviewer has to read three architecture sections before learning what actually changes for the ' +
  'operator; this blueprint shows the concrete command first so the payoff is obvious.'
const FENCE_BEFORE_AFTER = [
  '```bash',
  '# BEFORE',
  'kovo-run --legacy-flag',
  '# AFTER',
  'kovo-run',
  '```',
]
const BLUEPRINT = doc(
  '# Council blueprint: retire the legacy flag',
  '',
  '## 1. Motivating Examples',
  '',
  PROSE,
  '',
  ...FENCE_BEFORE_AFTER,
  '',
  '## 2. Architecture',
  '',
  '- M1 collapse the dual path.',
)

describe('--blueprint Motivating Examples First', () => {
  const kinds = (markdown: string): string[] =>
    checkCouncilSignoffCitations(markdown, 'bp.md', 'blueprint').violations.map(v => v.kind)

  it('passes a blueprint that opens with prose + BEFORE/AFTER + a fenced example', () => {
    const r = checkCouncilSignoffCitations(BLUEPRINT, 'bp.md', 'blueprint')
    assert.deepEqual(r.violations, [])
    assert.equal(r.ok, true)
    const unnumbered = BLUEPRINT.replace(
      '## 1. Motivating Examples',
      '## motivating examples (BEFORE / AFTER)',
    )
    assert.deepEqual(kinds(unnumbered), [])
    const headingLabels = doc(
      '## Motivating Examples',
      PROSE,
      '### BEFORE',
      '```json',
      '{ "flag": true }',
      '```',
      '### After',
      'The flag disappears.',
    )
    assert.deepEqual(kinds(headingLabels), [])
  })

  it('rejects a jargon-first blueprint at the first ## heading', () => {
    const jargon = doc(
      '# Title',
      '',
      '## Architecture',
      '',
      PROSE,
      '',
      '## Motivating Examples',
      PROSE,
      ...FENCE_BEFORE_AFTER,
    )
    const r = checkCouncilSignoffCitations(jargon, 'bp.md', 'blueprint')
    assert.deepEqual(
      r.violations.map(v => [v.line, v.kind, v.triggers]),
      [[3, 'missing_motivating_examples_first', ['blueprint_motivating_examples']]],
    )
    assert.match(r.violations[0].message, /first ## heading/)
    assert.deepEqual(kinds(doc('# Title', PROSE)), ['missing_motivating_examples_first'])
  })

  it('does not accept a ## Motivating Examples heading inside a fenced code block', () => {
    const fencedHeading = doc(
      '```markdown',
      '## Motivating Examples',
      '```',
      '',
      '## Architecture',
      PROSE,
    )
    assert.deepEqual(kinds(fencedHeading), ['missing_motivating_examples_first'])
    const onlyFenced = doc('~~~', '## Motivating Examples', PROSE, '~~~')
    assert.deepEqual(kinds(onlyFenced), ['missing_motivating_examples_first'])
  })

  it('rejects missing prose, BEFORE/AFTER labels or code block', () => {
    const noProse = doc(
      '## Motivating Examples',
      'Short.',
      ...FENCE_BEFORE_AFTER,
      '## Architecture',
      PROSE,
    )
    assert.deepEqual(kinds(noProse), ['missing_opening_prose'])
    const proseOnlyInFence = doc('## Motivating Examples', '```text', PROSE, 'BEFORE AFTER', '```')
    assert.deepEqual(kinds(proseOnlyInFence), ['missing_opening_prose'])
    const noLabels = doc('## Motivating Examples', PROSE, '```bash', 'kovo-run', '```')
    assert.deepEqual(kinds(noLabels), ['missing_before_after_examples'])
    const noAfter = doc(
      '## Motivating Examples',
      PROSE,
      '```bash',
      '# BEFORE',
      'kovo-run --legacy-flag',
      '```',
    )
    const [v] = checkCouncilSignoffCitations(noAfter, 'bp.md', 'blueprint').violations
    assert.equal(v.kind, 'missing_before_after_examples')
    assert.match(v.message, /lacks explicit AFTER label/)
    const noCode = doc('## Motivating Examples', PROSE, 'BEFORE: the flag. AFTER: no flag.')
    assert.deepEqual(kinds(noCode), ['missing_code_example'])
    const emptyFence = doc('## Motivating Examples', PROSE, 'BEFORE / AFTER', '```', '', '```')
    assert.deepEqual(kinds(emptyFence), ['missing_code_example'])
    const unclosed = doc('## Motivating Examples', PROSE, 'BEFORE / AFTER', '```bash', 'kovo-run')
    assert.deepEqual(kinds(unclosed), ['missing_code_example'])
    // a code block under the NEXT ## section does not count for the opening section
    const laterCode = doc(
      '## Motivating Examples',
      PROSE,
      'BEFORE / AFTER',
      '## Architecture',
      ...FENCE_BEFORE_AFTER,
    )
    assert.deepEqual(kinds(laterCode), ['missing_code_example'])
    const empty = doc('## Motivating Examples', '## Architecture')
    assert.deepEqual(kinds(empty), [
      'missing_opening_prose',
      'missing_before_after_examples',
      'missing_code_example',
    ])
  })

  it('keeps the citation and split-card checks in blueprint mode', () => {
    const r = checkCouncilSignoffCitations(`${BLUEPRINT}${C54_BUG}`, 'bp.md', 'blueprint')
    assert.deepEqual(
      r.violations.map(v => v.kind),
      ['uncited'],
    )
  })

  it('leaves default report mode unchanged', () => {
    for (const markdown of [
      NO_GATES,
      CITED,
      C54_BUG,
      H_UNCITED,
      `${MIXED}${CORE_CARD}\n${SIGNOFF_CARD}`,
    ]) {
      assert.deepEqual(
        checkCouncilSignoffCitations(markdown, 'x.md'),
        checkCouncilSignoffCitations(markdown, 'x.md', 'report'),
      )
      assert.ok(
        checkCouncilSignoffCitations(markdown, 'x.md').violations.every(
          v => !v.triggers.includes('blueprint_motivating_examples'),
        ),
      )
    }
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

  it('enforces the split-card rule end to end', () => {
    const split = write('split.md', `${MIXED}${CORE_CARD}\n${SIGNOFF_CARD}`)
    const ok = run([split])
    assert.equal(ok.status, 0, ok.stderr)
    assert.match(
      ok.stdout,
      /OK 1 sign-off gate\(s\).*; 2 <pino-action> card\(s\) follow the split-card rule/,
    )
    const bundled = write(
      'bundled.md',
      `${MIXED}${SIGNOFF_CARD.replace('<option key="a">', '<option key="a" recommended>')}`,
    )
    const r = run(['--json', bundled])
    assert.equal(r.status, 1)
    assert.deepEqual(
      JSON.parse(r.stdout).violations.map((v: { kind: string }) => v.kind),
      ['missing_core_card', 'signoff_card_recommended'],
    )
  })

  it('enforces Motivating Examples First only with --blueprint', () => {
    const jargon = write('jargon.md', doc('## Architecture', '', PROSE))
    const blueprint = write('blueprint.md', BLUEPRINT)
    assert.equal(run([jargon]).status, 0)
    const ok = run(['--blueprint', blueprint])
    assert.equal(ok.status, 0, ok.stderr)
    assert.match(ok.stdout, /OK 0 sign-off gate\(s\).*; blueprint opens with Motivating Examples/)
    const bad = run(['--blueprint', jargon])
    assert.equal(bad.status, 1)
    assert.ok(bad.stderr.includes(`${jargon}:1 missing_motivating_examples_first:`), bad.stderr)
    const json = run(['--blueprint', '--json', '--stdin'], doc('## Motivating Examples', 'Short.'))
    assert.equal(json.status, 1)
    assert.deepEqual(
      JSON.parse(json.stdout).violations.map((v: { kind: string }) => v.kind),
      ['missing_opening_prose', 'missing_before_after_examples', 'missing_code_example'],
    )
  })

  it('prints usage and exits 0 with --help under plain node', () => {
    const r = run(['--help'])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /^usage: node scripts\/check-council-signoff-citations\.mts/)
    assert.match(r.stdout, /--blueprint/)
  })

  it('exits 2 on usage errors and missing files', () => {
    assert.equal(run([]).status, 2)
    assert.equal(run(['--bogus', good]).status, 2)
    const missing = run([join(dir, 'absent.md')])
    assert.equal(missing.status, 2)
    assert.match(missing.stderr, /no such file/)
  })
})
