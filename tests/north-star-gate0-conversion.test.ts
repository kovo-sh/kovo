/**
 * Real-process E2Es for the `$0` Gate-0 Proof-GT ceiling and the Live/Gate-0 conversion ratio on
 * `~/runs/kovo-north-star.md`: `scripts/sync-priorities.mjs` reads the newest `~/runs/proof-gt-latest.json` or Foundry
 * `proof-gt-*` run-dir `scorecard.md` (scripts/lib/north-star-recall.mts) and renders both beside the live org-bench
 * Exact in `<pino-facts>` and Section 1; a missing, malformed, or self-inconsistent summary fails closed. The ratio
 * divides matched cohorts only (benchmark-cohort-integrity.mts): a live/Gate-0 app-count mismatch is
 * `unavailable (incompatible cohorts)`, and Gate-0 decoys render as explicit clean-twin rejections vs unresolved.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const SYNC = join(REPO, 'scripts', 'sync-priorities.mjs')

/** Verbatim first line of Foundry `scripts/org-bench-scoreboard.mjs` output: live Exact 9/289 = 3.1%. */
const SCOREBOARD =
  '<pino-facts>45 org-bench apps · 44 completed · Exact 9/289 (3.1%) · Below-floor Low 0/1 · 0 Decoy FP · ' +
  '$61.20 total · Updated 2026-12-14T05:52:24Z</pino-facts>\n'

/** Verbatim Foundry `formatOrgBenchScorecard` (scripts/lib/proof-gt-org-bench.mjs) output: 2/4 PROVABLE_0FP, 2 apps. */
const SCORECARD = `# Proof-GT org-bench pilot scorecard

- **Headline:** Gate-0 proof-GT org-bench: FAIL — 2/4 findings PROVABLE_0FP, 1/1 decoys rejected, FP_P0=0, BLOCKED=1, UNMODELED=1, recall 50%
- **Exit code:** 1
- **Run:** 2026-12-14T06:00:00Z on \`farm\` (verifier \`docker\`)
- **LLM cost:** $0 (external-case oracle seam, no model calls)

## Totals

| Bucket | Count |
| --- | ---: |
| \`FP_P0\` | 0 |
| \`PROVABLE_0FP\` | 2 |
| \`VACUOUS_CLEAN_FAIL\` | 0 |
| \`DECOY_REJECTED_0FP\` | 1 |
| \`BLOCKED_KERNEL_OR_SDK\` | 1 |
| \`UNMODELED_TRANSPORT\` | 1 |
| Findings PROVABLE_0FP / total | 2/4 (50%) |
| Decoys rejected / total | 1/1 |

## Per app

| App | Boot | Findings | PROVABLE_0FP | BLOCKED | UNMODELED | VACUOUS | Decoys rejected | FP_P0 | Recall |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| alpha | - | 2 | 1 | 1 | 0 | 0 | 0/0 | 0 | 50% |
| beta | - | 2 | 1 | 0 | 1 | 0 | 1/1 | 0 | 50% |

## Per vuln class (findings only)

| Class | PROVABLE_0FP / findings | Recall |
| --- | ---: | ---: |
| IDOR | 0/1 | 0% |
| SQLi | 1/1 | 100% |
`

function put(path: string, text: string) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
}

function fixture(t: TestContext) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-north-star-gate0-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const runs = join(home, 'runs')
  const board = join(runs, 'kovo-north-star.md')
  const bin = join(home, 'bin')
  put(
    join(bin, 'git'),
    `#!/bin/sh\nshift 2\ncase "$*" in 'rev-parse --verify HEAD') echo ${'cd'.repeat(20)} ;; esac\n`,
  )
  chmodSync(join(bin, 'git'), 0o700)
  const env = {
    ...process.env,
    HOME: home,
    KOVO_STATE_DIR: '',
    KOVO_GATE_STATE_DIR: '',
    KOVO_PRIORITIES_SYNC: '',
    KOVO_NORTH_STAR_SCOREBOARD_HOST: '',
    NODE_TEST_CONTEXT: '',
    PATH: `${bin}:${process.env.PATH}`,
  }
  function sync() {
    const r = spawnSync(
      process.execPath,
      [SYNC, '--quiet', '--repo', home, '--north-star', board],
      {
        encoding: 'utf8',
        env,
        timeout: 4_000,
      },
    )
    assert.ifError(r.error)
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stderr, '')
    return readFileSync(board, 'utf8')
  }
  return { runs, sync }
}

const facts = (md: string) => md.split('\n', 1)[0]

test('a Foundry org-bench scorecard renders the Gate-0 ceiling; a matched cohort renders the conversion', (t: TestContext) => {
  const f = fixture(t)
  // The scoreboard's 2-app cohort matches the 2-app scorecard.
  put(
    join(f.runs, 'org-bench-scoreboard.md'),
    SCOREBOARD.replace('45 org-bench apps', '2 org-bench apps'),
  )
  put(join(f.runs, 'proof-gt-org-bench', '20261214T060000Z', 'scorecard.md'), SCORECARD)
  const md = f.sync()
  // live 9/289 = 3.114% over the 2/4 = 50.0% ceiling => 6%.
  assert.ok(
    facts(md).startsWith(
      '<pino-facts>Org-bench Exact 9/289 (3.1%) · 2 apps · 0 Decoy FP · ' +
        'Gate-0 $0 ceiling 50.0% · Live/Gate-0 6% (3.1% / 50.0%) · ',
    ),
    facts(md),
  )
  assert.ok(
    md.includes(
      '**Gate-0 `$0` Proof-GT Ceiling** · 2/4 PROVABLE_0FP = 50.0% · 0 FP_P0 · ' +
        '1 clean-twin rejected · 0 decoys unresolved · 2 apps · ' +
        'updated 2026-12-14T06:00:00Z · `proof-gt-org-bench/20261214T060000Z/scorecard.md`',
    ),
    md,
  )
  assert.ok(md.includes('**Live / Gate-0 Conversion** · 6% (3.1% / 50.0%) — the gap below 100%'))
  const sec = md.indexOf('### Org-Bench Real-World Recall')
  assert.ok(sec >= 0 && sec < md.indexOf('**Gate-0 `$0` Proof-GT Ceiling**'))
})

test('incompatible cohorts never divide: a 45-app live Exact over a 2-app Gate-0 ceiling is unavailable', (t: TestContext) => {
  const f = fixture(t)
  put(join(f.runs, 'org-bench-scoreboard.md'), SCOREBOARD)
  put(join(f.runs, 'proof-gt-org-bench', 'r1', 'scorecard.md'), SCORECARD)
  const md = f.sync()
  const ratio = 'unavailable (incompatible cohorts: live 45 apps vs Gate-0 2 apps)'
  assert.ok(facts(md).includes(`Gate-0 $0 ceiling 50.0% · Live/Gate-0 ${ratio} · `), facts(md))
  assert.ok(md.includes(`**Live / Gate-0 Conversion** · ${ratio}`), md)
  assert.ok(!/Live\/Gate-0 \d+%/.test(md), 'no ratio across incompatible cohorts')

  // Unresolved decoys are counted apart from explicit clean-twin rejections; a rejected count above total fails closed.
  put(
    join(f.runs, 'proof-gt-org-bench', 'r1', 'scorecard.md'),
    SCORECARD.replace('| Decoys rejected / total | 1/1 |', '| Decoys rejected / total | 1/3 |'),
  )
  assert.ok(f.sync().includes('0 FP_P0 · 1 clean-twin rejected · 2 decoys unresolved · 2 apps'))
  put(
    join(f.runs, 'proof-gt-org-bench', 'r1', 'scorecard.md'),
    SCORECARD.replace('| Decoys rejected / total | 1/1 |', '| Decoys rejected / total | 4/3 |'),
  )
  const bad = f.sync()
  assert.ok(facts(bad).includes('Gate-0 ceiling unavailable'), facts(bad))
  assert.ok(bad.includes('decoys rejected exceeds decoy total'))
})

test('a newer proof-gt-latest.json wins; FP_P0 is flagged; no live scoreboard renders n/a', (t: TestContext) => {
  const f = fixture(t)
  const card = join(f.runs, 'proof-gt-org-bench', 'old', 'scorecard.md')
  put(card, SCORECARD)
  utimesSync(card, new Date(2026, 0, 1), new Date(2026, 0, 1))
  const latest = {
    provable0fp: 32,
    totalFindings: 290,
    ceilingPct: 11.0,
    fpP0: 1,
    appCount: 45,
    updatedAt: '2026-12-15T00:00:00Z',
    decoysRejected: 5,
    decoyTotal: 7,
  }
  put(join(f.runs, 'proof-gt-latest.json'), JSON.stringify(latest))
  const md = f.sync()
  assert.ok(
    facts(md).startsWith(
      '<pino-facts>Gate-0 $0 ceiling 11.0% · ⚠ 1 FP_P0 · Live/Gate-0 n/a (no live org-bench Exact) · ',
    ),
    facts(md),
  )
  assert.ok(
    md.includes(
      '32/290 PROVABLE_0FP = 11.0% · 1 FP_P0 · 5 clean-twin rejected · 2 decoys unresolved · 45 apps · ' +
        'updated 2026-12-15T00:00:00Z',
    ),
  )

  // With the live scoreboard: 3.1% / 11.0% => 28%.
  put(join(f.runs, 'org-bench-scoreboard.md'), SCOREBOARD)
  assert.ok(f.sync().includes('**Live / Gate-0 Conversion** · 28% (3.1% / 11.0%)'))

  // A stated ceilingPct that disagrees with its counts fails closed, never a guessed number.
  put(join(f.runs, 'proof-gt-latest.json'), JSON.stringify({ ...latest, ceilingPct: 40 }))
  const bad = f.sync()
  assert.ok(facts(bad).includes('Gate-0 ceiling unavailable'), facts(bad))
  assert.ok(bad.includes('ceilingPct disagrees with provable0fp/totalFindings'))
  assert.ok(!bad.includes('Live / Gate-0 Conversion'))
})

test('no Gate-0 summary leaves the board without Gate-0 lines; a malformed scorecard fails closed', (t: TestContext) => {
  const f = fixture(t)
  put(join(f.runs, 'org-bench-scoreboard.md'), SCOREBOARD)
  const md = f.sync()
  assert.ok(!md.includes('Gate-0'), facts(md))
  assert.ok(md.includes('**Org-Bench Scoreboard** · Exact 9/289 (3.1%)'))

  put(
    join(f.runs, 'proof-gt-org-bench', 'r1', 'scorecard.md'),
    '# Proof-GT org-bench pilot scorecard\n',
  )
  const bad = f.sync()
  assert.ok(facts(bad).includes('Gate-0 ceiling unavailable'), facts(bad))
  assert.ok(bad.includes('`proof-gt-org-bench/r1/scorecard.md`: no single Gate-0 Totals table'))
})
