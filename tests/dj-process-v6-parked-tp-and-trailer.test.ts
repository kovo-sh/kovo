/**
 * DJ-PROCESS-V6 S1 pins: `PARKED-LOOPBACK-TP` (scripts/static-invariants/no-vacuous-clean-twin.mts) flags a parked
 * case of any title in a top-level Design-Jam / loopback suite, and `DJ_POST_MERGE_TRAILER_DRIFT`
 * (scripts/lib/design-jam-brief-gates.mts, via `lintWorkerBrief`) fails a brief that cites a post-merge finding id
 * under a generic `Fixes:` / `Closes:` trailer instead of `Fixes-post-merge: <id>`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'

const { createRepoContext, runInvariants } = (await import(
  new URL('../scripts/check-repo-invariants.mts', import.meta.url).href
)) as typeof import('../scripts/check-repo-invariants.mts')
const { invariant } = (await import(
  new URL('../scripts/static-invariants/no-vacuous-clean-twin.mts', import.meta.url).href
)) as typeof import('../scripts/static-invariants/no-vacuous-clean-twin.mts')
const { lintWorkerBrief } = (await import(
  new URL('../scripts/check-worker-brief.mjs', import.meta.url).href
)) as {
  lintWorkerBrief(
    text: string,
    o?: { stream?: string },
  ): {
    ok: boolean
    findings: Array<{ id: string; line: number; replacement: string }>
  }
}

const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))

function violations(files: Record<string, string>): readonly string[] {
  const root = mkdtempSync(join(tmpdir(), 'dj-v6-'))
  dirs.push(root)
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  // A synthetic tree spends no SHRINK_ONLY_DEBT annotation, so keep only this stream's rule.
  return runInvariants([invariant], createRepoContext(root)).rules[0]!.violations.filter(m =>
    m.includes('PARKED-LOOPBACK-TP'),
  )
}

const SUITE = ['tests', 'dj-example-loopback.test.ts'].join('/')

describe('PARKED-LOOPBACK-TP', () => {
  it('flags a todo-parked TP in a dj loopback suite', () => {
    const v = violations({
      [SUITE]: "test('TP confirm', { todo: 'awaiting fix' }, () => {})\n",
    })
    assert.equal(v.length, 1)
    assert.match(v[0]!, /dj-example-loopback\.test\.ts:1: PARKED-LOOPBACK-TP `TP confirm`/)
  })

  it('resolves a file-level const reason and the .skip modifier', () => {
    const v = violations({
      [SUITE]: [
        "const BLOCKER = 'awaiting a kernel-reviewed seal change'",
        "test('TP confirm', { todo: BLOCKER }, () => {})",
        "describe.skip('loopback suite', () => {})",
        '',
      ].join('\n'),
    })
    assert.equal(v.length, 2)
  })

  it('passes the unparked TP, env-gated skips, and out-of-scope suites', () => {
    assert.deepEqual(
      violations({
        [SUITE]: [
          "test('TP confirm', () => { assert.ok(run().confirmed) })",
          "test('kit TP', { skip: !hasKit() }, () => {})",
          '',
        ].join('\n'),
        [['tests', 'plain-unit.test.ts'].join('/')]: "test.todo('not a loopback suite')\n",
      }),
      [],
    )
  })
})

const brief = (trailer: string): string =>
  [
    '# Close post-merge finding pmr-12345678',
    '',
    '## Commit trailers',
    '',
    trailer,
    '',
  ].join('\n')
const driftOf = (text: string) =>
  lintWorkerBrief(text, { stream: 'v6-trailer' }).findings.filter(
    f => f.id === 'DJ_POST_MERGE_TRAILER_DRIFT',
  )

describe('DJ_POST_MERGE_TRAILER_DRIFT', () => {
  it('fails a generic Fixes: trailer with the canonical replacement hint', () => {
    const [f, ...rest] = driftOf(brief('Fixes: pmr-12345678'))
    assert.equal(rest.length, 0)
    assert.equal(f!.line, 5)
    assert.equal(f!.replacement, 'Fixes-post-merge: pmr-12345678')
  })

  it('fails Closes: on an R3-05 kernel P0 id', () => {
    const text = brief('Closes: kernel-r305-seal-p0-abc123')
    const [f] = driftOf(text)
    assert.equal(f!.replacement, 'Fixes-post-merge: kernel-r305-seal-p0-abc123')
    assert.equal(lintWorkerBrief(text).ok, false)
  })

  it('passes the canonical Fixes-post-merge: trailer and briefs citing no finding id', () => {
    assert.deepEqual(driftOf(brief('Fixes-post-merge: pmr-12345678')), [])
    assert.deepEqual(driftOf('# Unrelated\n\nFixes: #42\n'), [])
  })
})
