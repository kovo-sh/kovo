import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const LINT = fileURLToPath(new URL('../scripts/check-worker-brief.mjs', import.meta.url))
const SOURCE = 'src/server/kernel/invariants/victim-setup-idor.ts'

function lintBrief(t: TestContext, brief: string) {
  const cwd = mkdtempSync(join(tmpdir(), 'brief-lint-filename-'))
  t.after(() => rmSync(cwd, { recursive: true, force: true }))
  const file = join(cwd, 'brief.md')
  writeFileSync(file, brief)
  const result = spawnSync(process.execPath, [LINT, file, '--json'], { cwd, encoding: 'utf8' })
  assert.ifError(result.error)
  assert.equal(result.stderr, '')
  return { status: result.status, verdict: JSON.parse(result.stdout) }
}

test('brief lint accepts repo filenames, paths, and source locations', t => {
  const { status, verdict } = lintBrief(
    t,
    [
      'Run the check as principal_a with the resource owned by principal_b.',
      'See victim-setup-idor.ts and victim-setup-idor.ts:533.',
      `See \`./${SOURCE}:615\` and [VictimSetupActorHelpers](${SOURCE}#L435).`,
      'See tests/parity/corpus/r305-c60-victim-setup-idor-ev-straddle-fp.json.',
    ].join('\n'),
  )
  assert.equal(status, 0)
  assert.deepEqual(verdict, {
    ok: true,
    findings: [],
    matchedTriggerTerms: [],
    executionContext: true,
  })
})

test('brief lint still requires neutral role wording beside repo filenames', t => {
  const { status, verdict } = lintBrief(
    t,
    `Run the check as the attacker against the victim tenant in ${SOURCE}:615.`,
  )
  assert.equal(status, 1)
  assert.deepEqual(
    verdict.findings.map(({ id, line, matched, replacement }: Record<string, unknown>) => [
      id,
      line,
      matched,
      replacement,
    ]),
    [
      ['actor-offensive-principal', 1, 'attacker', 'principal_a'],
      ['actor-victim-principal', 1, 'victim', 'principal_b'],
    ],
  )
})

test('brief lint flags role terms in references that do not resolve in the repo', t => {
  const { status, verdict } = lintBrief(
    t,
    [
      'Run the check with victim-untracked-brief-example.ts:12.',
      'See missing/victim-setup-idor.ts:533.',
      'See ./victim-setup-idor.ts:615.',
      `See ${SOURCE}.bak.`,
    ].join('\n'),
  )
  assert.equal(status, 1)
  assert.deepEqual(
    verdict.findings.map(({ id, line }: Record<string, unknown>) => [id, line]),
    [
      ['actor-victim-principal', 1],
      ['actor-victim-principal', 2],
      ['actor-victim-principal', 3],
      ['actor-victim-principal', 4],
    ],
  )
})
