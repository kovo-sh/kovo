/**
 * Golden Architecture enforcement (`GOLDEN-ARCH-ENFORCE: b + c`): the ONE 9-tenet list in
 * scripts/lib/kovo-dispatch-velocity.mjs reaches BOTH the implement-worker seam preamble and the Opus pre-merge
 * reviewer prompt (scripts/opus-diff-review.mjs, spawned end to end with a hermetic reviewer stub).
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'opus-diff-review.mjs')
const vel = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-velocity.mjs')).href
)
const odr = await import(pathToFileURL(SCRIPT).href)
const contract = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts/lib/seam-rules-contract.mts')).href
)

const TENET_TITLES = [
  'Mission',
  'Bitter lesson',
  'Static type safety & ADTs',
  'Wire proof is first-class proof',
  'Host proves, LLM reasons',
  'One path, zero cages',
  'Pure replayable kernel',
  'Zero-contention registries',
  'Agent-native, empirically proven DX',
]
/** Merge-process vocabulary that belongs in the validate/hand-off section, never in an architecture tenet. */
const MERGE_PROCESS_RE =
  /merge|worker-gate|opus-diff-review|trailer|Review-override|commit|hand off/i
const flat = (s: string) => s.replace(/\s+/g, ' ')
type Tenet = { title: string; ruleId: string; text: string }
const TENETS = vel.GOLDEN_ARCH_TENETS as readonly Tenet[]

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'golden-test',
  GIT_AUTHOR_EMAIL: 'golden@test.local',
  GIT_COMMITTER_NAME: 'golden-test',
  GIT_COMMITTER_EMAIL: 'golden@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

describe('golden architecture tenets', () => {
  test('one frozen list of 9 tenets, each mapped onto a real seam rule ID, with no merge-process creep', () => {
    assert.deepEqual(
      TENETS.map(t => t.title),
      TENET_TITLES,
    )
    assert.ok(Object.isFrozen(TENETS) && TENETS.every(t => Object.isFrozen(t)))
    for (const t of TENETS) {
      assert.ok(contract.SEAM_RULE_IDS.includes(t.ruleId), `${t.title} -> ${t.ruleId}`)
      assert.ok(
        !MERGE_PROCESS_RE.test(`${t.title} ${t.text}`),
        `${t.title} carries merge-process text`,
      )
    }
    for (const needle of [
      '0% false positives',
      'Critical/High recall',
      'fail closed on ambiguity or truncation',
      'shrink-only',
      'scripts/check-zero-contention-registries.ts',
      'blind-test on the target model',
    ])
      assert.ok(flat(TENETS.map(t => t.text).join(' ')).includes(needle), needle)
  })

  test('the worker seam preamble carries all 9 tenets (G1-G9) ahead of the 8 seam rules, lines <= 140', () => {
    const pre = vel.SEAM_CONTRACT_PREAMBLE as string
    const bullets = pre.split('\n').filter(l => /^- G\d /.test(l))
    assert.deepEqual(
      bullets.map(l => l.slice(2, 4)),
      ['G1', 'G2', 'G3', 'G4', 'G5', 'G6', 'G7', 'G8', 'G9'],
    )
    const text = flat(pre)
    for (const t of TENETS) assert.ok(text.includes(`${t.title}: ${flat(t.text)}`), t.title)
    assert.ok(pre.indexOf('- G9 ') < pre.indexOf('- R1 '), 'tenets precede the seam rules')
    assert.ok(pre.split('\n').every(l => l.length <= 140))
    const applied = vel.withSeamContractPreamble('# Task\n', { mode: 'implement' })
    assert.equal(applied.applied, true)
    assert.ok(applied.prompt.includes(pre))
  })

  test('the reviewer block maps every tenet to its rule ID and keeps P0 calibration conservative', () => {
    const block = vel.GOLDEN_ARCH_REVIEWER_TEXT as string
    const text = flat(block)
    for (const [i, t] of TENETS.entries())
      assert.ok(text.includes(`G${i + 1} [${t.ruleId}] ${t.title}: ${flat(t.text)}`), t.title)
    for (const needle of [
      'P0 only for a concrete breach the diff itself introduces',
      'Behavior-preserving refactors, renames, moves, docs, and added tests are never tenet findings',
      'P1 or nothing',
      'no new rule IDs',
    ])
      assert.ok(text.includes(needle), needle)
    assert.ok(block.split('\n').every(l => l.length <= 140))
    const prompt = odr.buildPrompt({
      base: 'a',
      head: 'b',
      files: ['src/x.ts'],
      diff: 'diff --git a/src/x.ts b/src/x.ts\n',
    })
    assert.ok(prompt.includes(block), 'buildPrompt embeds the tenet block')
    assert.ok(
      prompt.indexOf(block) < prompt.indexOf('Reply with STRICT JSON'),
      'tenets sit in the rule list',
    )
  })

  test('the real opus-diff-review CLI sends the tenet block to the reviewer', async (t: TestContext) => {
    const repo = mkdtempSync(join(tmpdir(), 'kovo-golden-repo-'))
    const aux = mkdtempSync(join(tmpdir(), 'kovo-golden-aux-'))
    t.after(() => {
      rmSync(repo, { recursive: true, force: true })
      rmSync(aux, { recursive: true, force: true })
    })
    const git = (...args: string[]) => {
      const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
      assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
      return r.stdout.trim()
    }
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'README.md'), 'base\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'base')
    const base = git('rev-parse', 'HEAD')
    mkdirSync(join(repo, 'src'))
    writeFileSync(join(repo, 'src', 'feature.ts'), 'export const feature = 1\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'feature')
    const captured = join(aux, 'prompt.txt')
    const r = await spawnAsync(
      t,
      process.execPath,
      [SCRIPT, '--base', base, '--cwd', repo, '--queue-file', join(aux, 'queue.json'), '--json'],
      {
        cwd: repo,
        timeout: 30_000,
        env: {
          ...GIT_ENV,
          KOVO_OPUS_REVIEW_CMD: `cp "$KOVO_REVIEW_PROMPT_FILE" ${JSON.stringify(captured)} && echo '{"verdict":"PASS","findings":[]}'`,
          KOVO_OPUS_REVIEW_CACHE_DIR: join(aux, 'cache'),
        },
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.equal(JSON.parse(r.stdout.trim()).verdict, 'PASS')
    const prompt = readFileSync(captured, 'utf8')
    assert.ok(
      prompt.includes(vel.GOLDEN_ARCH_REVIEWER_TEXT),
      'reviewer prompt carries the 9 tenets',
    )
    for (const title of TENET_TITLES) assert.ok(prompt.includes(title), title)
  })
})
