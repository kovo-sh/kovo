/**
 * Rung-1 (<5s) real-process guard (R305-FLOOD-HOLISTIC-FIX b): a kernel P0 fix-forward that converges through a
 * SYNCHRONOUS R3-05 review (`Reviewed-by: <model-id> <rejecting-fp-case>`, the merge-time bar of the real
 * `check-kernel-review.ts --base`) may carry `Closes-post-review: <orig-id>` and, once it lands on main, closes the
 * original `Post-review: pending <orig-id>` in the real `--list-pending` / `--fail-on-pending` scans. Fail-closed
 * twins: a closer without a valid R3-05 review (no `Reviewed-by:`, a placeholder reviewer, or a non-rejecting
 * case) fails the merge-time check AND leaves `<orig-id>` open.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const CHECKER = fileURLToPath(new URL('../scripts/check-kernel-review.ts', import.meta.url))
const IMPL = 'src/server/kernel/oracles/alpha-oracle.ts'
const ORIG_ID = 'r305-orig-p0-alpha-01'
const CASE_ID = 'r305-fix-p0-alpha-fp'
const MODEL = 'claude-opus-5-5'
const fn = (op: string) => `export function alpha(n: number): boolean {\n  return n ${op} 0\n}\n`

interface Scan {
  ok: boolean
  open: Array<{ reviewId: string; closeFailures: string[] }>
  closed: Array<{ reviewId: string; closedBy: string }>
}

/** main: base + the original async landing (`Post-review: pending <ORIG_ID>`); HEAD on a fix-forward branch. */
function setup(t: TestContext) {
  const scratch = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(scratch, { recursive: true })
  const repo = realpathSync(mkdtempSync(join(scratch, 'kernel-review-closes-')))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'closes-test',
    GIT_AUTHOR_EMAIL: 'closes@test.local',
    GIT_COMMITTER_NAME: 'closes-test',
    GIT_COMMITTER_EMAIL: 'closes@test.local',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'NODE_TEST_CONTEXT']) delete env[k]
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
  }
  const checker = (...args: string[]) =>
    spawnSync(process.execPath, [CHECKER, ...args, '--root', repo], {
      cwd: repo,
      env,
      encoding: 'utf8',
    })
  const scan = (mode: '--list-pending' | '--fail-on-pending') => {
    const r = checker(mode, '--json')
    return { status: r.status, json: JSON.parse(r.stdout) as Scan }
  }

  git('init', '-q', '-b', 'main')
  write('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: [IMPL] }))
  write(IMPL, fn('>'))
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  write(IMPL, fn('>='))
  git('commit', '-q', '-am', `fix(kernel): optimistic landing\n\nPost-review: pending ${ORIG_ID}`)
  git('checkout', '-q', '-b', 'agents/fix-p0')

  /** The fix-forward: kernel fix + the reviewer's FP pin, one commit carrying `trailers`. */
  const fixForward = (trailers: string, side = 'fp', confirmed = false) => {
    write(IMPL, fn('!=='))
    write(
      `tests/parity/corpus/${CASE_ID}.json`,
      JSON.stringify({ id: CASE_ID, side, expected: { confirmed } }),
    )
    write(`tests/parity/pin-signatures/${CASE_ID}.json`, JSON.stringify({ id: CASE_ID }))
    git('add', '-A')
    git('commit', '-q', '-m', `fix(kernel): P0 fix-forward\n\nAuthor-model: ${MODEL}\n${trailers}`)
    return git('rev-parse', 'HEAD')
  }
  /** Merge-time R3-05 gate on the branch range, then land it on main with a merge commit. */
  const land = () => {
    const gate = checker('--base', 'main')
    git('checkout', '-q', 'main')
    git('merge', '-q', '--no-ff', '-m', 'Merge agents/fix-p0', 'agents/fix-p0')
    return gate
  }
  return { git, fixForward, land, scan }
}

test('a synchronously R3-05-reviewed fix-forward with Closes-post-review closes the original ID on main', t => {
  const s = setup(t)
  assert.equal(s.scan('--fail-on-pending').status, 1, 'the original optimistic landing is open')

  const fix = s.fixForward(`Reviewed-by: ${MODEL} ${CASE_ID}\nCloses-post-review: ${ORIG_ID}`)
  const gate = s.land()
  assert.equal(gate.status, 0, `${gate.stdout}${gate.stderr}`)
  assert.match(gate.stdout, /PASS/)

  const listed = s.scan('--list-pending')
  assert.equal(listed.status, 0)
  assert.deepEqual(listed.json.open, [])
  assert.deepEqual(
    listed.json.closed.map(e => [e.reviewId, e.closedBy]),
    [[ORIG_ID, fix]],
  )
  const failOn = s.scan('--fail-on-pending')
  assert.equal(failOn.status, 0, JSON.stringify(failOn.json))
  assert.equal(failOn.json.ok, true)
})

for (const [name, trailers, side, confirmed, why] of [
  ['no Reviewed-by', `Closes-post-review: ${ORIG_ID}`, 'fp', false, /no "Reviewed-by: /],
  [
    'a placeholder reviewer',
    `Reviewed-by: opus ${CASE_ID}\nCloses-post-review: ${ORIG_ID}`,
    'fp',
    false,
    /not a concrete versioned model ID/,
  ],
  [
    'a non-rejecting case',
    `Reviewed-by: ${MODEL} ${CASE_ID}\nCloses-post-review: ${ORIG_ID}`,
    'tp',
    true,
    /must be "side": "fp"/,
  ],
] as const) {
  test(`a Closes-post-review commit with ${name} fails closed and never closes the original ID`, t => {
    const s = setup(t)
    s.fixForward(trailers, side, confirmed)
    const gate = s.land()
    assert.equal(gate.status, 1, `${gate.stdout}${gate.stderr}`)

    const failOn = s.scan('--fail-on-pending')
    assert.equal(failOn.status, 1)
    assert.deepEqual(
      failOn.json.open.map(e => e.reviewId),
      [ORIG_ID],
    )
    assert.deepEqual(failOn.json.closed, [])
    assert.match(failOn.json.open[0]!.closeFailures.join('\n'), why)
  })
}
