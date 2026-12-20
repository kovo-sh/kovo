/**
 * `check-kernel-review.ts --fail-on-pending` scans HEAD's FULL history: an unclosed `Post-review: pending <id>` marker
 * buried under more than 500 later commits still fails closed (no commit-count window). Real git repo, real CLI process.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CHECK = join(ROOT, 'scripts/check-kernel-review.ts')
const BURIED_COMMITS = 510

test('--fail-on-pending reports a pending marker buried under >500 commits, and passes once it is closed', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-r305-unbounded-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't' },
    ...{ GIT_COMMITTER_EMAIL: 't@example.invalid', GIT_CONFIG_GLOBAL: '/dev/null' },
    ...{ GIT_CONFIG_NOSYSTEM: '1', HOME: dir, KOVO_STATE_DIR: join(dir, 'state') },
    KOVO_GATE_STATE_DIR: join(dir, 'gate'),
  }
  delete env.NODE_TEST_CONTEXT
  const git = (args: string[], input?: string) => {
    const r = spawnSync('git', ['-c', 'commit.gpgsign=false', ...args], {
      cwd: repo,
      encoding: 'utf8',
      env,
      input,
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }

  git(['init', '-q', '-b', 'main'])
  put('README.md', 'fixture\n')
  git(['add', '-A'])
  git(['commit', '-q', '-m', 'init'])
  git([
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'feat(kernel): optimistic\n\nPost-review: pending buried-rev',
  ])
  const pendingSha = git(['rev-parse', 'HEAD'])

  // One `git fast-import` process lands the burying commits (fast; no per-commit spawn).
  const stream: string[] = []
  for (let i = 0; i < BURIED_COMMITS; i += 1) {
    const msg = `chore: filler ${i}\n`
    stream.push(
      'commit refs/heads/main',
      `committer t <t@example.invalid> ${1_700_000_000 + i} +0000`,
      `data ${Buffer.byteLength(msg)}`,
      msg,
      ...(i === 0 ? [`from ${pendingSha}`] : []),
      '',
    )
  }
  git(['fast-import', '--quiet'], `${stream.join('\n')}\n`)
  git(['reset', '-q', '--hard', 'main'])
  assert.equal(Number(git(['rev-list', '--count', `${pendingSha}..HEAD`])), BURIED_COMMITS)

  const failOnPending = (json: boolean) =>
    spawnSync(
      process.execPath,
      [CHECK, '--fail-on-pending', '--root', repo, ...(json ? ['--json'] : [])],
      {
        encoding: 'utf8',
        env,
      },
    )

  const open = failOnPending(true)
  assert.equal(open.status, 1, open.stderr)
  const scan = JSON.parse(open.stdout) as {
    ok: boolean
    open: Array<{ reviewId: string; commit: string }>
  }
  assert.equal(scan.ok, false)
  assert.deepEqual(
    scan.open.map(e => [e.reviewId, e.commit]),
    [['buried-rev', pendingSha]],
  )
  const text = failOnPending(false)
  assert.equal(text.status, 1)
  assert.match(text.stderr, /OPEN buried-rev/)

  // A valid closer at tip: a rejecting FP corpus case + both trailers.
  const caseId = 'buried-rev-case'
  put(
    `tests/parity/corpus/${caseId}.json`,
    `${JSON.stringify({ id: caseId, side: 'fp', expected: { confirmed: false } })}\n`,
  )
  git(['add', '-A'])
  git([
    'commit',
    '-q',
    '-m',
    `test(parity): close\n\nCloses-post-review: buried-rev\nReviewed-by: claude-opus-5-5 ${caseId}`,
  ])

  const closed = failOnPending(false)
  assert.equal(closed.status, 0, closed.stderr)
  assert.match(closed.stdout, /PASS \(0 open kernel post-reviews; 1 closed\)/)
})
