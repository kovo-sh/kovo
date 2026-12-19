/**
 * Post-merge review env is caller-independent (kovo-devbox 2026-12-15, rv-85ec1d0251-d0e2a6c8ca et al.): a lander
 * started from a shell whose PATH lacks the reviewer dir (`~/.local/bin`) spawned reviews that failed
 * `spawn-error: ENOENT cmd=claude ... not found on PATH=<caller PATH>`. The review child now takes its reviewer PATH
 * from the standing consumer's systemd unit (reviewer-spawn.mts `consumerUnitEnv`), never from its caller, and a unit
 * that is not loaded / sets no PATH is a loud, self-describing review_error (no fallback to the caller's PATH).
 *
 * Hermetic: temp git repo + state dir, a `systemctl` PATH shim for the unit, a real `claude` stub in a dir that is
 * ONLY on the unit's PATH, KOVO_OPUS_REVIEW_LOCAL=1, real `post-merge-review.mts run` + `opus-diff-review.mjs`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'
import { REVIEW_HOST_UNIT } from '../scripts/lib/reviewer-spawn.mts'
import { reviewHostUnitShim } from './helpers/review-host-unit.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PMR = join(ROOT, 'scripts', 'lib', 'post-merge-review.mts')

const tmp = (t: TestContext, prefix: string) => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The host PATH minus every dir holding a real `claude`: the caller's PATH has no reviewer at all. */
const callerPath = () =>
  String(process.env.PATH)
    .split(delimiter)
    .filter(d => d && !existsSync(join(d, 'claude')))
    .join(delimiter)

const GIT_ENV: NodeJS.ProcessEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pmr-env-test',
  GIT_AUTHOR_EMAIL: 'pmr-env@test.local',
  GIT_COMMITTER_NAME: 'pmr-env-test',
  GIT_COMMITTER_EMAIL: 'pmr-env@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
for (const k of Object.keys(GIT_ENV))
  if (/^(ANTHROPIC_|CLAUDE_CODE_|CLAUDE_CONFIG_DIR$|KOVO_OPUS_REVIEW_)/.test(k)) delete GIT_ENV[k]

function landedRange(t: TestContext) {
  const repo = tmp(t, 'kovo-pmr-env-repo-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (file: string, body: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), body)
    git('add', '-A')
    git('commit', '-q', '-m', file)
  }
  git('init', '-q', '-b', 'main')
  commit('src/base.ts', 'export {}\n')
  const base = git('rev-parse', 'HEAD')
  commit('src/x.ts', 'export const x = 1\n')
  return { repo, base, head: git('rev-parse', 'HEAD') }
}

/** A `claude` stub (stream-json PASS result) that records the PATH it ran under. */
function reviewerDir(t: TestContext) {
  const dir = tmp(t, 'kovo-pmr-env-reviewer-')
  const seen = join(dir, 'seen-path')
  const result = JSON.stringify({
    type: 'result',
    subtype: 'success',
    is_error: false,
    result: '{"verdict":"PASS","findings":[]}',
  })
  writeFileSync(
    join(dir, 'claude'),
    `#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' "$PATH" > '${seen}'\nprintf '%s\\n' '${result}'\n`,
    { mode: 0o755 },
  )
  return { dir, seen }
}

function runChild(t: TestContext, unit: { unitPath: string | null; loadState?: string }) {
  const { repo, base, head } = landedRange(t)
  const stateDir = tmp(t, 'kovo-pmr-env-state-')
  const shim = reviewHostUnitShim(t, unit)
  const r = spawnSync(
    process.execPath,
    [
      PMR,
      'run',
      ...['--repo', repo, '--base', base, '--head', head, '--state-dir', stateDir],
      ...['--queue-file', join(stateDir, 'q.json'), '--branch', `agents/x=${head}`],
    ],
    {
      cwd: repo,
      encoding: 'utf8',
      timeout: 30_000,
      env: {
        ...GIT_ENV,
        // The lander's PATH: the unit shim + system tools, but no reviewer dir.
        PATH: `${shim}${delimiter}${callerPath()}`,
        KOVO_POOL_OFF: '1',
        KOVO_OPUS_REVIEW_LOCAL: '1',
        KOVO_TMPDIR: tmp(t, 'kovo-pmr-env-tmpdir-'),
        KOVO_OPUS_REVIEW_CACHE_DIR: tmp(t, 'kovo-pmr-env-cache-'),
      },
    },
  )
  return { r, records: ledger.readLedger(ledger.ledgerPath(stateDir)).records }
}

describe('post-merge review child: reviewer PATH comes from the consumer unit, not the caller (real process)', () => {
  test('a caller PATH without the reviewer dir still resolves `claude` through the unit PATH', t => {
    const reviewer = reviewerDir(t)
    const unitPath = `${reviewer.dir}${delimiter}${callerPath()}`
    const { r, records } = runChild(t, { unitPath })
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.deepEqual(
      records.map(x => [
        x.kind,
        x.kind === 'review_done' ? x.verdict : 'reason' in x ? x.reason : null,
      ]),
      [['review_done', 'PASS']],
    )
    assert.equal(
      readFileSync(reviewer.seen, 'utf8').trim(),
      unitPath,
      'the reviewer ran under the unit PATH',
    )
  })

  test('the unit is not loaded: loud self-describing review_error, never the caller PATH', t => {
    const { r, records } = runChild(t, { unitPath: null, loadState: 'not-found' })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(records.length, 1)
    const [e] = records
    assert.equal(e!.kind, 'review_error')
    assert.equal(
      e!.kind === 'review_error' && e!.reason,
      `reviewer-env: ${REVIEW_HOST_UNIT} LoadState=not-found sets no Environment=PATH ` +
        '(the reviewer PATH comes only from that unit)',
    )
  })

  test('a loaded unit without Environment=PATH fails closed the same way', t => {
    const { records } = runChild(t, { unitPath: null })
    const [e] = records
    assert.equal(
      e!.kind === 'review_error' && e!.reason,
      `reviewer-env: ${REVIEW_HOST_UNIT} LoadState=loaded sets no Environment=PATH ` +
        '(the reviewer PATH comes only from that unit)',
    )
  })
})
