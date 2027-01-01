/**
 * A closed P0 that blocks a release as `restored_by_revert`, for tests/check-post-merge-review-absence-proof*.test.ts.
 * A library compares two objects by `id` and `org`. A change adds a feature, a revert takes it back and, new in the
 * revert, forgets `org`: that is the finding. Its fix compares `org` again and brings the tests. The release left `main`
 * before the feature, so it has neither the feature nor the fix, and not the fault either.
 */
import { spawnSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { proveAbsent } from '../../scripts/lib/post-merge-review-absence-proof-cli.mts'
import type { AbsenceProofPorts } from '../../scripts/lib/post-merge-review-absence-proof.mts'
import type { AskReviewer } from '../../scripts/lib/post-merge-review-absence-proof-review.mts'
import { poolTests } from '../../scripts/lib/post-merge-review-absence-proof-run.mts'
import { hermeticHostEnv } from './hermetic-host-env.ts'
import { closed, fixture, p0 } from './release-scope-rig.ts'

const FAKE_SCHEDULER = resolve(import.meta.dirname, 'fake-pool-scheduler.mts')

export const TEST_FILE = 'tests/same.test.mjs'
export const CATCHES = `${TEST_FILE} > two orgs > are two objects`
export const CONTROL = `${TEST_FILE} > one object is itself`
export const GOOD = 'export const same = (a, b) => a.id === b.id && a.org === b.org\n'
export const FAULTY = 'export const same = (a, b) => a.id === b.id\n'
/** Skipped where `skip.txt` is, not there at all where `drop.txt` is. */
export const TESTS = `import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { describe, test } from 'node:test'
import { same } from '../lib.mjs'

if (!existsSync('drop.txt'))
  describe('two orgs', () => {
    test('are two objects', { skip: existsSync('skip.txt') }, () => {
      assert.equal(same({ id: 1, org: 'a' }, { id: 1, org: 'b' }), false)
    })
  })
test('one object is itself', () => assert.equal(same({ id: 1, org: 'a' }, { id: 1, org: 'a' }), true))
`

type Files = Readonly<Record<string, string>>

/** A clear PASS of the review it is asked for. */
export const passing: AskReviewer = ({ reviewId }) => ({
  ...{ kind: 'answered', model: 'gemini-test' },
  text: `Looked at it.\nABSENCE_REVIEW ${reviewId} {"verdict":"PASS","testsCoverFinding":true,"releaseMayHoldFault":false,"reason":"r"}\n`,
})

export function scenario(
  t: TestContext,
  { release: own = {}, fix: brings = {} }: { release?: Files; fix?: Files } = {},
) {
  const f = fixture(t)
  /** Commits `files` on the branch `branch`; returns the new tip. */
  const land = (branch: string, message: string, files: Files): string => {
    f.git('checkout', '-q', branch)
    for (const [path, body] of Object.entries(files)) {
      mkdirSync(dirname(join(f.repo, path)), { recursive: true })
      writeFileSync(join(f.repo, path), body)
    }
    f.git('add', '-A')
    const tip = f.commit(message)
    f.git('checkout', '-q', 'main')
    return tip
  }
  const old = land('main', 'library', { 'lib.mjs': GOOD })
  f.git('checkout', '-q', '-b', 'release/v2', old)
  const release = land('release/v2', 'release', { 'notes.txt': 'v2\n', ...own })
  const feature = land('main', 'feature', { 'lib.mjs': `${GOOD}export const more = 1\n` })
  const between = f.commit('between')
  const message = `take the feature back\n\nRevert-of: ${feature}`
  const revert = land('main', message, { 'lib.mjs': FAULTY })
  const fix = land('main', 'fix', { 'lib.mjs': GOOD, [TEST_FILE]: TESTS, ...brings })
  f.file(p0('p0', between, revert, { file: 'lib.mjs', proof: 'lib.mjs forgets org' }))
  f.file(closed('p0', fix))

  const env = hermeticHostEnv(f.dir)
  /** The tests really run, each tree checked out in a directory of its own; only the way to a machine is a stand-in. */
  const runTests = poolTests(
    f.repo,
    'absence-proof',
    env,
    () => {},
    (args, { cwd }) => {
      const r = spawnSync(process.execPath, [FAKE_SCHEDULER, ...args], {
        cwd,
        env,
        encoding: 'utf8',
      })
      return { status: r.status, stdout: r.stdout, stderr: r.stderr }
    },
  )
  /** `--prove-absent p0 --commit <release> --control <CONTROL>`: its exit code and output. */
  const prove = (
    ports: Partial<AbsenceProofPorts> = {},
    over: Partial<Parameters<typeof proveAbsent>[0]> = {},
  ) => {
    const [out, err]: [string[], string[]] = [[], []]
    const opts = {
      ...{ root: f.repo, ledger: f.ledger, id: 'p0', commit: release, control: CONTROL },
      ...{ adaptedTests: '', dryRun: false, json: false, ...over },
    }
    const io = { out: (l: string) => void out.push(l), err: (l: string) => void err.push(l) }
    const code = proveAbsent(opts, env, io, { runTests, askReviewer: passing, ...ports })
    return { code, out: out.join('\n'), err: err.join('\n') }
  }
  return { ...f, land, old, release, feature, between, revert, fix, prove, env }
}
