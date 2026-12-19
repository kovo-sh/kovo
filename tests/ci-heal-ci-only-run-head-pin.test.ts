/**
 * CI_ONLY merge-gate re-runs are pinned to the failed run's head: they run in a scratch worktree detached at
 * `headSha`, so a landing that fast-forwards the live checkout mid-rerun can never feed a `ci_only` verdict from a
 * different tree, and a head sha the repo lacks fails closed before any re-run starts. Real git + real processes.
 */
import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { verifyCiOnlyFailure } from '../scripts/lib/ci-heal-local-verify.mts'
import { formatToolchainAttestation } from '../scripts/lib/gate-toolchain-attestation.mts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const { defaultExec } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')).href
)) as { defaultExec: (cmd: string, args: string[], opts?: object) => any }

const FILE = 'tests/widget.test.ts'
const placement = { kind: 'local' } as const
const JOB = 'fast-tests (1)'
const STEP = 'Run fast hermetic unit suites (shard 1/4, quarantine & orphan enforced)'
const TOOLCHAIN = { node: 'v26.14.0', ts: '5.9.3' }
const jobsJson = {
  jobs: [{ name: JOB, conclusion: 'failure', steps: [{ name: STEP, conclusion: 'failure' }] }],
}
const logText = [
  formatToolchainAttestation({ kind: 'attested', toolchain: TOOLCHAIN }),
  'Fast-test summary (1.0s): 0/1 files passed, 1 failed (0/1 cases passed)',
  `  FAIL ${FILE} (1 unlisted / 1 cases, 9ms) — 1 failing case`,
]
  .map(msg => `${JOB}\t${STEP}\t2026-12-13T00:00:00.0000000Z ${msg}`)
  .join('\n')

const report = (pass: boolean) =>
  JSON.stringify({
    ok: pass,
    toolchain: { kind: 'attested', toolchain: TOOLCHAIN },
    files: [{ file: FILE, tests: 1, pass: pass ? 1 : 0, ok: pass }],
    failedFiles: pass ? [] : [{ file: FILE }],
  })

const roots: string[] = []
let savedTmp: string | undefined
before(() => {
  savedTmp = process.env.KOVO_TMPDIR
  const tmp = mkdtempSync(join(tmpdir(), 'ci-heal-pin-tmp-'))
  roots.push(tmp)
  process.env.KOVO_TMPDIR = tmp // scratch worktree slots stay inside this test
})
after(() => {
  if (savedTmp === undefined) delete process.env.KOVO_TMPDIR
  else process.env.KOVO_TMPDIR = savedTmp
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

/** A repo whose run-head commit's gate runner passes; `land()` fast-forwards the live checkout to a failing tree. */
function repo() {
  const root = mkdtempSync(join(tmpdir(), 'ci-heal-pin-'))
  roots.push(root)
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...args], {
      cwd: root,
      encoding: 'utf8',
    }).trim()
  const commit = (pass: boolean, msg: string) => {
    writeFileSync(join(root, 'scripts', 'run-fast-tests.sh'), `printf '%s' '${report(pass)}'\n`)
    writeFileSync(join(root, FILE), `// ${msg}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(join(root, 'scripts'), { recursive: true })
  mkdirSync(join(root, 'tests'), { recursive: true })
  git('init', '-q', '-b', 'main')
  const head = commit(true, 'run head')
  return { root, git, head, land: () => commit(false, 'landed meanwhile') }
}

describe('CI_ONLY re-runs are pinned to the run head', () => {
  it('a landing that fast-forwards the live checkout mid-rerun never changes the re-run tree', () => {
    const { root, git, head, land } = repo()
    const rerunHeads: string[] = []
    let landed = false
    const exec = (cmd: string, args: string[], opts?: { cwd: string }) => {
      if (cmd === 'bash') {
        if (!landed) landed = Boolean(land())
        rerunHeads.push(defaultExec('git', ['-C', opts!.cwd, 'rev-parse', 'HEAD']).stdout.trim())
      }
      return defaultExec(cmd, args, opts)
    }
    const v = verifyCiOnlyFailure({
      exec,
      root,
      headSha: head,
      jobsJson,
      logText,
      maxFiles: 5,
      placement,
    })
    assert.deepEqual(rerunHeads, [head, head, head], JSON.stringify(v))
    assert.equal(v.verdict, 'ci_only', JSON.stringify(v))
    assert.notEqual(git('rev-parse', 'HEAD'), head, 'the live checkout did move on')
    assert.equal(git('worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
  })

  it('a run head the repo lacks is unverifiable before any re-run (fail closed)', () => {
    const { root } = repo()
    const calls: string[] = []
    const exec = (cmd: string, args: string[], opts?: object) => {
      calls.push(cmd)
      return defaultExec(cmd, args, opts)
    }
    const headSha = 'e'.repeat(40)
    const v = verifyCiOnlyFailure({
      exec,
      root,
      headSha,
      jobsJson,
      logText,
      maxFiles: 5,
      placement,
    })
    assert.equal(v.verdict, 'unverifiable')
    assert.equal(v.reason, 'local_checkout_lacks_run_head')
    assert.equal(calls.includes('bash'), false)
  })
})
