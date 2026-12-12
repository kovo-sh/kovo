// The fleet's ONE Node runtime pin (mise.toml): a gate tool running under any other node fails closed with a
// distinct, non-repairable NODE_RUNTIME_MISMATCH (never a test failure); the pinned node passes; and a docs-only
// branch takes worker-gate's own docs lane in the pre-enqueue check instead of tsc + the graph selection.
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { preEnqueueRepo, REPO_ROOT } from './helpers/pre-enqueue-fixture.ts'
import {
  NODE_RUNTIME_MISMATCH_EXIT,
  nodeRuntimeMismatch,
  readNodePin,
} from '../scripts/lib/node-runtime-pin.mts'
import {
  formatPreEnqueueFailure,
  parseTreeResult,
  runPreEnqueueCheck,
} from '../scripts/lib/pre-enqueue-check.mts'
import { preEnqueueVerdict } from '../scripts/lib/merge-gate-phases.mts'

const PINNED = `v${readNodePin()}`
const OFF_PIN = PINNED === 'v26.12.0' ? 'v26.11.0' : 'v26.12.0'
const fleet = { GITHUB_ACTIONS: undefined }
const scratch = mkdtempSync(join(tmpdir(), 'kovo-node-pin-'))
const repo = preEnqueueRepo()
after(() => {
  rmSync(scratch, { recursive: true, force: true })
  repo.dispose()
})

/** `agents/<stream>` forked from main with `files` committed (main stays checked out). */
function branch(stream: string, files: Record<string, string>): string {
  repo.git('checkout', '-q', '-b', `agents/${stream}`, 'main')
  repo.commit(files)
  repo.git('checkout', '-q', 'main')
  return `agents/${stream}`
}

describe('node runtime pin', () => {
  it('the repo pins one exact node version in mise.toml', () => {
    assert.match(readNodePin(), /^\d+\.\d+\.\d+$/)
  })

  it('a mismatched runtime is NODE_RUNTIME_MISMATCH naming both versions and the binary', () => {
    const line = nodeRuntimeMismatch({
      version: OFF_PIN,
      execPath: '/opt/node/bin/node',
      env: fleet,
    })
    assert.equal(
      line,
      `NODE_RUNTIME_MISMATCH running=${OFF_PIN} pinned=${PINNED} node=/opt/node/bin/node`,
    )
  })

  it('the pinned runtime passes', () => {
    assert.equal(
      nodeRuntimeMismatch({ version: PINNED, execPath: process.execPath, env: fleet }),
      null,
    )
  })

  it('the CLI exits 78 with the mismatch line off the pin and 0 on it (real process, copied pin file)', () => {
    const fake = join(scratch, 'repo')
    mkdirSync(join(fake, 'scripts', 'lib'), { recursive: true })
    copyFileSync(
      join(REPO_ROOT, 'scripts', 'lib', 'node-runtime-pin.mts'),
      join(fake, 'scripts', 'lib', 'node-runtime-pin.mts'),
    )
    const { GITHUB_ACTIONS: _ci, ...env } = process.env
    const run = (pin: string) => {
      writeFileSync(join(fake, 'mise.toml'), `[tools]\nnode = "${pin}"\n`)
      return spawnSync(process.execPath, ['scripts/lib/node-runtime-pin.mts'], {
        cwd: fake,
        env,
        encoding: 'utf8',
      })
    }
    const off = run('1.2.3')
    assert.equal(off.status, NODE_RUNTIME_MISMATCH_EXIT, off.stderr)
    assert.match(
      off.stderr,
      new RegExp(`^NODE_RUNTIME_MISMATCH running=${process.version} pinned=v1\\.2\\.3 node=`),
    )
    const on = run(process.version.slice(1))
    assert.equal(on.status, 0, on.stderr)
    assert.equal(on.stderr, '')
  })

  it('importing the pin from `node -e` with a not-yet-existing path argument never throws', () => {
    const missing = join(scratch, 'absent', 'merge-queue.lock')
    const src = `await import(${JSON.stringify(join(REPO_ROOT, 'scripts/lib/node-runtime-pin.mts'))}); console.log('ok')`
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', src, missing], {
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), 'ok')
  })
})

describe('pre-enqueue check runtime + docs lane', () => {
  it('an off-pin runtime fails with reason node-runtime before any child process, never as a test failure', () => {
    const fx = branch('runtime', { 'src/b.ts': 'export const b = 1\n' })
    const r = runPreEnqueueCheck(
      { repoRoot: repo.repo, branch: fx, skip: false },
      {
        env: { ...process.env, ...fleet },
        runtime: { version: OFF_PIN, execPath: '/opt/node/bin/node' },
        spawnSync: () => assert.fail('no tsc / test run under an off-pin runtime'),
      },
    )
    assert.equal(r.ok, false)
    if (r.ok) return
    assert.equal(r.reason, 'node-runtime')
    assert.match(r.detail, /^NODE_RUNTIME_MISMATCH running=v26\.1[12]\.0 pinned=/)
    assert.deepEqual(r.failedFiles, [])
    const text = formatPreEnqueueFailure('runtime', r)
    assert.doesNotMatch(text, /FAILED_PHASES|fast behavioral/)
    assert.match(text, /PRE_ENQUEUE_FAIL job=runtime reason=node-runtime /)
    // Structured verdict: an infra reason is never auto-repaired.
    assert.equal(preEnqueueVerdict(r.reason).repairable, false)
    // The pool node's tree-mode verdict line round-trips the reason.
    assert.deepEqual(parseTreeResult(JSON.stringify(r)), r)
  })

  it('a docs-only branch takes the gate docs lane: no tsc, no suites', () => {
    const calls: string[] = []
    const spawn = ((cmd: string, args: string[], opts: Record<string, unknown>) => {
      calls.push([cmd, ...args].join(' '))
      return spawnSync(cmd, args, opts)
    }) as never
    const runtime = { version: PINNED, execPath: process.execPath }
    const docs = branch('docs', {
      'docs/guide.md': '# Guide\n',
      '.agents/skills/x/SKILL.md': '# Skill\n',
    })
    const r = runPreEnqueueCheck(
      { repoRoot: repo.repo, branch: docs, skip: false },
      { env: { ...process.env, ...fleet }, runtime, spawnSync: spawn },
    )
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.equal(r.selected, 0)
    assert.match(r.selection, /^docs-only: /)
    assert.ok(r.ok && r.tsc === 'skipped:docs-only')
    // Only the commit-trailer guards (every lane) and the gate's lane plan ran: no tsc, no runner.
    const merged = calls.filter(
      c => !/scripts\/check-(?:contract-change|verdict-flip|fix-provenance)\.ts /.test(c),
    )
    assert.deepEqual(merged, ['bash scripts/worker-gate.sh --print-plan'])
  })
})
