/**
 * ci-auto-heal landing waives only the main-red.lock it observed before dispatch. The heal reads the lock once,
 * then spends minutes in dispatch / kernel review. If an operator `--set-red-lock` or a merge-batch main-red lock
 * replaces it meanwhile, the landing (merge-stream `--clear-red-lock` + `git push`) must not publish over the new
 * freeze. The merge-stream stub mirrors the real waiver: bare `--clear-red-lock` waives whatever lock is on disk
 * at its preflight; a pinned red-lock token (`--clear-red-lock-if <token>`) blocks when the disk lock differs.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve, dirname } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Fn = (...args: any[]) => any
const mod = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')).href
)) as Record<string, any> & { main: Fn }
const { readRedLock, stampRedLock, isRedLockToken } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'main-red-lock-ownership.mts')).href
)) as typeof import('../scripts/lib/main-red-lock-ownership.mts')

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const HEAD = 'c'.repeat(40)
const JOBS = {
  jobs: [
    {
      name: 'fast-tests (1)',
      conclusion: 'failure',
      steps: [{ name: 'Run fast hermetic unit suites', conclusion: 'failure' }],
    },
  ],
}
const LOG =
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z   ' +
  'FAIL tests/widget.test.ts (1 unlisted / 4 cases, 120ms) — exit 1\n' +
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z       ' +
  'AssertionError: expected 1 to equal 2'
const RUNS = [
  {
    databaseId: 900,
    headSha: HEAD,
    status: 'completed',
    conclusion: 'failure',
    createdAt: '2026-12-04T10:00:00Z',
    url: 'https://example.invalid/runs/900',
  },
]
const OPERATOR_FREEZE = `locked_at=y\nbase=main\nsha=${HEAD}\nreason=operator freeze\nsource=manual\n`

type Reply = { code: number; stdout: string; stderr: string }

/** One `--heal` pass; `duringDispatch` runs inside the (minutes-long) heal dispatch. */
function heal(duringDispatch: (lockFile: string) => void) {
  const dir = mkdtempSync(join(tmpdir(), 'ci-heal-landing-lock-'))
  tmpRoots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ version: 1, files: [], entries: [] }),
  )
  const state = join(dir, 'state')
  const lockFile = join(state, 'main-red.lock')
  const env = {
    KOVO_CI_HEAL_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    KOVO_GH_BIN: 'gh',
  }
  const pushes: string[][] = []
  const waived: (string | null)[] = []
  const exec = (cmd: string, args: string[]): Reply => {
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
    if (cmd === 'gh' && args[1] === 'list') return ok(JSON.stringify(RUNS))
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--log-failed')) return ok(LOG)
    if (cmd === 'gh' && args[1] === 'view') return ok(JSON.stringify(JOBS))
    if (cmd === 'git' && args.includes('log')) return ok(`${HEAD}\tfeat: widget tweak\n`)
    if (cmd === 'node' && args[0] === 'scripts/kovo-dispatch.mjs') {
      duringDispatch(lockFile)
      return ok()
    }
    if (cmd === 'bash' && args[0] === 'scripts/merge-stream.sh') {
      const disk = readRedLock(lockFile)
      const pinned = args.find(a => isRedLockToken(a))
      if (pinned !== undefined && disk !== null && disk.token !== pinned) {
        const out = { status: 'BLOCKED_RED_MAIN', reason: 'main is locked red' }
        return { code: 1, stdout: `${JSON.stringify(out)}\n`, stderr: '' }
      }
      waived.push(disk?.token ?? null) // merge-stream WAIVED_RED_LOCK: the lock on disk at its preflight
      return ok(`${JSON.stringify({ status: 'PASS' })}\n`)
    }
    if (cmd === 'git' && args.includes('push')) {
      pushes.push(args)
      return ok()
    }
    return ok()
  }
  const out: string[] = []
  const code = mod.main(['--heal', '--json', '--root', root], {
    exec,
    env,
    now: () => '2026-12-04T00:00:00Z',
    stdout: (s: string) => out.push(s),
    stderr: () => {},
  })
  const json = JSON.parse(out.join('').trim().split('\n').pop() ?? '{}')
  return { code, json, lockFile, pushes, waived }
}

describe('ci-auto-heal landing re-checks the observed main-red.lock', () => {
  it('clean twin: the observed CI lock is unchanged at landing → merge, push, lock cleared', () => {
    const r = heal(() => {})
    assert.equal(r.json.status, 'HEALED', JSON.stringify(r.json))
    assert.equal(r.pushes.length, 1)
    assert.equal(readRedLock(r.lockFile), null, 'own ci_auto_heal lock retired after push')
  })

  it('operator --set-red-lock replaces the lock during dispatch → no landing over the new freeze', () => {
    let freezeToken = ''
    const r = heal(lockFile => {
      const res = stampRedLock(lockFile, OPERATOR_FREEZE, 'replace')
      assert.equal(res.outcome, 'replaced')
      freezeToken = res.lockId
    })
    assert.notEqual(
      r.json.status,
      'HEALED',
      `heal landed over a lock it never observed: ${JSON.stringify(r.json)}`,
    )
    assert.deepEqual(r.waived, [], `merge-stream waived the operator freeze ${freezeToken}`)
    assert.equal(r.pushes.length, 0, 'git push published the heal over the operator freeze')
    assert.equal(readRedLock(r.lockFile)?.token, freezeToken, 'the operator freeze stays')
    assert.ok(readFileSync(r.lockFile, 'utf8').includes('source=manual'))
  })
})
