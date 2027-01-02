/**
 * A dispatcher that refuses the repair of a post-merge fault before any worker starts: the refusal is recorded by its
 * code and message, no backlog row is filed, and the ordinary retry starts it again, for a kernel file repaired often too.
 *
 * Real processes: the production dispatch pass and its detached supervisor, over a dispatcher that only refuses.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { readBacklog } from '../scripts/lib/coord-backlog.mts'
import { dispatchOpenP0s } from '../scripts/lib/post-merge-p0-dispatch.mts'
import {
  type P0RetryTimerDeps,
  createP0RetryTimer,
} from '../scripts/lib/post-merge-p0-retry-timer.mts'
import { collectP0Status } from '../scripts/lib/post-merge-p0-status.mts'
import {
  appendLedger,
  foldLedger,
  ledgerPath,
  readLedger,
} from '../scripts/lib/post-merge-review-ledger.mts'

const ROOT = mkdtempSync(join(tmpdir(), 'p0-refused-dispatch-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
const KERNEL_FILE = 'src/server/kernel/rule.ts'
const BRANCH = 'agents/app-a-feature'
const ID = 'pmr-00000000000a'

let seq = 0
function fixture(dispatcher: string) {
  const dir = join(ROOT, `case-${++seq}`)
  const [repo, stateDir] = [join(dir, 'repo'), join(dir, 'state')]
  mkdirSync(stateDir, { recursive: true })
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_STATE_DIR: stateDir,
    KOVO_GATE_STATE_DIR: stateDir,
    KOVO_POOL_OFF: '1',
    KOVO_POST_MERGE_P0_AUTODISPATCH: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
  }
  const put = (file: string, text: string) => {
    mkdirSync(dirname(join(repo, file)), { recursive: true })
    writeFileSync(join(repo, file), text)
  }
  const git = (...args: string[]): string => {
    const who = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid']
    const r = spawnSync('git', [...who, ...args], { cwd: repo, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  put('scripts/kernel-manifest.json', JSON.stringify({ files: [KERNEL_FILE] }))
  put('scripts/kovo-dispatch.mjs', dispatcher)
  git('init', '-q', '-b', 'main')
  for (const n of [1, 2, 3]) {
    put(KERNEL_FILE, `export const n = ${n}\n`)
    git('add', '-A')
    git('commit', '-qm', `fix(kernel): patch ${n}`)
  }
  const sha = git('rev-parse', 'HEAD')
  appendLedger(ledgerPath(stateDir), [
    {
      ...{ kind: 'finding', id: ID, reviewId: 'rv-1', severity: 'P0', ruleId: 'R6' },
      ...{ file: KERNEL_FILE, line: 1, edge: null, proof: 'synthetic', branch: BRANCH },
      ...{ blame: 'single', landed: [], base: sha, head: sha, status: 'open' },
      ts: new Date().toISOString(),
    },
  ])
  const records = () => readLedger(ledgerPath(stateDir)).records
  const pass = () =>
    dispatchOpenP0s(
      { repo, stateDir, findings: foldLedger(records()).findings },
      { env, say: () => {} },
    )
  const backlog = () => readBacklog(join(stateDir, 'coord-backlog.jsonl'))
  const claims = () => collectP0Status(stateDir).map(p => p.claim)
  /** Dispatch passes the retry timer starts a day from now. */
  const retries = async (): Promise<number> => {
    let spawns = 0
    const timer = createP0RetryTimer({
      ...{ repo, stateDir, env, log: () => {}, isAlive: () => false },
      now: () => Date.now() + 24 * 3_600_000,
      spawn: (() => {
        spawns += 1
        throw new Error('no pass wanted')
      }) as unknown as P0RetryTimerDeps['spawn'],
    })
    await timer.tick()
    timer.stop()
    return spawns
  }
  return { stateDir, pass, backlog, claims, retries }
}

test('a refused kernel repair is a fault: recorded, retried, no backlog row', async () => {
  const line =
    '[kovo-dispatch] PREFLIGHT_FAIL code=DAG_INVALID field=--dag ' +
    'KERNEL_LEASE_NEEDS_FLAG: cannot read the kernel manifest of /repo: git killed\n  fixHint: x\nUsage: y\n'
  const f = fixture(`process.stderr.write(${JSON.stringify(line)})\nprocess.exitCode = 2\n`)
  const [outcome] = await f.pass()
  assert.ok(outcome?.status === 'error')
  assert.match(outcome.reason, /cannot read the kernel manifest of \/repo: git killed$/)
  assert.deepEqual(f.claims(), ['unowned'])
  assert.deepEqual(f.backlog(), [])
  assert.equal(await f.retries(), 1)
  const log = readFileSync(join(f.stateDir, 'merge-logs', 'post-merge-p0.log'), 'utf8')
  assert.match(log, /POST_MERGE_P0_ATTEMPT_FAULT .* retry=backoff/)
})
