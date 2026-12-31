/**
 * An automatic P0 fix the repeat-patch tripwire refuses on purpose (infra-66bb708eab): the refusal is recorded by its
 * code and message, never retried, and one interrupt goes to the blamed branch's owner room.
 *
 * Real processes: the production dispatch pass, its detached supervisor and the real dispatcher `main` (behind a shim in
 * a throwaway repo, so it judges that repo's own git history). No worker is ever started.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import {
  doneItems,
  generatedBrief,
  mutateBacklog,
  readBacklog,
} from '../scripts/lib/coord-backlog.mts'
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
import { isBugfixShapedJob } from '../scripts/lib/repeat-patch-tripwire.mts'
import { emptyLedger, registerWave, saveLedger } from '../scripts/wave-ledger.mts'

const ROOT = mkdtempSync(join(tmpdir(), 'p0-repeat-patch-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
const DISPATCH = pathToFileURL(resolve(import.meta.dirname, '../scripts/kovo-dispatch.mjs')).href
const KERNEL_FILE = 'src/server/kernel/rule.ts'
const BRANCH = 'agents/app-a-feature'
const IDS = ['pmr-00000000000a', 'pmr-00000000000b'] as const
const REFUSAL =
  /PREFLIGHT_FAIL code=REPEAT_PATCH_TRIPWIRE_TRIGGERED field=--dag .*never covers a kernel file: src\/server\/kernel\/rule\.ts has 2 bugfixes/

/** The real dispatcher over this repo's cwd and env. */
const SHIM = `const { main } = await import(${JSON.stringify(DISPATCH)})
process.exitCode = await main(process.argv.slice(2), {
  cwd: process.cwd(), env: process.env, stdout: process.stdout, stderr: process.stderr,
})
`

let seq = 0
function fixture(dispatcher = SHIM) {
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
  for (const n of [1, 2]) {
    put(KERNEL_FILE, `export const n = ${n}\n`)
    git('add', '-A')
    git('commit', '-qm', `fix(kernel): patch ${n}`)
  }
  const sha = git('rev-parse', 'HEAD')
  const file = (id: string, reviewId: string) =>
    appendLedger(ledgerPath(stateDir), [
      {
        ...{ kind: 'finding', id, reviewId, severity: 'P0', ruleId: 'R6', file: KERNEL_FILE },
        ...{ line: 1, edge: null, proof: 'synthetic', branch: BRANCH, blame: 'single' },
        ...{ landed: [], base: sha, head: sha, status: 'open', ts: new Date().toISOString() },
      },
    ])
  file(IDS[0], 'rv-1')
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
  return { stateDir, file, records, pass, backlog, claims, retries }
}

test('a refused kernel P0 fix: refusal recorded, no retry, one interrupt to the owner room', async () => {
  const f = fixture()
  const wave = { wave: 'wave-a', room: 'room-a', streams: ['app-a-feature'] }
  const waves = registerWave(emptyLedger(), wave, new Date().toISOString())
  saveLedger(join(f.stateDir, 'wave-ledger.json'), waves)

  const [outcome] = await f.pass()
  assert.ok(outcome?.status === 'error')
  assert.match(outcome.reason, REFUSAL)
  const error = f.records().find(r => r.kind === 'p0_dispatch_error')
  assert.ok(error?.kind === 'p0_dispatch_error')
  assert.match(error.reason, /^dispatcher exit 2: PREFLIGHT_FAIL code=REPEAT_PATCH/)
  assert.match(error.reason, REFUSAL)
  assert.doesNotMatch(error.reason, /usage:/i)

  assert.deepEqual(f.claims(), ['needs_owner'])
  assert.ok(!f.records().some(r => r.kind === 'p0_attempt_fault'), 'not an infra fault')
  assert.equal(await f.retries(), 0)

  const [row, ...more] = f.backlog()
  assert.ok(row)
  assert.deepEqual(more, [])
  assert.deepEqual([row.priority, row.urgency, row.files], ['p0', 'interrupt', [KERNEL_FILE]])
  assert.match(row.summary, /^@room-a: start a deletion or redesign job for /)
  assert.ok(row.summary.includes(IDS[0]) && row.summary.includes(BRANCH))
  // The refusal holds for the row too: the drainer must not start it as one more automatic patch.
  assert.ok(isBugfixShapedJob({ stream: row.id, briefText: generatedBrief(row) }))

  // Neither a later pass nor another P0 on the same file files a second interrupt or starts over.
  const claimed = () => f.records().filter(r => r.kind === 'p0_claimed').length
  await f.pass()
  assert.equal(claimed(), 1)
  f.file(IDS[1], 'rv-2')
  await f.pass()
  assert.deepEqual(f.claims(), ['needs_owner', 'needs_owner'])
  assert.equal(f.backlog().length, 1)

  // Once that row is closed, a new P0 on the file is told again.
  mutateBacklog(join(f.stateDir, 'coord-backlog.jsonl'), items => ({
    ...{ items: doneItems(items, [row.id], null, new Date().toISOString()).items, result: null },
  }))
  f.file('pmr-00000000000c', 'rv-3')
  await f.pass()
  assert.deepEqual(
    f.backlog().map(i => [i.id, i.status]),
    [
      [row.id, 'done'],
      [`${row.id}-r2`, 'open'],
    ],
  )
})

test('no known owner room: the interrupt goes to the coordinator', async () => {
  const f = fixture()
  await f.pass()
  assert.match(f.backlog()[0]?.summary ?? '', /^@coordinator: /)
})

test('an interrupt that cannot be filed keeps the P0 retryable', async () => {
  const f = fixture()
  writeFileSync(join(f.stateDir, 'coord-backlog.jsonl'), '{ truncated\n')
  await f.pass()
  assert.deepEqual(f.claims(), ['unowned'])
  assert.equal(await f.retries(), 1)
})

test('the same code for an unreadable history is a fault: retried, no interrupt', async () => {
  const line =
    '[kovo-dispatch] PREFLIGHT_FAIL code=REPEAT_PATCH_TRIPWIRE_TRIGGERED field=--dag ' +
    'REPEAT_PATCH_TRIPWIRE_TRIGGERED: cannot read the bugfix history of /repo: git killed\n  fixHint: x\nUsage: y\n'
  const f = fixture(`process.stderr.write(${JSON.stringify(line)})\nprocess.exitCode = 2\n`)
  const [outcome] = await f.pass()
  assert.ok(outcome?.status === 'error')
  assert.match(outcome.reason, /cannot read the bugfix history of \/repo: git killed$/)
  assert.deepEqual(f.claims(), ['unowned'])
  assert.deepEqual(f.backlog(), [])
  assert.equal(await f.retries(), 1)
  const log = readFileSync(join(f.stateDir, 'merge-logs', 'post-merge-p0.log'), 'utf8')
  assert.match(log, /POST_MERGE_P0_ATTEMPT_FAULT .* retry=backoff/)
})
