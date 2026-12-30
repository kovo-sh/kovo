/**
 * One ticket landed for real by either landing path, with something happening while its push runs: origin's own hook is
 * the event, so nothing waits on a clock. `force_land` spawns the force-land verb over a failed ticket; `batch` spawns
 * merge-batch with a passing gate over a ticket this test process holds the claim on (as a red fix-forward does), and
 * `fast_lane` over a ticket that stays queued (`--admission-queue`).
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import type { TestContext } from 'node:test'
import { bootIdentity } from '../../scripts/lib/boot-safe-lock.mts'
import { readQueue } from '../../scripts/lib/merge-train-queue-store.mts'
import { QUEUE_CLI } from './force-land-fixture.ts'
import { FORCE_LAND_BRANCH as BRANCH, failedTicket } from './force-land-in-process.ts'

const SCRIPTS = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'scripts')
const MERGE_BATCH = join(SCRIPTS, 'merge-batch.mjs')
const STORE = pathToFileURL(join(SCRIPTS, 'lib', 'merge-train-queue-store.mts')).href

export type LandingPath = 'force_land' | 'batch' | 'fast_lane'
export const LANDING_PATHS: readonly LandingPath[] = ['force_land', 'batch', 'fast_lane']
export const NEW_HEAD = 'e'.repeat(40)
export const OTHER = 'agents/unrelated'

/** What the queue answered during the push, per request; `lock`: could another writer take the queue lock at once? */
export interface DuringPush {
  readonly lock: 'free' | 'held'
  readonly drop: { readonly code: number; readonly err: string }
  readonly hold: string
  readonly enqueue: string
  readonly dropUnrelated: string
}

export function landingRig(t: TestContext, path: LandingPath) {
  const s = failedTicket(t, { 'scripts/tool.mts': 'export const a = 2\n' })
  const doc = JSON.parse(readFileSync(s.queueFile, 'utf8'))
  const [ticket] = doc.entries
  const at = new Date().toISOString()
  if (path !== 'force_land') {
    Object.assign(ticket, { status: null, logPath: null, failure: null, updatedAt: at })
    ticket.state = path === 'batch' ? 'in_flight' : 'queued'
  }
  if (path === 'batch')
    Object.assign(ticket, {
      ...{ claimedBy: process.pid, claimOwner: bootIdentity(process.pid), claimedAt: at },
    })
  doc.entries.push({ branch: OTHER, sha: 'f'.repeat(40), state: 'queued', status: null })
  writeFileSync(s.queueFile, `${JSON.stringify(doc, null, 2)}\n`)
  const view = path === 'fast_lane' ? '--admission-queue' : '--train-queue'
  const args = [MERGE_BATCH, BRANCH, '--pin', `${BRANCH}=${s.sha}`, '--base', 'main', '--push']
  const env = { ...s.env, KOVO_MERGE_BATCH_GATE_CMD: 'true' }
  const land = () =>
    path === 'force_land'
      ? s.cli(BRANCH)
      : spawnSync(
          process.execPath,
          [...args, '--remote-gate', 'off', '--no-opus-review', view, s.queueFile, '--json'],
          { cwd: s.repo, encoding: 'utf8', env, timeout: 60_000 },
        )
  const hook = (name: 'pre-receive' | 'post-receive', body: string) => {
    const file = join(s.origin, 'hooks', name)
    writeFileSync(file, `#!/bin/sh\ncat >/dev/null\n${body}\n`, { mode: 0o755 })
    return () => rmSync(file)
  }
  const out = join(s.stateDir, 'during-push.json')
  /** Every request of the operator and of an enqueuer, made while the push runs. */
  const askDuringPush = () => {
    const act = join(s.stateDir, 'act.mjs')
    writeFileSync(
      act,
      `import { spawnSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
const q = await import(${JSON.stringify(STORE)})
const file = ${JSON.stringify(s.queueFile)}
const branch = ${JSON.stringify(BRANCH)}
const lock = q.acquireQueueLock(file + '.lock')
lock?.release()
const out = { lock: lock ? 'free' : 'held' }
if (lock) {
  const ask = run => { try { return JSON.stringify(run()) } catch (err) { return 'refused: ' + err.message } }
  out.hold = ask(() => q.setHold(branch, ${JSON.stringify(OTHER)}, 'wait', file))
  const args = [${JSON.stringify(QUEUE_CLI)}, 'drop', '--branch', branch, '--reason', 'obsolete']
  const r = spawnSync(process.execPath, args, { encoding: 'utf8' })
  out.drop = { code: r.status, err: r.stderr }
  out.enqueue = ask(() => q.enqueueBranch({ branch, sha: ${JSON.stringify(NEW_HEAD)} }, { file }).enqueued)
  out.dropUnrelated = ask(() => q.dropBranch(${JSON.stringify(OTHER)}, 'obsolete', file))
}
writeFileSync(${JSON.stringify(out)}, JSON.stringify(out))
`,
    )
    return hook('pre-receive', `'${process.execPath}' '${act}'`)
  }
  /**
   * The landing process dies inside its push: before origin takes it (`pre-receive`, which then refuses), or after.
   * hook < receive-pack < git push < the process; dash (Ubuntu) puts one more shell between, so climb by name.
   */
  const dieDuringPush = (when: 'pre-receive' | 'post-receive') => {
    const name = path === 'force_land' ? 'merge-train-queue.mjs' : 'merge-batch.mjs'
    const up =
      `p=$$; until case "$(ps -ww -o args= -p "$p")" in *"${name} "*) true;; *) [ "$p" -le 1 ];; esac; ` +
      `do p=$(ps -o ppid= -p "$p" | tr -d " "); done; [ "$p" -gt 1 ] || exit 1`
    return hook(when, `${up}\nkill -9 "$p"\nexit 1`)
  }
  const during = (): DuringPush => {
    if (!existsSync(out)) throw new Error('the push never ran its hook')
    return JSON.parse(readFileSync(out, 'utf8'))
  }
  const ticketOf = (branch: string) => readQueue(s.queueFile).entries.find(e => e.branch === branch)
  const stored = () => JSON.parse(readFileSync(s.queueFile, 'utf8')).entries[0]
  const originMain = () => s.git(s.origin, 'rev-parse', 'main')
  return { ...s, land, askDuringPush, dieDuringPush, during, ticketOf, stored, originMain }
}
