/**
 * One background pass of the standing consumer's queued recheck (merge-train-queued-recheck.mts), as a process that
 * outlives the daemon. A landing that changes the train's own code makes the daemon exit, and systemd then kills what is
 * left in the unit's control group. So the pass:
 *   - runs in a systemd scope of its own (post-merge-review-spawn.mts `spawnScopedChild`); without a user systemd it is a
 *     plain child, and a `QUEUED_RECHECK_UNSCOPED` line says so;
 *   - writes its output to `<queue dir>/queued-recheck-<pass>.log`, never to a pipe of the daemon. The daemon that sees
 *     the pass end copies the lines to its own log and removes the file;
 *   - is recorded in `<queue dir>/queued-recheck-<pass>.json`: pid, boot identity, and whether one more pass is due.
 * The next daemon reads that record and carries on: it waits for the running pass instead of starting a second one, takes
 * over the output of a pass that ended while no daemon ran, and starts the pass that was still due.
 *
 * A pass is single-flight: any number of requests during its run start exactly one more run (on the newest tip).
 */
import { spawn } from 'node:child_process'
import { readFileSync, rmSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { writeFileAtomic } from './atomic-write.mts'
import {
  type BootIdentity,
  bootIdentity,
  ownerAlive,
  parseBootIdentity,
} from './boot-safe-lock.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import {
  childVerdict,
  type ChildExit,
  closeExit,
  conclusive,
  foldInfraVerdict,
  inconclusive,
} from './merge-infra-verdict.mts'
import {
  defaultScopeProbe,
  type ScopedSpawnSeams,
  spawnScopedChild,
} from './post-merge-review-spawn.mts'
import { readStateRecord } from './state-record-read.mts'

const QUEUED_RECHECK_SCRIPT = join(
  dirname(fileURLToPath(import.meta.url)),
  'merge-train-queued-recheck.mts',
)
/** The last line of every pass that ran to its end. */
const SUMMARY_PREFIX = 'queued-recheck: '
/** How often a daemon looks whether a pass it did not start itself (so gets no exit event for) is over. */
const ADOPTED_POLL_MS = 500

/** `all` queued tickets, or the `unverified` re-check only. */
export type RecheckPass = 'all' | 'unverified'

interface PassRecord {
  readonly pid: number
  readonly owner: BootIdentity | null
  /** One more pass was asked for during this one. */
  readonly again: boolean
}

/** How a pass ended: as this daemon's own child, or seen gone by a daemon that took it over (no exit status). */
type PassEnd =
  | { readonly kind: 'child'; readonly exit: ChildExit }
  | { readonly kind: 'adopted'; readonly pid: number }

const messageOf = (err: unknown) => (err instanceof Error ? err.message : String(err))

function decodePassRecord(value: unknown): PassRecord | null {
  const raw = value as { pid?: unknown; owner?: unknown; again?: unknown } | null
  const pid = raw?.pid
  if (typeof pid !== 'number' || !Number.isSafeInteger(pid) || pid <= 0) return null
  return { pid, owner: parseBootIdentity(raw!.owner), again: raw!.again === true }
}

/**
 * Takes over the pass an earlier daemon left behind, if any, and returns the request for a run. `onDied`: a run ended
 * without its summary line, so the tickets it had marked have no verdict. A failure only logs; it never reaches the train.
 */
export function createRecheckPass(
  pass: RecheckPass,
  o: {
    readonly repo: string
    readonly base: string
    readonly file: string
    readonly log: (msg: string) => void
    readonly onDied: () => void
    readonly seams: ScopedSpawnSeams
  },
): () => void {
  const stem = join(dirname(o.file), `queued-recheck-${pass}`)
  const recordFile = `${stem}.json`
  const outputFile = `${stem}.log`
  let running = false
  let again = false
  let current: Omit<PassRecord, 'again'> | null = null

  const failed = (fault: string, detail: string) =>
    o.log(`QUEUED_RECHECK_FAILED fault=${fault} ${detail} (queued tickets left for the gate)`)

  const saveRecord = (): void => {
    if (current === null) return
    try {
      writeFileAtomic(recordFile, `${JSON.stringify({ ...current, again })}\n`)
    } catch (err) {
      o.log(`QUEUED_RECHECK_UNRECORDED pass=${pass} ${messageOf(err)} (lost to a daemon restart)`)
    }
  }

  const removeFiles = (): void => {
    try {
      for (const f of [recordFile, outputFile]) rmSync(f, { force: true })
    } catch (err) {
      o.log(`QUEUED_RECHECK_LEFTOVER pass=${pass} ${messageOf(err)}`)
    }
  }

  /** Copies the pass's output to the log; true when the pass got as far as its summary line. */
  const relayOutput = (): boolean => {
    let output = ''
    try {
      output = readFileSync(outputFile, 'utf8')
    } catch (err) {
      o.log(`QUEUED_RECHECK_OUTPUT_UNREADABLE pass=${pass} ${messageOf(err)}`)
    }
    const lines = output.split('\n').filter(Boolean)
    for (const line of lines) o.log(line)
    return lines.some(l => l.startsWith(SUMMARY_PREFIX))
  }

  const finish = (end: PassEnd): void => {
    // A child that never started may have no output file: its spawn error says all there is.
    const completed =
      end.kind === 'child' && end.exit.kind === 'spawn_error' ? false : relayOutput()
    const verdict =
      end.kind === 'child'
        ? childVerdict(end.exit, 'queued recheck', c => (c === 0 ? c : null))
        : completed
          ? conclusive(0)
          : inconclusive('no_verdict', `queued recheck pid=${end.pid} ended without a summary`)
    foldInfraVerdict(verdict, { conclusive: () => {}, inconclusive: failed })
    removeFiles()
    if (!completed) o.onDied()
    running = false
    current = null
    if (!again) return
    again = false
    start()
  }

  const start = (): void => {
    running = true
    removeFiles() // the lines of a run whose record was lost are not this run's
    let over = false
    const once = (exit: ChildExit) => {
      if (over) return
      over = true
      finish({ kind: 'child', exit })
    }
    const args = [QUEUED_RECHECK_SCRIPT, '--repo', o.repo, '--base', o.base, '--queue', o.file]
    if (pass === 'unverified') args.push('--only', 'unverified')
    const env = ensureKovoTmpEnv(process.env)
    const name = {
      unitPrefix: 'kovo-queued-recheck',
      id: pass,
      unscopedTag: 'QUEUED_RECHECK_UNSCOPED',
    }
    const r = spawnScopedChild(name, args, {
      cwd: o.repo,
      env,
      output: { kind: 'append', logPath: outputFile },
      detached: true, // unref'd: a stopping daemon exits without waiting on it
      spawnChild: o.seams.spawnChild ?? spawn,
      scopeProbe: o.seams.scopeProbe ?? defaultScopeProbe(env),
      say: o.log,
      onSpawnError: f => once({ kind: 'spawn_error', message: f.reason }),
    })
    if (r.kind === 'spawn_failed') return once({ kind: 'spawn_error', message: r.reason })
    // Its own exit, not `close`: a descendant that holds the output file open never keeps the pass running.
    r.child.once('exit', (code, signal) => once(closeExit(code, signal, '')))
    const { pid } = r.child
    if (pid === undefined) return // never started: the `error` event follows
    current = { pid, owner: bootIdentity(pid) }
    saveRecord()
  }

  const adopt = (rec: PassRecord): void => {
    running = true
    again = rec.again
    current = { pid: rec.pid, owner: rec.owner }
    o.log(`QUEUED_RECHECK_ADOPTED pass=${pass} pid=${rec.pid} (started by an earlier daemon)`)
    const look = (): void => {
      if (ownerAlive(rec.pid, rec.owner)) setTimeout(look, ADOPTED_POLL_MS).unref()
      else finish({ kind: 'adopted', pid: rec.pid })
    }
    look()
  }

  const unreadable = (why: string) =>
    o.log(`QUEUED_RECHECK_RECORD_UNREADABLE pass=${pass} ${why} (no earlier pass taken over)`)
  try {
    const left = readStateRecord(recordFile, decodePassRecord)
    if (left.kind === 'parsed') adopt(left.value)
    else if (left.kind === 'unreadable') unreadable(left.why)
  } catch (err) {
    unreadable(messageOf(err))
  }

  return () => {
    if (!running) return start()
    if (again) return
    again = true
    saveRecord()
  }
}
