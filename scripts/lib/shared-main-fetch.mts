/**
 * Fetch once for everyone: "origin/main is at most `maxAgeMs` old", shared by every dispatcher process of one repo.
 *
 * The first caller to find the stamp too old takes the lock (`withFileLock`: a dead or rebooted holder is reclaimed) and
 * fetches; everyone else reuses the result. The stamp (`<state>/main-fetch/<repo>.json`) records when the fetch STARTED,
 * so what it covers is never overstated. A landing our own train journaled since then (`main-landings.jsonl` written
 * after the stamp) makes it too old at once, so a landing never waits out the window.
 *
 * A caller that finds the lock busy does not wait (`in_flight`): it judges the refs it has and is woken when they move.
 * An unusable state dir falls back to this caller's own fetch, exactly the unshared behaviour.
 */
import { createHash } from 'node:crypto'
import { mkdirSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { readFileTextOrNull, withFileLock } from './file-lock.mts'
import { resolveKovoStateDir, resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import type { GitRun } from './landed-on-main.mts'
import { gitCommonDir } from './landing-judge-memo.mts'
import { mainLandingPathsIn } from './main-landing-bus.mts'

export type MainFetch =
  | { readonly kind: 'fresh' }
  /** Another live process is fetching right now. */
  | { readonly kind: 'in_flight' }
  | { readonly kind: 'failed'; readonly detail: string }

interface Stamp {
  readonly startedAt: number
  /** null = the fetch succeeded. */
  readonly error: string | null
}

const LOCK_BUSY = 'MAIN_FETCH_IN_FLIGHT'
/** `staleMs`: a frozen (not dead) holder is taken over after this; `timeoutMs` 0: a busy lock is an answer. */
const LOCK = {
  staleMs: 120_000,
  timeoutMs: 0,
  retryMs: 1,
  label: 'shared-main-fetch',
  busyCode: LOCK_BUSY,
} as const

function readStamp(file: string): Stamp | null {
  const text = readFileTextOrNull(file)
  if (text === null) return null
  try {
    const v = JSON.parse(text) as Partial<Stamp> | null
    if (typeof v?.startedAt !== 'number') return null
    return { startedAt: v.startedAt, error: typeof v.error === 'string' ? v.error : null }
  } catch (err) {
    if (err instanceof SyntaxError) return null // no usable stamp: fetch
    throw err
  }
}

function writeStamp(file: string, stamp: Stamp): void {
  const tmp = `${file}.${process.pid}.tmp`
  try {
    writeFileSync(tmp, JSON.stringify(stamp), { mode: 0o600 })
    renameSync(tmp, file)
  } finally {
    rmSync(tmp, { force: true })
  }
}

const verdict = (s: Stamp): MainFetch =>
  s.error === null ? { kind: 'fresh' } : { kind: 'failed', detail: s.error }

/** This caller's own fetch, shared with nobody. */
export const fetchMainAlone = (git: GitRun): MainFetch => verdict(fetchMain(git))

function fetchMain(git: GitRun): Stamp {
  const startedAt = Date.now()
  const r = git(['fetch', 'origin', 'main', '--quiet'])
  return { startedAt, error: r.status === 0 ? null : r.stderr.trim() }
}

export async function refreshMain(o: {
  readonly git: GitRun
  readonly repoDir: string
  readonly env: Readonly<Record<string, string | undefined>>
  readonly maxAgeMs: number
}): Promise<MainFetch> {
  const repo = gitCommonDir(o.repoDir) ?? resolve(o.repoDir)
  const name = createHash('sha256').update(repo).digest('hex').slice(0, 16)
  const file = join(resolveKovoStateDir({ ...o.env }), 'main-fetch', `${name}.json`)
  const landings = mainLandingPathsIn(resolveMergeTrainQueueDir({ ...o.env })).logPath
  const current = (): Stamp | null => {
    const s = readStamp(file)
    if (s === null) return null
    const age = Date.now() - s.startedAt
    const landedAt = statSync(landings, { throwIfNoEntry: false })?.mtimeMs ?? 0
    return age >= 0 && age < o.maxAgeMs && landedAt < s.startedAt ? s : null
  }
  try {
    const hit = current()
    if (hit !== null) return verdict(hit)
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
    const fetched = await withFileLock(
      file,
      async () => {
        const raced = current() // the previous holder may have just fetched
        if (raced !== null) return raced
        const stamp = fetchMain(o.git)
        writeStamp(file, stamp)
        return stamp
      },
      LOCK,
    )
    return verdict(fetched)
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === LOCK_BUSY) return { kind: 'in_flight' }
    return fetchMainAlone(o.git)
  }
}
