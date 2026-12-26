/**
 * Moving cleaned copies from the machine that made them to the shared one (`BENCH_HOST`).
 *
 * A machine only ever writes to its own inbox there, `<dest>/.incoming/<machine>/`: run folders first, then the list that
 * names them, so a run that is listed has arrived whole. The next sweep on the shared machine checks each listed copy and
 * moves it in under the collection lock, which is what keeps two machines from delivering one run twice.
 */
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { renameDurable } from '../../../scripts/lib/atomic-write.mts'
import { parseRunId } from '../../../src/server/core/ids/custody-ids.ts'
import { verifyCopy } from './collect-run.ts'
import {
  isOlderFormatEntry,
  type Manifest,
  type ManifestEntry,
  manifestPath,
  ownerOnlyDir,
  readManifest,
  recordRun,
  withCollectionLock,
} from './manifest.ts'
import { isMarkedCleaned } from './redact-copy.ts'

const INBOX = '.incoming'

export interface RemoteDest {
  /** `user@host` or `host`, as ssh takes it. */
  readonly login: string
  readonly host: string
  /** On that machine; a relative one starts at its home folder. */
  readonly path: string
}

/** `[user@]host:path`, or null when `text` is not one. */
export function parseRemoteDest(text: string): RemoteDest | null {
  const match = /^((?:\w[\w.-]*@)?(\w[\w.-]*)):(?:~\/)?(\/?\.?\w[\w./-]*)$/.exec(text)
  if (match === null) return null
  const [, login, host, path] = match
  return { login: login!, host: host!, path: path!.replace(/\/+$/, '') }
}

/** Whether `name` can name a machine's inbox folder. */
export const isMachineName = (name: string): boolean => /^\w[\w.-]*$/.test(name)

function rsync(args: readonly string[], input = ''): void {
  // Asking for a password would hang a timer's run.
  const shell = ['-e', 'ssh -o BatchMode=yes']
  const { status, error, stderr } = spawnSync('rsync', [...shell, ...args], {
    input,
    encoding: 'utf8',
  })
  if (error) throw error
  if (status !== 0) throw new Error(`rsync exited ${status}: ${stderr.trim()}`)
}

/** Send what the shared machine does not list yet; returns how many runs went. */
export function deliver(dest: string, remote: RemoteDest, from: string, workRoot: string): number {
  const work = mkdtempSync(join(workRoot, 'kovo-deliver-'))
  try {
    const place = `${remote.login}:${remote.path}`
    // The path holds no character a shell reads, see parseRemoteDest.
    const far = `--rsync-path=umask 077 && mkdir -p ${remote.path} && rsync`
    // A first delivery finds no list there, which is an empty one; any other failure stops here.
    rsync(['--ignore-missing-args', far, '--', `${place}/manifest.json`, `${work}/`])
    const there = readManifest(work).runs
    const isNews = (entry: ManifestEntry): boolean => {
      const known = there[entry.runId]
      return entry.status === 'collected' ? known?.status !== 'collected' : known === undefined
    }
    const mine = readManifest(dest)
    const news = Object.values(mine.runs).filter(isNews)
    if (news.length === 0) return 0
    const runs = news.filter(entry => entry.status === 'collected').map(({ runId }) => runId)

    const inbox = `${place}/${INBOX}/${from}/`
    const push = ['-rt', '--mkpath', '--chmod=D700,F600', far]
    if (runs.length > 0)
      rsync([...push, '--files-from=-', '--', `${dest}/`, inbox], runs.map(id => `runs/${id}\n`).join(''))
    const outbox = join(work, 'outbox')
    mkdirSync(outbox)
    const list: Manifest = { ...mine, runs: Object.fromEntries(news.map(e => [e.runId, e])), machines: {} }
    writeFileSync(manifestPath(outbox), `${JSON.stringify(list, null, 2)}\n`, { mode: 0o600 })
    rsync([...push, '--', manifestPath(outbox), inbox])
    return runs.length
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}

export interface Received {
  /** Runs moved in from the inboxes. */
  readonly runs: number
  /** Deliveries left in their inbox, with the reason. */
  readonly problems: readonly string[]
}

/** Call with the collection lock held. Returns whether a run was moved in. */
function receiveEntry(dest: string, inbox: string, runId: string, entry: ManifestEntry): boolean {
  if (parseRunId(runId) === null || entry.runId !== runId) throw new Error('not a run ID')
  const listed = readManifest(dest).runs[runId]
  const copy = join(inbox, 'runs', runId)
  const target = join(dest, 'runs', runId)
  if (entry.status === 'not_copied') {
    if (listed === undefined && !isOlderFormatEntry(entry)) recordRun(dest, entry)
    return false
  }
  if (listed?.status === 'collected') {
    rmSync(copy, { recursive: true, force: true }) // another machine was first
    return false
  }
  if (existsSync(target)) {
    // Moved in by a sweep that died before listing it.
    verifyCopy(target, runId)
    recordRun(dest, entry)
    return true
  }
  if (!lstatSync(copy).isDirectory() || !isMarkedCleaned(copy, runId))
    throw new Error('the copy is not marked cleaned')
  verifyCopy(copy, runId)
  ownerOnlyDir(join(dest, 'runs'))
  renameDurable(copy, target)
  recordRun(dest, entry)
  return true
}

/** Move every whole delivery from the inboxes in `dest` to its runs. */
export function receiveDeliveries(dest: string): Received {
  const inboxes = join(dest, INBOX)
  if (!existsSync(inboxes)) return { runs: 0, problems: [] }
  let runs = 0
  const problems: string[] = []
  const attempt = (what: string, fn: () => void): void => {
    try {
      fn()
    } catch (error) {
      problems.push(`${what}: ${error instanceof Error ? error.message : String(error)}`)
    }
  }
  withCollectionLock(dest, () => {
    for (const inbox of readdirSync(inboxes, { withFileTypes: true })) {
      if (!inbox.isDirectory()) continue
      const dir = join(inboxes, inbox.name)
      attempt(`delivery from ${inbox.name}`, () => {
        for (const [runId, entry] of Object.entries(readManifest(dir).runs))
          attempt(`run ${runId} from ${inbox.name}`, () => {
            if (receiveEntry(dest, dir, runId, entry)) runs += 1
          })
      })
    }
  })
  return { runs, problems }
}
