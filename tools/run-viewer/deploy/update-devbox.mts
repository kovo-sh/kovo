#!/usr/bin/env node
/**
 * Keeps the devbox viewer at the newest commit of main. A commit that changes what the viewer is made of is built on a
 * worker, brought here beside the running release, checked on a socket of its own, and only then switched to; a release
 * that does not come up is taken back. Whatever fails, the running release stays. This needs Node alone, not the
 * repository's packages.
 *
 * In the --app folder: `releases/<commit>/`, `packages/<lock file>/`, `status.json` and these links to a release:
 *   current   what the service runs
 *   previous  what it ran before that
 *   fallback  what to go back to; there only while the viewer is not known to be up after a switch
 *   rejected  a release that did not come up; not tried again until something in it changes
 * and `failure-notice.json`, there from the message about a failure until the one about the recovery, or from the first
 * failed fetch until one works again.
 *
 * Exit codes: 0 up to date, updated, or another update is under way; 1 failed, as status.json says; 2 wrong usage.
 */
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  symlinkSync,
} from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { parseArgs, stripVTControlCharacters } from 'node:util'
import { writeFileAtomic } from '../../../scripts/lib/atomic-write.mts'
import { boolean, isoTime, nullable, object, type Read, text } from '../json-shape.ts'
import {
  DEFAULT_REMOTE_REPO,
  DEFAULT_WORKERS,
  isMachineName,
  isRemotePath,
  listed,
  parseWorkerRepos,
} from '../remote.ts'
import { readRelease } from '../server/release.ts'
import { checkRelease, type Viewer, whyNotLive } from './check-viewer.ts'
import { run, VIEWER } from './commands.ts'
import { parseWorkers, refreshKnownVulnsAccess } from './known-vulns-access.ts'
import { type Builders, fetchRelease } from './remote-build.ts'

const DEFAULT_NOTIFY_URL = 'http://localhost:8787/api/rooms/session-visualizer-v2/chat'
/** An hour: GitHub is often away for a few minutes, and nobody can do anything about it. */
const DEFAULT_FETCH_FAIL_DEBOUNCE_SEC = '3600'
const DEFAULT_BUILD_DIR = '~/.local/share/kovo-run-viewer/build'
const USAGE = `Usage: node tools/run-viewer/deploy/update-devbox.mts --app <dir> --roots <dir>
         --auth <tailscale|token|none> --live <unix:path|http://host:port> --live-host <host>
  --app        folder for the releases
  --roots      the collected runs
  --auth       how people sign in to the running viewer
  --live       where the running viewer listens
  --live-host  a host name it answers to
  [--live-wait-seconds <n>]  how long a restarted viewer may take to answer (default: 120)
  [--notify-url <url>]       where to post that updates fail, and that they work again; '' for nowhere
                             (default: ${DEFAULT_NOTIFY_URL})
  [--fetch-fail-debounce-sec <n>]  how long fetches must have kept failing before that is posted
                             (default: ${DEFAULT_FETCH_FAIL_DEBOUNCE_SEC})
  [--allowed-client-ips-file <path>]  the list of addresses that may open the known vulnerabilities, written anew by
                             every update, or removed when one of the --workers can connect to https://<live-host>/
  [--workers <h1,h2,...>]    every machine that runs scans, as ssh knows it; needed for the list
  [--build-workers <w1,w2,...>]  machines to build on; the first that can be reached does it
                             (default: ${DEFAULT_WORKERS})
  [--build-dir <dir>]        on that machine, for its builds (default: ${DEFAULT_BUILD_DIR})
  [--remote-repo <path>]     the checkout on each of them (default: ${DEFAULT_REMOTE_REPO})
  [--worker-repo <host>=<path>]  the checkout on that one instead; repeatable, the last one for a host counts`
const SERVICE = 'kovo-run-viewer-devbox.service'
const REPO = resolve(import.meta.dirname, '../../..')
/** A ref of its own, so that a fetch never gets in the way of work in the checkout. */
const MAIN_REF = 'refs/kovo-run-viewer/main'
/** Any change here counts, whether or not something imports the file yet. */
const WATCHED = [`${VIEWER}/`, 'src/server/observability/', 'src/server/session-query/']
const WATCHED_FILES = ['package.json', 'package-lock.json', 'tsconfig.json']
/** What a working viewer answers to a request for the runs without a sign-in. */
const LIVE_STATUS = new Map([
  ['none', 200],
  ['token', 401],
  ['tailscale', 403],
])

type Link = 'current' | 'previous' | 'fallback' | 'rejected'
type Stage = 'fetch' | 'build' | 'smoke' | 'live'
type Status =
  | { readonly state: 'up_to_date' | 'updated'; readonly main: string; readonly running: string }
  | {
      readonly state: 'failed'
      readonly stage: Stage
      readonly main: string | null
      readonly running: string | null
      /** Whether the viewer itself is down or in doubt, rather than on an older release. */
      readonly isViewerDown: boolean
      readonly error: string
    }

class StageError extends Error {
  readonly stage: Stage
  constructor(stage: Stage, cause: unknown) {
    super(cause instanceof Error ? cause.message : String(cause))
    this.stage = stage
  }
}

async function at<T>(stage: Stage, work: () => T | Promise<T>): Promise<T> {
  try {
    return await work()
  } catch (error) {
    throw new StageError(stage, error)
  }
}

const messageOf = (error: unknown): string =>
  error instanceof Error ? error.message : String(error)

function usageError(message: string): never {
  console.error(`${message}\n${USAGE}`)
  process.exit(2)
}

function readArgs() {
  const string = { type: 'string' } as const
  const options = {
    ...{ app: string, roots: string, auth: string, live: string, 'live-host': string },
    ...{ 'allowed-client-ips-file': string, workers: string },
    'build-workers': { type: 'string', default: DEFAULT_WORKERS },
    'build-dir': { type: 'string', default: DEFAULT_BUILD_DIR },
    'remote-repo': { type: 'string', default: DEFAULT_REMOTE_REPO },
    'worker-repo': { type: 'string', multiple: true, default: [] as string[] },
    'live-wait-seconds': { type: 'string', default: '120' },
    'notify-url': { type: 'string', default: DEFAULT_NOTIFY_URL },
    'fetch-fail-debounce-sec': { type: 'string', default: DEFAULT_FETCH_FAIL_DEBOUNCE_SEC },
  } as const
  try {
    return parseArgs({ options }).values
  } catch (error) {
    return usageError(error instanceof Error ? error.message : String(error))
  }
}

function readBuilders(args: ReturnType<typeof readArgs>): Builders {
  const workers = listed(args['build-workers'])
  if (workers.length === 0 || !workers.every(isMachineName))
    usageError('--build-workers must be machine names.')
  for (const name of ['build-dir', 'remote-repo'] as const)
    if (!isRemotePath(args[name])) usageError(`--${name} must be a plain path.`)
  try {
    const repos = parseWorkerRepos(args['worker-repo'])
    const repoOf = (worker: string) => repos[worker] ?? args['remote-repo']
    return { workers, repoOf, dir: args['build-dir'] }
  } catch (error) {
    return usageError(messageOf(error))
  }
}

const args = readArgs()
if (!args.app || !args.roots || !args.auth || !args.live || !args['live-host'])
  usageError('--app, --roots, --auth, --live and --live-host are required.')
const liveStatus =
  LIVE_STATUS.get(args.auth) ?? usageError('--auth must be tailscale, token or none.')
if (!/^(unix:\/|http:\/\/)./.test(args.live)) usageError('--live must be unix:<path> or http://...')
const liveWaitMs = Number(args['live-wait-seconds']) * 1000
if (!(liveWaitMs > 0)) usageError('--live-wait-seconds must be a number above zero.')
/** Null: nobody is told. */
const notifyUrl = args['notify-url'] === '' ? null : args['notify-url']
if (notifyUrl !== null && !/^https?:$/.test(URL.parse(notifyUrl)?.protocol ?? ''))
  usageError("--notify-url must be an http or https URL, or '' for none.")
if (!/^\d+(\.\d+)?$/.test(args['fetch-fail-debounce-sec']))
  usageError('--fetch-fail-debounce-sec must be a number, zero or more.')
const fetchFailDebounceMs = Number(args['fetch-fail-debounce-sec']) * 1000
const workers = parseWorkers(args.workers ?? '') ?? usageError('--workers must be host names.')
const allowListFile = args['allowed-client-ips-file']
if ((allowListFile === undefined) !== (workers.length === 0))
  usageError('--allowed-client-ips-file and --workers need each other.')
const builders = readBuilders(args)
const app = resolve(args.app)
const runs = resolve(args.roots)
const live: Viewer = { address: args.live, host: args['live-host'] }

const releaseDir = (commit: string): string => join(app, 'releases', commit)

/** The commit a link leads to; null when there is no such link or release. */
function linked(name: Link): string | null {
  try {
    const commit = basename(readlinkSync(join(app, name)))
    return existsSync(releaseDir(commit)) ? commit : null
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw error
  }
}

/** In one step: whoever follows the link finds the old release or the new one. */
function link(name: Link, commit: string): void {
  const fresh = join(app, `.${name}-new`)
  rmSync(fresh, { force: true })
  symlinkSync(join('releases', commit), fresh)
  renameSync(fresh, join(app, name))
}
const unlink = (name: Link): void => rmSync(join(app, name), { force: true })

function fetchMain(): string {
  const spec = `+refs/heads/main:${MAIN_REF}`
  const quiet = ['--quiet', '--no-tags', '--no-write-fetch-head', '--refmap=']
  run('git', ['fetch', ...quiet, 'origin', spec], REPO)
  return run('git', ['rev-parse', '--verify', `${MAIN_REF}^{commit}`], REPO).trim()
}

/** Whether anything the release of `commit` is made of is different in `main`. */
function isOutdated(commit: string, main: string): boolean {
  if (commit === main) return false
  const release = readRelease(join(releaseDir(commit), VIEWER))
  if (!release) throw new Error(`The release ${commit} does not say what it was built from.`)
  try {
    run('git', ['cat-file', '-e', `${commit}^{commit}`], REPO)
  } catch {
    return true // main was rewritten, and git has thrown the old commit away
  }
  // Without renames, a file that moved away is listed under its old name too.
  const diff = ['diff', '--name-only', '--no-renames', '-z', commit, main]
  const inputs = new Set([...release.inputs, ...WATCHED_FILES])
  return run('git', diff, REPO)
    .split('\0')
    .some(path => inputs.has(path) || WATCHED.some(dir => path.startsWith(dir)))
}

const whyNot = (commit: string, waitMs: number): Promise<string | null> =>
  whyNotLive(live, { commit, status: liveStatus, waitMs })

/** Null: the service came up as the release of `commit`. */
async function restart(commit: string): Promise<string | null> {
  try {
    run('systemctl', ['--no-ask-password', 'restart', SERVICE], app)
  } catch (error) {
    return error instanceof Error ? error.message : String(error)
  }
  return whyNot(commit, liveWaitMs)
}

type PutBack =
  /** The service had never left it. */
  | { readonly kind: 'still_running' }
  | { readonly kind: 'restarted' }
  | { readonly kind: 'down'; readonly why: string }

async function putBack(commit: string): Promise<PutBack> {
  link('current', commit)
  const isRunning = (await whyNot(commit, 0)) === null
  const why = isRunning ? null : await restart(commit)
  if (why !== null) return { kind: 'down', why }
  unlink('fallback')
  return { kind: isRunning ? 'still_running' : 'restarted' }
}

async function switchTo(commit: string): Promise<void> {
  const before = linked('current')
  if (before === null) {
    link('current', commit)
    console.log('This is the first release: start or restart the viewer to use it.')
    return
  }
  link('fallback', before)
  link('current', commit)
  const why = await restart(commit)
  if (why === null) {
    renameSync(join(app, 'fallback'), join(app, 'previous'))
    unlink('rejected')
    return
  }
  const back = await putBack(before)
  switch (back.kind) {
    case 'still_running':
      throw new Error(`The viewer could not be restarted: ${why}`)
    case 'restarted':
      link('rejected', commit)
      throw new Error(`The new release did not come up, so the old one is back: ${why}`)
    case 'down':
      throw new Error(`The new release did not come up: ${why}\nNor did the old one: ${back.why}`)
  }
}

/** Every release no link leads to, but for `main`'s own, which a later try can use again; and the packages none uses. */
function removeUnused(main: string | null): void {
  const links = (['current', 'previous', 'fallback', 'rejected'] as const).map(linked)
  const keep = new Set([main, ...links])
  const packages = new Set<string>()
  for (const [folder, isKept] of [
    ['releases', (name: string) => keep.has(name)],
    ['packages', (name: string) => packages.has(name)],
  ] as const) {
    const dir = join(app, folder)
    for (const name of existsSync(dir) ? readdirSync(dir) : [])
      if (!isKept(name)) rmSync(join(dir, name), { recursive: true, force: true })
      else if (folder === 'releases')
        packages.add(basename(resolve('/', readlinkSync(join(dir, name, 'node_modules')), '..')))
  }
}

const noticeSent = object({ notifiedAt: text, main: nullable(text), isViewerDown: boolean })
/** Fetches fail, and nobody has been told yet. */
const fetchFailurePending = object({ firstFetchFailureAt: isoTime })
const eitherNotice = object({}, { firstFetchFailureAt: isoTime })
type Notice = Read<typeof noticeSent> | Read<typeof fetchFailurePending>
const readNotice = (json: unknown): Notice =>
  eitherNotice(json).firstFetchFailureAt === undefined ? noticeSent(json) : fetchFailurePending(json)
const NOTICE_FILE = join(app, 'failure-notice.json')
const NOTIFY_TIMEOUT_MS = 15_000
/** Enough for the first lines, which name the cause; status.json has the rest. */
const SUMMARY_CHARS = 600

function failureText(failure: Extract<Status, { state: 'failed' }>): string {
  const { stage, running, isViewerDown, error } = failure
  const kept = running ?? 'no release'
  const now = isViewerDown
    ? `THE VIEWER IS DOWN; it should be running ${kept}.`
    : `The viewer is still running ${kept}.`
  const chars = [...error]
  const isCut = chars.length > SUMMARY_CHARS
  const summary = isCut
    ? `${chars.slice(0, SUMMARY_CHARS).join('')}… (cut; all of it is in ${join(app, 'status.json')})`
    : error
  const target = failure.main === null ? '' : ` to ${failure.main}`
  return `Run viewer update${target} failed (${stage}). ${now}\n${summary}`
}

function writeNotice(notice: Notice): void {
  writeFileAtomic(NOTICE_FILE, `${JSON.stringify(notice, null, 2)}\n`, 0o600)
}

async function post(url: string, text: string): Promise<void> {
  const response = await fetch(url, {
    ...{ method: 'POST', headers: { 'Content-Type': 'application/json' } },
    body: JSON.stringify({ text, route: false }),
    // Followed, a redirect may become a GET that succeeds without delivering anything.
    ...{ redirect: 'manual', signal: AbortSignal.timeout(NOTIFY_TIMEOUT_MS) },
  })
  await response.body?.cancel()
  if (!response.ok) throw new Error(`the message was answered with HTTP ${response.status}`)
}

/**
 * One message for each version that fails, one more when the viewer goes down with it, and one when updates work again.
 * Failed fetches are only told of once they have gone on for a while, unless the viewer is down as well.
 * A message that does not get through is only reported: the next update tries again.
 */
async function notify(url: string, status: Status): Promise<void> {
  try {
    const state = existsSync(NOTICE_FILE)
      ? readNotice(JSON.parse(readFileSync(NOTICE_FILE, 'utf8')))
      : null
    const pending = state !== null && 'firstFetchFailureAt' in state ? state : null
    const sent = state !== null && 'notifiedAt' in state ? state : null
    // With a version of main, the fetch worked, whatever came after it.
    if (pending !== null && status.main !== null) rmSync(NOTICE_FILE)
    if (status.state !== 'failed') {
      if (sent === null) return
      await post(url, `Run viewer update recovered: now running ${status.running}.`)
      rmSync(NOTICE_FILE)
      return
    }
    const { isViewerDown } = status
    // A failed fetch names no version, so it is no new one either.
    const version = status.main ?? sent?.main ?? null
    if (sent?.main === version && (sent.isViewerDown || !isViewerDown)) return
    if (status.stage === 'fetch' && !isViewerDown) {
      const now = new Date()
      const firstFetchFailureAt = pending?.firstFetchFailureAt ?? now.toISOString()
      if (pending === null) writeNotice({ firstFetchFailureAt })
      if (now.getTime() - Date.parse(firstFetchFailureAt) < fetchFailDebounceMs) return
    }
    await post(url, failureText(status))
    writeNotice({ notifiedAt: new Date().toISOString(), main: version, isViewerDown })
  } catch (error) {
    // fetch itself only says "fetch failed".
    const cause = error instanceof Error && error.cause ? `: ${messageOf(error.cause)}` : ''
    console.error(`Update notice not sent: ${messageOf(error)}${cause}`)
  }
}

let main: string | null = null

async function update(): Promise<Status> {
  // An update that was cut short, or could not bring the old release back, left the viewer in doubt.
  const fallback = linked('fallback')
  const recovery = fallback === null ? null : await at('live', () => putBack(fallback))
  const target = await at('fetch', fetchMain)
  main = target
  const current = linked('current')
  const isCurrent = current !== null && !(await at('build', () => isOutdated(current, target)))
  if (recovery?.kind === 'down' && isCurrent) throw new StageError('live', recovery.why)
  if (isCurrent) return { state: 'up_to_date', main: target, running: current }
  const rejected = linked('rejected')
  if (rejected !== null && !(await at('build', () => isOutdated(rejected, target))))
    throw new StageError(
      'live',
      `The release ${rejected} did not come up, and nothing in it has changed since. ` +
        `See journalctl -u ${SERVICE}; to try it again, remove ${join(app, 'rejected')}.`,
    )
  await at('build', () => fetchRelease(app, REPO, target, builders))
  await at('smoke', () => checkRelease(releaseDir(target), runs, target))
  await at('live', () => switchTo(target))
  return { state: 'updated', main: target, running: target }
}

process.umask(0o077)
// For the checks, whose output ends up in status.json. FORCE_COLOR would win over it.
process.env.NO_COLOR = '1'
delete process.env.FORCE_COLOR
for (const signal of ['SIGINT', 'SIGTERM'] as const) process.once(signal, () => process.exit(1))
mkdirSync(app, { recursive: true })
// SQLite's file lock ends with its process, so an update that was killed never blocks the next one.
using lock = new DatabaseSync(join(app, 'lock.sqlite'), { timeout: 0 })
try {
  lock.exec('BEGIN EXCLUSIVE')
} catch (error) {
  if ((error as { errcode?: number }).errcode !== 5) throw error // SQLITE_BUSY
  console.log('Another update is under way.')
  process.exit(0)
}
const status = await update().catch((error: unknown): Status => {
  if (!(error instanceof StageError)) throw error
  return {
    ...{ state: 'failed', stage: error.stage, main, running: linked('current') },
    isViewerDown: linked('fallback') !== null,
    error: stripVTControlCharacters(error.message),
  }
})
const checkedAt = new Date().toISOString()
writeFileAtomic(join(app, 'status.json'), `${JSON.stringify({ ...status, checkedAt }, null, 2)}\n`)
if (allowListFile !== undefined) {
  const url = new URL(`https://${live.host}/`).href
  const why = await refreshKnownVulnsAccess({ file: resolve(allowListFile), workers, url })
  if (why !== null) console.error(`Known vulnerabilities are closed to everyone: ${why}`)
}
if (notifyUrl !== null) await notify(notifyUrl, status)
removeUnused(main)
if (status.state === 'failed') {
  const { stage, isViewerDown, running, error } = status
  const now = isViewerDown ? 'THE VIEWER IS DOWN' : `the viewer stays at ${running ?? 'no release'}`
  console.error(`Viewer update failed (${stage}); ${now}.\n${error}`)
  process.exitCode = 1
} else console.log(`Viewer ${status.state}: ${status.running} (main is ${status.main})`)
