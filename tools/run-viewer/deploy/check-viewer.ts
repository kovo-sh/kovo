/** Asks a running viewer whether it works, and which release it is. */
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { type IncomingMessage, request } from 'node:http'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { resolveKovoTmpDir } from '../../../scripts/lib/kovo-tmpdir.mjs'
import { COMMIT_HEADER } from '../server/release.ts'
import type { RunPage, RunsList } from '../shared.ts'
import { childEnv, VIEWER } from './build-release.ts'

/** `unix:<path>` or `http://<host>:<port>`, as `tailscale serve` takes it. */
export interface Viewer {
  readonly address: string
  /** The name to ask for; a viewer without a sign-in answers to its own names only. */
  readonly host: string
}
interface Answer {
  readonly status: number
  readonly commit: string | undefined
  readonly text: string
}

/** Only for a server that hangs: listing many runs for the first time takes a while. */
const HANG_MS = 120_000
const STOP_MS = 5_000
const POLL_MS = 250
/** Even a last look waits this long, as a busy viewer is not a stopped one. */
const ANSWER_MS = 10_000
const CHECK_HOST = 'release-check.invalid'

async function ask({ address, host }: Viewer, path: string, waitMs = HANG_MS): Promise<Answer> {
  const target = address.startsWith('unix:')
    ? { socketPath: address.slice('unix:'.length) }
    : { hostname: new URL(address).hostname, port: new URL(address).port }
  const signal = AbortSignal.timeout(waitMs)
  const response = await new Promise<IncomingMessage>((resolve, reject) => {
    request({ ...target, path, headers: { host }, agent: false, signal }, resolve)
      .on('error', reject)
      .end()
  })
  let text = ''
  for await (const chunk of response.setEncoding('utf8')) text += String(chunk)
  const commit = response.headers[COMMIT_HEADER]
  return { status: response.statusCode ?? 0, commit: commit?.toString(), text }
}

/** Throws unless `viewer` answers `path` with `status`, as the release of `commit`. */
async function expect(
  viewer: Viewer,
  path: string,
  { commit, status, waitMs }: { commit: string; status: number; waitMs?: number },
): Promise<string> {
  const answer = await ask(viewer, path, waitMs)
  if (answer.status !== status)
    throw new Error(`${path} was answered with ${answer.status}, not ${status}: ${answer.text}`)
  if (answer.commit !== commit)
    throw new Error(`${path} was answered by ${answer.commit ?? 'no release'}, not ${commit}`)
  return answer.text
}

async function checkPages(viewer: Viewer, commit: string): Promise<void> {
  const get = (path: string) => expect(viewer, path, { commit, status: 200 })
  await get('/')
  const { runs, viewerCommit, pageCount } = JSON.parse(await get('/api/runs')) as RunsList
  if (viewerCommit !== commit)
    throw new Error(
      `The pages were built from ${viewerCommit ?? 'no known commit'}, not ${commit}.`,
    )
  let tried = 0
  let rows = runs
  for (let page = 1; ; page += 1) {
    for (const { runId, state } of rows) {
      if (state.kind !== 'open' || !runId) continue
      tried += 1
      const path = `/api/runs/${encodeURIComponent(runId)}`
      // One damaged copy says nothing about the release, so the next run is tried.
      if ((JSON.parse(await get(path)) as RunPage).kind !== 'open') continue
      await get(`${path}/timeline`)
      return
    }
    if (!(page < pageCount)) break
    rows = (JSON.parse(await get(`/api/runs?page=${page + 1}`)) as RunsList).runs
  }
  if (tried > 0) throw new Error(`None of the ${tried} runs listed as open could be opened.`)
}

/** Starts the release in `root` on a socket of its own, looks at the runs with it and stops it. Throws when it fails. */
export async function checkRelease(root: string, runs: string, commit: string): Promise<void> {
  const work = mkdtempSync(join(resolveKovoTmpDir(), 'viewer-check-'))
  const socket = join(work, 'viewer.sock')
  const where = ['--roots', runs, '--socket', socket]
  const args = [`${VIEWER}/server.mts`, ...where, '--auth', 'none', '--allowed-hosts', CHECK_HOST]
  const child = spawn(process.execPath, args, {
    ...{ cwd: root, env: childEnv({ KOVO_TMPDIR: work }), stdio: ['ignore', 'pipe', 'pipe'] },
  })
  const kill = () => child.kill('SIGKILL')
  process.once('exit', kill)
  let log = ''
  child.stderr.setEncoding('utf8').on('data', chunk => (log += chunk))
  const closed = once(child, 'close')
  const stopped = closed.then(([code, signal]) => {
    throw new Error(`The server stopped by itself (${signal ?? `exit code ${code}`}).`)
  })
  stopped.catch(() => {}) // also when nobody waits for it any more
  try {
    const started = once(child.stdout, 'data', { signal: AbortSignal.timeout(HANG_MS) })
    await Promise.race([started, stopped])
    child.stdout.resume()
    await Promise.race([
      checkPages({ address: `unix:${socket}`, host: CHECK_HOST }, commit),
      stopped,
    ])
  } catch (error) {
    throw new Error(`${error instanceof Error ? error.message : String(error)}\n${log}`.trim())
  } finally {
    child.kill('SIGTERM')
    const force = setTimeout(kill, STOP_MS)
    await closed.catch(() => {})
    clearTimeout(force)
    process.off('exit', kill)
    rmSync(work, { recursive: true, force: true })
  }
}

/** Null: `viewer` runs the release of `commit`. Else what was wrong when `waitMs` had passed. */
export async function whyNotLive(
  viewer: Viewer,
  { commit, status, waitMs }: { commit: string; status: number; waitMs: number },
): Promise<string | null> {
  const end = Date.now() + waitMs
  for (;;) {
    try {
      const left = Math.max(end - Date.now(), ANSWER_MS)
      await expect(viewer, '/api/runs', { commit, status, waitMs: left })
      return null
    } catch (error) {
      if (Date.now() >= end) return error instanceof Error ? error.message : String(error)
      await sleep(POLL_MS)
    }
  }
}
