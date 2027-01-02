// The last check before `kovo setup` says "ready", and a row of `kovo doctor`: the server starts one real scan worker the way
// a scan does, runs a trivial command in it and removes it (`checkScanWorker`, `src/server/app/rpc/scan-worker.ts`). Setup
// remembers a passed check in `<kovoHome>/run/scan-worker.json` for the engine, the running Kovo server and the worker
// image it was made with, and `kovo status` reads it. An engine restart restarts the server, so it asks for a new check; so
// does another image. A failed check forgets the record.
import { mkdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { redactText } from './fix-prompt.mjs'
import { labEngine } from './lab-engine.mjs'
import { kovoContainer } from './lab-network.mjs'
import { recordedRuntime, runtimeRecord } from './live-proof.mjs'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'
import { LIMITS_TEMPLATE } from './container-limits.mjs'
import { rpcCall } from './rpc.mjs'
import { nearestImageWarning } from './server-pin.mjs'
import { localConnection } from './setup-recovery.mjs'
import { resolveStackConfig } from './stack.mjs'
import { CliError } from './util.mjs'

const RECORD_SCHEMA = 'kovo.scan-worker/v2'
const recordPath = home => join(home, 'run', 'scan-worker.json')
const LIMITS_REFUSED = 'CONTAINER_LIMITS_UNSUPPORTED'

/**
 * @typedef {{ kind: 'started' } | { kind: 'limits_off' | 'refused' | 'failed', reason: string }
 *   | { kind: 'unchecked', reason: string }} ScanWorker `limits_off`: the engine cannot apply a scan worker's limits;
 *   `refused`: no scan worker can start for another lasting reason; `failed`: this one did not start (a busy engine), or the
 *   server did not answer; `unchecked`: the server image is older than this CLI and has no such check
 * @typedef {Extract<ScanWorker, { kind: 'started' | 'unchecked' }>} Remembered the checks that let setup end; setup asks again
 *   after `unchecked`
 * @typedef {{ container: string, image: string, engine: string }} Seen what a check holds for: the running Kovo server
 *   (id and start time), the worker image id, and what the engine says about itself
 * @typedef {Seen & { schema: typeof RECORD_SCHEMA, worker: Remembered, ref: string,
 *   runtime: import('./live-proof.mjs').RuntimeRecord }} CheckRecord `ref`: the worker image name; `runtime`: how to reach that engine without proving it again
 */

/** A reason that a longer sentence ends with. @param {string} text */
const clause = text => text.trim().replace(/\.$/, '')

/**
 * Start one scan worker now, through the running server.
 * @param {object} ctx @param {{ url: string, origin: string, token?: string }} conn
 * @param {import('./version.mjs').ServerPin} pin the server image this CLI runs @returns {Promise<ScanWorker>}
 */
export async function checkScanWorker(ctx, conn, pin) {
  let result
  try {
    result = await rpcCall(ctx, conn, 'checkScanWorker', undefined)
  } catch (error) {
    if (!(error instanceof CliError)) throw error
    const old = nearestImageWarning(pin)
    return old === null ? { kind: 'failed', reason: clause(error.message) } : { kind: 'unchecked', reason: old }
  }
  // The server's refusals start with their internal code.
  const reason = clause(redactText(String(result?.detail ?? '').replace(/^[A-Z_]+: /, ''), { max: Number.POSITIVE_INFINITY }))
  switch (result?.kind) {
    case 'started':
      return { kind: 'started' }
    case 'refused':
      return { kind: result.code === LIMITS_REFUSED ? 'limits_off' : 'refused', reason }
    case 'failed':
      return { kind: 'failed', reason }
    default:
      throw new CliError('Kovo returned an unreadable scan worker check.')
  }
}

/**
 * What a check made now would hold for; null when the engine does not say.
 * @param {import('./lab-network.mjs').LabEngine} engine @param {string} ref @returns {Promise<Seen | null>}
 */
async function observe(engine, ref) {
  const kovo = await kovoContainer(engine)
  if (kovo.kind === 'failed') return null
  const answers = await Promise.all([
    engine.docker(['inspect', '--type', 'container', '--format', '{{.State.StartedAt}}', kovo.id]),
    engine.docker(['image', 'inspect', '--format', '{{.Id}}', ref]),
    // An engine set to keep containers running over its own restart shows only here what it started with.
    engine.docker(['info', '--format', `{{.ID}} {{.ServerVersion}} {{.CgroupDriver}} ${LIMITS_TEMPLATE}`]),
  ])
  if (answers.some(answer => answer.code !== 0)) return null
  const [startedAt, image, info] = answers.map(answer => answer.stdout.trim())
  return { container: `${kovo.id} ${startedAt}`, image, engine: info }
}

/** @param {string} home @returns {CheckRecord | null} */
function readRecord(home) {
  try {
    const parsed = JSON.parse(readPrivateFile(recordPath(home)))
    return parsed?.schema === RECORD_SCHEMA ? parsed : null
  } catch (error) {
    // No check yet, or an unreadable record: check again and record it.
    if (error?.code === 'ENOENT' || error instanceof SyntaxError) return null
    throw error
  }
}

/** Does `record` still hold? Asks the engine it was made on, without proving again that it runs. */
async function holds(ctx, home, record) {
  const now = await observe(labEngine({ ...ctx, stackRuntime: recordedRuntime(record.runtime) }, home), record.ref)
  return now !== null && record.container === now.container && record.image === now.image && record.engine === now.engine
}

/**
 * The check setup remembers for the engine, server and worker image that run now; null when there is none. Starts no worker.
 * @param {object} ctx @param {string} home @returns {Promise<Remembered | null>}
 */
export async function scanWorkerRemembered(ctx, home) {
  const record = readRecord(home)
  if (record === null || record.ref !== resolveStackConfig(ctx, home).workerImage) return null
  return (await holds(ctx, home, record)) ? record.worker : null
}

/** The warning of a setup that is ready although nothing could check a scan worker. @param {string} reason */
export const uncheckedWarning = reason => ({
  code: 'scan_worker_unchecked',
  message: `Kovo could not check that a scan worker starts on this computer. ${reason}`,
})

/**
 * Can a scan worker start? A remembered pass answers when nothing it holds for changed.
 * @param {object} ctx @param {string} home
 * @param {string | null} proven the Kovo server a live proof (`live-proof.mjs`) just found unchanged, with its stack and
 *   image names: a pass made with that same server needs no engine call at all. Null when nothing was proven.
 * @returns {Promise<ScanWorker>}
 */
export async function scanWorkerReady(ctx, home, proven) {
  const config = resolveStackConfig(ctx, home)
  const ref = config.workerImage
  const record = readRecord(home)
  if (record !== null && record.ref === ref && record.worker.kind === 'started') {
    if (proven !== null && record.container === proven) return record.worker
    if (await holds(ctx, home, record)) return record.worker
  }
  // Read before the check: a restart in between then asks for another one.
  const seen = await observe(labEngine(ctx, home), ref)
  const result = await checkScanWorker(ctx, localConnection(ctx, home), config.pin)
  if ((result.kind === 'started' || result.kind === 'unchecked') && seen !== null) {
    /** @type {CheckRecord} */
    const passed = { schema: RECORD_SCHEMA, worker: result, ref, ...seen, runtime: await runtimeRecord(ctx, home) }
    mkdirSync(join(home, 'run'), { recursive: true, mode: 0o700 })
    writePrivateFile(recordPath(home), `${JSON.stringify(passed)}\n`)
  } else rmSync(recordPath(home), { force: true })
  return result
}
