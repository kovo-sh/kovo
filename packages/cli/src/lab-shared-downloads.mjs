// What Kovo gets for a lab from its publisher, once for all labs: Google's Firestore emulator (`lab-firestore-emulator.mjs`) and the
// packages of the lab's Neon Auth (`lab-neon.mjs`). Kovo never passes them on itself. A container that runs once puts them into a
// volume that no lab owns, so no `kovo lab down` removes it and a purge does (`volumeOwner`). Its program comes on stdin, prints a line
// of JSON as it goes on and the result last, and gives what it got its name only when that is whole and as Kovo knows it. The
// container's name keeps two starts from writing the same thing: the second one waits.
import { GATE_IMAGE } from './lab-egress.mjs'
import { SHARED_LABEL } from './lab-firebase-names.mjs'
import { lastLine, LAB_PROBE_PAUSE_MS, output } from './lab-network.mjs'
import { HOST_PROCESSES, isSameProcess, processMark, readProcessIdentity } from './process-identity.mjs'
import { RETRY_PAUSES_MS } from './stack-release.mjs'
import { knownAmount } from './terminal-progress.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-own-images.mjs').OnDownload} OnDownload
 * @typedef {import('../assets/lab-firestore/fetch-emulator.mjs').Fetched} Fetched
 * @typedef {{ kind: 'ready' } | { kind: 'failed', fixBy: 'network' | 'this_computer' | 'kovo', reason: string }} DownloadReady
 * @typedef {{ volume: string, shared: string, container: string, what: string, label: string, thing: string, publisher: string,
 *   host: string, bytes: number | null, env: string[], program: string }} SharedDownload `shared`: the value of the label that tells an
 *   uninstall what the volume is; `label`: `what`, with its size; `thing`: "the file", as Kovo knows it; `bytes`: the size, null when
 *   the program prints no `done`; `env`: `NAME=value`; `program`: a module that writes to {@link SHARED_FOLDER} and prints a `Fetched`
 */

/** In the image this folder belongs to the user `node`, and a new volume there takes that over: the container needs no root. */
export const SHARED_FOLDER = '/home/node'
/**
 * On the container: the process of Kovo that made it, as JSON (`RecordedProcess`). It has the name of the first download, so that one
 * which an older Kovo left is known too.
 */
const MAKER_LABEL = 'sh.kovo.lab-firestore-download-maker'

/** @param {SharedDownload} download */
const runArgs = ({ container, volume, env }) => {
  const maker = { pid: process.pid, startedAt: new Date().toISOString(), ...processMark(process.pid) }
  return [
    'run', '--rm', '-i', '--name', container, '--init', '--user', 'node', '--read-only', '--cap-drop', 'ALL', '--security-opt',
    'no-new-privileges', '--volume', `${volume}:${SHARED_FOLDER}`,
    // Docker hands the engine client's proxy to a container as variables, which Node reads only when told to.
    '--env', 'NODE_USE_ENV_PROXY=1',
    '--label', `${MAKER_LABEL}=${JSON.stringify(maker)}`, ...env.flatMap(variable => ['--env', variable]),
    '--entrypoint', 'node', GATE_IMAGE, '--input-type=module', '-',
  ]
}

/** @param {string} line @returns {any} null: no JSON */
export function jsonLine(line) {
  try {
    return JSON.parse(line)
  } catch {
    return null
  }
}

/** Another user of this computer can share the engine, so the OS says whether a process is there: a signal would be refused. */
const ANYONES_PROCESSES = { ...HOST_PROCESSES, answers: (/** @type {number} */ pid) => readProcessIdentity(pid).kind !== 'gone' }

/**
 * The container that has the name of the download, while it is made and not started; null for any other state, or none.
 * @param {LabEngine} engine @param {string} container
 * @returns {Promise<{ id: string, maker: import('./process-identity.mjs').RecordedProcess | null } | null>} `maker` null: it does not say
 */
async function unstartedDownload(engine, container) {
  const format = '[{{json .Id}},{{json .State.Status}},{{json .Config.Labels}}]'
  const said = await engine.docker(['inspect', '--type', 'container', '--format', format, container])
  const [id, status, labels] = (said.code === 0 ? jsonLine(said.stdout) : null) ?? []
  return status === 'created' ? { id, maker: jsonLine(labels?.[MAKER_LABEL] ?? '') } : null
}

/**
 * Wait for the other lab that downloads the same. Its container goes only when nobody starts it any more, because its Kovo was
 * stopped between making and starting it: else every later start would wait for it.
 * @param {LabEngine} engine @param {string} container
 */
async function waitForOtherDownload(engine, container) {
  const before = await unstartedDownload(engine, container)
  // It may have ended meanwhile, and then there is nothing to wait for.
  await engine.docker(['wait', container])
  await engine.sandbox.sleep(LAB_PROBE_PAUSE_MS)
  const after = before === null ? null : await unstartedDownload(engine, container)
  if (after === null || after.id !== before?.id || after.maker === null) return
  const { maker } = after
  if (isSameProcess(maker, () => Date.parse(String(maker.startedAt)), ANYONES_PROCESSES)) return
  // By its id, and without force: Docker keeps one that runs after all.
  await engine.docker(['rm', after.id])
}

/**
 * Make sure that the volume has it, checked by its program.
 * @param {LabEngine} engine @param {SharedDownload} download @param {OnDownload} onDownload @returns {Promise<DownloadReady>}
 */
export async function getSharedDownload(engine, download, onDownload) {
  const { volume, shared, container, what, label, thing, publisher, host, bytes, program } = download
  const again = 'run `kovo lab boot --json` again'
  const failed = (fixBy, reason) => ({ kind: /** @type {const} */ ('failed'), fixBy, reason })
  const head = `Kovo could not get ${label} from ${publisher} (${host})`
  const made = await engine.docker(['volume', 'create', '--label', `${SHARED_LABEL}=${shared}`, volume])
  if (made.code !== 0) return failed('this_computer', `Kovo could not make the volume for ${what}: ${lastLine(made)}.`)
  const input = Buffer.from(program)
  const args = runArgs(download)
  const onLine = line => {
    const done = jsonLine(line)?.done
    if (bytes !== null && Number.isInteger(done)) onDownload(`downloading ${label}`, knownAmount(done, bytes, 'bytes'))
    // A program that cannot tell how much has come says once that it begins.
    if (bytes === null && done === 0) onDownload(`downloading ${label}`, null)
  }
  for (let attempt = 0; ; ) {
    const res = await engine.docker(args, { input, onLine })
    if (res.code !== 0) {
      if (/\bis already in use\b/.test(output(res))) {
        onDownload(`waiting for another lab to download ${label}`, null)
        await waitForOtherDownload(engine, container)
        continue
      }
      const why = `the container for it did not run (${lastLine(res)})`
      return failed('this_computer', `${head}: ${why}. Nothing is wrong with the lab file: ${again}.`)
    }
    /** @type {Fetched | null} */
    const result = jsonLine(res.stdout.trim().split('\n').at(-1) ?? '')
    if (result === null) return failed('kovo', `${head}: the container for it said nothing.`)
    if (result.kind !== 'failed') return { kind: 'ready' }
    switch (result.why) {
      case 'connection':
        if (attempt < RETRY_PAUSES_MS.length) {
          onDownload(`downloading ${label}: the connection failed, trying again`, null)
          await engine.sandbox.sleep(RETRY_PAUSES_MS[attempt++])
          continue
        }
        return failed(
          'network',
          `${head}: ${result.said}. This is a network fault, usually a passing one, and nothing is wrong with the lab file: ${again}. If ` +
            "it keeps failing the same way, ask the user to check this computer's internet connection (proxy, VPN, firewall).",
        )
      case 'refused':
        return failed('network', `${head}: ${result.said}. Nothing is wrong with the lab file: ${again} later.`)
      case 'other_file':
        return failed(
          'network',
          `${head}: what came is not ${thing} Kovo knows (${result.said}), so Kovo did not keep it. Something between this computer and ` +
            `${publisher} may change downloads, such as a proxy or a virus scanner. Nothing is wrong with the lab file: ${again}.`,
        )
      case 'folder':
        return failed('this_computer', `${head}: it could not be written (${result.said}). Check that the disk is not full, then ${again}.`)
      default:
        throw new Error(`unexpected download result ${JSON.stringify(result)}`)
    }
  }
}
