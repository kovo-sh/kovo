// Google's Firestore emulator in a lab (`firebase.firestore` in `.kovo/lab.json`). It judges security rules as the real service does,
// and takes any token and the word `owner` as administrator, so only Kovo's own server may reach it (`lab-firestore.mjs`).
//
//   file     Kovo never passes it on: a container that runs once gets it from Google into a volume that all labs share, and checks its
//            size and its SHA-256 at every boot and restart (`assets/lab-firestore/fetch-emulator.mjs`). Size and hash are those that
//            Google publishes for its own tools (`src/emulator/downloadableEmulatorInfo.json` of `firebase-tools`)
//   java     a pinned image of Eclipse Temurin, which holds nothing of Kovo's or of the app's
//   apart    it shares the network space of `kovo-firestore`, listens on 127.0.0.1 there, and on none of that server's ports.
//            {@link proveEmulatorHidden} proves from each lab network, at every boot and restart, that nothing but that server
//            answers under the name
//
// It keeps its data in memory, so what starts it also saves that data when the lab stops (`lab-firestore-save.mjs`).
import { readFileSync } from 'node:fs'
import { missingImages, ociArch } from './image-prefetch.mjs'
import { FAKE_TLS_PORT, GATE_IMAGE, readOverride } from './lab-egress.mjs'
import { HARDENED, HELPER_HEALTH_TIMING } from './lab-ext.mjs'
import {
  FIRESTORE_DATA_VOLUME, FIRESTORE_EMULATOR_SERVICE, FIRESTORE_EMULATOR_VOLUME, FIRESTORE_PLAIN_PORT, FIRESTORE_SERVICE, SHARED_LABEL,
} from './lab-firebase-names.mjs'
import { SAVES_MOUNT, savingEntrypoint } from './lab-firestore-save.mjs'
import { lastLine, LAB_PROBE_ATTEMPT_TIMEOUT_MS, LAB_PROBE_PAUSE_MS, output, serviceContainer } from './lab-network.mjs'
import { ownDownloadFailure, pullImage } from './lab-own-images.mjs'
import { HOST_PROCESSES, isSameProcess, processMark, readProcessIdentity } from './process-identity.mjs'
import { RETRY_PAUSES_MS } from './stack-release.mjs'
import { knownAmount } from './terminal-progress.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-own-images.mjs').OnDownload} OnDownload
 * @typedef {import('../assets/lab-firestore/fetch-emulator.mjs').KnownFile} KnownFile
 * @typedef {{ kind: 'ready' } | { kind: 'failed', fixBy: 'network' | 'this_computer' | 'kovo', reason: string }} EmulatorReady
 * @typedef {{ kind: 'hidden' } | { kind: 'reachable' | 'unproven', reason: string }} HiddenProof `reachable`: the lab must not run
 */

/** @type {Readonly<KnownFile>} */
export const EMULATOR_FILE = Object.freeze({
  url: 'https://storage.googleapis.com/firebase-preview-drop/emulator/cloud-firestore-emulator-v1.23.0.jar',
  name: 'cloud-firestore-emulator-v1.23.0.jar',
  size: 139_904_327,
  sha256: '05fc86a1b77fd2c2cb145b54a23755a48fdd990699aff2916b8d560bff55867a',
})
export const JAVA_IMAGE = 'eclipse-temurin:25.0.5_8-jre-noble@sha256:23481dc33a759b79d62814ceb1ec27a0d1a84da9d7aab0609577427176fbb1b7'
/** @type {Partial<Record<string, number>>} */
const JAVA_MB = { amd64: 110, arm64: 108 }
const WHAT = "Google's Firestore emulator"
const JAVA_WHAT = `the Java that ${WHAT} runs on`
const FILE_LABEL = `${WHAT} (${Math.round(EMULATOR_FILE.size / 1e6)} MB)`

/** Where the emulator listens, in the network space of `kovo-firestore`: its calls, and its second port for the page of Google's tools. */
export const EMULATOR_ADDRESS = Object.freeze({ host: '127.0.0.1', port: 8082 })
const WEBSOCKET_PORT = 8081
const FOLDER = '/emulator'
/** On the emulator: the file it runs, so that a restart gets the one its boot recorded, also when an updated Kovo knows another. */
const FILE_OF_SERVICE = 'sh.kovo.lab-firestore-emulator-file'

const LISTENING = `exec 3<>/dev/tcp/${EMULATOR_ADDRESS.host}/${EMULATOR_ADDRESS.port}`

/**
 * The emulator as compose runs it. @param {Record<string, string>} labels those of `kovo-firestore`: whatever makes that container
 * anew makes this one anew too, which would else stay in the network space of the old one
 * @param {string} projectId the app's, in Firebase
 */
export const emulatorService = (labels, projectId) => ({
  ...HARDENED,
  image: JAVA_IMAGE,
  user: '1000:1000',
  network_mode: `service:${FIRESTORE_SERVICE}`,
  // Java writes there what it unpacks for itself.
  tmpfs: ['/tmp'],
  entrypoint: savingEntrypoint(projectId, EMULATOR_ADDRESS, [
    'java', '-jar', `${FOLDER}/${EMULATOR_FILE.name}`, '--host', EMULATOR_ADDRESS.host, '--port', String(EMULATOR_ADDRESS.port),
    '--websocket_port', String(WEBSOCKET_PORT),
  ]),
  labels: { ...labels, [FILE_OF_SERVICE]: JSON.stringify(EMULATOR_FILE) },
  volumes: [
    { type: 'volume', source: FIRESTORE_EMULATOR_VOLUME, target: FOLDER, read_only: true, volume: { nocopy: true } },
    { ...SAVES_MOUNT },
  ],
  healthcheck: { test: ['CMD', 'bash', '-c', LISTENING], ...HELPER_HEALTH_TIMING },
})
/** The volume all labs share, which is no lab's own: no `kovo lab down` removes it, a purge does (`volumeOwner`). And the lab's own. */
export const EMULATOR_VOLUMES = Object.freeze({
  [FIRESTORE_EMULATOR_VOLUME]: { external: true, name: FIRESTORE_EMULATOR_VOLUME },
  [FIRESTORE_DATA_VOLUME]: {},
})

/** Its name keeps two starts from writing the same file. */
const FETCH_CONTAINER = 'kovo-firestore-emulator-download'
/** On that container: the process of Kovo that made it, as JSON (`RecordedProcess`). */
const MAKER_LABEL = 'sh.kovo.lab-firestore-download-maker'
const FILE_VARIABLE = 'KOVO_KNOWN_FILE'
/** In the image this folder belongs to the user `node`, and a new volume there takes that over: the container needs no root. */
const FETCH_FOLDER = '/home/node'
const FETCH_ARGS = Object.freeze([
  'run', '--rm', '-i', '--name', FETCH_CONTAINER, '--init', '--user', 'node', '--read-only', '--cap-drop', 'ALL', '--security-opt',
  'no-new-privileges', '--volume', `${FIRESTORE_EMULATOR_VOLUME}:${FETCH_FOLDER}`,
  // Docker hands the engine client's proxy to a container as variables, which Node reads only when told to.
  '--env', 'NODE_USE_ENV_PROXY=1',
])

/** @param {string} line @returns {any} null: no JSON */
function jsonLine(line) {
  try {
    return JSON.parse(line)
  } catch {
    return null
  }
}

/**
 * Whatever a lab with this override needs of the emulator: its image, and its file, checked. A lab without it needs nothing.
 * @param {LabEngine} engine @param {string} override what `compose up` gets @param {OnDownload} onDownload
 * @returns {Promise<EmulatorReady>}
 */
export async function getFirestoreEmulator(engine, override, onDownload) {
  const service = readOverride(override).services?.[FIRESTORE_EMULATOR_SERVICE]
  if (service === undefined) return { kind: 'ready' }
  const downloads = await missingImages(args => engine.docker(args), [service.image], () => JAVA_MB[ociArch()] ?? null)
  if (downloads.length > 0) {
    const pulled = await pullImage(engine, { what: JAVA_WHAT, downloads, index: 0, platform: null, namedBy: 'kovo', onDownload })
    if (pulled.code !== 0) return { kind: 'failed', ...ownDownloadFailure(JAVA_WHAT, service.image, pulled) }
  }
  return getFile(engine, JSON.parse(service.labels[FILE_OF_SERVICE]), onDownload)
}

/** Another user of this computer can share the engine, so the OS says whether a process is there: a signal would be refused. */
const ANYONES_PROCESSES = { ...HOST_PROCESSES, answers: (/** @type {number} */ pid) => readProcessIdentity(pid).kind !== 'gone' }

/**
 * The container that has the name of the download, while it is made and not started; null for any other state, or none.
 * @param {LabEngine} engine
 * @returns {Promise<{ id: string, maker: import('./process-identity.mjs').RecordedProcess | null } | null>} `maker` null: it does not say
 */
async function unstartedDownload(engine) {
  const format = '[{{json .Id}},{{json .State.Status}},{{json .Config.Labels}}]'
  const said = await engine.docker(['inspect', '--type', 'container', '--format', format, FETCH_CONTAINER])
  const [id, status, labels] = (said.code === 0 ? jsonLine(said.stdout) : null) ?? []
  return status === 'created' ? { id, maker: jsonLine(labels?.[MAKER_LABEL] ?? '') } : null
}

/**
 * Wait for the other lab that downloads the file. Its container goes only when nobody starts it any more, because its Kovo was
 * stopped between making and starting it: else every later start would wait for it.
 * @param {LabEngine} engine
 */
async function waitForOtherDownload(engine) {
  const before = await unstartedDownload(engine)
  // It may have ended meanwhile, and then there is nothing to wait for.
  await engine.docker(['wait', FETCH_CONTAINER])
  await engine.sandbox.sleep(LAB_PROBE_PAUSE_MS)
  const after = before === null ? null : await unstartedDownload(engine)
  if (after === null || after.id !== before?.id || after.maker === null) return
  const { maker } = after
  if (isSameProcess(maker, () => Date.parse(String(maker.startedAt)), ANYONES_PROCESSES)) return
  // By its id, and without force: Docker keeps one that runs after all.
  await engine.docker(['rm', after.id])
}

/** @param {LabEngine} engine @param {KnownFile} file @param {OnDownload} onDownload @returns {Promise<EmulatorReady>} */
async function getFile(engine, file, onDownload) {
  const again = 'run `kovo lab boot --json` again'
  const failed = (fixBy, reason) => ({ kind: /** @type {const} */ ('failed'), fixBy, reason })
  const { hostname } = new URL(file.url)
  const head = `Kovo could not get ${FILE_LABEL} from Google (${hostname})`
  const made = await engine.docker(['volume', 'create', '--label', `${SHARED_LABEL}=firestore-emulator`, FIRESTORE_EMULATOR_VOLUME])
  if (made.code !== 0) return failed('this_computer', `Kovo could not make the volume for ${WHAT}: ${lastLine(made)}.`)
  const program = readFileSync(new URL('../assets/lab-firestore/fetch-emulator.mjs', import.meta.url), 'utf8')
  const input = Buffer.from(`${program}\nawait fetchAsContainer('${FILE_VARIABLE}', '${FETCH_FOLDER}')\n`)
  const maker = { pid: process.pid, startedAt: new Date().toISOString(), ...processMark(process.pid) }
  const args = [
    ...FETCH_ARGS, '--label', `${MAKER_LABEL}=${JSON.stringify(maker)}`, '--env', `${FILE_VARIABLE}=${JSON.stringify(file)}`, '--entrypoint', 'node', GATE_IMAGE, '--input-type=module', '-',
  ]
  const onLine = line => {
    const done = jsonLine(line)?.done
    if (Number.isInteger(done)) onDownload(`downloading ${FILE_LABEL}`, knownAmount(done, file.size, 'bytes'))
  }
  for (let attempt = 0; ; ) {
    const res = await engine.docker(args, { input, onLine })
    if (res.code !== 0) {
      if (/\bis already in use\b/.test(output(res))) {
        onDownload(`waiting for another lab to download ${FILE_LABEL}`, null)
        await waitForOtherDownload(engine)
        continue
      }
      const why = `the container for it did not run (${lastLine(res)})`
      return failed('this_computer', `${head}: ${why}. Nothing is wrong with the lab file: ${again}.`)
    }
    /** @type {import('../assets/lab-firestore/fetch-emulator.mjs').Fetched | null} */
    const result = jsonLine(res.stdout.trim().split('\n').at(-1) ?? '')
    if (result === null) return failed('kovo', `${head}: the container for it said nothing.`)
    if (result.kind !== 'failed') return { kind: 'ready' }
    switch (result.why) {
      case 'connection':
        if (attempt < RETRY_PAUSES_MS.length) {
          onDownload(`downloading ${FILE_LABEL}: the connection failed, trying again`, null)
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
          `${head}: what came is not the file Kovo knows (${result.said}), so Kovo did not keep it. Something between this computer and ` +
            `Google may change downloads, such as a proxy or a virus scanner. Nothing is wrong with the lab file: ${again}.`,
        )
      case 'folder':
        return failed('this_computer', `${head}: it could not be written (${result.said}). Check that the disk is not full, then ${again}.`)
      default:
        throw new Error(`unexpected download result ${JSON.stringify(result)}`)
    }
  }
}

/** Prints every TCP port that listens in this network space (`/proc/net/tcp`, state 0A). */
const PORTS_SCRIPT = [
  "const fs = process.getBuiltinModule('node:fs')",
  "const rows = ['tcp', 'tcp6'].flatMap(name => fs.readFileSync('/proc/net/' + name, 'utf8').split('\\n').slice(1))",
  'const listening = rows.map(row => row.trim().split(/\\s+/)).filter(row => row[3] === "0A")',
  "const ports = listening.map(row => parseInt(row[1].split(':')[1], 16))",
  'console.log(JSON.stringify([...new Set(ports)].sort((a, b) => a - b)))',
].join('\n')

/** Tries each port of a host: `open` when it answers, `closed` when the host itself refuses, else `unclear`. */
const TRY_SCRIPT = [
  "const net = process.getBuiltinModule('node:net')",
  'const { host, ports, waitMs } = JSON.parse(process.argv[1])',
  'const tried = port => new Promise(done => {',
  '  const socket = net.connect({ host, port })',
  '  const end = result => { socket.destroy(); done([port, result]) }',
  "  socket.setTimeout(waitMs, () => end('unclear'))",
  "  socket.on('connect', () => end('open'))",
  "  socket.on('error', error => end(error.code === 'ECONNREFUSED' ? 'closed' : 'unclear'))",
  '})',
  'Promise.all(ports.map(tried)).then(all => console.log(JSON.stringify(Object.fromEntries(all))))',
].join('\n')

/**
 * The ports of Kovo's server and that of the emulator, in the lab this override starts. A restart runs what its boot recorded, and an
 * older Kovo gave the emulator the port where plain calls are answered now, and the server none for them.
 * @param {string} override
 */
function recordedPorts(override) {
  /** @type {string[]} */
  const command = readOverride(override).services[FIRESTORE_EMULATOR_SERVICE].entrypoint
  const emulator = Number(command[command.indexOf('--port') + 1])
  return { emulator, own: emulator === FIRESTORE_PLAIN_PORT ? [FAKE_TLS_PORT] : [FAKE_TLS_PORT, FIRESTORE_PLAIN_PORT] }
}

/**
 * Prove from a container on each lab network that the server answers there and the emulator behind it does not, on any port that
 * listens beside the server's: the emulator opens more than it says. Whatever is not clear is asked again until the deadline.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<void> }} ctx @param {LabEngine} engine
 * @param {{ project: string, override: string, networks: string[], deadline: number }} lab `override`: what the lab was started with;
 *   `networks`: their names on the engine
 * @returns {Promise<HiddenProof>}
 */
export async function proveEmulatorHidden(ctx, engine, { project, override, networks, deadline }) {
  const { emulator, own } = recordedPorts(override)
  const unproven = why => ({
    kind: /** @type {const} */ ('unproven'),
    reason: `Kovo could not check that nothing in the lab reaches ${WHAT} past Kovo's own server: ${why}.`,
  })
  /** @returns {Promise<HiddenProof>} */
  const once = async () => {
    const server = await serviceContainer(engine, project, FIRESTORE_SERVICE)
    if (server.kind === 'failed') return unproven(server.reason)
    const listed = await engine.docker(['exec', server.id, 'node', '-e', PORTS_SCRIPT])
    const ports = listed.code === 0 ? jsonLine(listed.stdout) : null
    if (!Array.isArray(ports)) return unproven(lastLine(listed))
    if (![...own, emulator, WEBSOCKET_PORT].every(port => ports.includes(port)))
      return unproven('it does not listen where Kovo started it')
    if (networks.length === 0) return unproven('the lab has no network')
    for (const network of networks) {
      const asked = JSON.stringify({ host: FIRESTORE_SERVICE, ports, waitMs: LAB_PROBE_ATTEMPT_TIMEOUT_MS })
      const res = await engine.docker([
        'run', '--rm', '--network', network, '--init', '--user', 'node', '--read-only', '--cap-drop', 'ALL', '--security-opt',
        'no-new-privileges', '--entrypoint', 'node', GATE_IMAGE, '-e', TRY_SCRIPT, asked,
      ])
      const said = res.code === 0 ? jsonLine(res.stdout) : null
      if (said === null) return unproven(lastLine(res))
      const others = ports.filter(port => !own.includes(port))
      const open = others.filter(port => said[port] === 'open')
      if (open.length > 0)
        return {
          kind: 'reachable',
          reason:
            `${WHAT} answers in the lab network ${network} (port ${open.join(', ')}), past Kovo's own server. It takes ` +
            'tokens that nobody signed, so every finding about the data of this lab would be worthless. This is not a mistake in ' +
            'the lab file.',
        }
      if (own.some(port => said[port] !== 'open')) return unproven(`Kovo's own server does not answer in the lab network ${network}`)
      if (others.some(port => said[port] !== 'closed')) return unproven(`a port gave no clear answer in the lab network ${network}`)
    }
    return { kind: 'hidden' }
  }
  for (;;) {
    const proof = await once()
    if (proof.kind !== 'unproven' || deadline - ctx.now() <= 0) return proof
    await ctx.sleep(LAB_PROBE_PAUSE_MS)
  }
}
