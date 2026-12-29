// Private copies of a lab: how the CLI starts, feeds and clears away the lab copy gate (`src/server/runtime/lab-copy-gate/`),
// the one program besides docker-proxy that has the engine's socket. Off for everyone: only `KOVO_LAB_COPIES=1` in the
// environment of the command that starts Kovo turns it on, for Kovo's own tests, and only where the engine runs in a machine
// that is Kovo's alone. The compose file `compose.kovo-lab-copies.yml` in the Kovo home is there while it is on, and nothing
// here asks Docker anything while it is not.
//
//   up            writes the gate's settings and that file, then compose starts the gate beside the server
//   lab boot      takes the lab out of the record before it touches a container, and writes it down once the lab is ready;
//   lab restore   so the record never names a lab that is half there
//   lab down      takes the lab out of the record and has the gate remove its copies
//   stop, down    stop the gate, then run its own clean-up (`recover.ts`), which goes by the gate's journal alone; `down` then
//                 deletes the two volumes and the file
//
// The record is on a volume that only the containers of this file mount: read-only in the gate, writable for the moment of a
// write. A volume, and no file of this computer, because Kovo's Linux VM and WSL distro do not share the Kovo home. Every
// write takes a lock and replaces the file whole: `kovo up` brings several labs back at once.
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, rmSync } from 'node:fs'
import { EGRESS_SERVICE, literal } from './lab-egress-gate.mjs'
import { LAB_EXT_SERVICE } from './lab-ext.mjs'
import { lastLine, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { GATE_IMAGE } from './node-image.mjs'
import { BUNDLED_COPIES, COPIES_NETWORKS, COPIES_VOLUMES, COPY_GATE_SERVICE, stackPaths, writeAtomic } from './stack-files.mjs'
import { CliError, readState } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {(args: string[], options?: { input?: Buffer }) => Promise<RunResult>} Docker
 * @typedef {{ home: string, project: string, image: string, docker: Docker, onStack: (args: string[]) => Promise<RunResult>,
 *   say: (line: string) => void }} StackSide the stack as `stack-engine.mjs` drives it. `image`: the server's; `onStack`: a compose
 *   command on the stack's own files, never on a lab
 * @typedef {{ lab: string, app: { container: string, port: number }, services: string[], kovo: string[] }} RecordedLab the gate's
 *   form (`src/server/runtime/lab-copy-gate/lab-record.ts`)
 * @typedef {{ files: Record<string, string>, without: string | null, labs: RecordedLab[] }} RecordChange `without`: the lab whose
 *   entry goes; `labs`: the entries that come
 * @typedef {{ kind: 'off' } | { kind: 'done' } | { kind: 'failed', reason: string }} CopiesStep `off`: this Kovo makes no copies
 * @typedef {{ code: 'lab_copies_not_ready', message: string }} CopiesWarning
 */

const GATE_PROGRAMS = '/app/src/server/runtime/lab-copy-gate'
/** Where the gate has the volume with the record. */
const GIVEN = '/given'
const SETTINGS = `${GIVEN}/settings.json`
const PORT = 7070
/** The user, and no more: the volumes belong to root. */
const CLOSED = [
  '--rm', '--pull', 'never', '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
  '--user', '0:0',
]
const [GATE_NETWORK, REACH_NETWORK] = COPIES_NETWORKS
const [RECORD_VOLUME, STATE_VOLUME] = COPIES_VOLUMES
/** Kovo's own containers in a lab that is ready: the gate pauses them with it and never copies them. */
const KOVOS = new Set([EGRESS_SERVICE, LAB_EXT_SERVICE])
const EGRESS_PROGRAM = new URL('../assets/lab-egress/gate.mjs', import.meta.url)

/** Changes the record by a {@link RecordChange} on standard input. */
const WRITE = [
  "const fs = process.getBuiltinModule('node:fs')",
  "const { files, without, labs } = JSON.parse(fs.readFileSync(0, 'utf8'))",
  'const put = (name, text) => {',
  "  const fd = fs.openSync(name + '.new', 'w', 0o600)",
  '  fs.writeFileSync(fd, text)',
  '  fs.fsyncSync(fd)',
  '  fs.closeSync(fd)',
  "  fs.renameSync(name + '.new', name)",
  '}',
  "const had = fs.existsSync('labs.json') ? JSON.parse(fs.readFileSync('labs.json', 'utf8')).labs : []",
  'for (const [name, text] of Object.entries(files)) put(name, text)',
  "put('labs.json', JSON.stringify({ version: 1, labs: [...had.filter(({ lab }) => lab !== without), ...labs] }))",
].join('\n')

/** Sends the gate one request from inside its own container and prints the answer. */
const ASK = `fetch('http://127.0.0.1:${PORT}/', { method: 'POST', body: process.argv[1] })
  .then(async answer => console.log(await answer.text()))
  .catch(error => { console.error(String(error.cause ?? error)); process.exit(1) })`

const isOn = home => existsSync(stackPaths(home).copies)

/** @param {Docker} docker @param {string} project @param {string} image the server's @param {RecordChange} change */
const writeRecord = (docker, project, image, change) =>
  docker(
    ['run', '-i', ...CLOSED, '-v', `${project}_${RECORD_VOLUME}:${GIVEN}`, '-w', GIVEN, '--entrypoint', 'flock', image,
      `${GIVEN}/lock`, 'node', '-e', WRITE],
    { input: Buffer.from(JSON.stringify(change)) },
  )

/** What the gate reads when it starts. @param {string} project @returns {Record<string, string>} */
const givenFiles = project => ({
  'settings.json': JSON.stringify({
    host: '0.0.0.0', port: String(PORT), socketPath: '/var/run/docker.sock', recordFile: `${GIVEN}/labs.json`, stateDir: '/state',
    helperImage: GATE_IMAGE, egressFile: `${GIVEN}/egress.mjs`, reachNetwork: `${project}_${REACH_NETWORK}`,
  }),
  'egress.mjs': readFileSync(EGRESS_PROGRAM, 'utf8'),
})

/** The compose file of the gate. @param {string} image the server's @param {Record<string, string>} files */
function renderCopiesFile(image, files) {
  const mark = createHash('sha256').update(JSON.stringify(files)).digest('hex')
  return readFileSync(BUNDLED_COPIES, 'utf8')
    .replace(/(image: )\$\{KOVO_COPIES_IMAGE\}/, (_, key) => key + JSON.stringify(literal(image)))
    .replace(/(KOVO_COPIES_GIVEN: )\$\{KOVO_COPIES_GIVEN\}/, (_, key) => key + JSON.stringify(mark))
}

/** Makes what the gate needs. @param {StackSide} stack @returns {Promise<string | null>} why there can be no gate */
async function prepareGate({ home, project, image, docker }) {
  // `recover.ts` came last, so an image that has it has the whole gate.
  const look = await docker(['run', ...CLOSED, '--entrypoint', 'test', image, '-f', `${GATE_PROGRAMS}/recover.ts`])
  if (look.code === 1) return `the server image ${image} is older than they are`
  if (look.code !== 0) return `Kovo could not look into the server image ${image}: ${lastLine(look)}`
  for (const key of COPIES_VOLUMES) {
    // As compose would make them, which then takes them for its own.
    const labels = [`${PROJECT_LABEL}=${project}`, `com.docker.compose.volume=${key}`].flatMap(label => ['--label', label])
    const made = await docker(['volume', 'create', ...labels, `${project}_${key}`])
    if (made.code !== 0) return `Docker could not make a volume for them: ${lastLine(made)}`
  }
  const files = givenFiles(project)
  const wrote = await writeRecord(docker, project, image, { files, without: null, labs: [] })
  if (wrote.code !== 0) return `Kovo could not write their settings: ${lastLine(wrote)}`
  writeAtomic(stackPaths(home).copies, renderCopiesFile(image, files))
  return null
}

/**
 * Before `compose up`: turn the gate on or off. What stands in the way of it is said, and Kovo starts without it.
 * @param {StackSide} stack
 * @param {{ wanted: boolean, ownMachine: boolean, turnOff: () => Promise<void> }} how `ownMachine`: the engine runs in a machine
 *   that is Kovo's alone; `turnOff`: a whole `down` of the stack, which leaves nothing of the gate
 */
export async function settleCopies(stack, { wanted, ownMachine, turnOff }) {
  if (wanted) {
    const why = ownMachine
      ? await prepareGate(stack)
      : "they are only offered in Kovo's own sandbox (on Windows, in the Mac VM and in Kovo's Linux VM), and Kovo uses another Docker here"
    if (why === null) return
    stack.say(`[kovo] No private copies of labs: ${why}. Kovo starts as usual, without them.`)
  }
  if (!isOn(stack.home)) return
  await turnOff()
  if (isOn(stack.home)) {
    throw new CliError('Kovo did not start: private copies of labs are turned off, and it could not remove those that are there.', {
      hint: 'Run `kovo down`, then start Kovo again.',
    })
  }
}

/**
 * Before the stack stops: stop the gate, let a lab go on that it had paused, and remove every copy.
 * @param {StackSide} stack @returns {Promise<'off' | 'cleared' | 'left'>} `left`: something stays, and so does the gate's journal
 */
export async function clearCopies({ home, onStack, say }) {
  if (!isOn(home)) return 'off'
  const stopped = await onStack(['stop', COPY_GATE_SERVICE])
  const recover = ['node', `${GATE_PROGRAMS}/recover.ts`, SETTINGS]
  const cleared = stopped.code === 0 ? await onStack(['run', '--rm', '--no-deps', '-T', COPY_GATE_SERVICE, ...recover]) : stopped
  if (cleared.code === 0) return 'cleared'
  say(`[kovo] Kovo could not remove the private copies of your labs: ${lastLine(cleared)}. The next \`kovo down\` tries again.`)
  return 'left'
}

/** After a `down` that had {@link clearCopies} clear everything: nothing of the gate stays. @param {StackSide} stack */
export async function forgetGate({ home, project, docker, say }) {
  const gone = await docker(['volume', 'rm', '-f', ...COPIES_VOLUMES.map(key => `${project}_${key}`)])
  if (gone.code === 0) rmSync(stackPaths(home).copies, { force: true })
  else say(`[kovo] Kovo could not delete the volumes of its private copies: ${lastLine(gone)}. The next \`kovo down\` tries again.`)
}

/** The gate's container while it runs. @param {Docker} docker @param {string} project */
const gateId = (docker, project) =>
  docker(['ps', '-q', ...[`${PROJECT_LABEL}=${project}`, `${SERVICE_LABEL}=${COPY_GATE_SERVICE}`, 'com.docker.compose.oneoff=False']
    .flatMap(label => ['--filter', `label=${label}`])])

/** The record as a lab command changes it. @param {LabEngine} engine @param {string} home @param {Omit<RecordChange, 'files'>} change */
const changeRecord = (engine, home, change) =>
  writeRecord(engine.docker, engine.kovoProject, readState(home).kovoImage, { files: {}, ...change })

/**
 * Take a lab out: the gate makes no copy of it any more, and removes those it made. The gate answers after the request it
 * works on, so no copy of this lab is under way when this settles.
 * @param {LabEngine} engine @param {string} home @param {string} project the lab's @returns {Promise<CopiesStep>}
 */
export async function takeLabOut(engine, home, project) {
  if (!isOn(home)) return { kind: 'off' }
  const failed = why => ({ kind: /** @type {const} */ ('failed'), reason: `Kovo could not remove the private copies of this lab: ${why}` })
  const wrote = await changeRecord(engine, home, { without: project, labs: [] })
  if (wrote.code !== 0) return failed(lastLine(wrote))
  const gate = await gateId(engine.docker, engine.kovoProject)
  if (gate.code !== 0) return failed(lastLine(gate))
  const id = gate.stdout.trim()
  // A gate that is stopped has no copy: it was cleared when it stopped, and clears up itself before it takes a request.
  if (id === '') return { kind: 'done' }
  const asked = await engine.docker(['exec', id, 'node', '-e', ASK, JSON.stringify({ kind: 'remove', what: { kind: 'lab', lab: project } })])
  if (asked.code !== 0) return failed(lastLine(asked))
  const answer = JSON.parse(asked.stdout)
  return answer.kind === 'removed' ? { kind: 'done' } : failed(answer.reason)
}

/**
 * Write down which containers a lab that is ready consists of.
 * @param {LabEngine} engine @param {string} home
 * @param {{ project: string, service: string, origin: string }} lab `service`: the one that serves the app, on the port of `origin`
 * @returns {Promise<CopiesStep>}
 */
export async function recordLab(engine, home, { project, service, origin }) {
  if (!isOn(home)) return { kind: 'off' }
  const failed = why => ({ kind: /** @type {const} */ ('failed'), reason: `Kovo could not write down the containers of this lab: ${why}` })
  const format = `{{.ID}} {{.Label "${SERVICE_LABEL}"}}`
  const listed = await engine.docker(['ps', '--no-trunc', '--filter', `label=${PROJECT_LABEL}=${project}`, '--format', format])
  if (listed.code !== 0) return failed(lastLine(listed))
  const rows = listed.stdout.split('\n').filter(line => line.trim() !== '').map(line => line.trim().split(' '))
  const ids = is => rows.filter(([, name]) => is(name)).map(([id]) => id)
  const [app, ...more] = ids(name => name === service)
  if (app === undefined) return failed(`its service ${service} has no running container`)
  const entry = {
    lab: project,
    app: { container: app, port: Number(new URL(origin).port || 80) },
    services: [...more, ...ids(name => name !== service && !KOVOS.has(name))],
    kovo: ids(name => KOVOS.has(name)),
  }
  const wrote = await changeRecord(engine, home, { without: project, labs: [entry] })
  return wrote.code === 0 ? { kind: 'done' } : failed(lastLine(wrote))
}

/**
 * {@link recordLab} at the end of a boot or a restore that began with {@link takeLabOut}. The lab is ready all the same when
 * one of the two failed: then there are no copies of it.
 * @param {LabEngine} engine @param {string} home @param {CopiesStep} out @param {Parameters<typeof recordLab>[2]} lab
 * @returns {Promise<CopiesWarning[]>}
 */
export async function recordReadyLab(engine, home, out, lab) {
  const step = out.kind === 'failed' ? out : await recordLab(engine, home, lab)
  if (step.kind !== 'failed') return []
  return [{ code: 'lab_copies_not_ready', message: `Scans of this lab run without private copies. ${step.reason}` }]
}

/**
 * For `kovo doctor`: null while there is no gate, else what is wrong with it. `open`: it has more rights or reaches more
 * than it may.
 * @param {string} home @param {Docker} docker @param {string} project
 * @returns {Promise<null | { kind: 'ok' } | { kind: 'not_running', why: string } | { kind: 'open', problems: string[] }>}
 */
export async function inspectGate(home, docker, project) {
  if (!isOn(home)) return null
  const listed = await gateId(docker, project)
  if (listed.code !== 0) return { kind: 'not_running', why: lastLine(listed) }
  const id = listed.stdout.trim()
  if (id === '') return { kind: 'not_running', why: 'its container does not run' }
  const read = await docker(['container', 'inspect', '--format', '{{json .}}', id])
  if (read.code !== 0) return { kind: 'not_running', why: lastLine(read) }
  const { State, HostConfig, Mounts, NetworkSettings } = JSON.parse(read.stdout)
  if (!State.Running || State.Restarting) return { kind: 'not_running', why: 'it keeps stopping' }
  const record = Mounts.find(mount => mount.Destination === GIVEN)
  const networks = Object.keys(NetworkSettings.Networks)
  const problems = [
    HostConfig.Privileged && 'it is privileged',
    !(HostConfig.CapDrop ?? []).includes('ALL') && 'it has capabilities',
    !HostConfig.ReadonlyRootfs && 'it can write to its own files',
    Object.keys(HostConfig.PortBindings ?? {}).length > 0 && 'it has a published port',
    networks.join() !== `${project}_${GATE_NETWORK}` && `it is on the networks ${networks.join(', ')}`,
    record?.RW !== false && 'it can write to the record of the labs',
  ].filter(problem => problem !== false)
  return problems.length > 0 ? { kind: 'open', problems } : { kind: 'ok' }
}
