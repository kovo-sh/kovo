// Private copies of a lab: how the CLI starts, feeds and clears away the lab copy gate (`src/server/runtime/lab-copy-gate/`),
// the one program besides docker-proxy that has the engine's socket. Off for everyone: only `KOVO_LAB_COPIES=1` in the
// environment of the command that starts Kovo turns it on, for Kovo's own tests, and only where the engine runs in a machine
// that is Kovo's alone. The compose file `compose.kovo-lab-copies.yml` in the Kovo home is there while it is on, and nothing
// here asks Docker anything while it is not. `labCopyGate` in `kovo-cli.json` says the same, should that file get lost.
//
//   up            writes the gate's settings and that file, then compose starts the gate beside the server
//   lab boot      takes the lab out of the record before it touches a container, and writes it down once the lab is ready;
//   lab restore   so the record never names a lab that is half there
//   lab down      takes the lab out of the record and has the gate remove its copies
//   stop, down    stop the gate, then run its own clean-up (`recover.ts`), which goes by the gate's journal and by the labels of
//                 what it made; `down` then deletes the two volumes and the file. All that only when the gate and its volumes are
//                 this Kovo home's, and only in Kovo's own machine: in another Docker just the file goes ({@link leaveGate})
//
// What a gate leaves that is gone or lost its journal is put right by `lab-copy-leftovers.mjs`.
//
// The record is on a volume that only the containers of this file mount: read-only in the gate, writable for the moment of a
// write. A volume, and no file of this computer, because Kovo's Linux VM and WSL distro do not share the Kovo home. Every
// write takes a lock and replaces the file whole: `kovo up` brings several labs back at once.
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, rmSync } from 'node:fs'
import { literal } from './lab-egress-gate.mjs'
import { gateId, letLabsGoOn, removeCopyPieces } from './lab-copy-leftovers.mjs'
import { isInEveryLab } from './lab-helpers.mjs'
import { lastLine, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { recordedLabs } from './lab-record.mjs'
import { GATE_IMAGE } from './node-image.mjs'
import { BUNDLED_COPIES, COPIES_NETWORKS, COPIES_VOLUMES, COPY_GATE_SERVICE, stackPaths, writeAtomic, writeState } from './stack-files.mjs'
import { isStackContainer, readEngine, stackVolumeOwner, WORKING_DIR_LABEL } from './stack-owner.mjs'
import { CliError, readState } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {(args: string[], options?: { input?: Buffer }) => Promise<RunResult>} Docker
 * @typedef {{ home: string, project: string, image: string, docker: Docker, onStack: (args: string[]) => Promise<RunResult>,
 *   names: import('./stack-owner.mjs').StackNames, say: (line: string) => void }} StackSide the stack as `stack-engine.mjs` drives
 *   it. `image`: the server's; `onStack`: a compose command on the stack's own files, never on a lab; `names`: the stack as the
 *   engine's compose names it
 * @typedef {{ lab: string, app: { container: string, port: number }, services: string[], kovo: string[] }} RecordedLab the gate's
 *   form (`src/server/runtime/lab-copy-gate/lab-record.ts`)
 * @typedef {{ files: Record<string, string>, without: string | null, labs: RecordedLab[] }} RecordChange `without`: the lab whose
 *   entry goes; `labs`: the entries that come
 * @typedef {{ kind: 'off' } | { kind: 'done' } | { kind: 'failed', reason: string }} CopiesStep `off`: this Kovo makes no copies
 * @typedef {CopiesStep | { kind: 'held', reason: string }} LabOut `held`: the gate may still work on the lab, so its containers must
 *   stay as they are
 * @typedef {import('./lab-news.mjs').FoundAgain<'lab_copies_not_ready'>} CopiesWarning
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
/** On the container that writes the record, with the Kovo home it writes for: it mounts the gate's volume and is no gate. */
const WRITER_LABEL = 'dev.kovo.lab-copies-writer'
const [GATE_NETWORK, REACH_NETWORK] = COPIES_NETWORKS
const [RECORD_VOLUME, STATE_VOLUME] = COPIES_VOLUMES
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

/**
 * Sends the gate one request from inside its own container and prints the answer. It waits for as long as the gate runs: `fetch`
 * would give up by itself after five minutes, and the gate can work on something else for longer.
 */
const ASK = `const fail = error => { console.error(String(error)); process.exit(1) }
process.getBuiltinModule('node:http')
  .request('http://127.0.0.1:${PORT}/', { method: 'POST', agent: false }, answer => {
    let text = ''
    answer.setEncoding('utf8').on('data', part => { text += part }).on('error', fail).on('end', () => console.log(text))
  })
  .on('error', fail)
  .end(process.argv[1])`

/** Whether this Kovo started a gate, and has not seen all of it go since: also when the gate's file is lost. @param {string} home */
export const mayHaveGate = home => hasCopyGate(home) || readState(home).labCopyGate === true

/** Whether this Kovo has a gate. @param {string} home */
export const hasCopyGate = home => existsSync(stackPaths(home).copies)

/** A volume of the gate, unless it is there, as compose would make it: compose and Kovo then take it for the stack's.
 * @param {Docker} docker @param {string} project @param {string} key */
const makeVolume = (docker, project, key) =>
  docker(['volume', 'create', '--label', `${PROJECT_LABEL}=${project}`, '--label', `com.docker.compose.volume=${key}`, `${project}_${key}`])

/** @param {{ docker: Docker, home: string, project: string, image: string }} at `image`: the server's @param {RecordChange} change */
const writeRecord = ({ docker, home, project, image }, change) =>
  docker(
    [
      ...['run', '-i', ...CLOSED, '--label', `${WRITER_LABEL}=${home}`, '-v', `${project}_${RECORD_VOLUME}:${GIVEN}`],
      ...['-w', GIVEN, '--entrypoint', 'flock', image, `${GIVEN}/lock`, 'node', '-e', WRITE],
    ],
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

/** Writes the gate's settings to its volume. @param {StackSide} stack
 * @returns {Promise<{ kind: 'given', files: Record<string, string> } | { kind: 'failed', reason: string }>} */
async function giveSettings(stack) {
  const { project, docker } = stack
  for (const key of COPIES_VOLUMES) {
    const made = await makeVolume(docker, project, key)
    if (made.code !== 0) return { kind: 'failed', reason: `Docker could not make a volume for them: ${lastLine(made)}` }
  }
  const files = givenFiles(project)
  const wrote = await writeRecord(stack, { files, without: null, labs: [] })
  return wrote.code === 0 ? { kind: 'given', files } : { kind: 'failed', reason: `Kovo could not write their settings: ${lastLine(wrote)}` }
}

/**
 * The other Kovo whose gate, or whose volumes of one, have the names this home's would have; null when there is none.
 * @param {StackSide} stack @returns {Promise<string | null>} its folder, or the name of what may be its
 */
async function gateOfAnother({ home, project, names, docker }) {
  const state = await readEngine(docker)
  const isGate = c => c.labels[PROJECT_LABEL] === project && c.labels[SERVICE_LABEL] === COPY_GATE_SERVICE
  const volumes = COPIES_VOLUMES.map(key => `${project}_${key}`)
  const isOurs = c => isStackContainer(c, names) || c.labels[WRITER_LABEL] === home
  const other = state.containers.find(c => !isOurs(c) && (isGate(c) || c.volumes.some(name => volumes.includes(name))))
  if (other !== undefined) return other.labels[WORKING_DIR_LABEL] ?? other.name
  const unproven = state.volumes.find(v => volumes.includes(v.name) && stackVolumeOwner(v, state, names) !== 'ours')
  return unproven === undefined ? null : `the volume ${unproven.name}`
}

/**
 * Before a start or a stop: when the file of a gate that Kovo started is lost, write it again. All that ends a gate goes by it.
 * @param {StackSide} stack
 */
export async function findLostGate(stack) {
  if (hasCopyGate(stack.home) || !mayHaveGate(stack.home) || (await gateOfAnother(stack)) !== null) return
  writeAtomic(stackPaths(stack.home).copies, renderCopiesFile(stack.image, givenFiles(stack.project)))
}

/**
 * Before a stack command in a Docker that is not a machine of Kovo's own: there is no gate in it, and none may start, so the
 * gate's file goes. `labCopyGate` stays: the gate is still in Kovo's machine, and {@link findLostGate} finds it once Kovo is back
 * there (a user of Docker Desktop who quits it, say).
 * @param {string} home
 */
export function leaveGate(home) {
  if (!hasCopyGate(home)) return
  writeState(home, { labCopyGate: true })
  rmSync(stackPaths(home).copies, { force: true })
}

/** Makes what the gate needs. @param {StackSide} stack @returns {Promise<string | null>} why there can be no gate */
async function prepareGate(stack) {
  const { home, image, docker } = stack
  const other = await gateOfAnother(stack)
  if (other !== null) return `another Kovo has them in this Docker under the same names (${other})`
  // `recover.ts` came last, so an image that has it has the whole gate.
  const look = await docker(['run', ...CLOSED, '--entrypoint', 'test', image, '-f', `${GATE_PROGRAMS}/recover.ts`])
  if (look.code === 1) return `the server image ${image} is older than they are`
  if (look.code !== 0) return `Kovo could not look into the server image ${image}: ${lastLine(look)}`
  const given = await giveSettings(stack)
  if (given.kind === 'failed') return given.reason
  writeState(home, { labCopyGate: true })
  writeAtomic(stackPaths(home).copies, renderCopiesFile(image, given.files))
  return null
}

/**
 * Before `compose up`: turn the gate on or off. What stands in the way of it is said, and Kovo starts without it.
 * @param {StackSide} stack
 * @param {{ wanted: boolean, ownMachine: boolean, turnOff: () => Promise<void> }} how `ownMachine`: the engine runs in a machine
 *   that is Kovo's alone; `turnOff`: a whole `down` of the stack, which leaves nothing of the gate
 * @returns {Promise<boolean>} whether the stack starts with a gate
 */
export async function settleCopies(stack, { wanted, ownMachine, turnOff }) {
  if (wanted) {
    const why = ownMachine
      ? await prepareGate(stack)
      : "they are only offered in Kovo's own sandbox (on Windows, in the Mac VM and in Kovo's Linux VM), and Kovo uses another Docker here"
    if (why === null) return true
    stack.say(`[kovo] No private copies of labs: ${why}. Kovo starts as usual, without them.`)
  }
  if (!hasCopyGate(stack.home)) return false
  await turnOff()
  if (hasCopyGate(stack.home)) {
    throw new CliError('Kovo did not start: private copies of labs are turned off, and it could not remove those that are there.', {
      hint: 'Run `kovo down`, then start Kovo again.',
    })
  }
  return false
}

/**
 * Before the stack stops: stop the gate, let a lab go on that it had paused, and remove every copy.
 * @param {StackSide} stack @returns {Promise<'off' | 'cleared' | 'left' | 'not_ours'>} `left`: something stays, and so does the
 *   gate's journal; `not_ours`: the gate under this name, or its journal, is another Kovo's, so nothing was touched
 */
export async function clearCopies(stack) {
  const { home, onStack, say } = stack
  if (!hasCopyGate(home)) return 'off'
  const other = await gateOfAnother(stack)
  if (other !== null) {
    say(`[kovo] Kovo left the private copies of labs in this Docker alone: they may be another Kovo's (${other}).`)
    return 'not_ours'
  }
  const stopped = await onStack(['stop', COPY_GATE_SERVICE])
  const recover = async () => {
    // Its volumes may be gone, and without settings the clean-up could never end well. If this fails, the clean-up says why.
    await giveSettings(stack)
    return onStack(['run', '--rm', '--no-deps', '-T', COPY_GATE_SERVICE, 'node', `${GATE_PROGRAMS}/recover.ts`, SETTINGS])
  }
  const cleared = stopped.code === 0 ? await recover() : stopped
  if (cleared.code === 0) return 'cleared'
  say(`[kovo] Kovo could not remove the private copies of your labs: ${lastLine(cleared)}. The next \`kovo down\` tries again.`)
  return 'left'
}

/** After a `down` that had {@link clearCopies} clear everything: nothing of the gate stays. @param {StackSide} stack */
export async function forgetGate({ home, project, docker, say }) {
  const gone = await docker(['volume', 'rm', '-f', ...COPIES_VOLUMES.map(key => `${project}_${key}`)])
  if (gone.code === 0) {
    rmSync(stackPaths(home).copies, { force: true })
    writeState(home, { labCopyGate: false })
  } else say(`[kovo] Kovo could not delete the volumes of its private copies: ${lastLine(gone)}. The next \`kovo down\` tries again.`)
}

/** The record as a lab command changes it. @param {LabEngine} engine @param {string} home @param {Omit<RecordChange, 'files'>} change */
const changeRecord = ({ docker, kovoProject }, home, change) =>
  writeRecord({ docker, home, project: kovoProject, image: readState(home).kovoImage }, { files: {}, ...change })

/** The lab's entry goes. Without the volume there is no record, and nothing starts: this may be a Docker that never had a gate.
 * @param {LabEngine} engine @param {string} home @param {string} project the lab's */
async function dropEntry(engine, home, project) {
  const labels = [`${PROJECT_LABEL}=${engine.kovoProject}`, `com.docker.compose.volume=${RECORD_VOLUME}`]
  const there = await engine.docker(['volume', 'ls', '-q', ...labels.flatMap(label => ['--filter', `label=${label}`])])
  if (there.code !== 0 || there.stdout.trim() === '') return there
  return changeRecord(engine, home, { without: project, labs: [] })
}

/**
 * Take a lab out: the gate makes no copy of it any more, and removes those it made. The gate answers after the request it
 * works on, so no copy of this lab is under way when this settles, unless the answer is `held`.
 *
 * A gate that gives no answer, or that Kovo cannot keep from this lab because the record cannot be written, is stopped: it then
 * ends what it works on and lets the lab go on. It starts again only when the lab is out of the record.
 * @param {LabEngine} engine @param {string} home @param {string} project the lab's @returns {Promise<LabOut>}
 */
export async function takeLabOut(engine, home, project) {
  if (!mayHaveGate(home)) return { kind: 'off' }
  const { docker, kovoProject } = engine
  const failed = why => ({ kind: /** @type {const} */ ('failed'), reason: `Kovo could not remove the private copies of this lab: ${why}` })
  const held = why => ({ kind: /** @type {const} */ ('held'),
    reason: `Kovo left the lab as it is, because a private copy of it may be under way and Kovo could not end that: ${why}` })
  const wrote = await dropEntry(engine, home, project)
  const gate = await gateId(docker, kovoProject)
  if (gate.code !== 0) return held(lastLine(gate))
  const id = gate.stdout.trim()
  if (id !== '' && wrote.code === 0) {
    const asked = await docker(['exec', id, 'node', '-e', ASK, JSON.stringify({ kind: 'remove', what: { kind: 'lab', lab: project } })])
    if (asked.code === 0) {
      const answer = JSON.parse(asked.stdout)
      return answer.kind === 'removed' ? { kind: 'done' } : failed(answer.reason)
    }
  }
  if (id !== '') {
    const stopped = await docker(['stop', id])
    const left = stopped.code === 0 ? null : await gateId(docker, kovoProject)
    if (left !== null && (left.code !== 0 || left.stdout.trim() !== '')) return held(lastLine(stopped))
  }
  // A gate that stopped as it should has left no lab standing still. One that was killed or removed may have: this lab, or, when it
  // was stopped just now, the one it worked on.
  const labs = id === '' ? [project] : [project, ...recordedLabs(home)]
  for (const step of [await letLabsGoOn(docker, labs), await removeCopyPieces(docker, async lab => lab === project)])
    if (step.kind === 'failed') return failed(step.reason)
  if (wrote.code !== 0) {
    const off = id === '' ? '' : '. So Kovo stopped the program that makes them, for every lab, until the next `kovo up`'
    return failed(`its record could not be written: ${lastLine(wrote)}${off}`)
  }
  const again = id === '' ? null : await docker(['start', id])
  return again === null || again.code === 0 ? { kind: 'done' } : failed(`their program did not start again: ${lastLine(again)}`)
}

/**
 * Write down which containers a lab that is ready consists of.
 * @param {LabEngine} engine @param {string} home
 * @param {{ project: string, service: string, origin: string }} lab `service`: the one that serves the app, on the port of `origin`
 * @returns {Promise<CopiesStep>}
 */
export async function recordLab(engine, home, { project, service, origin }) {
  if (!hasCopyGate(home)) return { kind: 'off' }
  const failed = why => ({ kind: /** @type {const} */ ('failed'), reason: `Kovo could not write down the containers of this lab: ${why}` })
  const format = `{{.ID}} {{.Label "${SERVICE_LABEL}"}}`
  const listed = await engine.docker(['ps', '--no-trunc', '--filter', `label=${PROJECT_LABEL}=${project}`, '--format', format])
  if (listed.code !== 0) return failed(lastLine(listed))
  const rows = listed.stdout.split('\n').filter(line => line.trim() !== '').map(line => line.trim().split(' '))
  const ids = is => rows.filter(([, name]) => is(name)).map(([id]) => id)
  const [app, ...more] = ids(name => name === service)
  if (app === undefined) return failed(`its service ${service} has no running container`)
  // A copy does without what is in every lab: the gate only pauses that. It cannot do without Kovo's copy of a vendor, which it cannot
  // copy yet either, so that one is a service like the app's and the gate refuses the lab.
  const entry = {
    lab: project,
    app: { container: app, port: Number(new URL(origin).port || 80) },
    services: [...more, ...ids(name => name !== service && !isInEveryLab(name))],
    kovo: ids(isInEveryLab),
  }
  const made = await makeVolume(engine.docker, engine.kovoProject, RECORD_VOLUME)
  const wrote = made.code === 0 ? await changeRecord(engine, home, { without: project, labs: [entry] }) : made
  return wrote.code === 0 ? { kind: 'done' } : failed(lastLine(wrote))
}

/**
 * {@link recordLab} at the end of a boot or a restore that began with {@link takeLabOut}. The lab is ready all the same when
 * one of the two failed. What failed may have left the lab in the record, so it is taken out again before the user is told that
 * there are no copies of it.
 * @param {LabEngine} engine @param {string} home @param {CopiesStep} out @param {Parameters<typeof recordLab>[2]} lab
 * @returns {Promise<CopiesWarning[]>}
 */
export async function recordReadyLab(engine, home, out, lab) {
  const step = out.kind === 'failed' ? out : await recordLab(engine, home, lab)
  if (step.kind !== 'failed') return []
  const again = await takeLabOut(engine, home, lab.project)
  const message = again.kind === 'held'
    ? `Scans of this lab may still make private copies of it. ${again.reason}`
    : `Scans of this lab run without private copies. ${step.reason}`
  return [{ code: 'lab_copies_not_ready', message }]
}

/**
 * For `kovo doctor`: null while there is no gate, else what is wrong with it. `open`: it has more rights or reaches more
 * than it may.
 * @param {string} home @param {Docker} docker @param {string} project
 * @returns {Promise<null | { kind: 'ok' } | { kind: 'not_running', why: string } | { kind: 'open', problems: string[] }>}
 */
export async function inspectGate(home, docker, project) {
  if (!hasCopyGate(home)) return null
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
