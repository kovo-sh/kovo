// What the lab copy gate can leave behind when it was killed, removed, or lost its journal: a lab that stands still, and pieces
// of private copies. The gate's own clean-up (`recover.ts`) needs the gate's image and volumes; this one needs only the engine, and
// runs only while no gate of this Kovo does: a gate that runs lets its labs go on itself.
//
//   a paused lab      every container of a lab that this Kovo home has a record of goes on
//   pieces of copies  whatever has both the gate's label and a name only the gate gives, of a lab this home has a record of. A lab
//                     without a record is this home's too while no other Kovo is on the engine (as in `lab-scope.mjs`)
import { LAB_PROJECT_PREFIX, lastLine, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { recordedLabs } from './lab-record.mjs'
import { COPY_GATE_SERVICE } from './stack-files.mjs'
import { kovoBeside, readEngine } from './stack-owner.mjs'
import { isQuestion } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').RunResult} RunResult
 * @typedef {(args: string[]) => Promise<RunResult>} Docker
 * @typedef {{ home: string, docker: Docker, project: string, names: import('./stack-owner.mjs').StackNames,
 *   say: (line: string) => void }} Leftovers `project`: the stack's; `names`: the stack as the engine's compose names it
 * @typedef {{ kind: 'done' } | { kind: 'failed', reason: string }} Cleared
 */

/** On everything the gate makes (`COPY_LABEL` in `src/server/runtime/lab-copy-gate/workshop.ts`), with the lab's compose project as its value. */
export const LAB_COPY_LABEL = 'sh.kovo.lab-copy'
/** Every name the gate gives (`Workshop`): its prefix, 32 hex digits it drew, and what the thing is. */
const COPY_NAME = /^kovo-copy-[0-9a-f]{32}-[a-z0-9-]+$/

/** What the gate makes, and how Docker lists and removes it. Containers first: they hold the rest. */
const KINDS = [
  { list: ['ps', '-a'], name: '{{.Names}}', remove: ['rm', '-f', '-v'] },
  { list: ['network', 'ls'], name: '{{.Name}}', remove: ['network', 'rm'] },
  { list: ['volume', 'ls'], name: '{{.Name}}', remove: ['volume', 'rm', '-f'] },
  // Its parent is the lab's own image: that one stays.
  { list: ['image', 'ls'], name: '{{.Repository}}', remove: ['image', 'rm', '-f', '--no-prune'] },
]

const rowsOf = text => text.split('\n').filter(line => line.trim() !== '').map(line => line.trim().split(' '))

/** The gate's container while it runs. @param {Docker} docker @param {string} project the stack's */
export const gateId = (docker, project) =>
  docker(['ps', '-q', ...[`${PROJECT_LABEL}=${project}`, `${SERVICE_LABEL}=${COPY_GATE_SERVICE}`, 'com.docker.compose.oneoff=False']
    .flatMap(label => ['--filter', `label=${label}`])])

/**
 * The containers of these labs that stand still.
 * @param {Docker} docker @param {string[]} labs compose projects
 * @returns {Promise<{ listed: RunResult, paused: { id: string, lab: string }[] }>}
 */
export async function pausedContainers(docker, labs) {
  const format = `{{.ID}} {{.Label "${PROJECT_LABEL}"}}`
  const listed = await docker(['ps', '--no-trunc', '--filter', 'status=paused', '--format', format])
  return { listed, paused: rowsOf(listed.stdout).map(([id, lab = '']) => ({ id, lab })).filter(({ lab }) => labs.includes(lab)) }
}

/**
 * Let every container of these labs go on that stands still.
 * @param {Docker} docker @param {string[]} labs compose projects @returns {Promise<Cleared>}
 */
export async function letLabsGoOn(docker, labs) {
  const { listed, paused } = await pausedContainers(docker, labs)
  if (listed.code !== 0) return { kind: 'failed', reason: lastLine(listed) }
  if (paused.length === 0) return { kind: 'done' }
  const unpaused = await docker(['unpause', ...paused.map(({ id }) => id)])
  if (unpaused.code === 0) return { kind: 'done' }
  // One of them may have gone on, or gone away, in the meantime.
  const still = await pausedContainers(docker, labs)
  return still.listed.code === 0 && still.paused.length === 0 ? { kind: 'done' } : { kind: 'failed', reason: lastLine(unpaused) }
}

/**
 * Remove the pieces of copies `isOurs` says yes to, by the lab their label names.
 * @param {Docker} docker @param {(lab: string) => Promise<boolean>} isOurs @returns {Promise<Cleared>} the first failure, after all was tried
 */
export async function removeCopyPieces(docker, isOurs) {
  /** @type {string | null} */
  let failure = null
  for (const { list, name, remove } of KINDS) {
    // Docker's list of images shows no labels.
    const isImage = list[0] === 'image'
    const format = isImage ? name : `${name} {{.Label "${LAB_COPY_LABEL}"}}`
    const listed = await docker([...list, '--filter', `label=${LAB_COPY_LABEL}`, '--format', format])
    if (listed.code !== 0) {
      failure ??= lastLine(listed)
      continue
    }
    const pieces = []
    for (const [piece, lab = ''] of rowsOf(listed.stdout))
      if (COPY_NAME.test(piece) && (await isOurs(isImage ? await imageLab(docker, piece) : lab))) pieces.push(piece)
    if (pieces.length === 0) continue
    const removed = await docker([...remove, ...pieces])
    if (removed.code !== 0) failure ??= lastLine(removed)
  }
  return failure === null ? { kind: 'done' } : { kind: 'failed', reason: failure }
}

/** The lab an image's label names; '' when it names none. @param {Docker} docker @param {string} image */
async function imageLab(docker, image) {
  const read = await docker(['image', 'inspect', '--format', `{{index .Config.Labels "${LAB_COPY_LABEL}"}}`, image])
  return read.code === 0 ? read.stdout.trim() : ''
}

/**
 * Put right what a gate left that is gone or lost its journal. It throws only a question for the user, so a stop of the stack never ends
 * here for another reason; what it could not do is said.
 * @param {Leftovers} stack @returns {Promise<boolean>} whether nothing of this Kovo's is left
 */
export async function clearLeftovers({ home, docker, project, names, say }) {
  const labs = recordedLabs(home)
  const gate = await gateId(docker, project)
  if (gate.code === 0 && gate.stdout.trim() !== '') return false
  const running = await letLabsGoOn(docker, labs)
  if (running.kind === 'failed')
    say(`[kovo] Kovo could not see to it that no lab stands still: ${running.reason}. \`docker unpause <container>\` lets one go on.`)
  /** @type {Promise<string | null> | undefined} */
  let beside
  const isOurs = async lab => {
    if (labs.includes(lab)) return true
    if (!lab.startsWith(LAB_PROJECT_PREFIX)) return false
    beside ??= readEngine(docker).then(state => kovoBeside(state, names))
    return (await beside) === null
  }
  const removed = await removeCopyPieces(docker, isOurs).catch(error => {
    if (isQuestion(error)) throw error
    return { kind: /** @type {const} */ ('failed'), reason: error.message }
  })
  if (removed.kind === 'failed') say(`[kovo] Kovo could not remove what is left of private copies of your labs: ${removed.reason}`)
  return running.kind === 'done' && removed.kind === 'done'
}
