// The Docker part of `kovo uninstall`. Without `--purge` the labs stop, and stay with their data (`keepLabs`), and
// what stays in a Docker of the user's is listed (`report.kept`).
//
// The rest is for `--purge`. Kovo's own sandbox goes with its whole disk (`runtimeFor(...).cleanup`), so there the stack only
// has to stop. In a Docker the user already had, Kovo removes its things one by one:
//
//   stop      the stack's containers stop but stay (removing the stack first would leave the data volume behind: a lab's
//             containers still use it, and `docker compose down --volumes` then keeps the volume and exits 0). When Kovo's own
//             engine does not work, nothing is stopped, and the sandbox is deleted all the same
//   labs      every lab; beside another Kovo only those this one has a record of (`lab-scope.mjs`), and the rest are named
//   data      the other containers, the stack, its networks and its volumes; then Kovo asks the engine what is left. What
//             only has the project name of the stack (a project of the user's) stays and is named
//   images    what Kovo built or publishes; an image that may be the user's is only named
//
// The Docker on this computer is also checked when the stack did not run in it, or was never started: an earlier Kovo may
// have left its data there.
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import {
  containerOwner, engineTime, imagesKovoUsed, isKovoImage, isOtherLabImage, isProxyImage, isSharedVolume, kovoSince, networkOwner,
  otherKovo, readImages, volumeOwner,
} from './docker-leftovers.mjs'
import { redactText } from './fix-prompt.mjs'
import { labEngine, sandboxOf } from './lab-engine.mjs'
import { rememberedLabFolders } from './lab-folders.mjs'
import { lastLine } from './lab-network.mjs'
import { recordedLabs } from './lab-record.mjs'
import { ALL_LABS, inScope, keptLabsNote, labProjectOf, labScope, labsDown } from './lab-scope.mjs'
import { stopAndKeepLabs } from './lab-stop.mjs'
import { systemDocker } from './runtime/index.mjs'
import { sandboxLeft, usersDockerLeft } from './sandbox-left.mjs'
import { loadSetupState } from './setup-state.mjs'
import { compose, dockerFailure, isOwnEngine, runStackDocker, stackRuntime } from './stack-engine.mjs'
import { dataVolumeName, pulledImages, stackPaths } from './stack-files.mjs'
import { isForeign, isKovoLabelled, isStackContainer, leftAloneNote, onlyOtherKovo, readEngine, stackThings } from './stack-owner.mjs'
import { lastEngine } from './stack-started.mjs'
import { printedCommand } from './user-command.mjs'
import { commandOnPath, isQuestion } from './util.mjs'

/** @param {StepResult} result */
export const isFailure = result => result.kind === 'failed' || result.kind === 'left_behind'

/**
 * @typedef {import('./docker-leftovers.mjs').Docker} Docker
 * @typedef {import('./docker-leftovers.mjs').Image} Image
 * @typedef {import('./uninstall.mjs').StepResult} StepResult
 * @typedef {import('./uninstall.mjs').Fix} Fix
 * @typedef {import('./docker-leftovers.mjs').KovoNames} KovoNames
 * @typedef {{ docker: Docker, labs: import('./lab-network.mjs').LabEngine, names: KovoNames, command: (args: string[]) => string,
 *   down: (() => Promise<{ code: number, stdout: string, stderr: string }>) | null, ran: Set<string>, since: number }} Target
 *   a Docker engine that is not Kovo's own. `names`: with the labs there that are this Kovo's; `command`: a docker command for
 *   the user to run on it; `down`: removes the stack, null when this engine has no stack files; `ran`: the images Kovo's
 *   containers ran; `since`: `kovoSince`
 * @typedef {{ name: string, size: string }} KeptImage
 * @typedef {{ kind: 'volumes', of: 'kovo' | 'labs', names: string[], remove: string[][] }
 *   | { kind: 'look_for', volumes: string[], labs: string[] } | { kind: 'other_kovo', folder: string }} KeptInDocker
 *   What a plain uninstall leaves in the user's Docker. `volumes`: those that are there and Kovo's own, of Kovo itself or of its
 *   labs; `remove`: the commands that delete them, in order. `look_for`: Docker did not say, so these may be there: the volumes by name,
 *   and those with the name of one of these labs in theirs. `other_kovo`: what the Kovo from `folder` uses is not named
 * @typedef {{ keptImages: KeptImage[], notes: string[], kept: KeptInDocker[] | null }} DockerReport `notes`: sentences for the user
 *   about what stays; `kept`: null unless a plain uninstall found that Kovo ran in the user's Docker
 */

/** @type {StepResult} */
export const DOCKER_GONE = Object.freeze({
  kind: 'skipped',
  reason: 'The Docker that Kovo ran in is no longer on this computer, so nothing of Kovo runs there.',
})

/**
 * What to add to the message that the user's Docker does not answer, when no docker program is there but a folder of it is.
 * @param {Awaited<ReturnType<typeof usersDockerLeft>>} left
 */
export const removedForGood = left => (left?.kind !== 'reused_down' || left.trace.kind !== 'folder' ? ''
  : ` If you removed that Docker for good: its folder ${left.trace.folder} is still there, and Kovo uninstalls once that folder is gone too.`)

/** Written once Kovo's own sandbox is deleted, so that a retry does not take the user's Docker for the one Kovo used. */
export const OWN_ENGINE_REMOVED = 'own-engine-removed'

/** @param {number} bytes */
export const sizeText = bytes => (bytes >= 1e9 ? `${(bytes / 1e9).toFixed(1)} GB` : `${Math.max(1, Math.round(bytes / 1e6))} MB`)
/** What `docker image rm` takes: the names, else the short id. @param {Image} image */
const imageRefs = image => (image.tags.length > 0 ? image.tags : [image.id.replace(/^sha256:/, '').slice(0, 12)])
/** @param {Image} image */
const imageName = image => image.tags[0] ?? `${image.digests[0]?.split('@')[0] ?? 'an image without a name'} (${imageRefs(image)[0]})`
/** @param {Image} image @returns {KeptImage} */
const kept = image => ({ name: imageName(image), size: sizeText(image.size) })
const listed = images => images.map(kept).map(({ name, size }) => `${name}, ${size}`).join('; ')

/**
 * The arguments of a docker command for the user to run on the engine Kovo uses.
 * @param {Awaited<ReturnType<typeof stackRuntime>>} runtime @param {string[]} args
 */
const argsOn = (runtime, args) => ['dockerHost' in runtime && runtime.dockerHost ? ['-H', runtime.dockerHost] : [], args].flat()

/** What the user reads about the labs a plain uninstall kept. @param {import('./lab-stop.mjs').KeptLab[]} labs at least one */
function labsKeptNote(labs) {
  const names = labs.map(({ project, repo }) => `the lab ${repo === null ? project : `of ${repo}`}`).join(', ')
  const its = labs.length === 1 ? 'its' : 'their'
  return `Stopped, and kept with ${its} data: ${names}. Install Kovo again and choose the same app to start its lab with that data.`
}

/**
 * The Docker steps of one uninstall; those of a purge in the order they run. `ownedRuntime`: Kovo has installed its own sandbox here.
 * @param {ReturnType<typeof import('./util.mjs').createContext>} ctx
 * @param {{ home: string, config: ReturnType<typeof import('./stack-engine.mjs').resolveStackConfig>, ownedRuntime: boolean }} input
 */
export function dockerPurge(ctx, { home, config, ownedRuntime }) {
  const names = { home, project: config.project, kovoImage: config.kovoImage, workerImage: config.workerImage }
  const volume = dataVolumeName(config.project)
  const hasStack = existsSync(stackPaths(home).compose)
  /** @type {Target | null} the one Docker to clean that is not Kovo's own: the stack's, else the one on this computer */
  let target = null
  /** @type {DockerReport} */
  const report = { keptImages: [], notes: [], kept: null }
  /** @type {Set<string>} the volumes that the stack's containers showed to be Kovo's, while they were there */
  const proven = new Set()
  /** Whether the stack ran in Kovo's own sandbox. */
  let own = ownedRuntime || existsSync(join(home, OWN_ENGINE_REMOVED))
  /** Whether Kovo's own engine does not work: its stack and labs cannot be stopped, and go with the sandbox. */
  let ownIsBroken = false
  /** Whether the user's Docker that Kovo ran in is no longer on this computer. */
  let dockerGone = false
  let leftBehind = false

  /** @param {unknown} error @param {Awaited<ReturnType<typeof usersDockerLeft>>} [left] @returns {StepResult} */
  const unreachable = (error, left = null) => ({
    kind: 'failed',
    detail: redactText(error?.message ?? error, { max: Number.POSITIVE_INFINITY }).replace(/\.$/, '') +
      `. Kovo's data may still be in that Docker: the volume ${volume} holds its database and the saved sign-ins of your test accounts. Start that Docker, then ` +
      'run `kovo uninstall --purge --json` again to delete it.' + removedForGood(left),
  })

  /** @param {Omit<Target, 'names' | 'ran' | 'since'>} engine @param {import('./docker-leftovers.mjs').EngineState} state */
  const addTarget = async (engine, state) => {
    const scoped = { ...names, labs: labScope(state, names) }
    const ours = state.containers.filter(c => containerOwner(c, state, scoped) === 'ours')
    const since = kovoSince(state, await readImages(engine.docker), scoped)
    target = { ...engine, names: scoped, ran: new Set(ours.map(c => c.image)), since }
  }

  /**
   * Another Kovo with the same names on this engine: its containers and volumes cannot be told from this one's by a compose
   * command, so nothing there is stopped or removed. Null when there is none, or when this Kovo has containers there too:
   * then every thing is judged on its own.
   * @param {import('./docker-leftovers.mjs').EngineState} state @returns {StepResult | null}
   */
  const leaveToOther = state => {
    const other = onlyOtherKovo(state, names)
    if (other === null) return null
    report.notes.push(`Another Kovo, from ${other}, uses the Docker on this computer, so its data there was left alone.`)
    return { kind: 'skipped', reason: `Another Kovo (${other}) uses this Docker.` }
  }

  /**
   * Look for an earlier Kovo's things in this computer's own Docker. `required`: it is the only place Kovo's data can be, so
   * a Docker that does not answer fails the purge.
   * @param {boolean} required @returns {Promise<StepResult>}
   */
  const addSystemDocker = async required => {
    if (!commandOnPath('docker', ctx.env)) {
      const left = required ? await usersDockerLeft(ctx, home) : null
      if (left?.kind === 'reused_down' && left.trace.kind !== 'none') return unreachable(new Error(left.cause), left)
      return { kind: 'skipped', reason: 'No stack files found, and no Docker on this computer.' }
    }
    const { dockerArgv } = systemDocker()
    const run = (args, options = {}) => {
      const [command, ...argv] = dockerArgv(args)
      return ctx.runner(command, argv, { env: ctx.env, ...options })
    }
    const command = args => printedCommand('docker', args, ctx)
    try {
      const answer = await run(['version', '--format', '{{.Server.Version}}'])
      if (answer.code !== 0) throw new Error(`The Docker on this computer did not answer: ${lastLine(answer)}`)
      const state = await readEngine(run)
      const left = leaveToOther(state)
      if (left !== null) return left
      const compose = (args, options) => run(['compose', ...args], options)
      const labs = { kovoProject: config.project, kovoPort: config.port, docker: run, compose, sandbox: sandboxOf(ctx) }
      await addTarget({ docker: run, labs, command, down: null }, state)
      return { kind: 'done', detail: 'Checked the Docker on this computer for an earlier Kovo.' }
    } catch (error) {
      if (required) return unreachable(error)
      report.notes.push(
        'The Docker on this computer did not answer, so Kovo could not check it. Only if you used Kovo with that Docker before: ' +
        `start it, and delete Kovo's old data with \`${command(['volume', 'rm', volume])}\`.`)
      return { kind: 'skipped', reason: 'The Docker on this computer did not answer.' }
    }
  }

  /**
   * Whether the engine that does not start is Kovo's own, so that deleting the sandbox deletes everything Kovo has in it. Not when
   * Kovo last ran in the user's Docker: its data may still be there. An install that never got as far as recording its engine
   * counts by the sandbox it made.
   */
  const ranInOwnSandbox = async () => {
    const state = loadSetupState(home, ctx.now())
    const engine = lastEngine(home, state)
    if (engine === null) return ownedRuntime
    return isOwnEngine({ engine }) && (ownedRuntime || (await sandboxLeft(ctx, home, state)).kind === 'gone')
  }

  /** @returns {Promise<StepResult>} */
  const stop = async () => {
    if (!hasStack) return addSystemDocker(!own)
    let started = false
    try {
      const runtime = await stackRuntime(ctx, config)
      own = isOwnEngine(runtime)
      started = true
      const docker = (args, options) => runStackDocker(ctx, config, args, options)
      // Before the stop: Compose goes by the project name, so it would stop the other Kovo's containers.
      const state = own ? null : await readEngine(docker)
      const left = state === null ? null : leaveToOther(state)
      if (left !== null) return left
      const stopped = await compose(ctx, config, ['stop'])
      if (stopped.code !== 0) throw dockerFailure('`docker compose stop`', stopped)
      if (state !== null) {
        await addTarget({
          docker,
          labs: labEngine(ctx, home),
          command: args => printedCommand('docker', argsOn(runtime, args), ctx),
          down: () => compose(ctx, config, ['down', '--volumes']),
        }, state)
      }
    } catch (error) {
      const left = started ? null : await usersDockerLeft(ctx, home)
      if (left?.kind === 'gone') {
        dockerGone = true
        own = false
        return DOCKER_GONE
      }
      // An engine that started says itself whose it is.
      if (!(started ? own : await ranInOwnSandbox())) {
        if (isQuestion(error)) throw error
        return unreachable(error, left)
      }
      own = ownIsBroken = true
      await addSystemDocker(false)
      const why = redactText(error?.message ?? error, { max: Number.POSITIVE_INFINITY })
      // The question before a start of it has no use: all in it goes, and nothing has to run for that.
      if (isQuestion(error)) return { kind: 'skipped', reason: "Kovo's own sandbox is deleted without starting it." }
      return { kind: 'skipped', reason: `Kovo's own sandbox does not work, so it is deleted without stopping Kovo in it first. (${why})` }
    }
    if (own) await addSystemDocker(false)
    return { kind: 'done', detail: 'Stopped the Kovo stack.' }
  }

  /**
   * What the labs step says, with the labs that stay named in it and in the report.
   * @param {import('./lab-scope.mjs').LabScope} scope @param {{ kind: 'down' | 'failed', reason?: string }[]} results
   * @param {string[]} broken why labs could not be removed @returns {StepResult}
   */
  const labsResult = (scope, results, broken) => {
    const note = keptLabsNote(scope)
    if (note !== null) report.notes.push(note)
    if (broken.length > 0) return { kind: 'failed', detail: redactText(broken.join(' ')) }
    const removed = results.filter(r => r.kind === 'down').length
    if (removed > 0) return { kind: 'done', detail: `Removed ${removed} lab(s).${note === null ? '' : ` ${note}`}` }
    return { kind: 'skipped', reason: note === null ? 'No labs were running.' : `This Kovo had no lab to remove. ${note}` }
  }

  /** @returns {KeptInDocker[]} */
  const lookFor = () => [{
    kind: 'look_for',
    volumes: [volume, config.scratchVolume],
    labs: [...new Set([...rememberedLabFolders(home).map(({ project }) => project), ...recordedLabs(home)])],
  }]

  /**
   * Before an uninstall without `--purge` removes the stack's containers: which volumes they show to be Kovo's.
   * @param {typeof ctx} quiet
   */
  const beforeDown = async quiet => {
    own = isOwnEngine(await stackRuntime(quiet, config))
    if (own) return
    // Until `keepLabs` has read what is left.
    report.kept = lookFor()
    const state = await readEngine(args => runStackDocker(quiet, config, args))
    const scoped = { ...names, labs: ALL_LABS }
    for (const v of state.volumes) if (volumeOwner(v, state, scoped) === 'ours') proven.add(v.name)
  }

  /**
   * The stack of an uninstall without `--purge` did not stop. Without a sandbox of Kovo's own it can only be in the user's Docker.
   * @param {Awaited<ReturnType<typeof usersDockerLeft>>} left
   */
  const notDown = left => {
    if (left !== null || !own) report.kept = left?.kind === 'gone' ? [] : lookFor()
  }

  /** Only another Kovo is in this Docker. @param {string} folder */
  const onlyOther = folder => {
    report.kept = [{ kind: 'other_kovo', folder }]
  }

  /**
   * What stays in the user's Docker, once the stack is down.
   * @param {Awaited<ReturnType<typeof stackRuntime>>} runtime @param {import('./docker-leftovers.mjs').EngineState} state
   * @param {import('./lab-scope.mjs').LabScope} scope @returns {KeptInDocker[]}
   */
  const keptIn = (runtime, state, scope) => {
    const scoped = { ...names, labs: scope }
    const ofLab = thing => {
      const lab = labProjectOf(thing)
      return lab !== undefined && inScope(scope, own => own === lab)
    }
    const isStacks = v => {
      if (labProjectOf(v) !== undefined || isSharedVolume(v)) return false
      const owner = volumeOwner(v, state, scoped)
      return owner === 'ours' || (owner === 'unsure' && proven.has(v.name))
    }
    const namesOf = things => things.map(({ name }) => name)
    // Plain Docker commands with every name in them. `docker compose -p <lab> down` would first read the `.env` of whatever folder the
    // user runs it in: it quotes a broken line of it, and takes settings such as COMPOSE_FILE from it. It would also leave the build
    // cache, and the builder and the gate of a build that was cut off.
    /** @param {string[]} rm @param {string[]} things */
    const removal = (rm, things) => (things.length === 0 ? [] : [['docker', ...argsOn(runtime, [...rm, ...things])]])
    // In this order: Docker keeps a network or a volume that a container still uses.
    /** @param {'kovo' | 'labs'} of @param {{ containers: string[], networks: string[], volumes: string[] }} left @returns {KeptInDocker[]} */
    const item = (of, { containers, networks, volumes }) => {
      const remove = [
        ...removal(['rm', '-f', '-v'], containers), ...removal(['network', 'rm'], networks), ...removal(['volume', 'rm'], volumes),
      ]
      return remove.length === 0 ? [] : [{ kind: 'volumes', of, names: volumes, remove }]
    }
    const stacks = namesOf(state.volumes.filter(isStacks))
    // A scan that was cut off can have left its worker.
    const holders = state.containers.filter(c =>
      labProjectOf(c) === undefined && containerOwner(c, state, scoped) === 'ours' && c.volumes.some(name => stacks.includes(name)))
    const other = otherKovo(state, names)
    return [
      // The labs first: one of their containers can use a volume of the stack.
      ...item('labs', {
        containers: namesOf(state.containers.filter(ofLab)),
        networks: namesOf(state.networks.filter(ofLab)),
        volumes: namesOf(state.volumes.filter(v => ofLab(v) || (isSharedVolume(v) && volumeOwner(v, state, scoped) === 'ours'))),
      }),
      ...item('kovo', { containers: namesOf(holders), networks: [], volumes: stacks }),
      ...(other === null ? [] : [{ kind: /** @type {const} */ ('other_kovo'), folder: other }]),
    ]
  }

  /**
   * The images of Kovo and of its labs, which an uninstall without `--purge` leaves in the user's Docker: often the most of what stays.
   * @param {Docker} docker @param {(args: string[]) => string} command @param {import('./lab-scope.mjs').LabScope} scope
   */
  const imagesStay = async (docker, command, scope) => {
    try {
      const images = (await readImages(docker)).filter(image => isKovoImage(image) && !isOtherLabImage(image, scope))
      if (images.length === 0) return null
      return `Kovo's images stay in your Docker, too: ${listed(images)}. To delete them, once no container uses them: ` +
        `\`${command(['image', 'rm', ...images.flatMap(imageRefs)])}\`.`
    } catch (error) {
      return `Kovo's images stay in your Docker, too, but Docker did not list them (${redactText(error?.message ?? error)}). ` +
        `\`${command(['image', 'ls'])}\` does.`
    }
  }

  /** The labs step of an uninstall without `--purge`, once its stack is down. @returns {Promise<StepResult>} */
  const keepLabs = async () => {
    const runtime = await stackRuntime(ctx, config)
    const docker = (args, options) => runStackDocker(ctx, config, args, options)
    const state = isOwnEngine(runtime) ? null : await readEngine(docker)
    const scope = state === null ? ALL_LABS : labScope(state, names)
    if (state !== null) report.kept = keptIn(runtime, state, scope)
    const stopped = await stopAndKeepLabs(ctx, labEngine(ctx, home, config), home, project => inScope(scope, own => own === project))
    if (stopped.kind === 'failed')
      return { kind: 'failed', detail: `Kovo could not stop the labs, because Docker did not list them: ${redactText(stopped.reason)}` }
    const { labs } = stopped
    const running = labs.flatMap(({ project, repo, stop }) =>
      stop.kind === 'failed' ? [`the lab of ${repo ?? project} (${redactText(stop.reason)})`] : [])
    if (running.length > 0) return { kind: 'failed', detail: `Kovo could not stop ${running.join('; ')}.` }
    const kept = labs.length > 0 ? labsKeptNote(labs) : null
    const others = keptLabsNote(scope)
    const images = state === null ? null : await imagesStay(docker, args => printedCommand('docker', argsOn(runtime, args), ctx), scope)
    report.notes.push(...[kept, others, images].filter(note => note !== null))
    const and = others === null ? '' : ` ${others}`
    if (labs.length > 0) return { kind: 'done', detail: `Stopped and kept ${labs.length} lab(s).${and}` }
    return { kind: 'skipped', reason: `This Kovo had no lab.${and}` }
  }

  /** @returns {Promise<StepResult>} */
  const labs = async () => {
    if (dockerGone) return DOCKER_GONE
    const results = []
    const broken = []
    if (hasStack && own && !ownIsBroken) {
      const down = await labsDown(labEngine(ctx, home), home, ALL_LABS)
      results.push(...down)
      broken.push(...down.flatMap(r => (r.kind === 'failed' ? [r.reason] : [])))
    }
    // What a lab leaves in the user's Docker is found, removed or named by the next step.
    const scope = target === null ? ALL_LABS : target.names.labs
    if (target !== null) results.push(...await labsDown(target.labs, home, scope))
    if (ownIsBroken && results.length === 0) return { kind: 'skipped', reason: "The labs go with Kovo's own sandbox." }
    return labsResult(scope, results, broken)
  }

  /** @param {(target: Target) => Promise<StepResult>} step @returns {Promise<StepResult>} */
  const onTarget = async step => {
    if (target === null) return { kind: 'skipped', reason: own ? "It goes with Kovo's own sandbox." : 'No Docker to clean.' }
    const result = await step(target).catch(unreachable)
    leftBehind ||= isFailure(result)
    return result
  }

  return {
    stop,
    labs,
    beforeDown,
    notDown,
    onlyOther,
    keepLabs,
    data: () => onTarget(found => removeData(found, report)),
    images: () => onTarget(found => removeImages(found, pulledImages(home), report)),
    /** Whether the runtime files have to stay: a retry drives the user's Docker through them. */
    needsRuntime: () => leftBehind && !own,
    report,
  }
}

/**
 * Everything of this Kovo's (`ours`) and everything that carries its label (`unsure`), with whose it is.
 * @param {import('./docker-leftovers.mjs').EngineState} state @param {import('./docker-leftovers.mjs').KovoNames} names
 */
function kovoThings(state, names) {
  const pick = (rows, owner) => rows.map(row => ({ row, owner: owner(row) })).filter(({ owner: o }) => o !== 'foreign')
  return {
    containers: pick(state.containers, c => containerOwner(c, state, names)),
    networks: pick(state.networks, n => networkOwner(n, state, names)),
    volumes: pick(state.volumes, v => volumeOwner(v, state, names)),
  }
}

/**
 * Remove the containers, networks and volumes that are Kovo's, then ask the engine again: what it still lists is left.
 * @param {Target} target @param {DockerReport} report
 * @returns {Promise<StepResult>}
 */
async function removeData({ docker, command, down, names }, report) {
  /** @type {Map<string, string>} thing -> what Docker said when it did not remove it */
  const refused = new Map()
  const removed = []
  /** @param {string} what @param {string[]} rm @param {{ row: { name: string }, owner: string }[]} things */
  const remove = async (what, rm, things) => {
    for (const { row } of things.filter(t => t.owner === 'ours')) {
      const res = await docker([...rm, row.name])
      if (res.code === 0) removed.push(`${what} ${row.name}`)
      else refused.set(`${what} ${row.name}`, lastLine(res))
    }
  }
  const first = kovoThings(await readEngine(docker), names)
  // The stack's containers show which networks and volumes are Kovo's. They go before those, so what they showed is kept.
  const proven = new Set([...first.networks, ...first.volumes].filter(t => t.owner === 'ours').map(t => t.row.name))
  /** @param {import('./docker-leftovers.mjs').EngineState} state */
  const nowThings = state => {
    const { containers, ...rest } = kovoThings(state, names)
    const judge = things => things.map(t => (t.owner === 'unsure' && proven.has(t.row.name) ? { ...t, owner: 'ours' } : t))
    return { containers, networks: judge(rest.networks), volumes: judge(rest.volumes) }
  }
  // `down` takes the stack's own: the compose file also knows what the user added to it (`compose.override.yml`).
  await remove('container', ['rm', '-f', '-v'], first.containers.filter(({ row }) => down === null || !isStackContainer(row, names)))
  const downed = down === null ? null : await down()
  const between = await readEngine(docker)
  const rest = nowThings(between)
  await remove('container', ['rm', '-f', '-v'], rest.containers)
  // Docker removes a network that only stopped containers use, and those can then not start again.
  const users = name => between.containers.filter(c => c.networks.includes(name) && containerOwner(c, between, names) !== 'ours')
  await remove('network', ['network', 'rm'], rest.networks.filter(({ row }) => users(row.name).length === 0))
  await remove('volume', ['volume', 'rm'], rest.volumes)

  const state = await readEngine(docker)
  const left = nowThings(state)
  const note = leftAloneNote(stackThings(state, names).filter(isForeign))
  if (note !== null) report.notes.push(note)
  const shared = state.volumes.filter(v => isSharedVolume(v) && volumeOwner(v, state, names) === 'foreign').map(v => v.name)
  if (shared.length > 0)
    report.notes.push(`The volume ${shared.join(', ')} stays in Docker: the labs of the other Kovo there use it too.`)
  /** @type {{ line: string, fix: Fix }[]} */
  const lines = []
  /**
   * @param {string} what @param {string[]} rm @param {{ row: { name: string }, owner: string }[]} things
   * @param {(name: string) => string[]} users
   */
  const tell = (what, rm, things, users) => {
    for (const { row, owner } of things) {
      const key = `${what} ${row.name}`
      const by = users(row.name)
      const why = owner === 'unsure'
        ? (isKovoLabelled(row.labels) ? "it carries Kovo's label, but may belong to another Kovo" : "nothing shows whether it is Kovo's")
        : by.length > 0
          ? `the container ${by.join(', ')}, which Kovo did not make, uses it`
          : (refused.get(key) ?? 'Docker still lists it')
      const first = by.length > 0 ? ` First remove the container ${by.join(', ')}, if you do not need it.` : ''
      const fix = { command: command([...rm, row.name]), why: `Delete the ${key}.${first}` }
      lines.push({ line: `the ${key} (${redactText(why)})`, fix })
    }
  }
  const foreign = state.containers.filter(c => containerOwner(c, state, names) === 'foreign')
  tell('container', ['rm', '-f', '-v'], left.containers, () => [])
  tell('volume', ['volume', 'rm'], left.volumes, v => foreign.filter(c => c.volumes.includes(v)).map(c => c.name))
  tell('network', ['network', 'rm'], left.networks, n => foreign.filter(c => c.networks.includes(n)).map(c => c.name))
  if (lines.length > 0) {
    return { kind: 'left_behind', detail: `Still in your Docker: ${lines.map(l => l.line).join('; ')}.`, fixes: lines.map(l => l.fix) }
  }
  if (downed !== null && downed.code !== 0)
    return { kind: 'failed', detail: dockerFailure('`docker compose down --volumes`', downed).message }
  const what = removed.length > 0 ? ` Removed: ${removed.join(', ')}.` : ''
  return removed.length > 0 || downed !== null
    ? { kind: 'done', detail: `Docker lists no container, network or volume of Kovo's any more.${what}` }
    : { kind: 'skipped', reason: "Docker lists no container, network or volume of Kovo's." }
}

/**
 * Remove the images Kovo built for labs or publishes, and name in `report` those that stay: one that another container
 * uses, and one that Kovo worked with but the user may have pulled. An image that was there before Kovo is not mentioned,
 * except the stack's proxy image.
 * @param {Target} target @param {string[]} pulled
 * @param {DockerReport} report @returns {Promise<StepResult>}
 */
async function removeImages({ docker, command, ran, since, names }, pulled, report) {
  const isOurs = image => isKovoImage(image) && !isOtherLabImage(image, names.labs)
  const before = await readImages(docker)
  const { containers } = await readEngine(docker)
  const usersOf = image => containers.filter(c => c.image === image.id).map(c => c.name)
  const free = before.filter(image => usersOf(image).length === 0)
  const refs = [...pulled, names.kovoImage, names.workerImage]
  const unsure = imagesKovoUsed(free, { ran, refs }, before)
    // A Kovo that was deleted by hand left its proxy image: that is older than anything of this Kovo's.
    .filter(image => isProxyImage(image) || (engineTime(image.tagged) ?? since) >= since)

  /** @type {Map<string, string>} */
  const refused = new Map()
  const ours = free.filter(isOurs)
  const sizeBefore = ours.length > 0 ? await imagesTotal(docker) : null
  for (const image of ours) {
    const res = await docker(['image', 'rm', ...imageRefs(image)])
    if (res.code !== 0) refused.set(image.id, lastLine(res))
  }
  const after = await readImages(docker)
  for (const image of after.filter(i => isOurs(i) && usersOf(i).length > 0))
    report.notes.push(`The image ${listed([image])}, stays in your Docker, because the container ${usersOf(image).join(', ')} uses it.`)
  const others = after.filter(image => isOtherLabImage(image, names.labs))
  if (others.length > 0) report.notes.push(`Lab images that may be the other Kovo's stay in your Docker: ${listed(others)}.`)
  const stay = after.filter(image => unsure.some(u => u.id === image.id))
  if (stay.length > 0) {
    report.keptImages.push(...stay.map(kept))
    const remove = images => `\`${command(['image', 'rm', ...images.flatMap(imageRefs)])}\``
    const [proxy, labs] = [stay.filter(isProxyImage), stay.filter(image => !isProxyImage(image))]
    if (labs.length > 0) {
      report.notes.push(
        `Still in your Docker: ${listed(labs)}. Kovo's labs used these images, but Kovo cannot tell whether you had them for ` +
        `something else, so it did not delete them. If nothing else needs them: ${remove(labs)}.`)
    }
    if (proxy.length > 0) {
      report.notes.push(`Still in your Docker: ${listed(proxy)}. This image may be Kovo's: Kovo uses it, but others do too, so Kovo ` +
        `did not delete it. If nothing else needs it: ${remove(proxy)}.`)
    }
  }
  const left = after.filter(image => isOurs(image) && usersOf(image).length === 0)
  if (left.length > 0) {
    const lines = left.map(i => `the image ${listed([i])} (${redactText(refused.get(i.id) ?? 'Docker still lists it')})`)
    return {
      kind: 'left_behind',
      detail: `Still in your Docker: ${lines.join('; ')}.`,
      fixes: [{ command: command(['image', 'rm', ...left.flatMap(imageRefs)]), why: "Delete Kovo's images." }],
    }
  }
  if (ours.length === 0) return { kind: 'skipped', reason: "Docker has no unused image of Kovo's." }
  const freed = sizeBefore === null ? null : freedText(sizeBefore, await imagesTotal(docker))
  const size = freed === null ? '' : ` (Docker's images now take ${freed} less)`
  return { kind: 'done', detail: `Removed ${ours.length} image(s) of Kovo's${size}: ${ours.map(imageName).join(', ')}.` }
}

/** `docker system df` also measures every volume, which can take minutes: no number is worth that wait. */
const TOTAL_TIMEOUT_MS = 20_000
const UNIT_BYTES = Object.freeze({ B: 1, kB: 1e3, MB: 1e6, GB: 1e9, TB: 1e12 })

/**
 * What all images take together, as Docker counts it: images share layers, so their own sizes do not add up. Null when Docker
 * does not say.
 * @param {Docker} docker @returns {Promise<number | null>}
 */
async function imagesTotal(docker) {
  const res = await docker(['system', 'df', '--format', '{{.Type}}={{.Size}}'], { timeoutMs: TOTAL_TIMEOUT_MS })
  const said = res.code === 0 ? /^Images=([\d.]+)(B|kB|MB|GB|TB)\s*$/m.exec(res.stdout) : null
  return said === null ? null : Number(said[1]) * UNIT_BYTES[/** @type {keyof typeof UNIT_BYTES} */ (said[2])]
}

/**
 * The difference of two totals; null when there is none to tell. Docker rounds a total to four digits, so a difference that is
 * only a few of the last digit says nothing.
 * @param {number} before @param {number | null} after
 */
function freedText(before, after) {
  if (after === null || after >= before) return null
  const lastDigit = 10 ** (Math.floor(Math.log10(before)) - 3)
  return before - after >= 10 * lastDigit ? sizeText(before - after) : null
}
