// `kovo-cli.json` cannot be read (cut off, empty, without rights). It says which stack is this Kovo's: its project name, its port and its
// images. Taken for a file that is not there, `kovo up` would start a second, empty Kovo. So `kovo up` and the start step of setup put it
// aside and take these facts from what still says them: the user's own settings, the containers of this home's stack, the pin file. When
// that is not enough they ask, and the damaged file stays: the next command then asks too.
import { existsSync, readFileSync, renameSync } from 'node:fs'
import { lastLine, PROJECT_LABEL, SERVICE_LABEL } from './lab-network.mjs'
import { VM_ENGINE } from './runtime/linux-vm-runtime.mjs'
import { engineHome, runStackDocker, stackRuntime } from './stack-engine.mjs'
import {
  COPIES_VOLUMES, dataVolumeName, DEFAULT_BIND, DEFAULT_PORT, PIN_FILE, readDotEnv, SERVICES, stackPaths, writeState,
} from './stack-files.mjs'
import { isKovoRef, isStackContainer, readEngine, repositoryOf } from './stack-owner.mjs'
import { stackBind, stackPort, stackProject } from './stack-settings.mjs'
import { CliError, lookAtState, upCommand } from './util.mjs'
import { IMAGE_TAG_RE } from './version.mjs'

/**
 * @typedef {import('./stack-owner.mjs').Docker} Docker
 * @typedef {import('./stack-owner.mjs').Container} Container
 * @typedef {{ value: string, from: string }} Fact `from`: what said it, for the user
 */

const CONTAINERS = 'its containers'

/** The first that says something. @param {[unknown, string][]} sources @returns {Fact | null} */
function firstOf(sources) {
  const found = sources.find(([value]) => value !== undefined && value !== null && String(value).trim() !== '')
  return found === undefined ? null : { value: String(found[0]).trim(), from: found[1] }
}

/**
 * Where the server's container is published; nothing when Docker names no single place.
 * @param {Docker} docker @param {Container | undefined} server @returns {Promise<{ HostIp?: string, HostPort?: string }>}
 */
async function published(docker, server) {
  if (server === undefined) return {}
  const res = await docker(['container', 'inspect', '--format', '{{json .HostConfig.PortBindings}}', server.id])
  if (res.code !== 0) throw new CliError(`Docker could not describe the container ${server.name}: ${lastLine(res)}`)
  const bindings = JSON.parse(res.stdout)?.['8000/tcp'] ?? []
  return bindings.length === 1 ? bindings[0] : {}
}

/** The images `renderPinFile` wrote; none without the file. @param {string} file @returns {{ kovoImage?: string, workerImage?: string }} */
function pinnedImages(file) {
  if (!existsSync(file)) return {}
  const text = readFileSync(file, 'utf8')
  return {
    kovoImage: /^ +image: "([^"\\\s]+)"\s*$/m.exec(text)?.[1],
    workerImage: /^ +KOVO_WORKER_IMAGE: "([^"\\\s]+)"\s*$/m.exec(text)?.[1],
  }
}

/** @param {string | undefined} image @returns {string | undefined} the release tag of an image Kovo publishes */
function tagOf(image) {
  if (image === undefined || !isKovoRef(image)) return undefined
  const tag = image.slice(repositoryOf(image).length + 1)
  return IMAGE_TAG_RE.test(tag) ? tag : undefined
}

/**
 * The question when Docker does not say enough.
 * @param {{ platform: string }} ctx @param {string} home @param {string} damage @param {string} file
 * @param {string[]} running the projects of this home's containers
 * @param {string[]} withData the projects that have a data volume of a Kovo @param {Fact | null} project
 */
function question(ctx, home, damage, file, running, withData, project) {
  const name = project?.value ?? (withData.length === 1 ? withData[0] : '<name>')
  const setName = ctx.platform === 'win32' ? `$env:KOVO_COMPOSE_PROJECT='${name}';` : `KOVO_COMPOSE_PROJECT=${name}`
  const command = `${setName} ${upCommand(home, ['--port', String(DEFAULT_PORT)])}`
  const seen = running.length > 1 ? `Docker has containers of this Kovo under more than one project name: ${running.join(', ')}.`
    : running.length === 1 ? `Its containers (project name ${running[0]}) do not say on which port it was.`
      : 'Docker has no containers of this Kovo.'
  const data = withData.length === 0 ? '' : ` There is data of a Kovo under the project name ${withData.join(', ')}.`
  const message = `${damage} It held the project name and the port of this Kovo. ${seen}${data} Kovo started nothing, because that would `
    + `be a second, empty Kovo. To go on with the earlier one, run \`${command}\`, with its project name and its port (${DEFAULT_PORT} `
    + `unless you chose another). If there is none to keep, delete ${file} and run \`${upCommand(home)}\`: that starts a new one.`
  const answer = 'Run the command in the message, with the project name and the port this Kovo had'
  return new CliError(message, { status: 'needs_human', remediation: [{ code: 'state_file_damaged', message: answer, command: null }] })
}

/**
 * Put a damaged `kovo-cli.json` aside and write a new one from what still says what it held.
 * @param {object} ctx @param {string} home @param {{ port?: string, bind?: string }} [flags]
 * @returns {Promise<string | null>} what was done, for the user; null: the file is not damaged. Throws a question when that is not known
 */
export async function repairState(ctx, home, flags = {}) {
  const look = lookAtState(home)
  if (look.kind !== 'damaged') return null
  const damage = `${look.file} is damaged (${look.why}).`
  // No port yet: this look publishes none.
  const { engine } = await stackRuntime(ctx, { home })
  const seenHome = await engineHome(ctx, { home })
  const docker = (/** @type {string[]} */ args) => runStackDocker(ctx, { home }, args)
  const { containers, volumes } = await readEngine(docker)
  const isOwn = (/** @type {Container} */ c) => isStackContainer(c, { home: seenHome, project: c.labels[PROJECT_LABEL] })
  const own = containers.filter(c => SERVICES.includes(c.labels[SERVICE_LABEL]) && isOwn(c))
  const running = [...new Set(own.map(c => c.labels[PROJECT_LABEL]))]
  const only = running.length === 1 ? running[0] : null
  const project = firstOf([[ctx.env.KOVO_COMPOSE_PROJECT, 'KOVO_COMPOSE_PROJECT'], [only, CONTAINERS]])
  const server = own.find(c => c.labels[SERVICE_LABEL] === 'kovo' && c.labels[PROJECT_LABEL] === project?.value)
  const at = await published(docker, server)
  const dotenv = readDotEnv(stackPaths(home).env)
  const port = firstOf([[flags.port, '--port'], [ctx.env.KOVO_PORT, 'KOVO_PORT'], [dotenv.KOVO_PORT, '.env'], [at.HostPort, CONTAINERS]])
  if (project === null || port === null) {
    const withData = volumes.map(v => v.labels[PROJECT_LABEL]).filter((name, i) => name && volumes[i].name === dataVolumeName(name))
    throw question(ctx, home, damage, look.file, running, withData, project)
  }
  const pins = pinnedImages(stackPaths(home).pin)
  const image = firstOf([[pins.kovoImage, PIN_FILE], [server?.ref, CONTAINERS]])
  // On the Kovo VM a container always has the VM's address, not the one the user chose.
  const boundTo = engine === VM_ENGINE ? undefined : at.HostIp
  const bind = [flags.bind, ctx.env.KOVO_BIND_HOST, ctx.env.KOVO_BIND, dotenv.KOVO_BIND_HOST, boundTo].find(value => value?.trim())
  const recovered = {
    project: stackProject(project.value),
    port: stackPort(port.value),
    bind: stackBind(bind ?? DEFAULT_BIND),
    tag: tagOf(image?.value),
    kovoImage: image?.value,
    workerImage: pins.workerImage,
    // The gate has a volume of its own; its file can be lost too.
    ...(volumes.some(v => v.name === `${project.value}_${COPIES_VOLUMES[0]}`) ? { labCopyGate: true } : {}),
  }
  const aside = `${look.file}.damaged-${new Date(ctx.now()).toISOString().replace(/[:.]/g, '-')}`
  renameSync(look.file, aside)
  try {
    writeState(home, recovered)
  } catch (error) {
    // Without the file the next start would be that of a new, empty Kovo.
    renameSync(aside, look.file)
    throw error
  }
  const images = image === null ? '' : `, and the image ${image.value} (from ${image.from})`
  return `${look.file} was damaged (${look.why}). Kovo put it aside as ${aside} and went on with the `
    + `project name \`${project.value}\` (from ${project.from}), the port ${port.value} (from ${port.from})${images}.`
}
