// The lab setup lives in the user's repo so anyone can reproduce it: `<repo>/.kovo/` holds the committed config
// (`lab.compose.yml`, seed scripts, `emulate.config.json`, `lab.json`) and one uncommitted secrets file, `.kovo/.env`
// (test-mode keys only). Before every boot Kovo
//
//   ignore   writes `.kovo/.gitignore` with `.env` and `runs/` lines when missing (the root .gitignore is never touched),
//            plus a negation for each file Kovo generated under `.kovo/`, so a root rule such as `package-lock.json`
//            never hides Kovo's own files
//   leaks    refuses the boot when a committable file under `.kovo/` contains a value of `.kovo/.env` (exact bytes, line by
//            line for a value of several lines, no secret-shape heuristics), or when git would commit `.kovo/.env` itself
//   services reads the real external hosts the agent listed in `.kovo/lab.json` (test mode only), surfaced in the
//            boot envelope, and its `buildHosts` (bare host names the image builds may reach, never the running lab;
//            absent until the first image build, which Kovo then writes them from: `lab-build-hosts.mjs`)
//   gaps     reads the services of the app the lab leaves out (`notCovered`), which the ready message and the scan's report
//            name as untested
//   vendors  warns (never refuses) when a committable repo env file holds a value shaped like a live vendor key
//            (documented prefixes of the vendors Emulate fakes), naming file:line and the variable, never the value,
//            unless the lab already overrides the variable as the warning asks (`.kovo/.env`, or after compose
//            normalizes the lab file, a service `environment` / `build.args`: `withoutOverriddenVendorKeys`)
//   live     refuses the start, at a boot and a restore, when a value the lab gets says itself that it is live (`sk_live_`): in
//            `.kovo/.env` before anything is written (`liveLabKeys`), and in what compose makes of the lab file (`liveModelKeys`)
//
// After compose normalizes the lab file, it also refuses a `.kovo/` mount or build source holding a git-ignored file.
//
// and scrubs every `.kovo/.env` value from the boot result (log tails, hint) so a secret never reaches the envelope.
import { existsSync, readFileSync, statSync } from 'node:fs'
import { basename, join, posix, relative, sep, win32 } from 'node:path'
import { composeErrorTeller, hidingInBuildLine, isBuildLog } from './compose-errors.mjs'
import { composeHiding, quotableSecrets } from './compose-secrets.mjs'
import { dotenvEntries, dotenvProblemText, dotenvValuesToHide, parseDotenv, readDotenv } from './dotenv-read.mjs'
import { writeFileDurable, writeFileDurableDated } from './durable-write.mjs'
import { lostMount, refusedContainer, refusedPort } from './lab-boot-diagnostics.mjs'
import { valueMask } from './lab-build-progress.mjs'
import { isPublicDnsShape } from './lab-compose-policy.mjs'
import { generatedEmulateFiles } from './lab-emulate-layer.mjs'
import { hostVariable } from './lab-engine.mjs'
import { PROJECT_LABEL } from './lab-network.mjs'
import { LAB_ENV_FILE, listCommittable, listIgnored, unlessGone } from './lab-repo-copy.mjs'
import { labSecretScrub, secretLines } from './lab-secret-scrub.mjs'
import { collidedVolume } from './lab-shared-volumes.mjs'
import { printedCommand } from './user-command.mjs'
import { readWrittenJson } from './written-json.mjs'

/**
 * @typedef {import('./lab-repo-copy.mjs').GitRunner} GitRunner
 * @typedef {{ name: string, host: string, mode: 'test' }} ExternalService a real third-party host the lab app calls
 *   (step 2 of the external-services ladder); `mode` is always `test`: live keys are never allowed in a lab
 * @typedef {{ name: string, why: string }} NotCovered a service the app uses and the lab does not have; `why`: one word
 * @typedef {{ repo: string, project: string, args: string[], env: Record<string, string> }} BoundLab `repo`: its folder on this
 *   computer; `args`: `-p`, `-f` and `--env-file`, as the engine sees them; `env`: the variables Kovo itself gives the lab file,
 *   its own names (`lab-own-names.mjs`) among them
 * @typedef {{ name: string, value: string }} LabSecret one `NAME=value` entry of `.kovo/.env`
 * @typedef {{ kind: 'unrecorded' } | { kind: 'recorded', hosts: string[] }} RecordedBuildHosts `.kovo/lab.json`
 *   `buildHosts`: hosts only the image builds may reach, never the running lab; `unrecorded` while the file has no such key
 * @typedef {{ kind: 'prepared', secrets: LabSecret[], externalServices: ExternalService[], buildHosts: RecordedBuildHosts,
 *   notCovered: NotCovered[], warnings: LabWarning[] }
 *   | { kind: 'refused', fixBy: 'compose_file' | 'this_computer', hint: string }} LabRepoPreflight
 * @typedef {{ kind: 'manifest', externalServices: ExternalService[], buildHosts: RecordedBuildHosts, notCovered: NotCovered[] }
 *   | { kind: 'invalid', reason: string }} LabManifest
 * @typedef {{ kind: 'form', form: import('./lab-engine.mjs').AddressForm } | { kind: 'invalid', reason: string }} AddressSetting
 */

/** Committed lab config dir, repo-relative POSIX. */
const LAB_DIR = '.kovo'
/** The lines Kovo keeps in `.kovo/.gitignore`: the lab secrets file and the readable scan results (`run-export.mjs`). */
const IGNORE_LINES = Object.freeze(['.env', 'runs/'])
const GENERATED_NOTE = '# Files Kovo generates for the lab: committed even when a parent .gitignore ignores their names.'
/** Optional committed manifest listing the real external services the lab app calls. */
const LAB_MANIFEST = '.kovo/lab.json'
/** The lab file setup boots (`lab-engine.mjs` `LAB_COMPOSE_FILE`), repo-relative POSIX. */
export const LAB_FILE = '.kovo/lab.compose.yml'

/** The env files compose reads for the lab, repo-relative POSIX, lowest precedence first. */
export const LAB_ENV_FILES = Object.freeze(['.env.example', '.env', LAB_ENV_FILE])

/** Host path of a repo-relative POSIX path. */
const hostPath = (repo, rel) => join(repo, ...rel.split('/'))
const isFile = path => existsSync(path) && statSync(path).isFile()

/**
 * Ignore, leak-check and read the repo's lab config before the boot touches the engine.
 * @param {string} repo host path of the repo @param {GitRunner} git
 * @returns {Promise<LabRepoPreflight>}
 */
export async function prepareLabRepo(repo, git) {
  ensureLabGitignore(repo)
  const secrets = readLabSecrets(repo)
  const committable = await listCommittable(repo, git, LAB_DIR)
  if (committable.kind === 'failed') return { kind: 'refused', fixBy: committable.fixBy, hint: committable.reason }
  if (committable.kind === 'git' && committable.files.includes(LAB_ENV_FILE)) {
    return {
      kind: 'refused',
      fixBy: 'compose_file',
      hint:
        `git tracks ${LAB_ENV_FILE}, so its secrets would be committed. Ask the user to run ` +
        `\`git rm --cached ${LAB_ENV_FILE}\` (the file stays on disk), then retry.`,
    }
  }
  for (const rel of committable.files.filter(f => f !== LAB_ENV_FILE)) {
    const bytes = unlessGone(() => readFileSync(hostPath(repo, rel)))
    if (bytes === null) continue
    const leaked = secrets.find(s => secretLines(s.value).every(line => bytes.includes(line)))
    if (leaked !== undefined) {
      return {
        kind: 'refused',
        fixBy: 'compose_file',
        hint:
          `${rel} contains the value of ${leaked.name} from ${LAB_ENV_FILE}, and files under ${LAB_DIR}/ get ` +
          `committed. If it is a real secret, remove the value from ${rel} and reference the variable instead ` +
          `(\`env_file: .env\` on the service, or \`\${${leaked.name}}\` in the lab file). If it is not a secret ` +
          `(a fake key for a lab fake such as Emulate, or a JSON seed that cannot reference a variable), delete ` +
          `${leaked.name} from ${LAB_ENV_FILE} and keep the value in ${rel}. Then retry.`,
      }
    }
  }
  const manifest = readLabManifest(repo)
  if (manifest.kind === 'invalid') return { kind: 'refused', fixBy: 'compose_file', hint: manifest.reason }
  const vendorKeys = await committedVendorKeyWarnings(repo, git)
  if (vendorKeys.kind === 'failed') return { kind: 'refused', fixBy: vendorKeys.fixBy, hint: vendorKeys.reason }
  const { externalServices, buildHosts, notCovered } = manifest
  return { kind: 'prepared', secrets, externalServices, buildHosts, notCovered, warnings: vendorKeys.warnings }
}

/**
 * `.kovo/.gitignore` negations for the files Kovo generated in this repo and for their folders (git never looks inside
 * an ignored folder); none when Kovo generated nothing here.
 * @param {string} repo @returns {string[]}
 */
function generatedNegations(repo) {
  const lines = new Set()
  for (const rel of generatedEmulateFiles().filter(f => isFile(hostPath(repo, f)))) {
    const parts = rel.slice(LAB_DIR.length + 1).split('/')
    for (let depth = 1; depth < parts.length; depth++) lines.add(`!/${parts.slice(0, depth).join('/')}/`)
    lines.add(`!/${parts.join('/')}`)
  }
  return lines.size === 0 ? [] : [GENERATED_NOTE, ...lines]
}

/**
 * Make sure git ignores `.kovo/.env` and `.kovo/runs/` and not the files Kovo generated: create `.kovo/.gitignore`, or
 * append the lines it lacks.
 * @param {string} repo host path of the repo (`.kovo/` is created when absent)
 */
export function ensureLabGitignore(repo) {
  const file = hostPath(repo, `${LAB_DIR}/.gitignore`)
  const text = isFile(file) ? readFileSync(file, 'utf8') : ''
  const present = new Set(text.split(/\r?\n/).map(line => line.trim()))
  const missing = [...IGNORE_LINES, ...generatedNegations(repo)].filter(line => !present.has(line))
  if (missing.length === 0) return
  const sep = text === '' || text.endsWith('\n') ? '' : '\n'
  writeFileDurable(file, `${text}${sep}${missing.join('\n')}\n`, 0o644)
}

/**
 * Non-empty values of `.kovo/.env` as compose reads them (`dotenv-read.mjs`), longest first so a scrub never leaves the tail of a longer secret. Empty when the file is absent.
 * @param {string} repo @returns {LabSecret[]}
 */
export function readLabSecrets(repo) {
  return readLabEnv(repo)
    .filter(s => s.value !== '')
    .sort((a, b) => b.value.length - a.value.length)
}

/**
 * Every value to hide where Kovo shows what the lab printed: {@link readLabSecrets}, and while a missing quote in
 * `.kovo/.env` leaves open what the values are, whatever its lines may hold (`dotenvValuesToHide`).
 * @param {string} repo @returns {LabSecret[]}
 */
export function labSecretsToHide(repo) {
  const file = hostPath(repo, LAB_ENV_FILE)
  return isFile(file) ? dotenvValuesToHide(readFileSync(file, 'utf8')) : []
}

/**
 * Why compose would refuse one of the lab's env files, or null. Asked before Kovo writes to `.kovo/.env` or runs compose, whose
 * own message quotes the text around the problem, and so a secret. @param {string} repo @returns {string | null}
 */
export function labEnvProblem(repo) {
  for (const rel of LAB_ENV_FILES.filter(f => isFile(hostPath(repo, f)))) {
    const { refusal } = readDotenv(readFileSync(hostPath(repo, rel), 'utf8'))
    if (refusal !== null) return `Docker Compose cannot read the lab's settings: ${dotenvProblemText(refusal, rel)}, then retry.`
  }
  return null
}

/**
 * Everything of the lab's env files that Compose's own words can hold: `.kovo/.env`, and the app's own `.env`, which is no part of
 * the repo either. `.env.example` is: what it holds is no secret. @param {string} repo
 */
function composeSecrets(repo) {
  const read = rel => (isFile(hostPath(repo, rel)) ? readFileSync(hostPath(repo, rel), 'utf8') : '')
  const secrets = [LAB_ENV_FILE, '.env'].flatMap(from => dotenvValuesToHide(read(from)).map(secret => ({ ...secret, from })))
  return quotableSecrets(secrets, LAB_ENV_FILES.flatMap(rel => parseDotenv(read(rel))))
}

/**
 * Compose bound to a lab and its env files ({@link composeHiding}): the only way Kovo runs it with them (guard:
 * `cli-lab-compose-one-path`). What a call that worked prints (the lab's model, its containers, its logs) comes as it is: whoever
 * shows logs hides the secrets in them ({@link scrubLabSecrets}). An error comes as `compose-errors.mjs` tells it. Nobody gets the
 * raw text: what Kovo reads in it, it reads in here. The lines of a build keep their step (`hidingInBuildLine`), and with the option
 * `model` (the lab file as Compose reads it) the answer says which container Docker refused (`refused`).
 * @param {Pick<import('./lab-network.mjs').LabEngine, 'compose'>} engine
 * @param {BoundLab} lab @param {Pick<BoundLab, 'args' | 'env'> & { held: boolean }} call what Compose gets, when that is not the lab file
 *   itself; `held`: it reads only files that Kovo keeps, so an env file that breaks meanwhile does not matter
 * @returns {import('./lab-egress.mjs').LabCompose}
 */
export function labCompose(engine, { repo, project, args, env }, call = { args, env, held: false }) {
  /** @type {(command: string[], options: import('./lab-egress.mjs').LabComposeOptions) => Promise<import('./lab-network.mjs').RunResult>} */
  const run = (command, { model: _model, ...options }) => engine.compose([...call.args, ...command], { ...options, env: call.env })
  return composeHiding(run, {
    problem: () => (call.held ? null : (labEnvProblem(repo)?.replace(/\.$/, '') ?? null)),
    secrets: () => composeSecrets(repo),
    hide: (secrets, command) => {
      const whole = labSecretScrub(secrets)
      // What the app printed, whole values hidden: a log is no error of Compose, and a word of a value is everywhere in one.
      if (command.includes('logs')) return text => whole(String(text ?? ''))
      const tell = composeErrorTeller(composeCall({ repo, project, args }, command), secrets)
      const line = hidingInBuildLine(whole)
      return text => (command.includes('build') && isBuildLog(String(text ?? '')) ? text.split('\n').map(line).join('\n') : tell(text))
    },
    // A line of a running build has the words of the build's progress (`lab-build-progress.mjs`).
    hideLine: secrets => {
      const mask = valueMask(secrets.map(secret => secret.value))
      const container = new RegExp(`(${project}[\\w.-]*)`)
      // Kovo reads there which container Compose waits for (`tellingStops`).
      return hidingInBuildLine(text => text.split(container).map((part, i) => (i % 2 === 1 ? part : mask(part))).join(''))
    },
    facts: (result, hidden, { model }) => ({ refused: refusal(result, hidden, project, model) }),
  })
}

/**
 * Which container Docker refused, read before anything is hidden: a value can be the name of a container, or a port,
 * or a word in a path.
 * @param {import('./lab-network.mjs').RunResult | null} result @param {(text: string) => string} hidden @param {string} project
 * @param {{ services: Record<string, any> } | undefined} model @returns {import('./lab-boot-diagnostics.mjs').Refusal}
 */
function refusal(result, hidden, project, model) {
  const refused = result === null || result.code === 0 || model === undefined
    ? { kind: /** @type {const} */ ('none') }
    : refusedContainer(result.stderr, project, model)
  if (refused.kind === 'none' || model === undefined) return { kind: 'none', port: null }
  const collidedIn = collidedVolume(project, model, refused.error)
  const said = { port: refusedPort(model, refused.error), collidedIn, lostMount: lostMount(refused.error) }
  return { ...refused, error: hidden(refused.error), ...said }
}

/**
 * What Docker says about pulling an image of the lab, told like an error of Compose: `.kovo/.env` can name the image.
 * @param {Pick<BoundLab, 'repo' | 'project' | 'args'>} lab @returns {(text: string) => string}
 */
export const labPullText = lab => text => composeErrorTeller(composeCall(lab, ['pull']), composeSecrets(lab.repo))(text)

/** For the user's own terminal: what shows the text that Kovo holds back. @param {string} project @param {string[]} args @param {string[]} command */
function showsText(project, args, command) {
  if (command.includes('pull')) return printedCommand('docker', ['compose', ...args, 'pull'])
  if (!command.includes('up')) return printedCommand('docker', ['compose', ...args, 'config', '--quiet'])
  // Never `up` itself: without Kovo's part it would start the app with an open network.
  const containers = printedCommand('docker', ['ps', '-aq', '--filter', `label=${PROJECT_LABEL}=${project}`])
  return `docker inspect --format '{{.Name}} {{.State.Error}}' $(${containers})`
}

/**
 * What an error of Compose is about, for the words Kovo finds for it. @param {Pick<BoundLab, 'repo' | 'project' | 'args'>} lab
 * @param {string[]} command @returns {import('./compose-errors.mjs').ComposeCall}
 */
function composeCall({ repo, project, args }, command) {
  const files = args.filter((_, i) => ['-f', '--env-file'].includes(args[i - 1]))
  const given = args[args.indexOf('-f') + 1] ?? ''
  // The engine may read the app folder at another path.
  const [file] = [given, join(repo, LAB_DIR, basename(given.replaceAll('\\', '/')))].filter(isFile)
  return {
    project,
    file: file === undefined ? LAB_FILE : relative(repo, file).split(sep).join('/'),
    called: 'the lab file',
    text: file === undefined ? '' : readFileSync(file, 'utf8'),
    paths: [repo, ...files],
    command: showsText(project, args, command),
  }
}

/** Every `NAME=value` entry of `.kovo/.env`, empty values included, in file order. @param {string} repo @returns {LabSecret[]} */
function readLabEnv(repo) {
  const file = hostPath(repo, LAB_ENV_FILE)
  return isFile(file) ? parseDotenv(readFileSync(file, 'utf8')) : []
}

/**
 * `.kovo/lab.json` `externalServices` (absent file: none). Every entry needs a name, a bare host name and
 * `mode: 'test'`; anything else is refused so the boot envelope never shows a guess. `buildHosts` lists bare host
 * names the image builds may reach (a build-time download the app never makes at runtime). `notCovered` lists the services the
 * lab leaves out, each with one word why.
 * @param {string} repo
 * @returns {LabManifest}
 */
export function readLabManifest(repo) {
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const parsed = read.value
  const invalid = why => ({ kind: 'invalid', reason: `${LAB_MANIFEST} ${why}. Fix it, then retry.` })
  const address = addressFormIn(parsed)
  if (address.kind === 'invalid') return address
  const list = parsed.externalServices ?? []
  if (!Array.isArray(list)) return invalid('needs `externalServices` to be an array')
  /** @type {ExternalService[]} */
  const externalServices = []
  for (const [i, entry] of list.entries()) {
    const at = `externalServices[${i}]`
    if (typeof entry?.name !== 'string' || entry.name.trim() === '') return invalid(`${at} needs a \`name\``)
    if (!isHostName(entry.host)) return invalid(`${at}.host must be a bare host name such as api.example.com`)
    if (entry.mode !== 'test')
      return invalid(`${at}.mode must be "test": a lab only uses real services with test-mode keys`)
    externalServices.push({ name: entry.name.trim(), host: entry.host.toLowerCase(), mode: 'test' })
  }
  const left = parsed.notCovered ?? []
  if (!Array.isArray(left)) return invalid('needs `notCovered` to be an array')
  /** @type {NotCovered[]} */
  const notCovered = []
  for (const [i, entry] of left.entries()) {
    const at = `notCovered[${i}]`
    if (typeof entry?.name !== 'string' || !/^\S.*$/.test(entry.name.trim())) return invalid(`${at} needs a \`name\` on one line`)
    if (typeof entry.why !== 'string' || !/^[\p{L}\p{N}][\p{L}\p{N}_-]*$/u.test(entry.why))
      return invalid(`${at}.why must be one word, such as "off" or "unsupported"`)
    const name = entry.name.trim()
    if (notCovered.some(s => s.name === name)) return invalid(`notCovered lists ${name} twice`)
    notCovered.push({ name, why: entry.why })
  }
  if (parsed.buildHosts === undefined)
    return { kind: 'manifest', externalServices, buildHosts: { kind: 'unrecorded' }, notCovered }
  const hosts = parsed.buildHosts
  if (!Array.isArray(hosts)) return invalid('needs `buildHosts` to be an array of bare host names')
  for (const [i, host] of hosts.entries())
    if (!isHostName(host)) return invalid(`buildHosts[${i}] must be a bare host name such as downloads.example.com`)
  const recorded = [...new Set(hosts.map(h => h.toLowerCase()))].sort()
  return { kind: 'manifest', externalServices, buildHosts: { kind: 'recorded', hosts: recorded }, notCovered }
}

/** @param {Record<string, any>} manifest @returns {AddressSetting} */
function addressFormIn({ secureAddress = false }) {
  if (typeof secureAddress !== 'boolean')
    return { kind: 'invalid', reason: `${LAB_MANIFEST} needs \`secureAddress\` to be true or false. Fix it, then retry.` }
  return { kind: 'form', form: secureAddress ? 'secure' : 'plain' }
}

/** The form of the lab's addresses that `.kovo/lab.json` asks for. @param {string} repo @returns {AddressSetting} */
export function readAddressForm(repo) {
  const read = readManifestObject(repo)
  return read.kind === 'invalid' ? read : addressFormIn(read.value)
}

/** The name of a service's container in an address of `.kovo/lab.json`, as the lab file has it (`lab-own-names.mjs`). */
const HOST_VARIABLE = /\$\{(KOVO_HOST_[A-Z0-9_]+)\}/g
/**
 * An address of `.kovo/lab.json` with the names of the lab's services filled in.
 * @param {string} uri @param {(variable: string) => string} hostOf {@link hostIn}, or {@link anyHost}
 */
export const withHosts = (uri, hostOf) => uri.replace(HOST_VARIABLE, (_, variable) => hostOf(variable))
/** Stands in for every such name while only the form of an address is checked. */
export const anyHost = () => 'app-a'
/** The names of this lab. @param {Record<string, string>} names the variables Kovo gives the lab file */
export const hostIn = names => (/** @type {string} */ variable) => {
  if (names[variable] === undefined) throw new Error(`the lab has no ${variable}`)
  return names[variable]
}

/**
 * The first variable in these addresses that {@link withHosts} does not fill in, as the end of a sentence that begins with the block's
 * name; null: none. An address with one could never be met, so no lab starts with it.
 * @param {Record<string, unknown>} addresses by their place in the block: a list or one address, not checked yet
 * @param {string[] | null} services those of the lab file; null while nobody has read it, so that every name of the right form is fine
 */
export function wrongVariable(addresses, services) {
  const own = services?.map(hostVariable)
  // A name that two services would have is none.
  const known = own?.filter(name => own.indexOf(name) === own.lastIndexOf(name)).map(name => `\${${name}}`)
  for (const [place, given] of Object.entries(addresses)) {
    for (const [i, uri] of [given].flat().entries()) {
      if (typeof uri !== 'string') continue
      const wrong = (known === undefined ? withHosts(uri, anyHost) : uri).match(/\$\{[^}]*\}?/g)?.find(name => !known?.includes(name))
      if (wrong === undefined) continue
      const has = `${place}${Array.isArray(given) ? `[${i}]` : ''} has ${wrong}, which`
      return known === undefined
        ? `${has} Kovo does not fill in there. Only \${KOVO_HOST_<SERVICE>} may stand there, the name of a service of the lab file, as ` +
            'in http://${KOVO_HOST_WEB}:3000'
        : `${has} names no one service of the lab file. It has ${known.join(', ')}`
    }
  }
  return null
}

/**
 * The addresses that a sign-in service of the lab takes, from a list of `.kovo/lab.json`: a path is one on each address of the app, any
 * other text stays as it is, but for the names of services ({@link withHosts}). The front page has two texts, with its last slash and
 * without: apps send both, and a provider compares them to the letter.
 * @param {string[]} uris @param {string[]} origins the app's own @param {(variable: string) => string} hostOf @returns {string[]}
 */
export const atOrigins = (uris, origins, hostOf) => [
  ...new Set(uris.map(uri => withHosts(uri, hostOf)).flatMap(uri =>
    (uri.startsWith('/') ? origins.flatMap(at => (uri === '/' ? [`${at}/`, at] : [`${at}${uri}`])) : [uri]))),
]

/**
 * Whether `v` stands for an address whose pages may read a sign-in service's answers: `/` for the app's own, or scheme, host and port. A
 * browser names a page so, never with a path. @param {unknown} v as the file has it
 */
export function isWebOrigin(v) {
  if (v === '/') return true
  const uri = typeof v === 'string' ? withHosts(v, anyHost) : ''
  if (!/^https?:\/\/[^*${}]+$/i.test(uri) || !URL.canParse(uri)) return false
  const { href, origin } = new URL(uri)
  return href === `${origin}/`
}
export const WEB_ORIGINS_RULE = 'must list whose pages may read the answers: "/" for the app\'s own address, or scheme, host and port ' +
  'such as http://localhost:5173, without a path or *'

/**
 * Such a list as a browser writes them. @param {string[]} listed @param {string[]} origins the app's own
 * @param {(variable: string) => string} hostOf @returns {string[]}
 */
export const webOriginsAt = (listed, origins, hostOf) => [...new Set(atOrigins(listed, origins, hostOf).map(uri => new URL(uri).origin))]

/**
 * The services the lab leaves out, as the ready message lists them beside the lab's fakes.
 * @param {NotCovered[]} services @returns {import('./lab-vendors.mjs').VendorReport[]}
 */
export const notCoveredReports = services =>
  services.map(({ name, why }) => ({
    vendor: name, use: 'not_covered', decidedBy: 'lab.json', untested: [name], routes: [],
    note: `${name} is not in the lab (${why}), so untested`,
  }))

/**
 * `.kovo/lab.json` as an object ({} when absent).
 * @param {string} repo @returns {{ kind: 'object', value: Record<string, any> } | { kind: 'invalid', reason: string }}
 */
export function readManifestObject(repo) {
  const file = hostPath(repo, LAB_MANIFEST)
  if (!isFile(file)) return { kind: 'object', value: {} }
  try {
    const value = readWrittenJson(file)
    if (value !== null && typeof value === 'object' && !Array.isArray(value)) return { kind: 'object', value }
    return { kind: 'invalid', reason: '.kovo/lab.json must be a JSON object. Fix it, then retry.' }
  } catch (error) {
    return { kind: 'invalid', reason: `.kovo/lab.json is not valid JSON (${String(error?.message ?? error)}). Fix it, then retry.` }
  }
}

/**
 * Every write Kovo itself makes to `.kovo/lab.json`. The file keeps the modification time of the last change someone
 * else made, which is what setup compares before it boots a lab on its own (`lab-boot-consent.mjs`): Kovo's write is no
 * unfinished edit, while an edit made before it (kept, not refreshed) or after it (a new time) still counts. A file Kovo
 * creates takes the time of the lab file it belongs to; without that lab file it counts as new.
 *
 * The file is read again here, right before the write, so `change` always starts from what it holds now: an edit made
 * while Kovo waited (for a key, for a build) is kept. Nothing is written when the file is no longer a JSON object, or when
 * `change` finds that it no longer fits.
 * @param {string} repo
 * @param {(current: Record<string, any>) => { kind: 'next', manifest: Record<string, any> } | { kind: 'invalid', reason: string }}
 *   change the whole next file, from the whole current one
 * @returns {{ kind: 'written' } | { kind: 'invalid', reason: string }}
 */
export function writeLabManifest(repo, change) {
  const current = readManifestObject(repo)
  if (current.kind === 'invalid') return current
  const next = change(current.value)
  if (next.kind === 'invalid') return next
  const file = hostPath(repo, LAB_MANIFEST)
  const mtimeMs = rel => statSync(hostPath(repo, rel), { throwIfNoEntry: false })?.mtimeMs ?? null
  writeFileDurableDated(file, `${JSON.stringify(next.manifest, null, 2)}\n`, 0o644, () => mtimeMs(LAB_MANIFEST) ?? mtimeMs(LAB_FILE))
  return { kind: 'written' }
}

/**
 * Add the hosts a learning build used to `.kovo/lab.json` `buildHosts`, keeping that list and every other key as the file
 * has them now (a build takes minutes, so it is read again: a host the user added or removed meanwhile stays so).
 * @param {string} repo @param {string[]} learned
 * @returns {{ kind: 'written', hosts: string[] } | { kind: 'failed', reason: string }} `hosts`: the whole list written
 */
export function recordBuildHosts(repo, learned) {
  const manifest = readLabManifest(repo)
  if (manifest.kind === 'invalid') return { kind: 'failed', reason: manifest.reason }
  const recorded = manifest.buildHosts.kind === 'recorded' ? manifest.buildHosts.hosts : []
  const hosts = [...new Set([...recorded, ...learned])].sort()
  try {
    const written = writeLabManifest(repo, current => ({ kind: 'next', manifest: { ...current, buildHosts: hosts } }))
    if (written.kind === 'invalid') return { kind: 'failed', reason: written.reason }
  } catch (error) {
    return { kind: 'failed', reason: `could not write ${LAB_MANIFEST} (${String(error?.message ?? error)}).` }
  }
  return { kind: 'written', hosts }
}

/** A host name with no scheme, path, port or credentials: what `new URL` keeps as the whole host. */
export function isHostName(host) {
  if (typeof host !== 'string' || host === '') return false
  try {
    const url = new URL(`http://${host}`)
    const bare = url.port === '' && url.pathname === '/' && url.search === '' && url.hash === '' && url.username === ''
    return bare && url.hostname === host.toLowerCase()
  } catch {
    return false
  }
}

/**
 * All that a boot or restore hides, each with where it lives.
 * @param {import('./lab-boot-result.mjs').LabBootSecrets} secrets @returns {import('./lab-secret-scrub.mjs').NamedSecret[]}
 */
export const bootSecrets = ({ lab, clerk }) => [...lab.map(secret => ({ ...secret, from: LAB_ENV_FILE })), ...clerk]

/**
 * Replace every secret value in a lab boot result's hint and log tails with `[NAME from <from>]`.
 * @template {{ kind: string }} R @param {R} result @param {import('./lab-secret-scrub.mjs').NamedSecret[]} secrets @returns {R}
 */
export function scrubLabSecrets(result, secrets) {
  if (secrets.length === 0 || result.kind !== 'failed') return result
  const scrub = labSecretScrub(secrets)
  const failed = /** @type {any} */ (result)
  return /** @type {R} */ ({
    ...failed,
    hint: scrub(failed.hint),
    services: failed.services.map(s => ({ ...s, logTail: s.logTail.map(scrub) })),
  })
}

/**
 * Repo-relative POSIX paths the lab compose model reads from the repo at build or start: bind-mount sources, top-level
 * `secrets` / `configs` files, build contexts, Dockerfiles and additional contexts. Paths outside `root` are left out
 * (`lab-compose-policy.mjs` refuses them).
 * @param {any} model normalized `docker compose config --format json` @param {string} root the repo as the engine sees it
 * @returns {string[]}
 */
export function labModelSources(model, root) {
  const api = /^[A-Za-z]:[\\/]/.test(root) ? win32 : posix
  const out = new Set()
  const add = p => {
    if (typeof p !== 'string' || !api.isAbsolute(p)) return
    const rel = api.relative(api.resolve(root), api.resolve(p))
    if (rel !== '' && !rel.startsWith('..') && !api.isAbsolute(rel)) out.add(rel.split(api.sep).join('/'))
  }
  for (const svc of Object.values(model?.services ?? {})) {
    for (const vol of Array.isArray(svc?.volumes) ? svc.volumes : []) if (vol?.type === 'bind') add(vol.source)
    const build = svc?.build
    if (build && typeof build === 'object') {
      add(build.context)
      const dockerfile = typeof build.dockerfile === 'string' ? build.dockerfile : ''
      if (dockerfile !== '') add(api.isAbsolute(dockerfile) ? dockerfile : api.join(String(build.context), dockerfile))
      for (const extra of Object.values(build.additional_contexts ?? {})) add(extra)
    }
  }
  for (const section of [model?.secrets, model?.configs])
    for (const entry of Object.values(section ?? {})) add(entry?.file)
  return [...out].sort()
}

/** Kovo's own ignores under `.kovo/` (`IGNORE_LINES`): never read by a lab container through a mount. */
const isKovoIgnore = rel => rel === LAB_ENV_FILE || rel.startsWith(`${LAB_DIR}/runs/`)

/**
 * Whether a rule ignores the `.kovo/` folder itself, not just files in it.
 * @param {string} repo @param {GitRunner} git
 * @returns {Promise<{ kind: 'ignored' } | { kind: 'visible' } | { kind: 'failed', reason: string }>}
 */
async function labFolderIgnored(repo, git) {
  const res = await git(['-C', repo, 'check-ignore', '-q', '--no-index', LAB_DIR])
  if (res.code === 0) return { kind: 'ignored' }
  if (res.code === 1) return { kind: 'visible' }
  return { kind: 'failed', reason: `git check-ignore failed in ${repo} (exit ${res.code}): ${String(res.stderr).trim().slice(-300)}` }
}

/**
 * Refuse a lab whose compose file mounts or builds from a `.kovo/` path holding a file git ignores: Kovo copies only
 * what git would commit (`listCommittable`), so on an engine that reads that copy the file silently does not exist,
 * and a fresh clone of the repo lacks it too.
 * @param {string} repo host path @param {GitRunner} git @param {string[]} sources {@link labModelSources}
 * @param {string} shown the lab compose file, repo-relative
 * @returns {Promise<{ kind: 'committable' } | { kind: 'refused', hint: string }>}
 */
export async function checkLabSourcesCommittable(repo, git, sources, shown) {
  const lab = sources.filter(s => s === LAB_DIR || s.startsWith(`${LAB_DIR}/`))
  if (lab.length === 0) return { kind: 'committable' }
  const ignored = await listIgnored(repo, git, LAB_DIR)
  if (ignored.kind === 'failed') return { kind: 'refused', hint: ignored.reason }
  if (ignored.kind === 'folder') return { kind: 'committable' }
  for (const source of lab) {
    const file = ignored.files.find(f => !isKovoIgnore(f) && (f === source || f.startsWith(`${source}/`)))
    if (file === undefined) continue
    const folder = await labFolderIgnored(repo, git)
    if (folder.kind === 'failed') return { kind: 'refused', hint: folder.reason }
    if (folder.kind === 'ignored')
      return {
        kind: 'refused',
        hint:
          `Git ignores the whole ${LAB_DIR}/ folder, and ${shown} reads ${source}, but Kovo copies only the files git ` +
          `would commit, so the lab would run without ${file}. Negations in ${LAB_DIR}/.gitignore cannot fix this: git ` +
          `never looks inside an ignored folder. Remove the rule that ignores ${LAB_DIR}/ ` +
          `(\`git check-ignore -v --no-index ${LAB_DIR}\` names it), or add \`!${LAB_DIR}/\` after it in the same ` +
          `file; ${LAB_DIR}/.gitignore still keeps ${LAB_ENV_FILE} ignored. Then retry.`,
      }
    return {
      kind: 'refused',
      hint:
        `${file} is ignored by git, and ${shown} reads ${source}, but Kovo copies only the files git would commit, ` +
        `so the lab would run without it. Add a negation such as \`!${LAB_DIR}/**\` at the end of the .gitignore ` +
        `that ignores it (\`git check-ignore -v ${file}\` names the rule; ${LAB_DIR}/.gitignore still keeps ` +
        `${LAB_ENV_FILE} ignored), or move the file to a path git does not ignore. Then retry.`,
    }
  }
  return { kind: 'committable' }
}

/**
 * @typedef {import('./lab-news.mjs').FoundAgain<'committed_vendor_key'> & { file: string, line: number, variable: string }} LabWarning
 *   a committable env file sets a variable to a value shaped like a live vendor credential (the value is never kept)
 */

/** Documented live-credential prefixes of the vendors Emulate fakes (`lab-emulate.mjs`), longest first per vendor. */
const LIVE_KEY_PREFIXES = Object.freeze([
  { vendor: 'Stripe or Clerk', prefixes: ['sk_live_', 'rk_live_'], body: /^[A-Za-z0-9]{16,}$/ },
  { vendor: 'Stripe', prefixes: ['pk_live_'], body: /^[A-Za-z0-9]{16,}$/ },
  {
    vendor: 'GitHub',
    prefixes: ['github_pat_', 'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'],
    body: /^[A-Za-z0-9_]{16,}$/,
  },
  { vendor: 'Slack', prefixes: ['xoxb-', 'xoxp-', 'xoxa-', 'xoxr-', 'xoxe-', 'xapp-'], body: /^[A-Za-z0-9-]{16,}$/ },
])
/** Clerk publishable keys: `pk_test_` / `pk_live_` + base64 of `<frontend API host>$`. */
const CLERK_PUBLISHABLE = ['pk_test_', 'pk_live_']

/**
 * The Clerk Frontend API host a publishable key encodes, or null when the value is not one.
 * @param {string} value @returns {string | null}
 */
export function clerkFrontendHost(value) {
  const prefix = CLERK_PUBLISHABLE.find(p => value.startsWith(p))
  if (prefix === undefined) return null
  const body = value.slice(prefix.length)
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body)) return null
  const decoded = Buffer.from(body, 'base64').toString('utf8')
  if (!decoded.endsWith('$')) return null
  const host = decoded.slice(0, -1)
  return isHostName(host) ? host : null
}

/**
 * The vendor whose live credential `value` looks like, or null (also refuses a live key typed at `kovo lab vendor`).
 * @param {string} value @returns {string | null}
 */
export function liveVendor(value) {
  const clerk = clerkFrontendHost(value)
  if (clerk !== null) return isPublicDnsShape(clerk) ? `Clerk (${clerk})` : null
  for (const { vendor, prefixes, body } of LIVE_KEY_PREFIXES) {
    const prefix = prefixes.find(p => value.startsWith(p))
    if (prefix !== undefined && body.test(value.slice(prefix.length))) return vendor
  }
  return null
}

/**
 * Whether `value` says itself that it is a live key: a {@link liveVendor} key with `_live_` in its documented prefix. A token of a
 * vendor without test keys (GitHub, Slack) says nothing, and a lab may need one to install packages.
 * @param {string} value
 */
const saysLive = value =>
  LIVE_KEY_PREFIXES.some(({ prefixes }) => prefixes.some(p => p.endsWith('_live_') && value.startsWith(p))) && liveVendor(value) !== null

/** @typedef {{ variable: string, line: number, isMaybeClerk: boolean }} LiveKey a live key in `.kovo/.env`, never its value */

/**
 * The live keys in `.kovo/.env`; none while compose refuses the file, which {@link labEnvProblem} reports.
 * @param {string} repo @returns {LiveKey[]}
 */
export function liveLabKeys(repo) {
  const file = hostPath(repo, LAB_ENV_FILE)
  if (!isFile(file)) return []
  const text = readFileSync(file, 'utf8')
  const { entries, refusal } = readDotenv(text)
  if (refusal !== null) return []
  return entries.filter(({ value }) => saysLive(value)).map(({ name, value, start }) =>
    ({ variable: name, line: text.slice(0, start).split('\n').length, isMaybeClerk: isMaybeClerk(value) }))
}

/** Whether a live key can be one of Clerk, whose secret keys look like those of Stripe. @param {string} value */
const isMaybeClerk = value => liveVendor(value)?.includes('Clerk') === true

const NEVER_LIVE = 'A scan changes data, so Kovo starts no lab with a live key.'

/**
 * Why no lab runs with these keys, and what to do; null without any. @param {LiveKey[]} keys @returns {string | null}
 */
export function liveKeysText(keys) {
  if (keys.length === 0) return null
  const where = keys.map(({ variable, line }) => `${LAB_ENV_FILE}:${line} sets ${variable} to a live key`).join(', and ')
  const clerk = keys.some(key => key.isMaybeClerk)
    ? ' For Clerk, you can also delete the lines of both keys, the secret and the publishable one: in test mode Kovo then uses the ' +
      "app's own development keys, or makes a Clerk development app by itself."
    : ''
  return `${where}. ${NEVER_LIVE} Put the vendor's test key there instead, then retry.${clerk}`
}

/**
 * The same for a live key that reaches a service another way: written in the lab file, from another `env_file`, or from the repo's own
 * `.env`. Compose has put them all into the model. @param {any} model normalized `docker compose config --format json`
 * @returns {string | null}
 */
export function liveModelKeysText(model) {
  const found = Object.entries(model?.services ?? {}).flatMap(([service, svc]) =>
    [svc?.environment, svc?.build?.args].flatMap(composeVars).filter(([, value]) => saysLive(value))
      .map(([variable]) => `${variable} of service ${service}`))
  if (found.length === 0) return null
  return `The lab file gives a live key to ${[...new Set(found)].join(' and ')}: written there, from an \`env_file\`, or from the repo's ` +
    `.env. ${NEVER_LIVE} Put the vendor's test key into ${LAB_ENV_FILE}, let the lab file take it from there, then retry.`
}

/** A repo env file compose or the app reads (`.env`, `.env.*`), other than the lab's own secrets file. */
const isRepoEnvFile = rel => {
  const name = rel.split('/').pop() ?? ''
  return rel !== LAB_ENV_FILE && (name === '.env' || name.startsWith('.env.'))
}

/**
 * Committable repo env files (`.env`, `.env.*`, any dir; not `.kovo/.env`) setting a variable to a value shaped like a
 * live credential of a vendor Emulate fakes. Compose reads the root ones for interpolation and every one is copied
 * with the code, so a lab that forgets to override them can ship a bundle that calls the real vendor. A variable
 * `.kovo/.env` sets is overridden (the warning's own fix) and never warned about. Warnings carry file, line and
 * variable name, never the value.
 * @param {string} repo host path @param {GitRunner} git
 * @returns {Promise<{ kind: 'scanned', warnings: LabWarning[] } | import('./lab-repo-copy.mjs').GitFailed>}
 */
export async function committedVendorKeyWarnings(repo, git) {
  const listed = await listCommittable(repo, git, '')
  if (listed.kind === 'failed') return listed
  const overridden = new Set(readLabEnv(repo).map(s => s.name))
  /** @type {LabWarning[]} */
  const warnings = []
  for (const file of listed.files.filter(isRepoEnvFile)) {
    const text = unlessGone(() => readFileSync(hostPath(repo, file), 'utf8')) ?? ''
    for (const entry of dotenvEntries(text)) {
      const line = text.slice(0, entry.start).split('\n').length
      const vendor = liveVendor(entry.value)
      if (vendor === null) continue
      const variable = entry.name
      if (overridden.has(variable)) continue
      warnings.push({
        code: 'committed_vendor_key',
        file,
        line,
        variable,
        message:
          `${file}:${line} sets ${variable} to a value shaped like a live ${vendor} credential, and the lab reads ` +
          `${file} (compose interpolation and the code copy), so the app may call the real vendor. Override ` +
          `${variable} under ${LAB_DIR}/ with a fake that points at the lab's Emulate service (in ${LAB_ENV_FILE}, ` +
          'or the service `environment` / `build.args` of the lab compose file for a build-time value), then retry.',
      })
    }
  }
  return { kind: 'scanned', warnings }
}

/** The variables a normalized compose map (`{ NAME: value }`) or list (`NAME=value`) sets. @returns {[name: string, value: string][]} */
const composeVars = vars =>
  Array.isArray(vars)
    ? vars.map(v => [String(v).split('=')[0], String(v).split('=').slice(1).join('=')])
    : vars !== null && typeof vars === 'object'
      ? Object.entries(vars).map(([name, value]) => [name, String(value ?? '')])
      : []
const composeVarNames = vars => composeVars(vars).map(([name]) => name)

/**
 * Drop each `committed_vendor_key` warning whose variable a lab service already sets in its `environment` or
 * `build.args`: the other override the warning asks for, readable only once compose has normalized the lab file.
 * @param {LabWarning[]} warnings @param {any} model normalized `docker compose config --format json`
 * @returns {LabWarning[]}
 */
export function withoutOverriddenVendorKeys(warnings, model) {
  const overridden = new Set()
  for (const svc of Object.values(model?.services ?? {})) {
    for (const name of composeVarNames(svc?.environment)) overridden.add(name)
    if (svc?.build && typeof svc.build === 'object') for (const name of composeVarNames(svc.build.args)) overridden.add(name)
  }
  return warnings.filter(w => !overridden.has(w.variable))
}
