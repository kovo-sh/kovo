// The lab setup lives in the user's repo so anyone can reproduce it: `<repo>/.kovo/` holds the committed config
// (`lab.compose.yml`, seed scripts, `emulate.config.json`, `lab.json`) and one uncommitted secrets file, `.kovo/.env`
// (test-mode keys only). Before every boot Kovo
//
//   ignore   writes `.kovo/.gitignore` with `.env` and `runs/` lines when missing (the root .gitignore is never touched)
//   leaks    refuses the boot when a committable file under `.kovo/` contains a value of `.kovo/.env` (exact bytes, no
//            secret-shape heuristics), or when git would commit `.kovo/.env` itself
//   services reads the real external hosts the agent listed in `.kovo/lab.json` (test mode only), surfaced in the
//            boot envelope
//
// and scrubs every `.kovo/.env` value from the boot result (log tails, hint) so a secret never reaches the envelope.
import { existsSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { LAB_ENV_FILE, listCommittable } from './lab-repo-copy.mjs'

/**
 * @typedef {import('./lab-repo-copy.mjs').GitRunner} GitRunner
 * @typedef {{ name: string, host: string, mode: 'test' }} ExternalService a real third-party host the lab app calls
 *   (step 2 of the external-services ladder); `mode` is always `test`: live keys are never allowed in a lab
 * @typedef {{ name: string, value: string }} LabSecret one `NAME=value` entry of `.kovo/.env`
 * @typedef {{ kind: 'prepared', secrets: LabSecret[], externalServices: ExternalService[] }
 *   | { kind: 'refused', hint: string }} LabRepoPreflight
 */

/** Committed lab config dir, repo-relative POSIX. */
const LAB_DIR = '.kovo'
/** The lines Kovo keeps in `.kovo/.gitignore`: the lab secrets file and the readable scan results (`run-export.mjs`). */
const IGNORE_LINES = Object.freeze(['.env', 'runs/'])
/** Optional committed manifest listing the real external services the lab app calls. */
const LAB_MANIFEST = '.kovo/lab.json'
const ENV_ASSIGNMENT = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=(.*)$/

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
  if (committable.kind === 'failed') return { kind: 'refused', hint: committable.reason }
  if (committable.kind === 'git' && committable.files.includes(LAB_ENV_FILE)) {
    return {
      kind: 'refused',
      hint:
        `git tracks ${LAB_ENV_FILE}, so its secrets would be committed. Ask the user to run ` +
        `\`git rm --cached ${LAB_ENV_FILE}\` (the file stays on disk), then retry.`,
    }
  }
  for (const rel of committable.files.filter(f => f !== LAB_ENV_FILE)) {
    const bytes = readFileSync(hostPath(repo, rel))
    const leaked = secrets.find(s => bytes.includes(s.value))
    if (leaked !== undefined) {
      return {
        kind: 'refused',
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
  if (manifest.kind === 'invalid') return { kind: 'refused', hint: manifest.reason }
  return { kind: 'prepared', secrets, externalServices: manifest.externalServices }
}

/**
 * Make sure git ignores `.kovo/.env` and `.kovo/runs/`: create `.kovo/.gitignore`, or append the lines it lacks.
 * @param {string} repo host path of the repo (`.kovo/` is created when absent)
 */
export function ensureLabGitignore(repo) {
  const file = hostPath(repo, `${LAB_DIR}/.gitignore`)
  const text = isFile(file) ? readFileSync(file, 'utf8') : ''
  const present = new Set(text.split(/\r?\n/).map(line => line.trim()))
  const missing = IGNORE_LINES.filter(line => !present.has(line))
  if (missing.length === 0) return
  const sep = text === '' || text.endsWith('\n') ? '' : '\n'
  writeFileDurable(file, `${text}${sep}${missing.join('\n')}\n`, 0o644)
}

/**
 * Non-empty values of `.kovo/.env` (dotenv lines `NAME=value`, optional `export`, quotes and ` #` comments as compose
 * reads them), longest first so a scrub never leaves the tail of a longer secret. Empty when the file is absent.
 * @param {string} repo @returns {LabSecret[]}
 */
export function readLabSecrets(repo) {
  const file = hostPath(repo, LAB_ENV_FILE)
  if (!isFile(file)) return []
  /** @type {LabSecret[]} */
  const out = []
  for (const line of readFileSync(file, 'utf8').split(/\r?\n/)) {
    const match = ENV_ASSIGNMENT.exec(line.trim())
    if (match === null) continue
    const value = unquote(match[2].trim())
    if (value !== '') out.push({ name: match[1], value })
  }
  return out.sort((a, b) => b.value.length - a.value.length)
}

/** A dotenv value as compose reads it: quotes removed, or an unquoted value cut at ` #`. */
function unquote(raw) {
  const quote = raw[0]
  if ((quote === '"' || quote === "'") && raw.length > 1) {
    const end = raw.indexOf(quote, 1)
    if (end > 0) return raw.slice(1, end)
  }
  const comment = raw.search(/\s#/)
  return (comment === -1 ? raw : raw.slice(0, comment)).trim()
}

/**
 * `.kovo/lab.json` `externalServices` (absent file: none). Every entry needs a name, a bare host name and
 * `mode: 'test'`; anything else is refused so the boot envelope never shows a guess.
 * @param {string} repo
 * @returns {{ kind: 'manifest', externalServices: ExternalService[] } | { kind: 'invalid', reason: string }}
 */
export function readLabManifest(repo) {
  const file = hostPath(repo, LAB_MANIFEST)
  if (!isFile(file)) return { kind: 'manifest', externalServices: [] }
  const invalid = why => ({ kind: 'invalid', reason: `${LAB_MANIFEST} ${why}. Fix it, then retry.` })
  let parsed
  try {
    parsed = JSON.parse(readFileSync(file, 'utf8'))
  } catch (error) {
    return invalid(`is not valid JSON (${String(error?.message ?? error).slice(0, 200)})`)
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return invalid('must be a JSON object')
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
  return { kind: 'manifest', externalServices }
}

/** A host name with no scheme, path, port or credentials: what `new URL` keeps as the whole host. */
function isHostName(host) {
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
 * Replace every `.kovo/.env` value in a lab boot result's hint and log tails with `[NAME from .kovo/.env]`.
 * @template {{ kind: string }} R @param {R} result @param {LabSecret[]} secrets @returns {R}
 */
export function scrubLabSecrets(result, secrets) {
  if (secrets.length === 0 || result.kind !== 'failed') return result
  const scrub = text => secrets.reduce((out, s) => out.replaceAll(s.value, `[${s.name} from ${LAB_ENV_FILE}]`), text)
  const failed = /** @type {any} */ (result)
  return /** @type {R} */ ({
    ...failed,
    hint: scrub(failed.hint),
    services: failed.services.map(s => ({ ...s, logTail: s.logTail.map(scrub) })),
  })
}
