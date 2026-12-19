// Fail-closed check of a lab's Emulate sidecar (step 1 of the external-services ladder: vendor APIs such as Stripe or
// GitHub's REST API emulated offline). By default Emulate treats an unknown, stale or bogus token as the first seeded
// user, so a bogus bearer token can read another user's data with 200: a fabricated cross-account finding. Every
// service the sidecar runs must therefore come from a seed that sets `strict_scopes: true` (Stripe also `api_keys`).
//
// The CLI has no YAML parser, so the seed is JSON (Emulate reads `--seed` as YAML or JSON): `.kovo/emulate.config.json`,
// mounted read-only at the `--seed` path, is the one file Kovo checks and the one file Emulate reads. The command must
// name its services (`--service`: without it Emulate starts every service, unseeded) and listen on 0.0.0.0.
// Everything is read from the engine's normalized compose model, never from raw YAML.
import { existsSync, readFileSync, statSync } from 'node:fs'
import { join, posix, win32 } from 'node:path'
import { locateLine } from './lab-compose-policy.mjs'

/** @typedef {import('./lab-compose-policy.mjs').LabViolation} LabViolation */

/** Where the lab keeps Emulate's Dockerfile and seed, relative to the repo. */
const EMULATE_DIR = ['.kovo', 'emulate']
const SEED_FILE = ['.kovo', 'emulate.config.json']
const SEED_SHOWN = '.kovo/emulate.config.json'
/** The only top-level seed key that is not an Emulate service (named tokens). */
const SEED_TOKENS_KEY = 'tokens'

const pathApi = p => (/^[A-Za-z]:[\\/]/.test(p) ? win32 : posix)
const sameEnginePath = (a, b) => {
  const api = pathApi(a)
  const fold = api === win32 ? s => s.toLowerCase() : s => s
  return typeof b === 'string' && pathApi(b) === api && fold(api.resolve(a)) === fold(api.resolve(b))
}

/**
 * The value after `flag` (`--flag value` or `--flag=value`) in a command, null when absent.
 * @param {string[]} command @param {string[]} names
 */
function flagValue(command, names) {
  for (const [i, arg] of command.entries()) {
    if (names.includes(arg)) return command[i + 1] ?? ''
    const eq = names.find(name => arg.startsWith(`${name}=`))
    if (eq !== undefined) return arg.slice(eq.length + 1)
  }
  return null
}

/**
 * Every Emulate problem in a normalized lab model. A service is an Emulate sidecar when it is named `emulate` or builds
 * from `.kovo/emulate/` (the layout the install guide prescribes).
 * @param {any} model `docker compose config --format json` output
 * @param {{ root: string, hostRoot: string, text: string }} opts `root`: the repo as the engine sees it; `hostRoot`:
 *   the same repo on the host (where the seed is read); `text`: the original compose file (line pointers only)
 * @returns {LabViolation[]}
 */
export function emulateSeedViolations(model, { root, hostRoot, text }) {
  /** @type {LabViolation[]} */
  const out = []
  const services = model?.services && typeof model.services === 'object' ? model.services : {}
  const emulateDir = pathApi(root).join(root, ...EMULATE_DIR)
  const seedPath = pathApi(root).join(root, ...SEED_FILE)
  for (const name of Object.keys(services).sort()) {
    const svc = services[name] ?? {}
    if (name !== 'emulate' && !sameEnginePath(emulateDir, svc.build?.context)) continue
    const add = (key, problem, fix, tokens) =>
      out.push({ service: name, path: `services.${name}.${key}`, problem, fix, line: locateLine(text, ['services', name], tokens) })
    const command = Array.isArray(svc.command) ? svc.command.map(String) : []
    const host = flagValue(command, ['--host'])
    if (host !== '0.0.0.0')
      add('command', `runs Emulate listening on ${host ?? '127.0.0.1 (the default)'}`, 'Add `--host 0.0.0.0` to its command.', ['--host', 'command'])
    const listed = (flagValue(command, ['--service', '-s']) ?? '').split(',').map(s => s.trim()).filter(Boolean)
    if (listed.length === 0) {
      add(
        'command',
        'runs Emulate without `--service`, which starts every service unseeded',
        'Add `--service <only the services the app uses>` to its command.',
        ['--service', 'command'],
      )
    }
    const seed = flagValue(command, ['--seed'])
    const mount = (Array.isArray(svc.volumes) ? svc.volumes : []).find(v => v?.target === seed)
    if (seed === null || seed === '' || mount?.type !== 'bind' || !sameEnginePath(seedPath, mount.source) || mount.read_only !== true) {
      add(
        'command',
        `does not seed Emulate from ${SEED_SHOWN} mounted read-only`,
        `Mount ./emulate.config.json:/cfg/emulate.config.json:ro and pass \`--seed /cfg/emulate.config.json\`.`,
        ['--seed', 'command'],
      )
      continue
    }
    for (const problem of seedProblems(hostRoot, listed))
      out.push({ service: name, path: `${SEED_SHOWN} ${problem.key}`, problem: problem.problem, fix: problem.fix, line: null })
  }
  return out
}

/**
 * Problems in the host copy of the JSON seed: every listed service, and every other seeded service, needs an object
 * with `strict_scopes: true`, a pinned `port` and a `baseUrl`; Stripe also a non-empty `api_keys`.
 * @param {string} hostRoot @param {string[]} listed services named by `--service`
 * @returns {{ key: string, problem: string, fix: string }[]}
 */
function seedProblems(hostRoot, listed) {
  const file = join(hostRoot, ...SEED_FILE)
  if (!existsSync(file) || !statSync(file).isFile())
    return [{ key: '(file)', problem: `${SEED_SHOWN} does not exist`, fix: 'Write the Emulate seed as JSON there.' }]
  let seed
  try {
    seed = JSON.parse(readFileSync(file, 'utf8'))
  } catch (error) {
    const why = String(error?.message ?? error).slice(0, 200)
    return [{ key: '(file)', problem: `${SEED_SHOWN} is not valid JSON (${why})`, fix: 'Fix the JSON.' }]
  }
  if (seed === null || typeof seed !== 'object' || Array.isArray(seed))
    return [{ key: '(file)', problem: `${SEED_SHOWN} is not a JSON object`, fix: 'Write one object keyed by service.' }]
  const names = [...new Set([...listed, ...Object.keys(seed).filter(k => k !== SEED_TOKENS_KEY)])].sort()
  const out = []
  for (const name of names) {
    const entry = seed[name]
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) {
      out.push({ key: name, problem: `${SEED_SHOWN} has no \`${name}\` object for a service Emulate runs`, fix: `Add a seeded \`${name}\` block.` })
      continue
    }
    if (entry.strict_scopes !== true) {
      out.push({
        key: `${name}.strict_scopes`,
        problem: `${name} does not set \`strict_scopes: true\`, so Emulate treats unknown tokens as its first seeded user and fakes cross-account access`,
        fix: `Set \`"strict_scopes": true\` on ${name}.`,
      })
    }
    if (name === 'stripe' && !(Array.isArray(entry.api_keys) && entry.api_keys.length > 0)) {
      out.push({
        key: 'stripe.api_keys',
        problem: 'stripe lists no `api_keys`, so Emulate accepts any key',
        fix: 'Set `"api_keys": ["sk_test_..."]` to the fake key the app is configured with.',
      })
    }
    if (!(Number.isInteger(entry.port) && entry.port > 0 && entry.port < 65536))
      out.push({ key: `${name}.port`, problem: `${name} has no pinned \`port\``, fix: `Set \`"port"\` on ${name} (e.g. 4009 for stripe).` })
    if (typeof entry.baseUrl !== 'string' || entry.baseUrl === '')
      out.push({ key: `${name}.baseUrl`, problem: `${name} has no \`baseUrl\``, fix: `Set \`"baseUrl": "http://emulate:<port>"\` on ${name}.` })
  }
  return out
}
