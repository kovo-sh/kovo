// Kovo runs its managed docker client with `DOCKER_CONFIG=<Kovo's private dir>` so the CLI finds Kovo's pinned
// compose and buildx plugins without touching the user's `~/.docker`. The docker CLI reads registry logins from that
// same dir's `config.json`, so a private dir alone loses every `docker login` the user made and private base-image
// pulls fail. Before each managed client command, Kovo mirrors the user's registry-login keys (`auths`, `credsStore`,
// `credHelpers`) into its own `config.json` (mode 0600); every other key Kovo's dir holds is kept as is, and the user's
// config is only read, never written.
import { chmodSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

/** The docker CLI config keys that carry registry logins (inline auths, a credential store, per-registry helpers). */
const LOGIN_KEYS = /** @type {const} */ (['auths', 'credsStore', 'credHelpers'])

/**
 * A docker `config.json` as an object: `null` when the file does not exist; a malformed file throws, naming the path
 * (never the contents, which can hold credentials).
 * @param {string} path @returns {Record<string, unknown> | null}
 */
function readConfig(path) {
  let text
  try {
    text = readFileSync(path, 'utf8')
  } catch (error) {
    if (/** @type {NodeJS.ErrnoException} */ (error).code === 'ENOENT') return null
    throw error
  }
  let parsed
  try {
    parsed = JSON.parse(text)
  } catch (error) {
    throw new Error(`docker config ${path} is not valid JSON: ${/** @type {Error} */ (error).message}`)
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`docker config ${path} is not a JSON object`)
  }
  return parsed
}

/**
 * Mirror the user's registry logins from `userConfigDir/config.json` into `kovoConfigDir/config.json`, so Kovo's
 * managed docker client pulls what the user's own client can. A logout in the user's config drops the key from Kovo's
 * copy too. Writes only when the login keys differ; never writes when neither file holds any.
 * @param {string} userConfigDir the user's docker config dir (`~/.docker`) @param {string} kovoConfigDir
 */
export function mirrorRegistryLogins(userConfigDir, kovoConfigDir) {
  const user = readConfig(join(userConfigDir, 'config.json')) ?? {}
  const target = join(kovoConfigDir, 'config.json')
  const kovo = readConfig(target)
  const next = { ...kovo }
  for (const key of LOGIN_KEYS) {
    if (key in user) next[key] = user[key]
    else delete next[key]
  }
  if (JSON.stringify(next) === JSON.stringify(kovo ?? {})) return
  mkdirSync(kovoConfigDir, { recursive: true })
  const staged = `${target}.${process.pid}.tmp`
  writeFileSync(staged, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600 })
  chmodSync(staged, 0o600)
  renameSync(staged, target)
}
