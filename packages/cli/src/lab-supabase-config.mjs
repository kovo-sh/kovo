// The `supabase` block of `.kovo/lab.json`: what the app's own Supabase config asks of the lab (`lab-supabase.mjs` runs it).
//
// The Kovo CLI has no dependencies, so no TOML parser: the agent reads `supabase/config.toml` and writes what it sets here,
// and Kovo checks it. A setting left out is the Supabase CLI's own default, and the ready envelope says which is which
// (`SettingReport.from`), so a finding that rests on a default can be traced to it. A setting the lab cannot run is refused:
// the agent lists it in `unmapped`, and the envelope reports it as untested. Migrations and seed files are read from the
// app's `supabase` folder and only named here; they run inside the lab.
import { existsSync, readdirSync, statSync } from 'node:fs'
import { join, posix } from 'node:path'
import { entryOrigin } from './lab-entry.mjs'
import { SUPABASE_PROVIDERS } from './lab-idp.mjs'
import { readManifestObject } from './lab-vendors.mjs'
import { containment } from './path-containment.mjs'

/**
 * @typedef {import('./lab-idp.mjs').LabSignIn} LabSignIn
 * @typedef {{ name: string, value: unknown, from: 'app' | 'cli-default' }} SettingReport one Supabase setting the lab runs
 *   with: `app`, from `.kovo/lab.json`; `cli-default`, what the Supabase CLI uses when the app sets nothing
 * @typedef {{ version: string, file: string }} Migration `file`: its name in `<dir>/migrations`
 * @typedef {{ email: string, password: string, id: string | null, appMetadata: Record<string, unknown> }} SupabaseAccount
 * @typedef {{ kind: 'none' } | { kind: 'folder', dir: string }} SupabaseFolder the app's `supabase` folder, repo-relative
 * @typedef {{ kind: 'on', url: string, alias: string, postgres: 15 | 17, folder: SupabaseFolder, migrations: Migration[],
 *   seeds: string[], settings: SettingReport[], env: Record<SettingTarget, Record<string, string>>, redirectPaths: string[],
 *   adminEmail: string, external: ExternalProvider[], hooks: { env: string, uri: string }[], accounts: SupabaseAccount[],
 *   untested: string[] }} SupabaseOn `env`: the settings as each service reads them; `hooks`: `env`, the prefix
 *   of its variables; `untested`: what the lab leaves out
 * @typedef {{ kind: 'off' } | { kind: 'invalid', reason: string } | SupabaseOn} LabSupabase
 * @typedef {'auth' | 'rest' | 'migrate'} SettingTarget
 * @typedef {keyof typeof SUPABASE_PROVIDERS} ExternalProvider
 */

/** The port of the lab's Supabase gateway. */
export const GATEWAY_PORT = 8000
/** The gateway's origin, for browsers and servers alike. @param {string} alias its lab-unique name */
export const supabaseOrigin = alias => entryOrigin(alias, GATEWAY_PORT)

const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v)
const isText = v => typeof v === 'string' && v.trim() !== ''
const isTextList = v => Array.isArray(v) && v.every(isText)
/** A path on the app; the allow list Auth reads is comma-separated. */
const isAppPath = v => v.startsWith('/') && !v.startsWith('//') && !v.includes(',')
const DB_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/

/** Password character classes, as the CLI maps `password_requirements`. */
const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const UPPER = LOWER.toUpperCase()
const DIGITS = '0123456789'
const PASSWORD_CLASSES = Object.freeze({
  '': '',
  letters_digits: `${LOWER}${UPPER}:${DIGITS}`,
  lower_upper_letters_digits: `${LOWER}:${UPPER}:${DIGITS}`,
  lower_upper_letters_digits_symbols: `${LOWER}:${UPPER}:${DIGITS}:!@#$%^&*()_+-=[]{};'\\\\:"|<>?,./\`~`,
})

/** What a setting's value may be. */
const TYPES = Object.freeze({
  flag: { says: 'true or false', ok: v => typeof v === 'boolean' },
  count: { says: 'a whole number', ok: v => Number.isSafeInteger(v) && v >= 0 },
  names: { says: 'a list of schema names', ok: v => isTextList(v) && v.length > 0 && v.every(n => DB_NAME.test(n)) },
  duration: { says: 'a duration such as "1s"', ok: v => isText(v) && /^(\d+(ms|s|m|h))+$/.test(v) },
  passwords: {
    says: `one of ${Object.keys(PASSWORD_CLASSES).map(k => JSON.stringify(k)).join(', ')}`,
    ok: v => typeof v === 'string' && Object.hasOwn(PASSWORD_CLASSES, v),
  },
})
/**
 * Every setting the agent may copy from `supabase/config.toml`: its path under `supabase` in `.kovo/lab.json`, the CLI's
 * default (its `config.toml` template), and the variable the service reads, as the CLI's own service builders set it.
 * @type {readonly { path: string, type: keyof typeof TYPES, preset: unknown, target: SettingTarget, env: string,
 *   write: (value: any) => string }[]}
 */
const SETTINGS = Object.freeze([
  ['api.schemas', 'names', ['public', 'graphql_public'], 'rest', 'PGRST_DB_SCHEMAS', v => v.join(',')],
  ['api.extraSearchPath', 'names', ['public', 'extensions'], 'rest', 'PGRST_DB_EXTRA_SEARCH_PATH', v => v.join(',')],
  ['api.maxRows', 'count', 1000, 'rest', 'PGRST_DB_MAX_ROWS'],
  ['api.autoExposeNewTables', 'flag', true, 'migrate', 'KOVO_AUTO_EXPOSE'],
  ['auth.jwtExpiry', 'count', 3600, 'auth', 'GOTRUE_JWT_EXP'],
  ['auth.enableSignup', 'flag', true, 'auth', 'GOTRUE_DISABLE_SIGNUP', v => String(!v)],
  ['auth.anonymousSignIns', 'flag', false, 'auth', 'GOTRUE_EXTERNAL_ANONYMOUS_USERS_ENABLED'],
  ['auth.manualLinking', 'flag', false, 'auth', 'GOTRUE_SECURITY_MANUAL_LINKING_ENABLED'],
  ['auth.refreshTokenRotation', 'flag', true, 'auth', 'GOTRUE_SECURITY_REFRESH_TOKEN_ROTATION_ENABLED'],
  ['auth.refreshTokenReuseInterval', 'count', 10, 'auth', 'GOTRUE_SECURITY_REFRESH_TOKEN_REUSE_INTERVAL'],
  ['auth.minimumPasswordLength', 'count', 6, 'auth', 'GOTRUE_PASSWORD_MIN_LENGTH'],
  ['auth.passwordRequirements', 'passwords', '', 'auth', 'GOTRUE_PASSWORD_REQUIRED_CHARACTERS', v => PASSWORD_CLASSES[v]],
  ['auth.email.enableSignup', 'flag', true, 'auth', 'GOTRUE_EXTERNAL_EMAIL_ENABLED'],
  ['auth.email.confirm', 'flag', false, 'auth', 'GOTRUE_MAILER_AUTOCONFIRM', v => String(!v)],
  ['auth.email.doubleConfirmChanges', 'flag', true, 'auth', 'GOTRUE_MAILER_SECURE_EMAIL_CHANGE_ENABLED'],
  ['auth.email.securePasswordChange', 'flag', false, 'auth', 'GOTRUE_SECURITY_UPDATE_PASSWORD_REQUIRE_REAUTHENTICATION'],
  ['auth.email.maxFrequency', 'duration', '1s', 'auth', 'GOTRUE_SMTP_MAX_FREQUENCY'],
  ['auth.email.otpLength', 'count', 6, 'auth', 'GOTRUE_MAILER_OTP_LENGTH'],
  ['auth.email.otpExpiry', 'count', 3600, 'auth', 'GOTRUE_MAILER_OTP_EXP'],
  ['auth.mfa.maxEnrolledFactors', 'count', 10, 'auth', 'GOTRUE_MFA_MAX_ENROLLED_FACTORS'],
  ['auth.mfa.totpEnroll', 'flag', false, 'auth', 'GOTRUE_MFA_TOTP_ENROLL_ENABLED'],
  ['auth.mfa.totpVerify', 'flag', false, 'auth', 'GOTRUE_MFA_TOTP_VERIFY_ENABLED'],
  ['auth.rateLimit.anonymousUsers', 'count', 30, 'auth', 'GOTRUE_RATE_LIMIT_ANONYMOUS_USERS'],
  ['auth.rateLimit.tokenRefresh', 'count', 150, 'auth', 'GOTRUE_RATE_LIMIT_TOKEN_REFRESH'],
  ['auth.rateLimit.signInSignUps', 'count', 30, 'auth', 'GOTRUE_RATE_LIMIT_OTP'],
  ['auth.rateLimit.tokenVerifications', 'count', 30, 'auth', 'GOTRUE_RATE_LIMIT_VERIFY'],
].map(([path, type, preset, target, env, write = String]) => /** @type {any} */ ({ path, type, preset, target, env, write })))

/** Keys of the block that are not settings, each read by its own rule below. */
const TOP_KEYS = Object.freeze(['dir', 'postgres', 'seed', 'skipMigrations', 'accounts', 'unmapped'])
const AUTH_KEYS = Object.freeze(['auth.redirectPaths', 'auth.external', 'auth.hooks', 'auth.email.adminEmail'])
/** Auth hooks that are a function in the app's database, and the prefix of the variables Auth reads each from. */
const HOOKS = Object.freeze({
  customAccessToken: 'GOTRUE_HOOK_CUSTOM_ACCESS_TOKEN',
  beforeUserCreated: 'GOTRUE_HOOK_BEFORE_USER_CREATED',
  passwordVerificationAttempt: 'GOTRUE_HOOK_PASSWORD_VERIFICATION_ATTEMPT',
  mfaVerificationAttempt: 'GOTRUE_HOOK_MFA_VERIFICATION_ATTEMPT',
})
const HOOK_URI = /^pg-functions:\/\/postgres\/[A-Za-z_][A-Za-z0-9_]*\/[A-Za-z_][A-Za-z0-9_]*$/
/** The CLI's own rule for a migration's file name. */
const MIGRATION_FILE = /^([0-9]+)_.*\.sql$/
/** A seed path is written into a SQL string, so only plain file names. */
const SEED_FILE = /^[A-Za-z0-9_][A-Za-z0-9_./-]*\.sql$/
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
/** Parts of a hosted Supabase project the lab does not run. */
const NOT_RUN = Object.freeze(['storage', 'realtime', 'edge-functions'])

const isFile = path => existsSync(path) && statSync(path).isFile()
const isFolder = path => existsSync(path) && statSync(path).isDirectory()

/** Every leaf of the block's `api` and `auth` objects, by dotted path; a handled path is one leaf. */
function leaves(value, path, known) {
  if (known.includes(path) || !isObject(value)) return [{ path, value }]
  return Object.entries(value).flatMap(([key, inner]) => leaves(inner, `${path}.${key}`, known))
}

/**
 * `supabase` of `.kovo/lab.json`, checked against the repo. @param {string} repo host path @param {LabSignIn} signIn the
 * lab's sign-in fake @param {string} alias the gateway's lab-unique name @returns {LabSupabase}
 */
export function readLabSupabase(repo, signIn, alias) {
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const block = read.value.supabase
  if (block === undefined) return { kind: 'off' }
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), reason: `.kovo/lab.json supabase${why}. Fix it, then retry.` })
  const leaveOut = 'in `supabase.unmapped` instead'
  if (!isObject(block)) return invalid(' must be an object')
  const { dir = 'supabase', postgres = 17, skipMigrations = [], accounts: rawAccounts, unmapped = [] } = block

  const known = [...SETTINGS.map(s => s.path), ...AUTH_KEYS]
  const extra = Object.keys(block).find(k => !TOP_KEYS.includes(k) && k !== 'api' && k !== 'auth')
  if (extra !== undefined) return invalid(` has "${extra}"; it takes ${['api', 'auth', ...TOP_KEYS].join(', ')}`)
  /** @type {Map<string, unknown>} */
  const given = new Map()
  for (const section of ['api', 'auth']) {
    if (block[section] === undefined) continue
    if (!isObject(block[section])) return invalid(`.${section} must be an object`)
    for (const { path, value } of leaves(block[section], section, known)) {
      if (!known.includes(path))
        return invalid(
          `.${path} is not a setting the lab can run (it takes ${known.join(', ')}). List what config.toml sets there ${leaveOut}`,
        )
      given.set(path, value)
    }
  }
  if (postgres !== 15 && postgres !== 17)
    return invalid('.postgres must be 15 or 17 (`db.major_version`): the lab runs no other version, so set 15 or 17')

  /** @type {SettingReport[]} */
  const settings = []
  /** @type {SupabaseOn['env']} */
  const env = { auth: {}, rest: {}, migrate: {} }
  for (const s of SETTINGS) {
    const fromApp = given.has(s.path)
    const value = fromApp ? given.get(s.path) : s.preset
    if (!TYPES[s.type].ok(value)) return invalid(`.${s.path} must be ${TYPES[s.type].says}`)
    settings.push({ name: s.path, value, from: fromApp ? 'app' : 'cli-default' })
    env[s.target][s.env] = s.write(value)
  }
  settings.push({ name: 'postgres', value: postgres, from: block.postgres === undefined ? 'cli-default' : 'app' })

  const redirectPaths = given.get('auth.redirectPaths') ?? []
  if (!isTextList(redirectPaths) || !redirectPaths.every(isAppPath))
    return invalid('.auth.redirectPaths must list paths of the app, such as /auth/callback')
  const adminEmail = given.get('auth.email.adminEmail') ?? 'noreply@supabase.lab.test'
  if (!isText(adminEmail) || !adminEmail.includes('@')) return invalid('.auth.email.adminEmail must be an email address')
  const external = given.get('auth.external') ?? []
  if (!Array.isArray(external)) return invalid('.auth.external must be a list of provider names')
  for (const name of external) {
    if (!Object.hasOwn(SUPABASE_PROVIDERS, name))
      return invalid(
        `.auth.external has ${JSON.stringify(name)}, which the lab cannot serve yet (it serves ` +
          `${Object.keys(SUPABASE_PROVIDERS).join(', ')}). List it ${leaveOut}`,
      )
    const kind = SUPABASE_PROVIDERS[name]
    if (signIn.kind !== 'on' || !signIn.providers.some(p => p.kind === kind))
      return invalid(
        `.auth.external has "${name}" without \`signIn.${kind}\`, the lab's fake of that provider. Add ` +
          `\`"signIn": { "${kind}": {}, "accounts": [...] }\``,
      )
  }
  const rawHooks = given.get('auth.hooks') ?? {}
  if (!isObject(rawHooks)) return invalid('.auth.hooks must be an object')
  /** @type {SupabaseOn['hooks']} */
  const hooks = []
  for (const [name, uri] of Object.entries(rawHooks)) {
    if (!Object.hasOwn(HOOKS, name) || !isText(uri) || !HOOK_URI.test(uri))
      return invalid(
        `.auth.hooks.${name} cannot run in the lab: it takes ${Object.keys(HOOKS).join(', ')}, each a database function as ` +
          `pg-functions://postgres/<schema>/<function>. List an HTTP or other hook ${leaveOut}`,
      )
    hooks.push({ env: HOOKS[name], uri })
  }

  if (!isTextList(unmapped)) return invalid('.unmapped must be a list of config.toml settings, such as "auth.sms.twilio"')
  const accounts = readAccounts(rawAccounts)
  if (accounts.kind === 'invalid') return invalid(accounts.why)

  if (!isText(dir) || containment(repo, join(repo, dir), process.platform).kind !== 'inside')
    return invalid('.dir must be a folder in the repo')
  const root = join(repo, dir)
  if (!isFolder(root) && block.dir !== undefined) return invalid(`.dir names ${dir}, which does not exist`)
  const sql = readSql(root, block.seed, skipMigrations)
  if (sql.kind === 'invalid') return invalid(sql.why)
  /** @type {SupabaseFolder} */
  const folder = isFolder(root) ? { kind: 'folder', dir: posix.normalize(dir.replaceAll('\\', '/')) } : { kind: 'none' }
  return {
    kind: 'on', url: supabaseOrigin(alias), alias, postgres, folder, migrations: sql.migrations, seeds: sql.seeds,
    settings, env, redirectPaths, adminEmail, external: [...new Set(external)], hooks, accounts: accounts.accounts,
    untested: [...new Set([...NOT_RUN, ...unmapped, ...sql.untested])],
  }
}

/** @returns {{ kind: 'accounts', accounts: SupabaseAccount[] } | { kind: 'invalid', why: string }} */
function readAccounts(raw) {
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), why: `.accounts${why}` })
  if (!Array.isArray(raw) || raw.length === 0)
    return invalid(
      ' must list at least one test account (`email` and a made-up lab `password`): Kovo creates them, and proves with one ' +
        "that the lab's Supabase works",
    )
  /** @type {SupabaseAccount[]} */
  const accounts = []
  for (const [i, a] of raw.entries()) {
    if (!isObject(a) || !isText(a.email) || !a.email.includes('@') || !isText(a.password))
      return invalid(`[${i}] needs an \`email\` and a made-up lab \`password\``)
    const unknown = Object.keys(a).find(k => !['email', 'password', 'id', 'appMetadata'].includes(k))
    if (unknown !== undefined) return invalid(`[${i}] has "${unknown}"; an account takes email, password, id, appMetadata`)
    const { password, id = null, appMetadata = {} } = a
    // Supabase Auth stores every address in lower case.
    const email = a.email.trim().toLowerCase()
    if (id !== null && !(isText(id) && UUID.test(id))) return invalid(`[${i}].id must be a UUID`)
    if (!isObject(appMetadata)) return invalid(`[${i}].appMetadata must be an object`)
    if (accounts.some(b => b.email === email)) return invalid(` lists ${email} twice`)
    accounts.push({ email, password, id, appMetadata })
  }
  return { kind: 'accounts', accounts }
}

/**
 * The app's migrations in the CLI's order (by version, as text) and its seed files.
 * @param {string} root the `supabase` folder on the host @param {unknown} seed `supabase.seed`, undefined for the CLI's
 *   default @param {unknown} skip `supabase.skipMigrations`
 * @returns {{ kind: 'sql', migrations: Migration[], seeds: string[], untested: string[] } | { kind: 'invalid', why: string }}
 */
function readSql(root, seed, skip) {
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), why })
  if (!isTextList(skip) || !skip.every(v => /^[0-9]+$/.test(v)))
    return invalid('.skipMigrations must list migration versions, the digits their file names start with')
  const from = join(root, 'migrations')
  const files = isFolder(from) ? readdirSync(from).filter(f => f.endsWith('.sql')).sort() : []
  /** @type {Migration[]} */
  const all = files.flatMap(file => {
    const version = MIGRATION_FILE.exec(file)?.[1]
    return version === undefined ? [] : [{ version, file }]
  })
  all.sort((a, b) => (a.version < b.version ? -1 : a.version > b.version ? 1 : 0))
  const twice = all.find((m, i) => all[i + 1]?.version === m.version)
  if (twice !== undefined)
    return invalid(
      `: two migrations have the version ${twice.version}, which Supabase refuses too. Give one a new version in its file name`,
    )
  const missing = skip.find(v => !all.some(m => m.version === v))
  if (missing !== undefined) return invalid(`.skipMigrations has ${missing}, and no migration has that version`)
  const migrations = all.filter(m => !skip.includes(m.version))
  const untested = [
    ...all.filter(m => skip.includes(m.version)).map(m => `skipped migration ${m.file}`),
    ...files.filter(f => !MIGRATION_FILE.test(f)).map(f => `migration ${f} (its name is not <digits>_<name>.sql)`),
    ...(isFile(join(root, 'roles.sql')) ? ['roles.sql'] : []),
  ]
  if (seed === undefined) {
    const seeds = migrations.length > 0 && isFile(join(root, 'seed.sql')) ? ['seed.sql'] : []
    return { kind: 'sql', migrations, seeds, untested }
  }
  if (!isTextList(seed)) return invalid('.seed must list SQL files in the supabase folder')
  const seeds = seed.map(s => posix.normalize(s))
  for (const file of seeds) {
    const inside = SEED_FILE.test(file) && containment(root, join(root, file), process.platform).kind === 'inside'
    if (!inside || !isFile(join(root, file)))
      return invalid(`.seed names ${file}, which is not a .sql file in the supabase folder (write each file's own path, no pattern)`)
  }
  if (seeds.length > 0 && migrations.length === 0)
    return invalid(
      ".seed needs migrations to create the tables it fills. Seed from the service that runs the app's own migrations instead",
    )
  return { kind: 'sql', migrations, seeds, untested }
}
