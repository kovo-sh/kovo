// The `supabase` block of `.kovo/lab.json`: what the app's own Supabase config asks of the lab (`lab-supabase.mjs` runs it).
//
// The Kovo CLI has no dependencies, so no TOML parser: the agent reads `supabase/config.toml` and writes what it sets here,
// and Kovo checks it. A setting left out is the Supabase CLI's own default, or a hosted project's where the CLI's allows more than
// production does (`auth.email.confirm`), and the ready envelope says which is which
// (`SettingReport.from`), so a finding that rests on a default can be traced to it. A setting the lab cannot run is refused:
// the agent lists it in `unmapped`, and the envelope reports it as untested. Migrations are read from the app's
// `supabase` folder, seed files from there or from the repo's `.kovo` folder, schema files and mail templates from anywhere in
// the repo. They are only named here; they run inside the lab.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, posix } from 'node:path'
import { readSeed } from './lab-emulate.mjs'
import { entryOrigin } from './lab-entry.mjs'
import { SUPABASE_PROVIDERS } from './lab-idp.mjs'
import { parsePersonaLabels } from './lab-persona-labels.mjs'
import { readManifestObject } from './lab-repo-config.mjs'
import { readEmailTemplates } from './lab-supabase-mail.mjs'
import { nearestVersions, setsUpRealtime } from './lab-supabase-migrations.mjs'
import { containment, repoFile } from './path-containment.mjs'

/**
 * @typedef {import('./lab-idp.mjs').LabSignIn} LabSignIn
 * @typedef {{ name: string, value: unknown, from: 'lab.json' | SettingDefault }} SettingReport one Supabase setting the lab runs
 *   with: `lab.json`, what `.kovo/lab.json` says, which Kovo does not compare with the app; `cli-default`, what the Supabase CLI
 *   uses when nothing is set; `hosted-default`, what a new hosted project does
 * @typedef {'cli-default' | 'hosted-default'} SettingDefault
 * @typedef {{ version: string, file: string }} Migration `file`: its name in `<dir>/migrations`
 * @typedef {{ email: string, password: string, id: string | null, appMetadata: Record<string, unknown> }} SupabaseAccount
 * @typedef {{ kind: 'none' | 'folder', dir: string }} SupabaseFolder the app's `supabase` folder, repo-relative; `none`: it does not exist
 * @typedef {{ kind: 'on', block: Record<string, unknown>, url: string, names: string[], postgres: 15 | 17, folder: SupabaseFolder,
 *   schemaFiles: string[], migrations: Migration[], skipped: Migration[], templates: import('./lab-supabase-mail.mjs').EmailTemplate[],
 *   seeds: string[], settings: SettingReport[], env: Record<SettingTarget, Record<string, string>>, redirectPaths: string[],
 *   signing: import('./lab-supabase-signing.mjs').SupabaseSigning, adminEmail: string, external: ExternalProvider[], hooks: { env: string, uri: string }[], accounts: SupabaseAccount[],
 *   buckets: StorageBucket[], untested: string[], notes: string[] }} SupabaseOn `block`: as the lab file has it; `names`:
 *   the gateway's (`labHosts`); `env`: the
 *   settings as each service reads them; `hooks`: `env`, the prefix
 *   of its variables; `seeds`: relative to `folder`, so one in the repo's `.kovo` folder starts with `../`; `schemaFiles`:
 *   repo-relative, run before `migrations`; `skipped`:
 *   the migrations `skipMigrations` leaves out; `untested`: what the lab leaves out; `notes`: sentences on
 *   what it leaves out and still has
 * @typedef {{ kind: 'off' } | { kind: 'invalid', reason: string } | SupabaseOn} LabSupabase
 * @typedef {'auth' | 'rest' | 'migrate' | 'storage'} SettingTarget
 * @typedef {{ kind: 'sign_in_fake', name: keyof typeof SUPABASE_PROVIDERS }
 *   | { kind: 'github_fake', clientId: string, clientSecret: string }} ExternalProvider a provider Supabase Auth signs in
 *   with: one the lab's sign-in fake serves, or GitHub on Kovo's GitHub fake, with the OAuth app its seed registers
 * @typedef {{ id: string, public: boolean | null, fileSizeLimit: number, allowedMimeTypes: string[] | null }} StorageBucket
 *   one `[storage.buckets.<id>]`; null: the app sets nothing, so the bucket keeps what the app's own SQL gave it
 */

/** The port of the lab's Supabase gateway. */
export const GATEWAY_PORT = 8000
/** The gateway's origin, for browsers and servers alike. @param {string} host its name in the lab's addresses (`labHost`) */
export const supabaseOrigin = host => entryOrigin(host, GATEWAY_PORT)
/** Where a provider sends the browser back to. @param {string} url the gateway's origin */
export const authCallback = url => `${url}/auth/v1/callback`

const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v)
const isText = v => typeof v === 'string' && v.trim() !== ''
const isTextList = v => Array.isArray(v) && v.every(isText)
/** A path on the app, without a variable: nothing fills one in. The allow list Auth reads is comma-separated. */
const isAppPath = v => v.startsWith('/') && !v.startsWith('//') && !v.includes(',') && !v.includes('${')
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

const SIZE = /^(\d+(?:\.\d+)?) ?([kmgtp]?)i?b?$/i
/** A size as the CLI reads one: a number of bytes, or a text whose units are powers of 1024 ("5MB" and "5MiB" are the same). */
function sizeBytes(value) {
  if (typeof value === 'number') return value
  const [, amount, unit] = SIZE.exec(value) ?? []
  return Math.trunc(Number(amount) * 1024 ** ' kmgtp'.indexOf(unit.toLowerCase() || ' '))
}

/** What a setting's value may be. */
const TYPES = Object.freeze({
  flag: { says: 'true or false', ok: v => typeof v === 'boolean' },
  count: { says: 'a whole number', ok: v => Number.isSafeInteger(v) && v >= 0 },
  names: { says: 'a list of schema names', ok: v => isTextList(v) && v.length > 0 && v.every(n => DB_NAME.test(n)) },
  duration: { says: 'a duration such as "1s"', ok: v => isText(v) && /^(\d+(ms|s|m|h))+$/.test(v) },
  size: {
    says: 'a size above zero such as "50MiB"',
    ok: v => (typeof v === 'number' ? Number.isSafeInteger(v) : isText(v) && SIZE.test(v)) && sizeBytes(v) > 0,
  },
  passwords: {
    says: `one of ${Object.keys(PASSWORD_CLASSES).map(k => JSON.stringify(k)).join(', ')}`,
    ok: v => typeof v === 'string' && Object.hasOwn(PASSWORD_CLASSES, v),
  },
})
/**
 * Every setting the agent may copy from `supabase/config.toml`: its path under `supabase` in `.kovo/lab.json`, the CLI's
 * default (its `config.toml` template), and the variable the service reads, as the CLI's own service builders set it. `presetFrom`
 * says so where the default is a hosted project's instead: `enable_confirmations` is false in the CLI's template, for a
 * developer's computer, and on in a hosted project (https://supabase.com/docs/guides/auth/passwords, read on 2026-12-29).
 * @type {readonly { path: string, type: keyof typeof TYPES, preset: unknown, target: SettingTarget, env: string,
 *   write: (value: any) => string, presetFrom: SettingDefault }[]}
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
  ['auth.email.confirm', 'flag', true, 'auth', 'GOTRUE_MAILER_AUTOCONFIRM', v => String(!v), 'hosted-default'],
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
  ['storage.fileSizeLimit', 'size', '50MiB', 'storage', 'FILE_SIZE_LIMIT', v => String(sizeBytes(v))],
].map(([path, type, preset, target, env, write = String, presetFrom = 'cli-default']) =>
  /** @type {any} */ ({ path, type, preset, target, env, write, presetFrom })))

/** Keys of the block that are not settings, each read by its own rule below. */
const TOP_KEYS = Object.freeze([
  'dir', 'postgres', 'schemaFiles', 'migrationsAfter', 'seed', 'skipMigrations', 'accounts', 'unmapped',
])
/** The objects of settings, and the settings in them that a rule below reads. */
const SECTIONS = Object.freeze(['api', 'auth', 'storage'])
const OWN_RULE = Object.freeze([
  'auth.legacyJwtSecret', 'auth.redirectPaths', 'auth.external', 'auth.hooks', 'auth.email.adminEmail', 'auth.email.template', 'storage.buckets',
])
const BUCKET_KEYS = Object.freeze(['public', 'fileSizeLimit', 'allowedMimeTypes'])
/** The CLI's own rule for a bucket's name. */
const BUCKET_NAME = /^[\w!.*'() &$@=;:+,?-]+$/
/** Supabase's name for sign-in with GitHub, which Kovo's GitHub fake serves (its `/login/oauth` pages). */
const GITHUB = 'github'
const EXTERNAL_NAMES = Object.freeze([...Object.keys(SUPABASE_PROVIDERS), GITHUB])
/** Auth hooks that are a function in the app's database, and the prefix of the variables Auth reads each from. */
const HOOKS = Object.freeze({
  customAccessToken: 'GOTRUE_HOOK_CUSTOM_ACCESS_TOKEN',
  beforeUserCreated: 'GOTRUE_HOOK_BEFORE_USER_CREATED',
  passwordVerificationAttempt: 'GOTRUE_HOOK_PASSWORD_VERIFICATION_ATTEMPT',
  mfaVerificationAttempt: 'GOTRUE_HOOK_MFA_VERIFICATION_ATTEMPT',
})
/** Those of them that a sign-in by password runs. */
export const PASSWORD_SIGN_IN_HOOKS = Object.freeze([HOOKS.customAccessToken, HOOKS.passwordVerificationAttempt])
const HOOK_URI = /^pg-functions:\/\/postgres\/[A-Za-z_][A-Za-z0-9_]*\/[A-Za-z_][A-Za-z0-9_]*$/
/** The CLI's own rule for a migration's file name. */
const MIGRATION_FILE = /^([0-9]+)_.*\.sql$/
const VERSION = /^[0-9]+$/
/** The repo's folder for lab files, where a lab-only seed goes. */
const LAB_FOLDER = '.kovo'
/** A seed's path in its folder. It is written into a SQL string, so only plain file names. */
const SEED_FILE = /^[A-Za-z0-9_][A-Za-z0-9_./-]*\.sql$/
const SEED_FOLDERS = "the supabase folder or the repo's .kovo folder"
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
/** The CLI's own rule for an Edge Function's name, which is its folder's; `_shared` is none. */
const FUNCTION_NAME = /^[A-Za-z][A-Za-z0-9_-]*$/

const isFile = path => existsSync(path) && statSync(path).isFile()
const isFolder = path => existsSync(path) && statSync(path).isDirectory()

/**
 * The parts of Supabase the lab does not run that the app's `supabase` folder and schema files show it uses. The app's code can use them
 * without a trace there, which Kovo does not read: the guide lists what no lab has.
 * @param {string} root the folder, on the host @param {string[]} sqlFiles every SQL file that makes the schema, on the host
 */
function shownNotRun(root, sqlFiles) {
  const functions = join(root, 'functions')
  const hasFunction = isFolder(functions) &&
    readdirSync(functions, { withFileTypes: true }).some(entry => entry.isDirectory() && FUNCTION_NAME.test(entry.name))
  return [
    ...(sqlFiles.filter(isFile).some(file => setsUpRealtime(readFileSync(file, 'utf8'))) ? ['realtime'] : []),
    ...(hasFunction ? ['edge-functions'] : []),
  ]
}

/** Every leaf of one of the block's {@link SECTIONS}, by dotted path; a handled path is one leaf. */
function leaves(value, path, known) {
  if (known.includes(path) || !isObject(value)) return [{ path, value }]
  return Object.entries(value).flatMap(([key, inner]) => leaves(inner, `${path}.${key}`, known))
}

/**
 * `supabase` of `.kovo/lab.json`, checked against the repo. @param {string} repo host path @param {LabSignIn} signIn the
 * lab's sign-in fake @param {string[]} hosts the gateway's names (`labHosts`) @returns {LabSupabase}
 */
export function readLabSupabase(repo, signIn, hosts) {
  const url = supabaseOrigin(/** @type {string} */ (hosts.at(-1)))
  const read = readManifestObject(repo)
  if (read.kind === 'invalid') return read
  const block = read.value.supabase
  if (block === undefined) return { kind: 'off' }
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), reason: `.kovo/lab.json supabase${why}. Fix it, then retry.` })
  const leaveOut = 'in `supabase.unmapped` instead'
  if (!isObject(block)) return invalid(' must be an object')
  const { dir = 'supabase', postgres = 17, skipMigrations = [], accounts: rawAccounts, unmapped = [] } = block

  const known = [...SETTINGS.map(s => s.path), ...OWN_RULE]
  const extra = Object.keys(block).find(k => !TOP_KEYS.includes(k) && !SECTIONS.includes(k))
  if (extra !== undefined) return invalid(` has "${extra}"; it takes ${[...SECTIONS, ...TOP_KEYS].join(', ')}`)
  /** @type {Map<string, unknown>} */
  const given = new Map()
  for (const section of SECTIONS) {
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
  const env = { auth: {}, rest: {}, migrate: {}, storage: {} }
  for (const s of SETTINGS) {
    const isGiven = given.has(s.path)
    const value = isGiven ? given.get(s.path) : s.preset
    if (!TYPES[s.type].ok(value)) return invalid(`.${s.path} must be ${TYPES[s.type].says}`)
    settings.push({ name: s.path, value, from: isGiven ? 'lab.json' : s.presetFrom })
    env[s.target][s.env] = s.write(value)
  }
  settings.push({ name: 'postgres', value: postgres, from: block.postgres === undefined ? 'cli-default' : 'lab.json' })

  // Not in `config.toml`: a hosted project's signing keys are set in its dashboard, which has this name for the old secret.
  const legacyJwtSecret = given.get('auth.legacyJwtSecret') ?? false
  if (!TYPES.flag.ok(legacyJwtSecret)) return invalid(`.auth.legacyJwtSecret must be ${TYPES.flag.says}`)
  settings.push({
    name: 'auth.legacyJwtSecret', value: legacyJwtSecret, from: given.has('auth.legacyJwtSecret') ? 'lab.json' : 'hosted-default',
  })
  const signing = legacyJwtSecret ? 'legacy_secret' : 'key_pair'

  const redirectPaths = given.get('auth.redirectPaths') ?? []
  if (!isTextList(redirectPaths) || !redirectPaths.every(isAppPath))
    return invalid('.auth.redirectPaths must list paths of the app without a variable, such as /auth/callback')
  const adminEmail = given.get('auth.email.adminEmail') ?? 'noreply@supabase.lab.test'
  if (!isText(adminEmail) || !adminEmail.includes('@')) return invalid('.auth.email.adminEmail must be an email address')
  const names = given.get('auth.external') ?? []
  if (!Array.isArray(names)) return invalid('.auth.external must be a list of provider names')
  /** @type {ExternalProvider[]} */
  const external = []
  for (const name of new Set(names)) {
    if (name === GITHUB) {
      const github = githubProvider(repo, read.value.vendors, authCallback(url))
      if (github.kind === 'invalid') return invalid(`.auth.external has "github" ${github.why}`)
      external.push(github)
      continue
    }
    if (!Object.hasOwn(SUPABASE_PROVIDERS, name))
      return invalid(
        `.auth.external has ${JSON.stringify(name)}, which the lab cannot serve yet (it serves ` +
          `${EXTERNAL_NAMES.join(', ')}). List it ${leaveOut}`,
      )
    const kind = SUPABASE_PROVIDERS[name]
    if (signIn.kind !== 'on' || !signIn.providers.some(p => p.kind === kind))
      return invalid(
        `.auth.external has "${name}" without \`signIn.${kind}\`, the lab's fake of that provider. Add ` +
          `\`"signIn": { "${kind}": {}, "accounts": [...] }\``,
      )
    external.push({ kind: 'sign_in_fake', name })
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

  const buckets = readBuckets(given.get('storage.buckets') ?? {}, Number(env.storage.FILE_SIZE_LIMIT))
  if (buckets.kind === 'invalid') return invalid(buckets.why)

  if (!isTextList(unmapped)) return invalid('.unmapped must be a list of config.toml settings, such as "auth.sms.twilio"')
  const accounts = readAccounts(rawAccounts)
  if (accounts.kind === 'invalid') return invalid(accounts.why)

  if (!isText(dir) || containment(repo, join(repo, dir), process.platform).kind !== 'inside')
    return invalid('.dir must be a folder in the repo')
  const root = join(repo, dir)
  if (!isFolder(root) && block.dir !== undefined) return invalid(`.dir names ${dir}, which does not exist`)
  const inRepo = posix.normalize(dir.replaceAll('\\', '/'))
  const sql = readSql(repo, inRepo, { ...block, skipMigrations })
  if (sql.kind === 'invalid') return invalid(sql.why)
  const mails = readEmailTemplates(repo, inRepo, given.get('auth.email.template') ?? {})
  if (mails.kind === 'invalid') return invalid(mails.why)
  settings.push(...sql.settings, ...mails.settings)
  /** @type {SupabaseFolder} */
  const folder = { kind: isFolder(root) ? 'folder' : 'none', dir: inRepo }
  return {
    kind: 'on', block, url, names: hosts, postgres, folder, schemaFiles: sql.schemaFiles, migrations: sql.migrations,
    skipped: sql.skipped, seeds: sql.seeds, templates: mails.templates,
    settings, env, signing, redirectPaths, adminEmail, external, hooks, accounts: accounts.accounts, buckets: buckets.buckets,
    untested: [...new Set([...unmapped, ...sql.untested])], notes: sql.notes,
  }
}

/**
 * GitHub as a provider of Supabase Auth: the lab must fake GitHub, and the fake's seed must register an OAuth app that
 * returns to the gateway.
 * @param {string} repo @param {any} vendors the lab file's `vendors`, not checked yet @param {string} callback
 * @returns {Extract<ExternalProvider, { kind: 'github_fake' }> | { kind: 'invalid', why: string }}
 */
function githubProvider(repo, vendors, callback) {
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), why })
  const vendor = vendors?.github
  const faked = isObject(vendor) && (vendor.use === undefined || vendor.use === 'fake')
  if (!faked || !Array.isArray(vendor.uses) || !vendor.uses.includes('oauth'))
    return invalid("without Kovo's GitHub fake. Add `\"vendors\": { \"github\": { \"uses\": [\"oauth\", \"users\"] } }`, not turned off")
  const seed = readSeed(repo)
  if (seed.kind === 'problem') return invalid(`and its fake has no seed: ${seed.problem}. ${seed.fix}`)
  const apps = seed.seed.github?.oauth_apps
  const app = (Array.isArray(apps) ? apps : []).find(a => Array.isArray(a?.redirect_uris) && a.redirect_uris.includes(callback))
  if (!isText(app?.client_id) || !isText(app.client_secret))
    return invalid(
      "and its fake knows no OAuth app of the lab's Supabase. Add one to `github.oauth_apps` in .kovo/emulate.config.json: " +
        `a \`name\`, a made-up \`client_id\`, a made-up \`client_secret\` and \`redirect_uris\` ["${callback}"]`,
    )
  return { kind: 'github_fake', clientId: app.client_id, clientSecret: app.client_secret }
}

/**
 * `supabase.storage.buckets`. @param {unknown} raw @param {number} limit the lab's own upload limit, which a bucket without
 *   one gets, as the CLI does
 * @returns {{ kind: 'buckets', buckets: StorageBucket[] } | { kind: 'invalid', why: string }}
 */
function readBuckets(raw, limit) {
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), why: `.storage.buckets${why}` })
  if (!isObject(raw)) return invalid(' must be an object of buckets by name')
  /** @type {StorageBucket[]} */
  const buckets = []
  for (const [id, bucket] of Object.entries(raw)) {
    if (!BUCKET_NAME.test(id)) return invalid(` has ${JSON.stringify(id)}, which Supabase does not take as a bucket name`)
    if (!isObject(bucket)) return invalid(`.${id} must be an object`)
    const unknown = Object.keys(bucket).find(k => !BUCKET_KEYS.includes(k))
    if (unknown !== undefined)
      return invalid(
        `.${id} has "${unknown}"; a bucket takes ${BUCKET_KEYS.join(', ')}. List anything else in \`supabase.unmapped\` instead`,
      )
    const { public: open = null, fileSizeLimit = limit, allowedMimeTypes = null } = bucket
    if (open !== null && !TYPES.flag.ok(open)) return invalid(`.${id}.public must be ${TYPES.flag.says}`)
    if (!TYPES.size.ok(fileSizeLimit)) return invalid(`.${id}.fileSizeLimit must be ${TYPES.size.says}`)
    if (allowedMimeTypes !== null && !isTextList(allowedMimeTypes)) return invalid(`.${id}.allowedMimeTypes must list MIME types`)
    buckets.push({ id, public: open, fileSizeLimit: sizeBytes(fileSizeLimit), allowedMimeTypes })
  }
  return { kind: 'buckets', buckets }
}

/**
 * The accounts `supabase.accounts` lists, whatever else of the block is wrong; none without the block.
 * @param {any} manifest `.kovo/lab.json`
 * @returns {{ kind: 'accounts', accounts: SupabaseAccount[] } | { kind: 'invalid', reason: string }}
 */
export function labSupabaseAccounts(manifest) {
  if (manifest.supabase === undefined) return { kind: 'accounts', accounts: [] }
  const read = readAccounts(manifest.supabase?.accounts)
  return read.kind === 'accounts' ? read : { kind: 'invalid', reason: `.kovo/lab.json supabase${read.why}. Fix it, then retry.` }
}

/** @returns {{ kind: 'accounts', accounts: SupabaseAccount[] } | { kind: 'invalid', why: string }} */
function readAccounts(raw) {
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), why: `.accounts${why}` })
  if (!Array.isArray(raw))
    return invalid(
      " must list the test accounts Kovo creates (`email` and a made-up lab `password`), or be [] when the app's own seed makes them all",
    )
  /** @type {SupabaseAccount[]} */
  const accounts = []
  for (const [i, a] of raw.entries()) {
    if (!isObject(a) || !isText(a.email) || !a.email.includes('@') || !isText(a.password))
      return invalid(`[${i}] needs an \`email\` and a made-up lab \`password\``)
    const unknown = Object.keys(a).find(k => !['email', 'password', 'id', 'appMetadata', 'persona'].includes(k))
    if (unknown !== undefined) return invalid(`[${i}] has "${unknown}"; an account takes email, password, id, appMetadata, persona`)
    const labels = parsePersonaLabels(a.persona)
    if (labels.kind === 'wrong') return invalid(`[${i}]${labels.why}`)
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
 * Whether a seed is a `.sql` file in the app's `supabase` folder or in the repo's `.kovo` folder, with symlinks followed.
 * @param {string} repo host path @param {string} dir the `supabase` folder, repo-relative @param {string} seed normalized,
 *   relative to `dir`
 */
function isSeedFile(repo, dir, seed) {
  const path = posix.join(dir, seed)
  const inLab = seed.startsWith('../') && path.startsWith(`${LAB_FOLDER}/`)
  const [folder, name] = inLab ? [LAB_FOLDER, path.slice(LAB_FOLDER.length + 1)] : [dir, seed]
  const inside = (parent, child) => containment(parent, child, process.platform).kind === 'inside'
  const file = join(repo, path)
  return SEED_FILE.test(name) && inside(repo, join(repo, folder)) && inside(join(repo, folder), file) && isFile(file)
}

/**
 * `supabase.schemaFiles`: SQL files that make the schema instead of the migrations folder.
 * @param {string} repo host path @param {string} dir the `supabase` folder, repo-relative @param {unknown} raw
 * @returns {{ kind: 'files', files: string[] } | { kind: 'invalid', why: string }} `files`: repo-relative
 */
function readSchemaFiles(repo, dir, raw) {
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), why: `.schemaFiles${why}` })
  if (raw === undefined) return { kind: 'files', files: [] }
  if (!isTextList(raw) || raw.length === 0)
    return invalid(' must list the SQL files that make the schema, relative to the supabase folder')
  /** @type {string[]} */
  const files = []
  for (const name of raw) {
    const wanted = posix.join(dir, name)
    const file = repoFile(repo, wanted)
    if (file.kind === 'outside') return invalid(` names ${name}, which leads out of the repo`)
    if (file.kind === 'missing' || !file.path.endsWith('.sql'))
      return invalid(
        ` names ${name}, which is not a .sql file in the repo: Kovo looked for ${wanted} (write each file's own path, ` +
          'relative to the supabase folder, no pattern)',
      )
    files.push(file.path)
  }
  return { kind: 'files', files: [...new Set(files)] }
}

/**
 * The files that make the app's schema, its migrations in the CLI's order (by version, as text) and its seed files.
 * @param {string} repo host path @param {string} dir the `supabase` folder, repo-relative
 * @param {{ schemaFiles?: unknown, migrationsAfter?: unknown, seed?: unknown, skipMigrations: unknown }} block the lab file's
 *   `supabase`; no `seed`: the CLI's default
 * @returns {{ kind: 'sql', schemaFiles: string[], migrations: Migration[], skipped: Migration[], seeds: string[],
 *   settings: SettingReport[], untested: string[], notes: string[] } | { kind: 'invalid', why: string }}
 */
function readSql(repo, dir, { schemaFiles, migrationsAfter, seed, skipMigrations: skip }) {
  const root = join(repo, dir)
  const invalid = why => ({ kind: /** @type {const} */ ('invalid'), why })
  if (!isTextList(skip) || !skip.every(v => VERSION.test(v)))
    return invalid('.skipMigrations must list migration versions, the digits their file names start with')
  const schema = readSchemaFiles(repo, dir, schemaFiles)
  if (schema.kind === 'invalid') return schema
  const fromFiles = schema.files.length > 0
  if (migrationsAfter !== undefined && !fromFiles)
    return invalid('.migrationsAfter needs `supabase.schemaFiles`: without them every migration runs')
  if (migrationsAfter !== undefined && !(isText(migrationsAfter) && VERSION.test(migrationsAfter)))
    return invalid('.migrationsAfter must be the last migration version the schema files hold, the digits its file name starts with')
  const from = join(root, 'migrations')
  const files = isFolder(from) ? readdirSync(from).filter(f => f.endsWith('.sql')).sort() : []
  /** @type {Migration[]} */
  const all = files.flatMap(file => {
    const version = MIGRATION_FILE.exec(file)?.[1]
    return version === undefined ? [] : [{ version, file }]
  })
  all.sort((a, b) => (a.version < b.version ? -1 : a.version > b.version ? 1 : 0))
  const nearest = version => {
    const near = nearestVersions(version, all.map(m => m.version))
    return near.length === 0 ? '' : ` (nearest: ${near.join(', ')})`
  }
  const missing = skip.find(v => !all.some(m => m.version === v))
  if (missing !== undefined) return invalid(`.skipMigrations has ${missing}, and no migration has that version${nearest(missing)}`)
  const held = migrationsAfter === undefined ? [] : all.filter(m => m.version <= migrationsAfter)
  const lastHeld = held.at(-1)
  // A version older than every migration, as text and as a number, leaves none out: it needs no file of its own.
  const older = v => migrationsAfter < v && BigInt(migrationsAfter) < BigInt(v)
  if (migrationsAfter !== undefined && lastHeld?.version !== migrationsAfter && !all.every(m => older(m.version)))
    return invalid(
      `.migrationsAfter is ${migrationsAfter}, and no migration has that version${nearest(migrationsAfter)}: it would leave out ` +
        `${held.length} of ${all.length} migrations. Set the last version in the migrations folder that the schema files hold, or "0" ` +
        'when they hold none of those there',
    )
  const unrun = fromFiles && migrationsAfter === undefined
  const due = unrun ? [] : all.filter(m => migrationsAfter === undefined || m.version > migrationsAfter)
  const twice = due.find((m, i) => due[i + 1]?.version === m.version)
  if (twice !== undefined)
    return invalid(
      `: two migrations have the version ${twice.version}, which Supabase refuses too. Give one a new version in its file name`,
    )
  const migrations = due.filter(m => !skip.includes(m.version))
  const skipped = due.filter(m => skip.includes(m.version))
  const count = `${files.length} file${files.length === 1 ? '' : 's'}`
  const untested = [
    ...shownNotRun(root, [...files.map(f => join(from, f)), ...schema.files.map(f => join(repo, f))]),
    ...(unrun && files.length > 0
      ? [
        `the migrations folder (${count}, the last ${files.at(-1)}), as supabase.schemaFiles makes the schema: a migration ` +
          'newer than those files runs only with supabase.migrationsAfter',
      ]
      : []),
    ...skipped.map(m => `skipped migration ${m.file}`),
    ...(unrun ? [] : files.filter(f => !MIGRATION_FILE.test(f)).map(f => `migration ${f} (its name is not <digits>_<name>.sql)`)),
    ...(isFile(join(root, 'roles.sql')) ? ['roles.sql'] : []),
  ]
  const notes = migrationsAfter === undefined ? [] : [
    lastHeld === undefined
      ? `No migration was left out: none of the ${all.length} in the folder is as old as supabase.migrationsAfter (${migrationsAfter})`
      : `Left out ${held.length} of ${all.length} migrations, up to ${lastHeld.file}: supabase.migrationsAfter says the schema files ` +
        'hold them',
  ]
  /** @type {SettingReport[]} */
  const settings = [
    ...(fromFiles ? [{ name: 'schemaFiles', value: schema.files, from: /** @type {const} */ ('lab.json') }] : []),
    ...(migrationsAfter === undefined
      ? []
      : [{ name: 'migrationsAfter', value: migrationsAfter, from: /** @type {const} */ ('lab.json') }]),
  ]
  const makesTables = fromFiles || migrations.length > 0
  const sql = { kind: /** @type {const} */ ('sql'), schemaFiles: schema.files, migrations, skipped, settings, untested, notes }
  if (seed === undefined) return { ...sql, seeds: makesTables && isFile(join(root, 'seed.sql')) ? ['seed.sql'] : [] }
  if (!isTextList(seed)) return invalid(`.seed must list SQL files in ${SEED_FOLDERS}`)
  const seeds = seed.map(s => posix.normalize(s))
  const refused = seeds.find(file => !isSeedFile(repo, dir, file))
  if (refused !== undefined)
    return invalid(
      `.seed names ${refused}, which is not a .sql file in ${SEED_FOLDERS}: Kovo looked for ${posix.join(dir, refused)}` +
        `${dir === 'supabase' ? '' : `, as \`supabase.dir\` makes ${dir} the supabase folder`} (write each file's own path, ` +
        `relative to the supabase folder, no pattern; a lab-only seed is ${posix.join(posix.relative(dir, LAB_FOLDER), 'seed.sql')}). ` +
        'A file that makes the tables goes in `supabase.schemaFiles`, from anywhere in the repo',
    )
  if (seeds.length > 0 && !makesTables)
    return invalid(
      ".seed needs migrations or `supabase.schemaFiles` to create the tables it fills. Seed from the service that runs the app's " +
        'own migrations instead',
    )
  return { ...sql, seeds }
}
