// The Supabase stack Kovo runs in a lab whose app needs one: Supabase's own images (Postgres, Auth, Storage, PostgREST and the
// Kong gateway), pinned to the versions the Supabase CLI starts. The lab file never holds these services; `.kovo/lab.json` opts in:
//
//   { "supabase": { "auth": { "redirectPaths": ["/auth/callback"] },
//                   "accounts": [{ "email": "ada@app-a.test", "password": "lab-ada" }] } }
//
//   settings  `lab-supabase-config.mjs` reads that block, and says which default a setting it leaves out has.
//   secrets   each lab makes up its own JWT secret, signing key pair, API keys and database password, once, in `.kovo/.env`
//             (`mintLabSupabase`).
//             The override names them only as `${KOVO_SUPABASE_*}`, which compose reads from that file, so neither the
//             recorded override nor the lab record holds a value. The CLI's public defaults are never kept.
//   start     supabase-db, -roles, -templates (only with mail templates of the app's own), -auth, -storage, -migrate, -bootstrap, -seed, -buckets, -rest, -kong, then the lab's own
//             services (`withLabSupabase` adds them to the override and to the model the egress gate reads).
//   gateway   one origin for browsers and servers, `http://<lab>-supabase:8000`, a second first-party origin of the Kovo
//             project. Kong routes Auth, Storage, PostgREST and GraphQL only: the CLI's other routes include `/pg/`, a database admin
//             API with no login, which would be a finding of the lab's own making.
//   checks    `lab-supabase-checks.mjs`, at every boot.
//   signing   `lab-supabase-signing.mjs`: how users' tokens are signed, and which keys each server gets.
//   the rest  `lab-supabase-names.mjs` (services and variables), `lab-supabase-scripts.mjs` (what the one-shots run),
//             `lab-supabase-settings.mjs` (Kong and Auth), `lab-supabase-reports.mjs` (a failed start, the ready line).
//
// Nothing else may start a `supabase-*` container (`tests/lab-fakes-one-path.test.ts`).
import { createHash, randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import { composeLiteral as literal, GATE_IMAGE, readOverride } from './lab-egress.mjs'
import { missingImages, ociArch } from './image-prefetch.mjs'
import { HELPER_HEALTH_TIMING } from './lab-ext.mjs'
import { SUPABASE_PROVIDERS } from './lab-idp.mjs'
import { boundedLogTail, lastLine, output } from './lab-network.mjs'
import { ownDownloadFailure, pullImage } from './lab-own-images.mjs'
import { readLabSecrets } from './lab-repo-config.mjs'
import { OWN_ACCOUNT, OWN_ACCOUNT_EMAIL } from './lab-supabase-check-account.mjs'
import { issuedClaims, PUBLIC_CLI_DEFAULTS, signJwt, verifiedClaims } from './lab-supabase-checks.mjs'
import { authCallback, GATEWAY_PORT, PASSWORD_SIGN_IN_HOOKS } from './lab-supabase-config.mjs'
import { templatesService, TEMPLATES_SERVICE } from './lab-supabase-mail.mjs'
import {
  AUTH, BOOTSTRAP, BUCKETS, dbUrl, KONG, MIGRATE, ref, REST, ROLES, SEED, SERVICES, signingEnvironment, STORAGE, SUPABASE_DB, VAR,
} from './lab-supabase-names.mjs'
import {
  APP_DIR, BOOTSTRAP_SCRIPT, BUCKETS_SCRIPT, MIGRATE_SCRIPT, REPO_DIR, ROLES_SCRIPT, SEED_SCRIPT,
} from './lab-supabase-scripts.mjs'
import { authEnvironment, kongConfig } from './lab-supabase-settings.mjs'
import { encodedSecret, newSigningKeyPair, signingKeyPair } from './lab-supabase-signing.mjs'
import { saveLabSecret } from './lab-vendors.mjs'

export { SUPABASE_NAME } from './lab-supabase-names.mjs'
export { diagnoseSupabaseStart, supabaseReports } from './lab-supabase-reports.mjs'
export { BOOTSTRAP_SCRIPT, BUCKETS_SCRIPT, kongConfig }

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-idp.mjs').LabSignIn} LabSignIn
 * @typedef {import('./lab-supabase-config.mjs').LabSupabase} LabSupabase
 * @typedef {import('./lab-supabase-config.mjs').SupabaseOn} SupabaseOn
 * @typedef {import('./lab-register.mjs').LabGateway} LabGateway
 * @typedef {{ kind: 'pulled' } | { kind: 'failed', fixBy: 'network' | 'kovo', logTail: string[], hint: string }} SupabasePull
 */

/**
 * Supabase's own images, the versions the Supabase CLI pinned on 2026-12-07 (supabase/cli commit 2fee799), by multi-arch
 * index digest. To move them, take the newest CLI pins at least 14 days old and read each digest
 * and size ({@link DOWNLOAD_MB}) from the registry.
 */
export const SUPABASE_IMAGES = Object.freeze({
  postgres17: 'supabase/postgres:17.12.0.006@sha256:1fe65f6411963e7aee04b9bbf4dbec784879cf179e447ca54b040454bb01e6a7',
  postgres15: 'supabase/postgres:15.20.0.006@sha256:cb0222fca06b507ddc36f1a40bb80696a24bd5aa674adf69c94b91ac2e755b8b',
  auth: 'supabase/gotrue:v2.199.0@sha256:85c8323c05854ba911a8b2968c513e7e1b4cf7ebf75a30124ae923e7127cf01f',
  storage: 'supabase/storage-api:v1.104.6@sha256:7832191c2fd7aa0eca5c6fe7dcd65aa29feefa5f37409ea0768010af1f0ba13d',
  rest: 'postgrest/postgrest:v16.7@sha256:0afce71736e4864fddcfe3c77b8cea5861e62252dba3639dc449ebfea6c643b4',
  kong: 'kong:2.8.1@sha256:1b53405d8680a09d6f44494b7990bf7da2ea43f84a258c59717d4539abf09f6d',
})

/**
 * What each pinned image downloads (config and compressed layers), in MB. Kept here because Docker Hub counts every manifest it
 * is asked for against the limit of the pulls themselves. @type {Record<keyof typeof SUPABASE_IMAGES, Record<string, number>>}
 */
const DOWNLOAD_MB = {
  postgres17: { amd64: 318, arm64: 316 },
  postgres15: { amd64: 317, arm64: 314 },
  auth: { amd64: 30, arm64: 28 },
  storage: { amd64: 247, arm64: 243 },
  rest: { amd64: 20, arm64: 20 },
  kong: { amd64: 47, arm64: 46 },
}

/** @param {string} image one of {@link SUPABASE_IMAGES} @returns {number | null} null: no size for this processor */
function supabaseDownloadMb(image) {
  const name = /** @type {(keyof typeof SUPABASE_IMAGES)[]} */ (Object.keys(SUPABASE_IMAGES)).find(key => SUPABASE_IMAGES[key] === image)
  return name === undefined ? null : DOWNLOAD_MB[name][ociArch()] ?? null
}

export const DB_VOLUME = 'kovo-supabase-db'
/** Holds the key the image makes up for encrypted columns and Vault: it must live as long as the data. */
const DB_CONFIG_VOLUME = 'kovo-supabase-db-config'
/** The uploaded files; Postgres holds their rows. */
export const STORAGE_VOLUME = 'kovo-supabase-storage'
/** On the gateway: a hash of every variable the stack runs with (by name, so of no minted value). */
const SETTINGS_LABEL = 'sh.kovo.lab-supabase-settings'
/** On the gateway: a hash of the whole `supabase` block, so of every setting it has or will have. Older Kovos did not write it. */
const BLOCK_LABEL = 'sh.kovo.lab-supabase-block'
const sha256 = text => createHash('sha256').update(text).digest('hex')
/** For `JSON.stringify`: the same text whatever the order of an object's keys. */
const inKeyOrder = (_, v) => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return v
  return Object.fromEntries(Object.entries(v).sort(([a], [b]) => (a < b ? -1 : 1)))
}
/** @param {SupabaseOn} supabase @param {Record<string, any>} services {@link supabaseServices} */
const settingsLabels = ({ block }, services) => ({
  [SETTINGS_LABEL]: sha256(JSON.stringify(Object.entries(services).map(([name, { environment }]) => [name, environment]))),
  [BLOCK_LABEL]: sha256(JSON.stringify(block, inKeyOrder)),
})
/**
 * What the block decides besides variables, for a lab without {@link BLOCK_LABEL}: the Postgres version, and the SQL files.
 * The scripts are left out, as a newer Kovo may have others. @param {Record<string, any>} services
 */
const sqlInputs = services => [
  /:\d+/.exec(services[SUPABASE_DB].image)?.[0],
  ...[MIGRATE, SEED].map(name => {
    const { entrypoint, volumes = [] } = services[name]
    return { args: entrypoint.slice(4), files: volumes.filter(v => v.type === 'bind') }
  }),
]

/**
 * Make sure `.kovo/.env` holds this lab's own secrets, making up each one that is missing or is a public default of the
 * Supabase CLI, and what is made from another one when that changed (the two JWT keys, the public part of the signing key).
 * Never prints a value. Call before the lab
 * file is read, so its variables resolve on the first boot.
 * @param {string} repo @param {LabSupabase} supabase @param {number} now epoch ms
 */
export function mintLabSupabase(repo, supabase, now) {
  if (supabase.kind !== 'on') return
  const have = new Map(readLabSecrets(repo).map(s => [s.name, s.value]))
  /** @param {string} name @param {(value: string) => boolean} fits @param {() => string} make */
  const keep = (name, fits, make) => {
    const value = have.get(name)
    if (value !== undefined && fits(value)) return value
    const made = make()
    saveLabSecret(repo, name, made)
    return made
  }
  const jwtSecret = keep(VAR.jwtSecret, v => /^[0-9a-f]{96}$/.test(v), () => randomBytes(48).toString('hex'))
  const tenYears = 3650 * 24 * 3600
  for (const [name, role] of [[VAR.anonKey, 'anon'], [VAR.serviceRoleKey, 'service_role']]) {
    const fits = v => {
      const claims = verifiedClaims(v, jwtSecret)
      return claims !== null && claims.role === role && Number(claims.exp) * 1000 > now
    }
    keep(name, fits, () => signJwt(jwtSecret, { iss: 'supabase', ref: supabase.names[0], role, ...issuedClaims(now, tenYears) }))
  }
  keep(VAR.jwtSecretEncoded, v => v === encodedSecret(jwtSecret), () => encodedSecret(jwtSecret))
  // Kept in parts: the scrub of a result then hides the private part wherever it stands, not only in one spelling of the whole.
  const ownPair = d => (d === PUBLIC_CLI_DEFAULTS.signingKey ? null : signingKeyPair(d))
  const pair = ownPair(keep(VAR.signingKeyPrivate, v => ownPair(v) !== null, () => newSigningKeyPair().d))
  for (const [name, part] of [[VAR.signingKeyId, 'kid'], [VAR.signingKeyX, 'x'], [VAR.signingKeyY, 'y']])
    keep(name, v => v === pair[part], () => pair[part])
  const opaque = (name, prefix, published) => {
    const fits = v => v !== published && v.startsWith(prefix) && /^[A-Za-z0-9_-]{32}$/.test(v.slice(prefix.length))
    keep(name, fits, () => `${prefix}${randomBytes(24).toString('base64url')}`)
  }
  opaque(VAR.publishableKey, 'sb_publishable_', PUBLIC_CLI_DEFAULTS.publishableKey)
  opaque(VAR.secretKey, 'sb_secret_', PUBLIC_CLI_DEFAULTS.secretKey)
  const password = keep(VAR.dbPassword, v => /^[0-9a-f]{48}$/.test(v), () => randomBytes(24).toString('hex'))
  const url = dbUrl('postgres', password)
  keep(VAR.dbUrl, v => v === url, () => url)
  const hex = (name, bytes, published) =>
    keep(name, v => v !== published && v.length === bytes * 2 && /^[0-9a-f]+$/.test(v), () => randomBytes(bytes).toString('hex'))
  hex(VAR.s3AccessKeyId, 16, PUBLIC_CLI_DEFAULTS.s3AccessKeyId)
  hex(VAR.s3SecretAccessKey, 32, PUBLIC_CLI_DEFAULTS.s3SecretAccessKey)
}

/** The lab's keys. @param {string} repo @param {SupabaseOn} supabase @returns {import('./lab-supabase-checks.mjs').SupabaseKeys} */
function supabaseKeys(repo, { signing }) {
  const have = new Map(readLabSecrets(repo).map(s => [s.name, s.value]))
  const read = name => {
    const value = have.get(name)
    if (value === undefined) throw new Error(`.kovo/.env has no ${name}`)
    return value
  }
  return {
    jwtSecret: read(VAR.jwtSecret), anonKey: read(VAR.anonKey), serviceRoleKey: read(VAR.serviceRoleKey),
    publishableKey: read(VAR.publishableKey),
    signing: signing === 'legacy_secret'
      ? { kind: signing }
      : {
          kind: signing,
          pair: { kid: read(VAR.signingKeyId), x: read(VAR.signingKeyX), y: read(VAR.signingKeyY), d: read(VAR.signingKeyPrivate) },
        },
    s3AccessKeyId: read(VAR.s3AccessKeyId), s3SecretAccessKey: read(VAR.s3SecretAccessKey),
  }
}

/**
 * The gateway as the Kovo server registers it, with the headers `supabase-js` sends for a signed-out visitor: the lab's anon
 * and publishable keys, which every browser bundle carries. Never the `service_role` or secret key.
 * @param {string} repo @param {LabSupabase} supabase @returns {LabGateway}
 */
export function supabaseGateway(repo, supabase) {
  if (supabase.kind !== 'on') return { kind: 'none' }
  const { anonKey, publishableKey } = supabaseKeys(repo, supabase)
  const publicHeaders = [anonKey, publishableKey].flatMap(key => [
    { name: 'authorization', value: `Bearer ${key}` },
    { name: 'apikey', value: key },
  ])
  return { kind: 'gateway', origin: supabase.url, publicHeaders, tokens: { kind: 'as_sent' }, calledAs: { kind: 'itself' } }
}

/** What `probeLabSupabase` needs to know of this lab. @param {string} repo @param {SupabaseOn} supabase */
export function supabaseProbe(repo, supabase) {
  return { url: supabase.url, keys: supabaseKeys(repo, supabase), account: checkAccount(supabase), hooks: supabase.hooks.map(h => h.uri) }
}

/** The account the checks use: one of Kovo's own, as the app may have changed or removed any other; the lab file's first where the app
 * would hear of that one. @param {SupabaseOn} supabase @returns {import('./lab-supabase-checks.mjs').CheckAccount} */
function checkAccount({ accounts: [listed], env, hooks }) {
  if (env.auth['GOTRUE_EXTERNAL_EMAIL_ENABLED'] !== 'true') return { kind: 'off', email: OWN_ACCOUNT_EMAIL, name: OWN_ACCOUNT }
  return {
    kind: 'own',
    hooks: hooks.filter(h => PASSWORD_SIGN_IN_HOOKS.includes(h.env)).map(h => h.uri),
    instead: listed === undefined
      ? null
      : { kind: 'on', email: listed.email, password: listed.password, name: `the seeded account ${listed.email}` },
  }
}

/**
 * The sign-in fake's config with the gateway's callback registered for each of its providers Supabase Auth signs in with.
 * @param {LabSignIn} signIn @param {LabSupabase} supabase @returns {LabSignIn}
 */
export function withSupabaseCallback(signIn, supabase) {
  if (signIn.kind !== 'on' || supabase.kind !== 'on') return signIn
  const kinds = supabase.external.flatMap(p => (p.kind === 'sign_in_fake' ? [SUPABASE_PROVIDERS[p.name]] : []))
  const providers = signIn.providers.map(p =>
    kinds.includes(p.kind) ? { ...p, redirectUris: [...p.redirectUris, authCallback(supabase.url)] } : p)
  return { ...signIn, providers }
}

/**
 * Pull the images the engine lacks before `compose up`, so a first download never eats the boot's wait for health.
 * @param {LabEngine} engine @param {SupabaseOn} supabase
 * @param {(label: string, amount: import('./terminal-progress.mjs').Amount | null) => void} onDownload hears of each download as it
 *   starts @returns {Promise<SupabasePull>}
 */
export async function pullSupabaseImages(engine, supabase, onDownload) {
  const { auth, storage, rest, kong } = SUPABASE_IMAGES
  return pullImages(engine, [dbImage(supabase), auth, storage, rest, kong], onDownload)
}

/**
 * {@link pullSupabaseImages} for a restart, which runs the versions its boot recorded: an updated Kovo may pin others.
 * @param {LabEngine} engine @param {string} override the lab record's @param {import('./lab-own-images.mjs').OnDownload} onDownload
 * @returns {Promise<SupabasePull>}
 */
export async function pullRecordedSupabaseImages(engine, override, onDownload) {
  const { services } = readOverride(override)
  const images = SERVICES.map(({ name }) => services[name]?.image).filter(image => image !== undefined && image !== GATE_IMAGE)
  return pullImages(engine, [...new Set(images)], onDownload)
}

/**
 * @param {LabEngine} engine @param {string[]} images @param {import('./lab-own-images.mjs').OnDownload} onDownload
 * @returns {Promise<SupabasePull>}
 */
async function pullImages(engine, images, onDownload) {
  const downloads = await missingImages(args => engine.docker(args), images, supabaseDownloadMb)
  for (const [index, { image }] of downloads.entries()) {
    const what = 'the Supabase images'
    const pulled = await pullImage(engine, { what, downloads, index, platform: null, namedBy: 'kovo', onDownload })
    if (pulled.code === 0) continue
    const logTail = boundedLogTail(output(pulled))
    const failure = ownDownloadFailure(what, image, pulled)
    if (failure.fixBy === 'network') return { kind: 'failed', fixBy: 'network', logTail, hint: failure.reason }
    return { kind: 'failed', fixBy: 'kovo', logTail, hint: `Kovo could not pull the Supabase image ${image}: ${lastLine(pulled)}` }
  }
  return { kind: 'pulled' }
}

const dbImage = ({ postgres }) => (postgres === 17 ? SUPABASE_IMAGES.postgres17 : SUPABASE_IMAGES.postgres15)

/** A bucket as Storage's API takes it; what the app does not set is not sent. @param {SupabaseOn['buckets'][number]} bucket */
const bucketRequest = ({ id, public: open, fileSizeLimit, allowedMimeTypes }) => ({
  id,
  file_size_limit: fileSizeLimit,
  ...(open === null ? {} : { public: open }),
  ...(allowedMimeTypes === null ? {} : { allowed_mime_types: allowedMimeTypes }),
})

/**
 * Every Supabase service of the lab, as compose reads them. @param {SupabaseOn} supabase
 * @param {{ origin: string, inRepo: (path: string) => string, networks: string[] }} lab `origin`: the app's; `inRepo`: a
 *   repo-relative path as the engine sees it; `networks`: the lab's network keys
 * @returns {Record<string, any>}
 */
function supabaseServices(supabase, { origin, inRepo, networks }) {
  const joined = aliases => Object.fromEntries(networks.map(key => [key, aliases.length === 0 ? {} : { aliases }]))
  const hardened = {
    // The engine's own init is PID 1 and hands on the stop signal, which a program as PID 1 can ignore (`lab-ext.mjs`).
    init: true,
    cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'], read_only: true, tmpfs: ['/tmp'], networks: joined([]),
  }
  const healthy = test => ({ test, ...HELPER_HEALTH_TIMING })
  const after = (name, condition) => ({ [name]: { condition } })
  const done = name => after(name, 'service_completed_successfully')
  const up = name => after(name, 'service_healthy')
  const psqlAs = user => ({
    PGHOST: SUPABASE_DB, PGDATABASE: 'postgres', PGUSER: user, PGPASSWORD: ref(VAR.dbPassword),
    PGOPTIONS: '-c client_min_messages=warning',
  })
  // The app's folder, read-only. Its files may be readable by the user alone (umask 077), and on an engine that runs as
  // root the container's root is another user: DAC_OVERRIDE lets it read them.
  // A seed outside the folder (in `.kovo`) is mounted by itself, where its path from APP_DIR leads: `.kovo/.env` stays out.
  const mounted = (path, target) => ({
    type: 'bind', source: literal(inRepo(path)), target: literal(target), read_only: true, bind: { create_host_path: false },
  })
  const { kind: folderKind, dir } = supabase.folder
  const app = ({ seeds = [], schemaFiles = [] }) => {
    const outside = [...new Set(seeds.filter(f => f.startsWith('../')))]
    const volumes = [
      ...(folderKind === 'folder' ? [mounted(dir, APP_DIR)] : []),
      ...outside.map(f => mounted(posix.join(dir, f), posix.join(APP_DIR, f))),
      ...schemaFiles.map(f => mounted(f, posix.join(REPO_DIR, f))),
    ]
    if (volumes.length === 0) return {}
    // The path of such a seed goes through APP_DIR, so that folder must be there without the app's too.
    const through = folderKind === 'none' && outside.length > 0 ? { tmpfs: [...hardened.tmpfs, APP_DIR] } : {}
    return { cap_add: ['DAC_OVERRIDE'], volumes, ...through }
  }
  const run = (script, args = []) => ['sh', '-c', literal(script), 'sh', ...args.map(literal)]
  const db = dbImage(supabase)
  const mails = templatesService(supabase.templates, { mounted, literal })
  return {
    ...(mails.kind === 'none' ? {} : { [TEMPLATES_SERVICE]: { ...hardened, ...mails.service, healthcheck: healthy(mails.health) } }),
    [SUPABASE_DB]: {
      ...hardened,
      image: db,
      // The image's entrypoint starts as root, hands its folders to `postgres` and becomes that user.
      read_only: false,
      cap_add: ['CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'SETGID', 'SETUID'],
      environment: { POSTGRES_PASSWORD: ref(VAR.dbPassword) },
      volumes: [
        { type: 'volume', source: DB_VOLUME, target: '/var/lib/postgresql/data' },
        { type: 'volume', source: DB_CONFIG_VOLUME, target: '/etc/postgresql-custom' },
      ],
      healthcheck: healthy(['CMD', 'pg_isready', '-U', 'postgres', '-h', '127.0.0.1']),
    },
    [ROLES]: {
      ...hardened,
      image: db,
      user: 'postgres',
      entrypoint: run(ROLES_SCRIPT),
      environment: psqlAs('supabase_admin'),
      depends_on: up(SUPABASE_DB),
    },
    [AUTH]: {
      ...hardened,
      image: SUPABASE_IMAGES.auth,
      environment: authEnvironment(supabase, origin),
      ...(mails.kind === 'none' ? {} : { labels: mails.labels }),
      depends_on: { ...done(ROLES), ...(mails.kind === 'none' ? {} : up(TEMPLATES_SERVICE)) },
      healthcheck: healthy(['CMD', 'wget', '-q', '--spider', 'http://127.0.0.1:9999/health']),
    },
    // The CLI's own settings, without its image resizing service and its API docs page.
    [STORAGE]: {
      ...hardened,
      image: SUPABASE_IMAGES.storage,
      environment: {
        ANON_KEY: ref(VAR.anonKey),
        SERVICE_KEY: ref(VAR.serviceRoleKey),
        ...signingEnvironment(supabase.signing).storage,
        DATABASE_URL: dbUrl('supabase_storage_admin', ref(VAR.dbPassword)),
        STORAGE_BACKEND: 'file',
        STORAGE_FILE_BACKEND_PATH: '/mnt',
        TENANT_ID: 'stub',
        STORAGE_S3_REGION: 'local',
        STORAGE_S3_BUCKET: 'stub',
        ENABLE_IMAGE_TRANSFORMATION: 'false',
        EXPOSE_DOCS: 'false',
        TUS_URL_PATH: '/storage/v1/upload/resumable',
        S3_PROTOCOL_PREFIX: '/storage/v1',
        S3_PROTOCOL_ACCESS_KEY_ID: ref(VAR.s3AccessKeyId),
        S3_PROTOCOL_ACCESS_KEY_SECRET: ref(VAR.s3SecretAccessKey),
        ...supabase.env.storage,
      },
      volumes: [{ type: 'volume', source: STORAGE_VOLUME, target: '/mnt' }],
      depends_on: done(ROLES),
      healthcheck: healthy(['CMD', 'wget', '-q', '--spider', 'http://127.0.0.1:5000/status']),
    },
    // After Auth and Storage, which create the `auth` and `storage` tables the app's migrations refer to.
    [MIGRATE]: {
      ...hardened,
      ...app({ schemaFiles: supabase.schemaFiles }),
      image: db,
      entrypoint: run(MIGRATE_SCRIPT, [
        ...supabase.schemaFiles.map(f => posix.join(REPO_DIR, f)), ...supabase.migrations.map(m => m.file),
      ]),
      environment: { ...psqlAs('postgres'), ...supabase.env.migrate },
      depends_on: { ...up(AUTH), ...up(STORAGE) },
    },
    // Before the seed, whose rows may refer to the accounts by their fixed ids.
    [BOOTSTRAP]: {
      ...hardened,
      image: GATE_IMAGE,
      user: 'node',
      entrypoint: ['node', '--input-type=module', '-e', literal(BOOTSTRAP_SCRIPT)],
      environment: {
        AUTH_URL: `http://${AUTH}:9999`,
        SERVICE_ROLE_KEY: ref(VAR.serviceRoleKey),
        ACCOUNTS: literal(JSON.stringify(supabase.accounts)),
      },
      depends_on: done(MIGRATE),
    },
    [SEED]: {
      ...hardened,
      ...app({ seeds: supabase.seeds }),
      image: db,
      entrypoint: run(SEED_SCRIPT, supabase.seeds),
      environment: psqlAs('postgres'),
      depends_on: done(BOOTSTRAP),
    },
    [BUCKETS]: {
      ...hardened,
      image: GATE_IMAGE,
      user: 'node',
      entrypoint: ['node', '--input-type=module', '-e', literal(BUCKETS_SCRIPT)],
      environment: {
        STORAGE_URL: `http://${STORAGE}:5000`,
        SERVICE_ROLE_KEY: ref(VAR.serviceRoleKey),
        BUCKETS: literal(JSON.stringify(supabase.buckets.map(bucketRequest))),
      },
      depends_on: done(SEED),
    },
    // After the migrations, so it never serves a schema it read too early.
    [REST]: {
      ...hardened,
      image: SUPABASE_IMAGES.rest,
      environment: {
        PGRST_DB_URI: dbUrl('authenticator', ref(VAR.dbPassword)),
        PGRST_DB_ANON_ROLE: 'anon',
        ...signingEnvironment(supabase.signing).rest,
        // The image has no shell or HTTP client: its own `--ready` asks this port, which needs a real address.
        PGRST_ADMIN_SERVER_HOST: '127.0.0.1',
        PGRST_ADMIN_SERVER_PORT: '3001',
        ...supabase.env.rest,
      },
      depends_on: done(SEED),
      healthcheck: healthy(['CMD', '/bin/postgrest', '--ready']),
    },
    [KONG]: {
      ...hardened,
      image: SUPABASE_IMAGES.kong,
      networks: joined(supabase.names),
      environment: {
        KONG_DATABASE: 'off',
        KONG_DECLARATIVE_CONFIG_STRING: JSON.stringify(kongConfig()),
        // Its own files go to the tmpfs: one over `/usr/local/kong` would hide what the image ships there.
        KONG_PREFIX: '/tmp/kong',
        // No server or version headers: a scan must not report the lab's own gateway.
        KONG_HEADERS: 'off',
        KONG_PLUGINS: 'request-transformer,cors,pre-function',
        KONG_PROXY_LISTEN: `0.0.0.0:${GATEWAY_PORT}`,
        KONG_ADMIN_LISTEN: 'off',
        KONG_ANONYMOUS_REPORTS: 'off',
        KONG_NGINX_WORKER_PROCESSES: '1',
        KONG_DNS_ORDER: 'LAST,A,CNAME',
        KONG_NGINX_PROXY_PROXY_BUFFER_SIZE: '160k',
        KONG_NGINX_PROXY_PROXY_BUFFERS: '64 160k',
      },
      depends_on: { ...up(REST), ...up(STORAGE) },
      // Through a route, so healthy means the gateway serves its config.
      healthcheck: healthy(['CMD', 'wget', '-q', '--spider', `http://127.0.0.1:${GATEWAY_PORT}/auth/v1/health`]),
    },
  }
}

/**
 * Add the lab's Supabase to the `compose up` override's services, and make every service of the lab file wait for it.
 * The returned model holds those services and those waits too, so the egress gate and the mail catcher treat them like
 * the lab's own and the boot classes the Supabase one-shots.
 * @param {string} aliases `aliasesOverride` JSON @param {any} model normalized compose model
 * @param {LabSupabase} supabase @param {{ origin: string, inRepo: (path: string) => string }} lab see {@link supabaseServices}
 * @returns {{ aliases: string, model: any }}
 */
export function withLabSupabase(aliases, model, supabase, { origin, inRepo }) {
  if (supabase.kind !== 'on') return { aliases, model }
  const parsed = JSON.parse(aliases)
  const services = (parsed.services ??= {})
  const ready = { [KONG]: { condition: 'service_healthy' }, [BUCKETS]: { condition: 'service_completed_successfully' } }
  /** @type {Record<string, any>} */
  const waiting = {}
  for (const [name, service] of Object.entries(model.services)) {
    const own = (services[name] ??= {})
    own.depends_on = { ...own.depends_on, ...ready }
    // The model carries the edges too: `oneShotServices` reads them to class the buckets as a one-shot.
    waiting[name] = { ...service, depends_on: { ...service?.depends_on, ...ready } }
  }
  const added = supabaseServices(supabase, { origin, inRepo, networks: Object.keys(model.networks ?? {}).sort() })
  added[KONG].labels = settingsLabels(supabase, added)
  Object.assign(services, added)
  parsed.volumes = { ...parsed.volumes, [DB_VOLUME]: {}, [DB_CONFIG_VOLUME]: {}, [STORAGE_VOLUME]: {} }
  return { aliases: JSON.stringify(parsed), model: { ...model, services: { ...waiting, ...added } } }
}

/**
 * Whether a recorded `compose up` override runs the Supabase that `.kovo/lab.json` asks for now. A restart runs the
 * recorded one, so a report of other settings would be false. What the app's SQL files say is not compared, nor a migration
 * added since: only a boot applies them. An older Kovo did not record the block, so there a changed list of files counts too:
 * it cannot be told from a changed setting.
 * @param {string} override the lab record's @param {LabSupabase} supabase
 * @param {{ origin: string, inRepo: (path: string) => string }} lab see {@link supabaseServices}
 * @returns {{ kind: 'same' } | { kind: 'changed', what: string }} `what`: a sentence
 */
export function recordsSupabase(override, supabase, { origin, inRepo }) {
  const recorded = readOverride(override).services
  const labels = recorded[KONG]?.labels ?? {}
  const same = { kind: /** @type {const} */ ('same') }
  const changed = (more = '') =>
    ({ kind: /** @type {const} */ ('changed'), what: `\`supabase\` in .kovo/lab.json changed since this lab was booted${more}.` })
  if (supabase.kind !== 'on') return labels[SETTINGS_LABEL] === undefined ? same : changed()
  const services = supabaseServices(supabase, { origin, inRepo, networks: [] })
  const wanted = settingsLabels(supabase, services)
  if (labels[SETTINGS_LABEL] !== wanted[SETTINGS_LABEL]) {
    if (labels[BLOCK_LABEL] !== wanted[BLOCK_LABEL]) return changed()
    const what = 'This lab was booted with other Supabase settings than Kovo would give it now, though `supabase` in .kovo/lab.json is ' +
      'the same: Kovo was updated, or another lab file changed. A boot applies them and keeps the data.'
    return { kind: 'changed', what }
  }
  if (labels[BLOCK_LABEL] !== undefined) return labels[BLOCK_LABEL] === wanted[BLOCK_LABEL] ? same : changed()
  return isDeepStrictEqual(sqlInputs(recorded), sqlInputs(services))
    ? same
    : changed(', or the list of its migration and seed files did (an older Kovo booted it and did not record which)')
}
