// The Supabase stack Kovo runs in a lab whose app needs one: Supabase's own images (Postgres, Auth, Storage, PostgREST and the
// Kong gateway), pinned to the versions the Supabase CLI starts. The lab file never holds these services; `.kovo/lab.json` opts in:
//
//   { "supabase": { "auth": { "redirectPaths": ["/auth/callback"] },
//                   "accounts": [{ "email": "ada@app-a.test", "password": "lab-ada" }] } }
//
//   settings  `lab-supabase-config.mjs` reads that block; every setting it leaves out is the Supabase CLI's own default.
//   secrets   each lab makes up its own JWT secret, keys and database password, once, in `.kovo/.env` (`mintLabSupabase`).
//             The override names them only as `${KOVO_SUPABASE_*}`, which compose reads from that file, so neither the
//             recorded override nor the lab record holds a value. The CLI's public defaults are never kept.
//   start     supabase-db, -roles, -templates (only with mail templates of the app's own), -auth, -storage, -migrate, -bootstrap, -seed, -buckets, -rest, -kong, then the lab's own
//             services (`withLabSupabase` adds them to the override and to the model the egress gate reads).
//   gateway   one origin for browsers and servers, `http://<lab>-supabase:8000`, a second first-party origin of the Kovo
//             project. Kong routes Auth, Storage, PostgREST and GraphQL only: the CLI's other routes include `/pg/`, a database admin
//             API with no login, which would be a finding of the lab's own making.
//   checks    `lab-supabase-checks.mjs`, at every boot.
//
// Nothing else may start a `supabase-*` container (`tests/lab-fakes-one-path.test.ts`).
import { createHash, randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { isDeepStrictEqual } from 'node:util'
import { diagnoseRegistryFault } from './lab-boot-diagnostics.mjs'
import { composeLiteral as literal, GATE_IMAGE, readOverride } from './lab-egress.mjs'
import { downloadLabel, missingImages, ociArch } from './image-prefetch.mjs'
import { updateKovo } from './install-behind.mjs'
import { LAB_EXT_HEALTH_TIMING } from './lab-ext.mjs'
import { SUPABASE_PROVIDERS } from './lab-idp.mjs'
import { boundedLogTail, lastLine, output } from './lab-network.mjs'
import { readLabSecrets } from './lab-repo-config.mjs'
import { issuedClaims, PUBLIC_CLI_DEFAULTS, signJwt, SUPABASE_DB, verifiedClaims } from './lab-supabase-checks.mjs'
import { authCallback, GATEWAY_PORT } from './lab-supabase-config.mjs'
import { templatesService, templateVariables, TEMPLATES_SERVICE } from './lab-supabase-mail.mjs'
import { migrationFailureHint, schemaFileFailureHint } from './lab-supabase-migrations.mjs'
import { saveLabSecret } from './lab-vendors.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {import('./lab-idp.mjs').LabSignIn} LabSignIn
 * @typedef {import('./lab-supabase-config.mjs').LabSupabase} LabSupabase
 * @typedef {import('./lab-supabase-config.mjs').SupabaseOn} SupabaseOn
 * @typedef {import('./lab-supabase-config.mjs').SettingReport} SettingReport
 * @typedef {import('./lab-register.mjs').LabGateway} LabGateway
 * @typedef {{ kind: 'pulled' } | { kind: 'failed', fixBy: 'network' | 'kovo', logTail: string[], hint: string }} SupabasePull
 * @typedef {{ kind: 'none' } | { kind: 'failed', service: string, fixBy: 'compose_file' | 'kovo', hint: string,
 *   fixes: import('./lab-network.mjs').KovoFix[], logTail: string[] }} SupabaseStartDiagnosis
 */

/** What the gateway's lab-unique name ends in (`labAlias`), and the names a lab file may not use. */
export const SUPABASE_NAME = 'supabase'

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

const ROLES = 'supabase-roles'
const AUTH = 'supabase-auth'
const STORAGE = 'supabase-storage'
const MIGRATE = 'supabase-migrate'
const BOOTSTRAP = 'supabase-bootstrap'
const SEED = 'supabase-seed'
const BUCKETS = 'supabase-buckets'
const REST = 'supabase-rest'
const KONG = 'supabase-kong'
/** Every service in start order; a one-shot runs to its end on every boot. */
const SERVICES = Object.freeze([
  { name: SUPABASE_DB, oneShot: false },
  { name: ROLES, oneShot: true },
  { name: TEMPLATES_SERVICE, oneShot: false },
  { name: AUTH, oneShot: false },
  { name: STORAGE, oneShot: false },
  { name: MIGRATE, oneShot: true },
  { name: BOOTSTRAP, oneShot: true },
  { name: SEED, oneShot: true },
  { name: BUCKETS, oneShot: true },
  { name: REST, oneShot: false },
  { name: KONG, oneShot: false },
])
const DB_VOLUME = 'kovo-supabase-db'
/** Holds the key the image makes up for encrypted columns and Vault: it must live as long as the data. */
const DB_CONFIG_VOLUME = 'kovo-supabase-db-config'
/** The uploaded files; Postgres holds their rows. */
const STORAGE_VOLUME = 'kovo-supabase-storage'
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
/** Where the app's `supabase` folder is mounted in the migrate and seed services. */
const APP_DIR = '/supabase'
/** Where the migrate service has each of `supabase.schemaFiles`, at its repo path: psql names a failing file by it. */
const REPO_DIR = '/repo'

/** The lab's variables in `.kovo/.env`; the lab file passes them to the app under the app's own names. */
const VAR = Object.freeze({
  jwtSecret: 'KOVO_SUPABASE_JWT_SECRET',
  anonKey: 'KOVO_SUPABASE_ANON_KEY',
  serviceRoleKey: 'KOVO_SUPABASE_SERVICE_ROLE_KEY',
  publishableKey: 'KOVO_SUPABASE_PUBLISHABLE_KEY',
  secretKey: 'KOVO_SUPABASE_SECRET_KEY',
  dbPassword: 'KOVO_SUPABASE_DB_PASSWORD',
  dbUrl: 'KOVO_SUPABASE_DB_URL',
  s3AccessKeyId: 'KOVO_SUPABASE_S3_ACCESS_KEY_ID',
  s3SecretAccessKey: 'KOVO_SUPABASE_S3_SECRET_ACCESS_KEY',
})
/** A compose variable reference: the only way a minted value is named in the override. @param {string} name */
const ref = name => `\${${name}}`
const dbUrl = (role, password) => `postgres://${role}:${password}@${SUPABASE_DB}:5432/postgres`

/**
 * Make sure `.kovo/.env` holds this lab's own secrets, making up each one that is missing or is a public default of the
 * Supabase CLI, and signing the two JWT keys again when the secret changed. Never prints a value. Call before the lab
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
    keep(name, fits, () => signJwt(jwtSecret, { iss: 'supabase', ref: supabase.alias, role, ...issuedClaims(now, tenYears) }))
  }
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

/** The lab's keys. @param {string} repo @returns {import('./lab-supabase-checks.mjs').SupabaseKeys & { publishableKey: string }} */
function supabaseKeys(repo) {
  const have = new Map(readLabSecrets(repo).map(s => [s.name, s.value]))
  const read = name => {
    const value = have.get(name)
    if (value === undefined) throw new Error(`.kovo/.env has no ${name}`)
    return value
  }
  return {
    jwtSecret: read(VAR.jwtSecret), anonKey: read(VAR.anonKey), serviceRoleKey: read(VAR.serviceRoleKey),
    publishableKey: read(VAR.publishableKey),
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
  const { anonKey, publishableKey } = supabaseKeys(repo)
  const publicHeaders = [anonKey, publishableKey].flatMap(key => [
    { name: 'authorization', value: `Bearer ${key}` },
    { name: 'apikey', value: key },
  ])
  return { kind: 'gateway', origin: supabase.url, publicHeaders }
}

/** What `probeLabSupabase` needs to know of this lab. @param {string} repo @param {SupabaseOn} supabase */
export function supabaseProbe(repo, supabase) {
  const [{ email, password }] = supabase.accounts
  const on = supabase.env.auth['GOTRUE_EXTERNAL_EMAIL_ENABLED'] === 'true'
  /** @type {import('./lab-supabase-checks.mjs').PasswordSignIn} */
  const account = on ? { kind: 'on', email, password } : { kind: 'off', email }
  return { url: supabase.url, keys: supabaseKeys(repo), account, hooks: supabase.hooks.map(h => h.uri) }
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
 * @param {LabEngine} engine @param {SupabaseOn} supabase @param {(label: string) => void} onDownload hears of each download as it
 *   starts @returns {Promise<SupabasePull>}
 */
export async function pullSupabaseImages(engine, supabase, onDownload) {
  const { auth, storage, rest, kong } = SUPABASE_IMAGES
  const images = [dbImage(supabase), auth, storage, rest, kong]
  const downloads = await missingImages(args => engine.docker(args), images, supabaseDownloadMb)
  for (const [index, { image }] of downloads.entries()) {
    onDownload(downloadLabel('the Supabase images', downloads, index))
    const pulled = await engine.docker(['pull', image])
    if (pulled.code === 0) continue
    const logTail = boundedLogTail(output(pulled))
    const fault = diagnoseRegistryFault('Pulling the Supabase images', logTail.join('\n'))
    if (fault.kind === 'network') return { kind: 'failed', fixBy: 'network', logTail, hint: fault.hint }
    return { kind: 'failed', fixBy: 'kovo', logTail, hint: `Kovo could not pull the Supabase image ${image}: ${lastLine(pulled)}` }
  }
  return { kind: 'pulled' }
}

const dbImage = ({ postgres }) => (postgres === 17 ? SUPABASE_IMAGES.postgres17 : SUPABASE_IMAGES.postgres15)

/** What a one-shot's own error line starts with. */
const ERROR_MARK = 'kovo error: '
/** Healthy means Storage has run its own migrations (`depends_on`), so this is Kovo's fault and no migration's. */
const NO_STORAGE_TABLES = 'Supabase Storage has not created its tables'
/** The recorded schema files are not the ones asked for: neither they nor the migrations can run on what is there. */
const OTHER_SCHEMA = 'this database was made with other `supabase.schemaFiles`'
/** psql that stops at the first error; the connection comes from the libpq variables. */
const PSQL = 'psql -X -q -v ON_ERROR_STOP=1'
/** The roles the services sign in as, which the image creates without a password. Not logged: `log_statement` is `ddl`. */
const ROLES_SCRIPT = `${PSQL} <<'SQL'
\\set password \`printf %s "$PGPASSWORD"\`
set log_statement = 'none';
alter role authenticator with password :'password';
alter role supabase_auth_admin with password :'password';
alter role supabase_storage_admin with password :'password';
SQL`
/**
 * Apply each migration the database has not recorded, in the CLI's own history table. One transaction per file, like the
 * CLI; a file Postgres refuses to run in one (SQLSTATE 25001, such as CREATE INDEX CONCURRENTLY) runs again without.
 * First it makes sure Storage has created its tables: apps put policies on them, and every later migration may build on those.
 * An argument that is a whole path is one of `supabase.schemaFiles`: it runs the same way, recorded in Kovo's own table.
 */
const MIGRATE_SCRIPT = `set -eu
if [ "$(${PSQL} -At -c "select count(*) from pg_tables where schemaname = 'storage' and tablename in ('buckets', 'objects')")" != 2 ]; then
  echo "${ERROR_MARK}${NO_STORAGE_TABLES}" >&2
  exit 1
fi
${PSQL} <<'SQL'
create schema if not exists supabase_migrations;
create table if not exists supabase_migrations.schema_migrations (version text not null primary key);
alter table supabase_migrations.schema_migrations add column if not exists statements text[];
alter table supabase_migrations.schema_migrations add column if not exists name text;
create table if not exists supabase_migrations.seed_files (path text not null primary key, hash text not null);
create table if not exists supabase_migrations.kovo_schema_files (path text not null primary key, hash text not null);
SQL
schema=
for file in "$@"; do
  case "$file" in /*) schema="$schema\${schema:+
}\${file#${REPO_DIR}/}" ;; esac
done
other=$(${PSQL} -At -v wanted="$schema" <<'SQL'
with wanted as (select unnest(string_to_array(:'wanted', chr(10))) as path)
select exists (select path from supabase_migrations.kovo_schema_files except select path from wanted)
  or (exists (select from supabase_migrations.schema_migrations)
    and exists (select path from wanted except select path from supabase_migrations.kovo_schema_files));
SQL
)
if [ "$other" != f ]; then
  echo '${ERROR_MARK}${OTHER_SCHEMA}' >&2
  exit 1
fi
if [ "$KOVO_AUTO_EXPOSE" = false ] && [ "$(${PSQL} -At -c 'select (select count(*) from supabase_migrations.schema_migrations) +
  (select count(*) from supabase_migrations.kovo_schema_files)')" = 0 ]; then
  ${PSQL} <<'SQL'
alter default privileges for role postgres in schema public
  revoke select, insert, update, delete on tables from anon, authenticated, service_role;
alter default privileges for role postgres in schema public
  revoke usage, select on sequences from anon, authenticated, service_role;
alter default privileges for role postgres in schema public
  revoke execute on functions from anon, authenticated, service_role;
SQL
fi
echo "reset role; insert into supabase_migrations.schema_migrations(version, name) values (:'version', :'name');" > /tmp/record.sql
echo "reset role; insert into supabase_migrations.kovo_schema_files(path, hash) values (:'version', :'name');" > /tmp/record-schema.sql
for file in "$@"; do
  case "$file" in
  /*)
    version=\${file#${REPO_DIR}/}
    name=$(sha256sum "$file" | cut -d ' ' -f 1)
    path=$file record=/tmp/record-schema.sql known='kovo_schema_files where path'
    what="schema file $version" failed="schema file $version failed"
    ;;
  *)
    version=\${file%%_*}
    name=\${file#*_}
    name=\${name%.sql}
    path="${APP_DIR}/migrations/$file" record=/tmp/record.sql known='schema_migrations where version'
    what=$file failed="migration $file failed\${schema:+ after the schema files}"
    ;;
  esac
  apply() { ${PSQL} -v VERBOSITY=verbose -v version="$version" -v name="$name" "$@" -f "$path" -f "$record"; }
  recorded=$(echo "select count(*) from supabase_migrations.$known = :'version'" |
    ${PSQL} -At -v version="$version")
  [ "$recorded" = 0 ] || continue
  if ! apply --single-transaction 2>/tmp/error; then
    if ! grep -q 'ERROR:  25001:' /tmp/error || ! apply 2>/tmp/error; then
      cat /tmp/error >&2
      echo "${ERROR_MARK}$failed" >&2
      exit 1
    fi
  fi
  echo "kovo: applied $what"
done
${PSQL} -c "notify pgrst, 'reload schema'"`
/** Run the seed files once per database, in one transaction with the record that they ran. */
const SEED_SCRIPT = `set -eu
[ "$#" -gt 0 ] || exit 0
if [ "$(${PSQL} -At -c 'select count(*) from supabase_migrations.seed_files')" != 0 ]; then
  echo 'kovo: this database is already seeded'
  exit 0
fi
echo 'reset role;' > /tmp/record.sql
files=$#
for file in "$@"; do
  hash=$(sha256sum "${APP_DIR}/$file" | cut -d ' ' -f 1)
  echo "insert into supabase_migrations.seed_files(path, hash) values ('$file', '$hash');" >> /tmp/record.sql
  set -- "$@" -f "${APP_DIR}/$file"
done
shift "$files"
if ! ${PSQL} --single-transaction "$@" -f /tmp/record.sql; then
  echo 'kovo error: the seed failed' >&2
  exit 1
fi
echo 'kovo: seeded'`
/**
 * Create or update the lab's accounts through Auth's admin API. An unchanged password is left alone: setting it again
 * would sign the account out everywhere. Prints no password and no key.
 */
export const BOOTSTRAP_SCRIPT = `
const { AUTH_URL, SERVICE_ROLE_KEY, ACCOUNTS } = process.env
const ask = async (method, path, body) => {
  const headers = { authorization: 'Bearer ' + SERVICE_ROLE_KEY, 'content-type': 'application/json' }
  const res = await fetch(AUTH_URL + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) })
  return { status: res.status, body: JSON.parse((await res.text()) || 'null') }
}
const fail = (account, why) => {
  console.error('kovo error: account ' + account.email + ': ' + why)
  process.exit(1)
}
const must = (account, what, res) => {
  if (res.status !== 200) fail(account, what + ' answered ' + res.status + ' ' + (res.body?.error_code ?? '') + ' ' + (res.body?.msg ?? ''))
  return res.body
}
const find = async account => {
  for (let page = 1; ; page++) {
    const { users } = must(account, 'listing the users', await ask('GET', '/admin/users?per_page=1000&page=' + page))
    if ((users ?? []).length === 0) return undefined
    const user = users.find(u => u.email === account.email)
    if (user !== undefined) return user
  }
}
for (const account of JSON.parse(ACCOUNTS)) {
  const { email, password, id, appMetadata } = account
  const user = await find(account)
  const wanted = { email_confirm: true, app_metadata: appMetadata }
  if (user === undefined) {
    must(account, 'creating it', await ask('POST', '/admin/users', { email, password, ...(id === null ? {} : { id }), ...wanted }))
    continue
  }
  if (id !== null && user.id !== id.toLowerCase())
    fail(account, 'it already exists with another id. Run kovo lab down --json, then boot again, to create it with that id')
  const signedIn = await ask('POST', '/token?grant_type=password', { email, password })
  must(account, 'updating it', await ask('PUT', '/admin/users/' + user.id, signedIn.status === 200 ? wanted : { ...wanted, password }))
}
`

/**
 * Create or update the buckets of the app's config through Storage's own API. After the seed, as the CLI does: the app's
 * SQL may insert the same buckets.
 */
export const BUCKETS_SCRIPT = `
const { STORAGE_URL, SERVICE_ROLE_KEY, BUCKETS } = process.env
const ask = async (method, path, body) => {
  const headers = { authorization: 'Bearer ' + SERVICE_ROLE_KEY, 'content-type': 'application/json' }
  const res = await fetch(STORAGE_URL + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) })
  const text = await res.text()
  if (res.ok) return JSON.parse(text)
  console.error('kovo error: ' + method + ' ' + path + ' of Supabase Storage answered ' + res.status + ' ' + text)
  process.exit(1)
}
const wanted = JSON.parse(BUCKETS)
const have = new Set(wanted.length === 0 ? [] : (await ask('GET', '/bucket')).map(b => b.id))
for (const { id, ...bucket } of wanted) {
  if (have.has(id)) await ask('PUT', '/bucket/' + encodeURIComponent(id), bucket)
  else await ask('POST', '/bucket', { id, name: id, ...bucket })
}
`
/** A bucket as Storage's API takes it; what the app does not set is not sent. @param {SupabaseOn['buckets'][number]} bucket */
const bucketRequest = ({ id, public: open, fileSizeLimit, allowedMimeTypes }) => ({
  id,
  file_size_limit: fileSizeLimit,
  ...(open === null ? {} : { public: open }),
  ...(allowedMimeTypes === null ? {} : { allowed_mime_types: allowedMimeTypes }),
})

/**
 * Kong's `Authorization` header, as a request-transformer template: a real bearer token passes through, the lab's
 * `sb_` keys become the JWT they stand for, and any other key goes on as a bearer token for PostgREST or Auth to refuse.
 * That last step differs from the Supabase CLI, which passes a bare key: PostgREST ignores a header with no `Bearer`, so
 * a made-up key would be answered as `anon`; a hosted project refuses it.
 */
const BEARER =
  literal("$((headers.authorization ~= nil and headers.authorization:sub(1, 10) ~= 'Bearer sb_' and headers.authorization) ") +
  `or (headers.apikey == '${ref(VAR.secretKey)}' and 'Bearer ${ref(VAR.serviceRoleKey)}') ` +
  `or (headers.apikey == '${ref(VAR.publishableKey)}' and 'Bearer ${ref(VAR.anonKey)}') ` +
  "or (headers.apikey ~= nil and 'Bearer ' .. headers.apikey) or headers.authorization)"

/** The gateway's routes and nothing else: a trimmed copy of the Supabase CLI's `kong.yml` (compose fills in the keys). */
export function kongConfig() {
  const cors = { name: 'cors' }
  const authorize = (...headers) => {
    const authorization = `Authorization: ${BEARER}`
    return { name: 'request-transformer', config: { add: { headers: [...headers, authorization] }, replace: { headers: [authorization] } } }
  }
  const service = (name, url, path, plugins) => ({ name, url, routes: [{ name, strip_path: true, paths: [path] }], plugins })
  const auth = `http://${AUTH}:9999`
  const rest = `http://${REST}:3000`
  const storage = `http://${STORAGE}:5000`
  return {
    _format_version: '1.1',
    services: [
      service('auth-v1-open', `${auth}/verify`, '/auth/v1/verify', [cors]),
      service('auth-v1-open-callback', `${auth}/callback`, '/auth/v1/callback', [cors]),
      service('auth-v1-open-authorize', `${auth}/authorize`, '/auth/v1/authorize', [cors]),
      service('auth-v1', `${auth}/`, '/auth/v1/', [cors, authorize()]),
      service('rest-v1', `${rest}/`, '/rest/v1/', [cors, authorize()]),
      service('graphql-v1', `${rest}/rpc/graphql`, '/graphql/v1', [cors, authorize('Content-Profile: graphql_public')]),
      // S3 clients sign their requests: `Authorization` must reach Storage as sent.
      service('storage-v1-s3', `${storage}/s3`, '/storage/v1/s3/', [cors]),
      service('storage-v1', `${storage}/`, '/storage/v1/', [cors, authorize()]),
    ],
  }
}

/** @param {SupabaseOn} supabase @param {string} origin the app's */
function authEnvironment({ url, env, redirectPaths, adminEmail, external, hooks, templates }, origin) {
  const base = `${url}/auth/v1`
  const verify = `${base}/verify`
  const minted = client => ({ CLIENT_ID: ref(`${client}_CLIENT_ID`), SECRET: ref(`${client}_CLIENT_SECRET`) })
  const signInFake = {
    google: minted('KOVO_GOOGLE'),
    // The issuer Auth expects is this URL's: the tenant the sign-in fake signs for.
    azure: { ...minted('KOVO_MICROSOFT'), URL: `https://login.microsoftonline.com/${ref('KOVO_MICROSOFT_TENANT_ID')}` },
  }
  // GitHub's client is made up in the fake's committed seed, so it is no secret (and `.kovo/.env` may not repeat it).
  const providers = external.flatMap(p => {
    const { name, own } = p.kind === 'github_fake'
      ? { name: 'github', own: { CLIENT_ID: literal(p.clientId), SECRET: literal(p.clientSecret) } }
      : { name: p.name, own: signInFake[p.name] }
    const vars = { ENABLED: 'true', REDIRECT_URI: authCallback(url), ...own }
    return Object.entries(vars).map(([key, value]) => [`GOTRUE_EXTERNAL_${name.toUpperCase()}_${key}`, value])
  })
  return {
    API_EXTERNAL_URL: base,
    GOTRUE_API_HOST: '0.0.0.0',
    GOTRUE_API_PORT: '9999',
    GOTRUE_DB_DRIVER: 'postgres',
    GOTRUE_DB_DATABASE_URL: dbUrl('supabase_auth_admin', ref(VAR.dbPassword)),
    GOTRUE_SITE_URL: origin,
    GOTRUE_URI_ALLOW_LIST: literal([...redirectPaths.map(p => `${origin}${p}`), `${origin}/**`].join(',')),
    GOTRUE_JWT_SECRET: ref(VAR.jwtSecret),
    GOTRUE_JWT_ISSUER: base,
    GOTRUE_JWT_ADMIN_ROLES: 'service_role',
    GOTRUE_JWT_AUD: 'authenticated',
    GOTRUE_JWT_DEFAULT_GROUP_NAME: 'authenticated',
    GOTRUE_EXTERNAL_PHONE_ENABLED: 'false',
    // The lab's own mail catcher (`lab-ext.mjs`): no login, no TLS. A mail server the app configures is never used.
    GOTRUE_SMTP_HOST: 'mock-smtp',
    GOTRUE_SMTP_PORT: '2525',
    GOTRUE_SMTP_ADMIN_EMAIL: literal(adminEmail),
    GOTRUE_RATE_LIMIT_EMAIL_SENT: '360000',
    ...Object.fromEntries(['INVITE', 'CONFIRMATION', 'RECOVERY', 'EMAIL_CHANGE'].map(k => [`GOTRUE_MAILER_URLPATHS_${k}`, verify])),
    ...Object.fromEntries(Object.entries({ ...env.auth, ...templateVariables(templates) }).map(([k, v]) => [k, literal(v)])),
    ...Object.fromEntries(providers),
    ...Object.fromEntries(hooks.flatMap(h => [[`${h.env}_ENABLED`, 'true'], [`${h.env}_URI`, h.uri]])),
  }
}

/**
 * Every Supabase service of the lab, as compose reads them. @param {SupabaseOn} supabase
 * @param {{ origin: string, inRepo: (path: string) => string, networks: string[] }} lab `origin`: the app's; `inRepo`: a
 *   repo-relative path as the engine sees it; `networks`: the lab's network keys
 * @returns {Record<string, any>}
 */
function supabaseServices(supabase, { origin, inRepo, networks }) {
  const joined = aliases => Object.fromEntries(networks.map(key => [key, aliases.length === 0 ? {} : { aliases }]))
  const hardened = {
    cap_drop: ['ALL'], security_opt: ['no-new-privileges:true'], read_only: true, tmpfs: ['/tmp'], networks: joined([]),
  }
  const healthy = test => ({ test, ...LAB_EXT_HEALTH_TIMING })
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
        AUTH_JWT_SECRET: ref(VAR.jwtSecret),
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
        PGRST_JWT_SECRET: ref(VAR.jwtSecret),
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
      networks: joined([supabase.alias]),
      environment: {
        KONG_DATABASE: 'off',
        KONG_DECLARATIVE_CONFIG_STRING: JSON.stringify(kongConfig()),
        // Its own files go to the tmpfs: one over `/usr/local/kong` would hide what the image ships there.
        KONG_PREFIX: '/tmp/kong',
        // No server or version headers: a scan must not report the lab's own gateway.
        KONG_HEADERS: 'off',
        KONG_PLUGINS: 'request-transformer,cors',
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
  if (labels[SETTINGS_LABEL] !== wanted[SETTINGS_LABEL]) return changed()
  if (labels[BLOCK_LABEL] !== undefined) return labels[BLOCK_LABEL] === wanted[BLOCK_LABEL] ? same : changed()
  return isDeepStrictEqual(sqlInputs(recorded), sqlInputs(services))
    ? same
    : changed(', or the list of its migration and seed files did (an older Kovo booted it and did not record which)')
}

/**
 * Why the lab's Supabase did not start, when that is what stopped `compose up`: the first of its services, in start order,
 * that failed or never got ready. @param {import('./install-behind.mjs').InstallCtx} ctx
 * @param {ReturnType<typeof import('./stack.mjs').parseComposePs>} states `compose ps --all`
 * @param {(service: string) => Promise<string[]>} logTail
 * @param {() => import('./lab-supabase-migrations.mjs').SkippedMigration[]} skipped `skippedMigrations`, read only when needed
 * @returns {Promise<SupabaseStartDiagnosis>}
 */
export async function diagnoseSupabaseStart(ctx, states, logTail, skipped) {
  const of = name => states.find(s => s.service === name)
  // Docker's own code for a container it could not start: its log, if any, is from an earlier run.
  const neverRan = name => of(name)?.state === 'exited' && of(name)?.exitCode === 128
  const broken = SERVICES.filter(({ name, oneShot }) => {
    const s = of(name)
    if (s === undefined) return false
    const stopped = s.state === 'exited' || s.state === 'dead'
    return s.health === 'unhealthy' || (stopped && !(oneShot && s.exitCode === 0))
  })
  const broke = broken.find(({ name }) => !neverRan(name)) ?? broken[0]
  const slow = SERVICES.find(({ name, oneShot }) => {
    const s = of(name)
    return s?.state === 'running' && (oneShot || s.health !== 'healthy')
  })
  const service = (broke ?? slow)?.name
  if (service === undefined) return { kind: 'none' }
  const tail = await logTail(service)
  const said = neverRan(service) ? undefined : tail.findLast(line => line.includes(ERROR_MARK))
  const state = `${service} ${broke === undefined ? 'was not ready in time' : 'failed'}`
  const what = said === undefined ? state : said.slice(said.indexOf(ERROR_MARK) + ERROR_MARK.length)
  const report = (fixBy, hint, fixes = []) => ({ kind: /** @type {const} */ ('failed'), service, fixBy, hint, fixes, logTail: tail })
  const kovoFault = () =>
    report(
      'kovo',
      `The lab's Supabase did not start: ${what}. This is not a mistake in your lab file. Run \`kovo lab boot --json\`, which ` +
        `starts all of it again. If that fails the same way, ${updateKovo(ctx, 'then boot again')}.`,
    )
  const recreate = why =>
    report('kovo', `${why} Run \`kovo lab down --json\` (it deletes the lab's data), then boot again.`, [
      { text: 'Remove the lab and its database', command: 'kovo lab down --json' },
    ])
  if (tail.some(line => line.includes('password authentication failed')))
    return recreate("The lab's Supabase database was created with another password than .kovo/.env has now.")
  // What Postgres itself prints when the data directory was made by another major version.
  if (service === SUPABASE_DB && tail.some(line => line.includes('database files are incompatible with server')))
    return recreate("The lab's Supabase database was created with another Postgres version than `supabase.postgres` asks for now.")
  // Each of these prints its own error about what .kovo/lab.json gave it. One that failed without a word did not get there.
  if ([BOOTSTRAP, BUCKETS].includes(service) && said === undefined) return kovoFault()
  if ([MIGRATE, SEED].includes(service) && broke !== undefined && said === undefined) return kovoFault()
  switch (service) {
    case MIGRATE:
      if (what === NO_STORAGE_TABLES) return kovoFault()
      if (what === OTHER_SCHEMA)
        return recreate("The lab's Supabase database was made with other `supabase.schemaFiles` than .kovo/lab.json asks for now.")
      return report('compose_file', schemaFileFailureHint(what, tail) ?? migrationFailureHint(what, tail, skipped()))
    case SEED:
      return report(
        'compose_file',
        `The lab's Supabase could not run the app's seed files: ${what}. The log tail names the file and the SQL error: fix it, ` +
          'then retry.',
      )
    case BOOTSTRAP:
      return report(
        'compose_file',
        `The lab's Supabase could not create the accounts of \`supabase.accounts\`: ${what}. Fix them in .kovo/lab.json, ` +
          'then retry.',
      )
    case BUCKETS:
      return report(
        'compose_file',
        `The lab's Supabase could not create the buckets of \`supabase.storage.buckets\`: ${what}. Fix them in .kovo/lab.json, ` +
          'then retry.',
      )
    case REST:
      return report(
        'compose_file',
        `The lab's Supabase could not serve the app's tables: ${what}. Every schema it serves (\`public\` and ` +
          '`graphql_public`, unless .kovo/lab.json sets `supabase.api.schemas`) must exist once the migrations ran: check them ' +
          'against the log tail, then retry.',
      )
    default:
      return kovoFault()
  }
}

/**
 * The ready envelope's line on the lab's Supabase: where it is, what it leaves out, and where each setting comes from, so
 * a finding that rests on a default can be traced to it.
 * @param {LabSupabase} supabase @returns {(import('./lab-vendors.mjs').VendorReport & { url: string, settings: SettingReport[] })[]}
 */
export function supabaseReports(supabase) {
  if (supabase.kind !== 'on') return []
  const { url, postgres, untested, notes, settings } = supabase
  const note = `Supabase: Kovo runs Postgres ${postgres}, Auth, Storage and PostgREST at ${url}; its keys are ` +
    `KOVO_SUPABASE_* in .kovo/.env. ${notes.map(n => `${n}. `).join('')}Not in the lab, so untested: ${untested.join(', ')}`
  return [{ vendor: SUPABASE_NAME, use: 'fake', decidedBy: 'kovo', untested, note, routes: [], url, settings }]
}
