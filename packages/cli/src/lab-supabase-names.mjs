// The names the lab's Supabase stack (`lab-supabase.mjs`) and the modules beside it share: its services, in start order, and
// its variables in `.kovo/.env`, which the override names but never holds.
import { TEMPLATES_SERVICE } from './lab-supabase-mail.mjs'
import { signingVariables } from './lab-supabase-signing.mjs'

/** What the gateway's lab-unique name ends in (`labAlias`), and the names a lab file may not use. */
export const SUPABASE_NAME = 'supabase'

/** The lab's Postgres. */
export const SUPABASE_DB = 'supabase-db'
export const ROLES = 'supabase-roles'
export const AUTH = 'supabase-auth'
export const STORAGE = 'supabase-storage'
export const MIGRATE = 'supabase-migrate'
export const BOOTSTRAP = 'supabase-bootstrap'
export const SEED = 'supabase-seed'
export const BUCKETS = 'supabase-buckets'
export const REST = 'supabase-rest'
export const KONG = 'supabase-kong'
/** Every service in start order; a one-shot runs to its end on every boot. */
export const SERVICES = Object.freeze([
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

/** The lab's variables in `.kovo/.env`; the lab file passes them to the app under the app's own names. */
export const VAR = Object.freeze({
  jwtSecret: 'KOVO_SUPABASE_JWT_SECRET',
  jwtSecretEncoded: 'KOVO_SUPABASE_JWT_SECRET_BASE64URL',
  signingKeyId: 'KOVO_SUPABASE_SIGNING_KEY_ID',
  signingKeyX: 'KOVO_SUPABASE_SIGNING_KEY_X',
  signingKeyY: 'KOVO_SUPABASE_SIGNING_KEY_Y',
  signingKeyPrivate: 'KOVO_SUPABASE_SIGNING_KEY_PRIVATE',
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
export const ref = name => `\${${name}}`
/** The key variables of Auth, PostgREST and Storage. @param {import('./lab-supabase-signing.mjs').SupabaseSigning} signing */
export const signingEnvironment = signing => signingVariables(signing, {
  secret: ref(VAR.jwtSecret), k: ref(VAR.jwtSecretEncoded),
  kid: ref(VAR.signingKeyId), x: ref(VAR.signingKeyX), y: ref(VAR.signingKeyY), d: ref(VAR.signingKeyPrivate),
})
export const dbUrl = (role, password) => `postgres://${role}:${password}@${SUPABASE_DB}:5432/postgres`
