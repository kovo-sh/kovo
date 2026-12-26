/**
 * Single authoritative security & safety predicate module (`R3-10`).
 *
 * Consolidates previously duplicated safety primitives across `src/server/`:
 *  - `isSensitiveRepoEntry` & `isSensitiveRepoRelativePath` (`H-39` repo secret exclusion)
 *  - `constantTimeStringEqual` (timing-safe secret/token comparison)
 *
 * Preserves the strictest semantics across all consolidated callers.
 */
import { timingSafeEqual } from 'node:crypto'
import { isSourceCodeExtension } from './core/fs/source-code-extensions.ts'

/** Lowercase name lookup table; membership via `Object.hasOwn` (never a prototype hit). */
type NameTable<K extends string> = Readonly<Record<K, true>>
const inTable = <K extends string>(table: NameTable<K>, name: string): boolean => Object.hasOwn(table, name)

/** Credential-store dot directories: any entry at or below one is excluded. */
type SensitiveDotDir = '.ssh' | '.aws' | '.gnupg' | '.kube' | '.docker' | '.git'
const SENSITIVE_DOT_DIRS: NameTable<SensitiveDotDir> = {
  '.ssh': true, '.aws': true, '.gnupg': true, '.kube': true, '.docker': true, '.git': true,
}

const SENSITIVE_EXACT_FILES: NameTable<string> = {
  '.git-credentials': true,
  '.netrc': true,
  '.npmrc': true,
  '.pypirc': true,
  '.htpasswd': true,
  id_rsa: true,
  id_ed25519: true,
  id_ecdsa: true,
  id_dsa: true,
  'github-app.json': true,
  'credentials.json': true,
  'service-account.json': true,
  'vault.json': true,
  'vault.key': true,
  'token.txt': true,
  'secrets.json': true,
}

/** Secret-material file extensions (text after the final `.`, lowercase). */
const SENSITIVE_FILE_EXTS: NameTable<string> = {
  pat: true, salt: true, pem: true, key: true, p12: true, pfx: true, jks: true, keystore: true, kdbx: true, token: true,
}
/** `.env.<suffix>` templates that never hold live values. */
const SAFE_ENV_TEMPLATE_SUFFIXES: NameTable<string> = {
  example: true, sample: true, template: true, dist: true, schema: true,
}
/**
 * First-party template, query, schema, style and doc formats a patch may need to read or edit under a `credentials/`
 * directory. The shared `isSourceCodeExtension` table omits them on purpose (discovery withholds them there), so the
 * patch workflow admits them here; data and config formats (`.json`, `.yaml`, `.txt`, ...) stay withheld in both.
 */
const PATCHABLE_NON_PROGRAM_EXTS: NameTable<string> = {
  html: true, sql: true, graphql: true, gql: true, css: true, scss: true, md: true,
}
/** Files directly inside a `.git/` directory that carry remote credentials. */
const GIT_CREDENTIAL_FILES: NameTable<string> = { config: true, credentials: true, fetch_head: true }

const ENV_FILE = '.env'
const ENV_VARIANT_PREFIX = '.env.'

/** Text after the final `.` of a file name (`null` when the name has no `.`). */
function extensionOf(name: string): string | null {
  const dot = name.lastIndexOf('.')
  return dot < 0 ? null : name.slice(dot + 1)
}
const hasExtensionIn = (name: string, table: NameTable<string>): boolean => {
  const ext = extensionOf(name)
  return ext !== null && inTable(table, ext)
}
/** A file under `credentials/` that is first-party text rather than credential data. */
const isPatchableUnderCredentialsDir = (name: string): boolean =>
  isSourceCodeExtension(`.${extensionOf(name) ?? ''}`) || hasExtensionIn(name, PATCHABLE_NON_PROGRAM_EXTS)
/** `<anything>/.git/<credential file>` or `.git/<credential file>` (segment-exact). */
function isGitCredentialFile(segments: readonly string[]): boolean {
  const n = segments.length
  return n >= 2 && segments[n - 2] === '.git' && inTable(GIT_CREDENTIAL_FILES, segments[n - 1]!)
}
function trimSlashes(path: string): string {
  let start = 0
  let end = path.length
  while (start < end && path[start] === '/') start += 1
  while (end > start && path[end - 1] === '/') end -= 1
  return path.slice(start, end)
}

/**
 * Shared sensitive-entry filter (`H-39`) enforcing repository secret exclusion across host
 * variant-sweep walks and worker `/repos` staging so `.env`, `.env.*.js`, `.ssh/*`, `.git/*`,
 * private keys, and credential stores are never read or staged.
 */
export function isSensitiveRepoEntry(relPosixPath: string, entryName: string, isDir: boolean): boolean {
  const relLower = relPosixPath.replaceAll('\\', '/').toLowerCase()
  const nameLower = entryName.toLowerCase()
  const segments = relLower.split('/')
  const parentSegments = segments.slice(0, -1)
  if (isDir) {
    if (inTable(SENSITIVE_DOT_DIRS, nameLower)) return true
    if (relLower === '.git/hooks' || relLower.endsWith('/.git/hooks')) return true
    if (parentSegments.some(seg => inTable(SENSITIVE_DOT_DIRS, seg))) return true
    return false
  }
  if (isGitCredentialFile(segments)) return true
  if (inTable(SENSITIVE_EXACT_FILES, nameLower)) return true
  if (hasExtensionIn(nameLower, SENSITIVE_FILE_EXTS)) return true
  const envVariant = nameLower.startsWith(ENV_VARIANT_PREFIX) ? nameLower.slice(ENV_VARIANT_PREFIX.length) : null
  if (nameLower === ENV_FILE || (envVariant !== null && !inTable(SAFE_ENV_TEMPLATE_SUFFIXES, envVariant))) {
    return true
  }
  if (parentSegments.some(seg => inTable(SENSITIVE_DOT_DIRS, seg))) return true
  if (parentSegments.includes('credentials') && !isPatchableUnderCredentialsDir(nameLower)) return true
  return false
}

/**
 * Fail-closed relative path check (`H-39`): returns true when the path is empty, contains null
 * bytes or `..` traversal segments, or has any sensitive directory segment or sensitive leaf file.
 */
export function isSensitiveRepoRelativePath(relPosixPath: string): boolean {
  if (typeof relPosixPath !== 'string' || relPosixPath.includes('\0')) return true
  const cleaned = trimSlashes(relPosixPath.replaceAll('\\', '/'))
  if (!cleaned) return true
  const parts = cleaned.split('/').filter(Boolean)
  if (parts.length === 0) return true
  if (parts.includes('..')) return true
  for (let i = 0; i < parts.length - 1; i += 1) {
    const prefix = parts.slice(0, i + 1).join('/')
    if (isSensitiveRepoEntry(prefix, parts[i]!, true)) return true
  }
  const leaf = parts[parts.length - 1]!
  return isSensitiveRepoEntry(parts.join('/'), leaf, false)
}

/**
 * Constant-time UTF-8 string comparison backed by `node:crypto.timingSafeEqual`.
 * Fails closed on non-string inputs and performs a dummy comparison on length mismatch.
 */
export function constantTimeStringEqual(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  const bufA = Buffer.from(a, 'utf8')
  const bufB = Buffer.from(b, 'utf8')
  if (bufA.length !== bufB.length) {
    timingSafeEqual(bufA, bufA)
    return false
  }
  return timingSafeEqual(bufA, bufB)
}
