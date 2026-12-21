/**
 * Single authoritative secret-path classifier for repository / workspace files: a path is secret when any segment
 * names a credential-store directory (`.git` — so `.git/config` remote credentials — `.ssh`, cloud / orchestration
 * CLI config dirs, credential dirs) or the leaf is a secret-bearing file (`.env*`, private keys and key stores,
 * `.netrc`, client credential files). Lives in `core/fs` so every layer that reads repo files (`discovery` snapshot
 * walk, `verify` repo reads, `engine` source tools, sandbox `/repos` mounts via `isSensitiveRepoPath`) shares one
 * definition; the `ScopedRepoPath` jail (`scoped-path.ts`) receives it as its `isSecretPath` policy. Malformed paths
 * (`..` segments, NUL bytes) fail closed as secret.
 */
import { extname } from 'node:path'

/** Exact-key lookup over a literal table (`Object.hasOwn`, so prototype names like `constructor` never match). */
const tableHas = (table: Readonly<Record<string, true>>, key: string): boolean =>
  Object.hasOwn(table, key)

const SECRET_EXTENSIONS: Readonly<Record<string, true>> = {
  '.key': true,
  '.pem': true,
  '.pat': true,
  '.salt': true,
  '.p12': true,
  '.pfx': true,
  '.jks': true,
  '.keystore': true,
  '.kdbx': true,
  '.ppk': true,
  '.token': true,
}

const SECRET_EXACT_BASENAMES: Readonly<Record<string, true>> = {
  '.env': true,
  '.envrc': true,
  '.npmrc': true,
  '.pypirc': true,
  '.netrc': true,
  '.pgpass': true,
  '.my.cnf': true,
  '.git-credentials': true,
  '.dockercfg': true,
  htpasswd: true,
  '.htpasswd': true,
  'secrets.json': true,
  'secrets.yml': true,
  'secrets.yaml': true,
  'secrets.toml': true,
  'secrets.env': true,
  'secrets.txt': true,
  'github-app.json': true,
  'service-account.json': true,
  'vault.json': true,
  'token.txt': true,
}

/** Directories that hold credential stores (VCS remotes, SSH/GPG keys, cloud CLI and orchestration config). */
const SECRET_DIR_SEGMENTS: Readonly<Record<string, true>> = {
  credentials: true,
  '.credentials': true,
  '.secrets': true,
  '.git': true,
  '.ssh': true,
  '.gnupg': true,
  '.aws': true,
  '.azure': true,
  '.gcloud': true,
  '.kube': true,
  '.docker': true,
  '.terraform': true,
}

/** Config-file extensions a `credentials` stem may carry (`credentials.json`, `aws-credentials.ini`, ...). */
const CREDENTIAL_FILE_EXTENSIONS: Readonly<Record<string, true>> = {
  json: true,
  yaml: true,
  yml: true,
  toml: true,
  ini: true,
  cfg: true,
  conf: true,
  txt: true,
  xml: true,
  properties: true,
  env: true,
  bak: true,
}
const CREDENTIAL_STEM = 'credentials'
/** Leaf suffixes that always name a secret file (`app.credentials`, `db.secret`, `prod.secrets`). */
const SECRET_LEAF_SUFFIXES = ['.credentials', '.secret', '.secrets'] as const
/** SSH identity key algorithms (`id_rsa`, `id_ed25519`, ...). */
const SSH_IDENTITY_ALGORITHMS: Readonly<Record<string, true>> = {
  rsa: true,
  dsa: true,
  ecdsa: true,
  ed25519: true,
}

const isStemSeparator = (ch: string | undefined): boolean => ch === '.' || ch === '_' || ch === '-'

/**
 * A lowercased leaf whose `credentials` stem starts the name or follows `.`/`_`/`-` and either ends it or is followed
 * by exactly one known config extension, or a leaf ending in a secret suffix.
 */
function isCredentialFileBase(base: string): boolean {
  if (SECRET_LEAF_SUFFIXES.some(suffix => base.endsWith(suffix))) return true
  for (
    let at = base.indexOf(CREDENTIAL_STEM);
    at >= 0;
    at = base.indexOf(CREDENTIAL_STEM, at + 1)
  ) {
    if (at > 0 && !isStemSeparator(base[at - 1])) continue
    const rest = base.slice(at + CREDENTIAL_STEM.length)
    if (
      rest === '' ||
      (rest.startsWith('.') && tableHas(CREDENTIAL_FILE_EXTENSIONS, rest.slice(1)))
    )
      return true
  }
  return false
}

/** SSH identity files and their siblings (`id_rsa`, `id_rsa.old`, `id_ed25519-cert`, ...). */
function isSshIdentityBase(base: string): boolean {
  if (!base.startsWith('id_')) return false
  for (const algorithm of Object.keys(SSH_IDENTITY_ALGORITHMS)) {
    const end = 3 + algorithm.length
    if (base.startsWith(algorithm, 3) && (base.length === end || isStemSeparator(base[end])))
      return true
  }
  return false
}

/** True when one directory segment names a credential / secrets directory. */
export function isSecretWorkspaceDirSegment(segment: string): boolean {
  return tableHas(SECRET_DIR_SEGMENTS, segment.toLowerCase())
}

/** True when a workspace-relative path (either separator, `''` = root) names a secret file or lives in a secret dir. */
export function isSecretWorkspacePath(filePath: string): boolean {
  if (filePath.includes('\0')) return true
  const segments = filePath.replaceAll('\\', '/').split('/').filter(Boolean)
  if (segments.length === 0) return false
  for (const segment of segments) {
    if (segment === '..' || isSecretWorkspaceDirSegment(segment)) return true
  }

  const base = segments[segments.length - 1]!.toLowerCase()
  if (base === '.env.example') return false
  if (base.startsWith('.env.')) return true
  if (tableHas(SECRET_EXACT_BASENAMES, base) || tableHas(SECRET_EXTENSIONS, extname(base)))
    return true
  return isSshIdentityBase(base) || isCredentialFileBase(base)
}
