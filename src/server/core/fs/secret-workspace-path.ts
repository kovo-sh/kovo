/**
 * Single authoritative secret-path classifier for repository / workspace files: a path is withheld when any segment
 * names a credential-store dot-directory (`.git` — so `.git/config` remote credentials — `.ssh`, cloud / orchestration
 * CLI config dirs), when the leaf is a secret-bearing file (`.env*`, private keys and key stores, `.netrc`, client
 * credential files), or when a `credentials/` directory holds it and it is not program source: a first-party
 * `src/credentials/service.ts` module is read like any other. Lives in `core/fs` so every layer that reads repo files (`discovery` snapshot
 * walk, `verify` repo reads, `engine` source tools, sandbox `/repos` mounts via `isSensitiveRepoPath`) shares one
 * definition; the `ScopedRepoPath` jail (`scoped-path.ts`) receives it as its `isSecretPath` policy. Malformed paths
 * (`..` segments, NUL bytes) fail closed as secret.
 */
import { extname } from 'node:path'
import { isSourceCodeExtension } from './source-code-extensions.ts'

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

/** Directories withheld whole: credential stores (VCS remotes, SSH/GPG keys, cloud CLI and orchestration config). */
const UNCONDITIONAL_SECRET_DIRS: Readonly<Record<string, true>> = {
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

/** Directories that may hold credential data or a first-party module: only program source below one is admitted. */
const DATA_ONLY_SECRET_DIRS: Readonly<Record<string, true>> = { credentials: true }

/** Why a path is withheld. Safe to count and publish; the path itself never is. */
export const WITHHELD_CAUSES = [
  'secret_dot_dir',
  'secret_data_in_credentials_dir',
  'secret_filename',
  'secret_extension',
  'malformed',
] as const
export type WithheldCause = (typeof WITHHELD_CAUSES)[number]

/** Whether a repo walk may read, list or stage a path. */
export type WorkspacePathCustody =
  | { readonly kind: 'admitted' }
  | { readonly kind: 'withheld'; readonly cause: WithheldCause }

/** Withheld files per cause. */
export type WithheldTally = Readonly<Record<WithheldCause, number>>
export const emptyWithheldTally = (): Record<WithheldCause, number> => ({
  secret_dot_dir: 0,
  secret_data_in_credentials_dir: 0,
  secret_filename: 0,
  secret_extension: 0,
  malformed: 0,
})

/** Count each non-zero cause under `<prefix>.<cause>`. */
export function bumpWithheld(
  bump: (name: string, delta?: number) => void,
  prefix: string,
  tally: WithheldTally,
): void {
  for (const cause of WITHHELD_CAUSES)
    if (tally[cause] > 0) bump(`${prefix}.${cause}`, tally[cause])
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

/** True when one directory segment names a credential store that is withheld whole. */
export function isSecretWorkspaceDirSegment(segment: string): boolean {
  return tableHas(UNCONDITIONAL_SECRET_DIRS, segment.toLowerCase())
}

const ADMITTED: WorkspacePathCustody = { kind: 'admitted' }
const withheld = (cause: WithheldCause): WorkspacePathCustody => ({ kind: 'withheld', cause })

/** Lowercased segments of a workspace-relative path (either separator); `null`: a NUL byte or a `..` segment. */
function segmentsOf(path: string): readonly string[] | null {
  if (path.includes('\0')) return null
  const segments = path.replaceAll('\\', '/').toLowerCase().split('/').filter(Boolean)
  return segments.includes('..') ? null : segments
}

/** Why the name of one file or directory is secret by itself, wherever it sits (`null`: it is not). */
function secretLeafCause(base: string): WithheldCause | null {
  if (base === '.env.example') return null
  if (base.startsWith('.env.') || tableHas(SECRET_EXACT_BASENAMES, base)) return 'secret_filename'
  if (tableHas(SECRET_EXTENSIONS, extname(base))) return 'secret_extension'
  return isSshIdentityBase(base) || isCredentialFileBase(base) ? 'secret_filename' : null
}

/** Custody of one FILE by its workspace-relative path (either separator; `''`, the root, is admitted). */
export function workspacePathCustodyOf(filePath: string): WorkspacePathCustody {
  const segments = segmentsOf(filePath)
  if (segments === null) return withheld('malformed')
  const base = segments.at(-1)
  if (base === undefined) return ADMITTED
  if (segments.some(isSecretWorkspaceDirSegment)) return withheld('secret_dot_dir')
  const leaf = secretLeafCause(base)
  if (leaf !== null) return withheld(leaf)
  const inDataOnlyDir = segments.slice(0, -1).some(s => tableHas(DATA_ONLY_SECRET_DIRS, s))
  return inDataOnlyDir && !isSourceCodeExtension(extname(base))
    ? withheld('secret_data_in_credentials_dir')
    : ADMITTED
}

/**
 * Whether a walk must not descend into this DIRECTORY. A `credentials/` directory is descended: each file in it answers
 * for itself through {@link workspacePathCustodyOf}.
 */
export function isSecretWorkspaceDir(dirPath: string): boolean {
  const segments = segmentsOf(dirPath)
  if (segments === null || segments.some(isSecretWorkspaceDirSegment)) return true
  const base = segments.at(-1)
  return (
    base !== undefined && !tableHas(DATA_ONLY_SECRET_DIRS, base) && secretLeafCause(base) !== null
  )
}

/** True when {@link workspacePathCustodyOf} withholds a file path (`''` = root is never secret). */
export function isSecretWorkspacePath(filePath: string): boolean {
  return workspacePathCustodyOf(filePath).kind === 'withheld'
}
