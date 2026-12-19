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

const SECRET_EXTENSIONS: ReadonlySet<string> = new Set([
  '.key',
  '.pem',
  '.pat',
  '.salt',
  '.p12',
  '.pfx',
  '.jks',
  '.keystore',
  '.kdbx',
  '.ppk',
  '.token',
])

const SECRET_EXACT_BASENAMES: ReadonlySet<string> = new Set([
  '.env',
  '.envrc',
  '.npmrc',
  '.pypirc',
  '.netrc',
  '.pgpass',
  '.my.cnf',
  '.git-credentials',
  '.dockercfg',
  'htpasswd',
  '.htpasswd',
  'secrets.json',
  'secrets.yml',
  'secrets.yaml',
  'secrets.toml',
  'secrets.env',
  'secrets.txt',
  'github-app.json',
  'service-account.json',
  'vault.json',
  'token.txt',
])

/** Directories that hold credential stores (VCS remotes, SSH/GPG keys, cloud CLI and orchestration config). */
const SECRET_DIR_SEGMENTS: ReadonlySet<string> = new Set([
  'credentials',
  '.credentials',
  '.secrets',
  '.git',
  '.ssh',
  '.gnupg',
  '.aws',
  '.azure',
  '.gcloud',
  '.kube',
  '.docker',
  '.terraform',
])

const SECRET_CREDENTIAL_FILE_RE =
  /(?:^|[._-])credentials(?:$|\.(?:json|ya?ml|toml|ini|cfg|conf|txt|xml|properties|env|bak)$)|\.(?:credentials|secret|secrets)$/i
/** SSH identity files and their siblings (`id_rsa`, `id_rsa.old`, `id_ed25519-cert`, ...). */
const SSH_IDENTITY_FILE_RE = /^id_(?:rsa|dsa|ecdsa|ed25519)(?:$|[._-])/

/** True when one directory segment names a credential / secrets directory. */
export function isSecretWorkspaceDirSegment(segment: string): boolean {
  return SECRET_DIR_SEGMENTS.has(segment.toLowerCase())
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
  if (SECRET_EXACT_BASENAMES.has(base) || SECRET_EXTENSIONS.has(extname(base))) return true
  return SSH_IDENTITY_FILE_RE.test(base) || SECRET_CREDENTIAL_FILE_RE.test(base)
}
