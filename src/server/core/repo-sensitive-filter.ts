/**
 * Canonical repository sensitive-path filter for every repo read, search, and staged `/repos` mount: a path is
 * sensitive when any segment names a credential-store directory (`.git` — so `.git/config` remote credentials —
 * `.ssh`, cloud CLI config dirs, credential dirs) or the leaf is a secret-bearing file (`.env*`, private keys,
 * `.netrc`, credential files; the shared `isSecretWorkspacePath` classifier plus the remaining key-store formats).
 * Malformed paths (`..` segments, NUL bytes) fail closed as sensitive.
 */
import { extname } from 'node:path'
import { isSecretWorkspaceDirSegment, isSecretWorkspacePath } from './fs/secret-workspace-path.ts'

/** Directories that hold credential stores (VCS remotes, SSH/GPG keys, cloud CLI and orchestration config). */
const CREDENTIAL_STORE_DIRS: ReadonlySet<string> = new Set([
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

/** Key-store / client-credential file formats beyond the shared workspace classifier. */
const KEY_STORE_EXTENSIONS: ReadonlySet<string> = new Set(['.kdbx', '.ppk', '.token'])
const CLIENT_CREDENTIAL_FILES: ReadonlySet<string> = new Set([
  '.my.cnf',
  '.git-credentials',
  '.dockercfg',
  'secrets.toml',
  'secrets.env',
  'secrets.txt',
  'github-app.json',
  'service-account.json',
  'vault.json',
  'token.txt',
])
/** SSH identity files and their siblings (`id_rsa`, `id_rsa.old`, `id_ed25519-cert`, ...). */
const SSH_IDENTITY_FILE_RE = /^id_(?:rsa|dsa|ecdsa|ed25519)(?:$|[._-])/

/** True when a repo-relative path (either separator, `''` = repo root) must never be read, searched, or staged. */
export function isSensitiveRepoPath(relPath: string): boolean {
  if (relPath.includes('\0')) return true
  const segments = relPath.replaceAll('\\', '/').split('/').filter(Boolean)
  if (segments.length === 0) return false
  for (const segment of segments) {
    if (segment === '..') return true
    const lower = segment.toLowerCase()
    if (CREDENTIAL_STORE_DIRS.has(lower) || isSecretWorkspaceDirSegment(segment)) return true
  }
  const leaf = segments[segments.length - 1]!.toLowerCase()
  if (CLIENT_CREDENTIAL_FILES.has(leaf) || KEY_STORE_EXTENSIONS.has(extname(leaf))) return true
  if (SSH_IDENTITY_FILE_RE.test(leaf)) return true
  return isSecretWorkspacePath(segments.join('/'))
}
