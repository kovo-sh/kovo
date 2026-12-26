/**
 * Repository sensitive-path filter for every repo read, search, and staged `/repos` mount. It is the single
 * `core/fs` secret classifier (no second list): `.git/config`, `.ssh`, cloud CLI dirs, `.env*`, private keys,
 * key stores and credential files are refused, a `credentials/` directory yields its program source only; malformed
 * paths (`..` segments, NUL bytes) fail closed.
 */
export {
  isSecretWorkspaceDir as isSensitiveRepoDir,
  isSecretWorkspacePath as isSensitiveRepoPath,
} from './fs/secret-workspace-path.ts'
