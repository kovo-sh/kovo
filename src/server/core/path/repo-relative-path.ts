/**
 * The ONE lexical jail for a path a model names inside the run's `/repos` checkout, shared by the scan's source anchors
 * (`source-route-sink.ts`) and the review's citations (`span-attestor.ts`). Pure text: whether the file exists, and that
 * no component is a symlink, stays with the reader of the live tree or the pinned commit.
 */
import { posix } from 'node:path'
import { isSecretWorkspacePath } from '../fs/secret-workspace-path.ts'

declare const REPO_RELATIVE_PATH: unique symbol

/** A normalized repo-relative POSIX path naming no secret file; minted only by {@link parseRepoRelativePath}. */
export type RepoRelativePath = string & { readonly [REPO_RELATIVE_PATH]: true }

export type RepoRelativePathParse =
  | { readonly kind: 'ok'; readonly path: RepoRelativePath }
  | {
      readonly kind: 'rejected'
      readonly code: 'INVALID_PATH' | 'PATH_OUTSIDE_REPO' | 'PATH_TRAVERSAL' | 'SECRET_PATH'
      readonly message: string
    }

const REPOS_MOUNT = '/repos/'
const HERE = './'

/** `raw` without the ONE leading prefix `rg` prints for a file under `/repos` (the mount, or `./` from inside it). */
function withoutMountPrefix(raw: string): string {
  if (raw.startsWith(REPOS_MOUNT)) return raw.slice(REPOS_MOUNT.length)
  return raw.startsWith(HERE) ? raw.slice(HERE.length) : raw
}

/** Parse one named path; whatever remains after its one mount prefix must already be normalized (never repaired). */
export function parseRepoRelativePath(raw: string): RepoRelativePathParse {
  const path = withoutMountPrefix(raw)
  const rejected = (
    code: Extract<RepoRelativePathParse, { kind: 'rejected' }>['code'],
    message: string,
  ): RepoRelativePathParse => ({ kind: 'rejected', code, message })
  if (path === '') return rejected('INVALID_PATH', 'the path is empty')
  if (path.includes('\0')) return rejected('INVALID_PATH', 'the path contains a NUL byte')
  if (path.includes('\\')) return rejected('INVALID_PATH', "use '/' separators, not a backslash")
  if (posix.isAbsolute(path))
    return rejected('PATH_OUTSIDE_REPO', 'pass a path relative to the repository')
  if (path.split('/').includes('..'))
    return rejected('PATH_TRAVERSAL', "a '..' segment is forbidden")
  if (path === '.' || posix.normalize(path) !== path)
    return rejected('INVALID_PATH', "the path is not normalized (drop './' and '//')")
  if (isSecretWorkspacePath(path)) return rejected('SECRET_PATH', 'the path names a secret file')
  return { kind: 'ok', path: path as RepoRelativePath }
}
