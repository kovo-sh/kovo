/**
 * GraphQL SDL operation routes over mounted `/repos` (or a prebuilt static workspace snapshot). Every other
 * framework's routes come from the AST Program Graph; SDL documents are a wire-schema codec, not a framework scan.
 * Root operations (`Query` / `Mutation` / `Subscription`) come from the one SDL reader,
 * `route-ir/graphql-sdl.ts`, each document read in the schema it belongs to (`route-ir/graphql-sdl-groups.ts`).
 */
import { join } from 'node:path'
import { assertNever } from '../../../../shared/run-status.ts'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import { DECLARED_SPEC_MAX_FILE_BYTES } from '../../../core/budgets/run-safety-budgets-repo-topology.ts'
import { graphqlOperationSuffix, graphqlOpTypeOf } from '../../declared-spec-operation.ts'
import { readSurfaceTopology, type SurfaceTopology } from '../../surface-topology.ts'
import { groupSdlDocuments } from '../../route-ir/graphql-sdl-groups.ts'
import { isSdlSourcePath } from '../../route-ir/graphql-sdl.ts'
import { readRepoRegularFile } from './repo-files.ts'
import type { StaticExtractedRoute } from './types.ts'

/** GraphQL SDL documents and how many more were found but could not be read. */
export interface SdlDocumentsRead {
  readonly documents: Array<{ rel: string; code: string }>
  readonly unread: number
}

/**
 * The repo's GraphQL SDL documents, read from a topology walk's own file lists (never a second walk), those the
 * digest withholds as sensitive paths included: another document's schema may need them.
 */
export function readSdlDocuments(
  repoRoot: string,
  { digest, withheldSdlPaths }: SurfaceTopology,
): SdlDocumentsRead {
  const documents: Array<{ rel: string; code: string }> = []
  let unread = 0
  const read = (rel: string): void => {
    const code = readRepoRegularFile(join(repoRoot, rel), DECLARED_SPEC_MAX_FILE_BYTES)
    if (code === null) unread += 1
    else documents.push({ rel, code })
  }
  for (const rel of digest.repoFiles.split('\n')) if (isSdlSourcePath(rel)) read(rel)
  for (const rel of withheldSdlPaths) read(rel)
  return { documents, unread }
}

/**
 * GraphQL SDL documents from the static snapshot, or the ONE topology walk of `reposDir`; null when it is absent.
 * A folder that cannot be read counts as one unread document: it may hold a schema.
 */
function collectSdlSourceEntries(
  reposDir: string,
  staticSnapshot?: StaticWorkspaceSnapshot,
): SdlDocumentsRead | null {
  if (staticSnapshot) {
    const documents: SdlDocumentsRead['documents'] = []
    for (const [rel, code] of staticSnapshot.sourceByPath.entries()) {
      if (isSdlSourcePath(rel)) documents.push({ rel, code })
    }
    // The snapshot reports the files it left out itself (`walkStats`, `phase0.discovery`).
    return { documents, unread: 0 }
  }
  if (!reposDir) return null
  const topology = readSurfaceTopology(reposDir, null)
  if (topology.ok) return readSdlDocuments(reposDir, topology.value)
  const { kind, code } = topology.error
  switch (kind) {
    case 'root_unreadable':
      return code === 'ENOENT' ? null : { documents: [], unread: 1 }
    default:
      return assertNever(kind, 'RepoRootUnreadable.kind')
  }
}

/**
 * GraphQL SDL routes of the mounted workspace: one row per root field and declaring document, anchored at the field's
 * `file:line`. No request has been sent yet, so the path that serves a schema is unknown: a row carries the bare
 * `#gql:<kind>:<field>` operation and never a guessed transport, and two schemas declaring the same field keep both rows.
 */
export function extractStaticSdlRoutes(
  reposDir: string,
  staticSnapshot?: StaticWorkspaceSnapshot,
): { routes: StaticExtractedRoute[]; frameworks: string[]; unread: number } {
  const read = collectSdlSourceEntries(reposDir, staticSnapshot)
  if (!read) return { routes: [], frameworks: [], unread: 0 }
  const routes: StaticExtractedRoute[] = []
  const seen = new Set<string>() // the first declaration of a field in its document wins
  for (const { type, field, file, line } of groupSdlDocuments(read.documents).operations) {
    const pathTemplate = graphqlOperationSuffix(graphqlOpTypeOf(type), field)
    const key = `${file}${pathTemplate}`
    if (seen.has(key)) continue
    seen.add(key)
    routes.push({
      method: 'POST',
      pathTemplate,
      framework: 'graphql',
      authRequirement: null,
      ownershipGuard: null,
      sinkKinds: [],
      params: [],
      codeLocation: { repo: file.split('/')[0] || 'repo', file, startLine: line, endLine: line },
      extraction: 'regex',
    })
  }
  return { routes, frameworks: routes.length > 0 ? ['graphql'] : [], unread: read.unread }
}
