/**
 * GraphQL SDL operation routes over mounted `/repos` (or a prebuilt static workspace snapshot). Every other
 * framework's routes come from the AST Program Graph; SDL documents are a wire-schema codec, not a framework scan.
 * Root operations (`Query` / `Mutation` / `Subscription`) come from the one SDL reader, `route-ir/graphql-sdl.ts`.
 */
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import { DECLARED_SPEC_MAX_FILE_BYTES } from '../../../core/budgets/run-safety-budgets-repo-topology.ts'
import { graphqlOperationSuffix, graphqlOpTypeOf } from '../../declared-spec-operation.ts'
import { buildSurfaceTopology, type SurfaceTopology } from '../../surface-topology.ts'
import { isSdlSourcePath, parseGraphqlSdlOperations } from '../../route-ir/graphql-sdl.ts'
import { readRepoRegularFile } from './repo-files.ts'
import type { StaticExtractedRoute } from './types.ts'

/**
 * The repo's GraphQL SDL documents, read from a topology walk's own file lists (never a second walk). A document the
 * digest withholds as a sensitive path is kept only when it declares a root operation.
 */
export function readSdlDocuments(
  repoRoot: string,
  { digest, withheldSdlPaths }: SurfaceTopology,
): { readonly documents: Array<{ rel: string; code: string }>; readonly unread: number } {
  const documents: Array<{ rel: string; code: string }> = []
  let unread = 0
  const read = (rel: string, withheld: boolean): void => {
    const code = readRepoRegularFile(join(repoRoot, rel), DECLARED_SPEC_MAX_FILE_BYTES)
    if (code === null) unread += 1
    else if (!withheld || parseGraphqlSdlOperations(code, rel).length > 0)
      documents.push({ rel, code })
  }
  for (const rel of digest.repoFiles.split('\n')) if (isSdlSourcePath(rel)) read(rel, false)
  for (const rel of withheldSdlPaths) read(rel, true)
  return { documents, unread }
}

/** GraphQL SDL documents from the static snapshot, or the ONE topology walk of `reposDir`; null when it is absent. */
function collectSdlSourceEntries(
  reposDir: string,
  staticSnapshot?: StaticWorkspaceSnapshot,
): Array<{ rel: string; code: string }> | null {
  if (staticSnapshot) {
    const sourceEntries: Array<{ rel: string; code: string }> = []
    for (const [rel, code] of staticSnapshot.sourceByPath.entries()) {
      if (isSdlSourcePath(rel)) sourceEntries.push({ rel, code })
    }
    return sourceEntries
  }
  if (!reposDir || !existsSync(reposDir)) return null
  return readSdlDocuments(reposDir, buildSurfaceTopology(reposDir, null)).documents
}

/**
 * GraphQL SDL routes of the mounted workspace: one row per root field and declaring document, anchored at the field's
 * `file:line`. No request has been sent yet, so the path that serves a schema is unknown: a row carries the bare
 * `#gql:<kind>:<field>` operation and never a guessed transport, and two schemas declaring the same field keep both rows.
 */
export function extractStaticSdlRoutes(
  reposDir: string,
  staticSnapshot?: StaticWorkspaceSnapshot,
): { routes: StaticExtractedRoute[]; frameworks: string[] } {
  const sourceEntries = collectSdlSourceEntries(reposDir, staticSnapshot)
  if (!sourceEntries) return { routes: [], frameworks: [] }
  const routes: StaticExtractedRoute[] = []
  for (const { rel, code } of sourceEntries) {
    const repo = rel.split('/')[0] || 'repo'
    const seen = new Set<string>() // the first declaration of a field in its document wins
    for (const op of parseGraphqlSdlOperations(code, rel)) {
      const pathTemplate = graphqlOperationSuffix(graphqlOpTypeOf(op.type), op.field)
      if (seen.has(pathTemplate)) continue
      seen.add(pathTemplate)
      routes.push({
        method: 'POST',
        pathTemplate,
        framework: 'graphql',
        authRequirement: null,
        ownershipGuard: null,
        sinkKinds: [],
        params: [],
        codeLocation: { repo, file: rel, startLine: op.line, endLine: op.line },
        extraction: 'regex',
      })
    }
  }
  return { routes, frameworks: routes.length > 0 ? ['graphql'] : [] }
}
