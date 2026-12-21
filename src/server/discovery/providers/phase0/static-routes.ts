/**
 * GraphQL SDL operation routes over mounted `/repos` (or a prebuilt static workspace snapshot). Every other
 * framework's routes come from the AST Program Graph; SDL documents are a wire-schema codec, not a framework scan.
 * Root operations (`Query` / `Mutation` / `Subscription`) come from the one SDL reader, `route-ir/graphql-sdl.ts`.
 */
import { existsSync, realpathSync } from 'node:fs'
import { extname, relative, sep } from 'node:path'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import { mintOperationKey } from '../../../protocol/operation-key.ts'
import { parseGraphqlSdlOperations } from '../../route-ir/graphql-sdl.ts'
import { readRepoRegularFile, walkRepoFiles } from './repo-files.ts'
import { NEUTRAL_ENDPOINT_RISK } from './surface-classifier.ts'
import type { StaticExtractedRoute } from './types.ts'

const SDL_EXTS: Readonly<Record<string, true>> = {
  '.graphql': true,
  '.graphqls': true,
  '.gql': true,
}
/** GraphQL SDL document path: the one file family the Phase-0 static snapshot's source cache feeds. */
export const isSdlSourcePath = (path: string): boolean =>
  Object.hasOwn(SDL_EXTS, extname(path).toLowerCase())

/** GraphQL SDL documents from the static snapshot, or a disk walk of `reposDir`; null when unreadable. */
function collectSdlSourceEntries(
  reposDir: string,
  staticSnapshot?: StaticWorkspaceSnapshot,
): Array<{ rel: string; code: string }> | null {
  const sourceEntries: Array<{ rel: string; code: string }> = []
  if (staticSnapshot) {
    for (const [rel, code] of staticSnapshot.sourceByPath.entries()) {
      if (isSdlSourcePath(rel)) sourceEntries.push({ rel, code })
    }
    return sourceEntries
  }
  if (!reposDir || !existsSync(reposDir)) return null
  let rootReal: string
  try {
    rootReal = realpathSync(reposDir)
  } catch {
    return null
  }
  for (const fullPath of walkRepoFiles(reposDir)) {
    if (!isSdlSourcePath(fullPath)) continue
    const code = readRepoRegularFile(fullPath)
    if (code === null) continue
    sourceEntries.push({ rel: relative(rootReal, fullPath).split(sep).join('/'), code })
  }
  return sourceEntries
}

/**
 * GraphQL SDL routes of the mounted workspace: the `POST /graphql` transport route (anchored at the whole document)
 * plus one canonical operation route per root field (`POST /graphql#gql:mutation:x`) anchored at the field's declaring
 * `file:line`, so distinct operations never collapse into one transport row and each points at its own declaration.
 */
export function extractStaticSdlRoutes(
  reposDir: string,
  staticSnapshot?: StaticWorkspaceSnapshot,
): { routes: StaticExtractedRoute[]; frameworks: string[] } {
  const sourceEntries = collectSdlSourceEntries(reposDir, staticSnapshot)
  if (!sourceEntries) return { routes: [], frameworks: [] }
  const routes: StaticExtractedRoute[] = []
  const seen = new Set<string>()
  for (const { rel, code } of sourceEntries) {
    const repo = rel.split('/')[0] || 'repo'
    const document = { pathTemplate: '/graphql', startLine: 1, endLine: code.split('\n').length }
    // First declaration per `kind:field` wins through the operation-key `seen` set below.
    const operations = parseGraphqlSdlOperations(code, rel).map(op => ({
      pathTemplate: `/graphql#gql:${op.type.toLowerCase()}:${op.field}`,
      startLine: op.line,
      endLine: op.line,
    }))
    for (const { pathTemplate, startLine, endLine } of [document, ...operations]) {
      const route: StaticExtractedRoute = {
        method: 'POST',
        pathTemplate,
        framework: 'graphql',
        authRequirement: null,
        ownershipGuard: null,
        sinkKinds: [],
        riskScore: NEUTRAL_ENDPOINT_RISK,
        params: [],
        codeLocation: { repo, file: rel, startLine, endLine },
        extraction: 'regex',
      }
      const key = mintOperationKey({ method: route.method, endpoint: route.pathTemplate })
      if (seen.has(key)) continue
      seen.add(key)
      routes.push(route)
    }
  }
  return { routes, frameworks: routes.length > 0 ? ['graphql'] : [] }
}
