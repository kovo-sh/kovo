/**
 * GraphQL SDL operation routes over mounted `/repos` (or a prebuilt static workspace snapshot). Every other
 * framework's routes come from the AST Program Graph; SDL documents are a wire-schema codec, not a framework scan.
 */
import { existsSync, realpathSync } from 'node:fs'
import { extname, relative, sep } from 'node:path'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import { mintOperationKey } from '../../../protocol/operation-key.ts'
import { readRepoRegularFile, walkRepoFiles } from './repo-files.ts'
import { scoreEndpointRisk } from './surface-classifier.ts'
import type { StaticExtractedRoute } from './types.ts'

const SDL_EXTS: ReadonlySet<string> = new Set(['.graphql', '.gql'])

/** GraphQL SDL documents from the static snapshot, or a disk walk of `reposDir`; null when unreadable. */
function collectSdlSourceEntries(
  reposDir: string,
  staticSnapshot?: StaticWorkspaceSnapshot,
): Array<{ rel: string; code: string }> | null {
  const sourceEntries: Array<{ rel: string; code: string }> = []
  if (staticSnapshot) {
    for (const [rel, code] of staticSnapshot.sourceByPath.entries()) {
      if (SDL_EXTS.has(extname(rel).toLowerCase())) sourceEntries.push({ rel, code })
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
    if (!SDL_EXTS.has(extname(fullPath).toLowerCase())) continue
    const code = readRepoRegularFile(fullPath)
    if (code === null) continue
    sourceEntries.push({ rel: relative(rootReal, fullPath).split(sep).join('/'), code })
  }
  return sourceEntries
}

const SDL_ROOT_TYPE_RE = /\b(?:extend\s+)?type\s+(Query|Mutation)\b[^{]{0,256}\{/g
const SDL_FIELD_RE = /^\s*([A-Za-z_][A-Za-z0-9_]{0,127})\s*[(:]/

/**
 * Canonical operation templates (`<endpoint>#gql:<query|mutation>:<field>`) for every root field of a GraphQL SDL
 * document. Descriptions, comments and multi-line argument lists are skipped (only depth-0 field heads count).
 */
export function sdlRootOperationTemplates(sdl: string, endpoint: string): string[] {
  const clean = sdl
    .replace(/"""[\s\S]*?"""/g, '')
    .replace(/"(?:[^"\\\n]|\\.)*"/g, '""')
    .replace(/#[^\n]*/g, '')
  const out = new Set<string>()
  for (const m of clean.matchAll(SDL_ROOT_TYPE_RE)) {
    const kind = m[1] === 'Mutation' ? 'mutation' : 'query'
    let depth = 0
    let line = ''
    for (let i = m.index + m[0].length; i < clean.length; i += 1) {
      const ch = clean[i]!
      if (ch === '}' && depth === 0) break
      if (ch === '(') depth += 1
      else if (ch === ')') depth = Math.max(0, depth - 1)
      if (ch === '\n' || ch === ',') line = ''
      else if (depth === 0 || ch === '(') {
        line += ch
        const field = ch === '(' || ch === ':' ? SDL_FIELD_RE.exec(line)?.[1] : undefined
        if (field) {
          out.add(`${endpoint}#gql:${kind}:${field}`)
          line = '\u0000'
        }
      }
    }
  }
  return [...out]
}

/**
 * GraphQL SDL routes of the mounted workspace: the `POST /graphql` transport route plus one canonical operation
 * route per root field (`POST /graphql#gql:mutation:x`), so distinct operations never collapse into one transport row.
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
    const codeLocation = {
      repo: rel.split('/')[0] || 'repo',
      file: rel,
      startLine: 1,
      endLine: code.split('\n').length,
    }
    for (const pathTemplate of ['/graphql', ...sdlRootOperationTemplates(code, '/graphql')]) {
      const route: StaticExtractedRoute = {
        method: 'POST',
        pathTemplate,
        framework: 'graphql',
        authRequirement: null,
        ownershipGuard: null,
        sinkKinds: [],
        riskScore: scoreEndpointRisk('POST', pathTemplate),
        params: [],
        codeLocation,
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
