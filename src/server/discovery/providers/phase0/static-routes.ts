/**
 * GraphQL SDL operation routes over mounted `/repos` (or a prebuilt static workspace snapshot). Every other
 * framework's routes come from the AST Program Graph; SDL documents are a wire-schema codec, not a framework scan.
 */
import { existsSync, realpathSync } from 'node:fs'
import { extname, relative, sep } from 'node:path'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import { mintOperationKey } from '../../../protocol/operation-key.ts'
import { readRepoRegularFile, walkRepoFiles } from './repo-files.ts'
import { NEUTRAL_ENDPOINT_RISK } from './surface-classifier.ts'
import type { StaticExtractedRoute } from './types.ts'

const SDL_EXTS: ReadonlySet<string> = new Set(['.graphql', '.graphqls', '.gql'])
/** GraphQL SDL document path: the one file family the Phase-0 static snapshot's source cache feeds. */
export const isSdlSourcePath = (path: string): boolean => SDL_EXTS.has(extname(path).toLowerCase())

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

const SDL_ROOT_TYPE_RE = /\b(?:extend\s+)?type\s+(Query|Mutation)\b[^{]{0,256}\{/g
const SDL_FIELD_RE = /^\s*([A-Za-z_][A-Za-z0-9_]{0,127})\s*[(:]/

/** One root operation field of an SDL document: its root kind, field name, and 1-based declaring line. */
export interface SdlRootOperation {
  readonly kind: 'query' | 'mutation'
  readonly field: string
  readonly line: number
}

/** Blank every non-newline character so stripped descriptions / comments keep the document's line numbering. */
const keepNewlines = (text: string): string => text.replace(/[^\n]/g, '')

/**
 * Root operation fields (`kind`, `field`, declaring `line`) of a GraphQL SDL document, first declaration per
 * `kind:field`. Descriptions, comments and multi-line argument lists are skipped (only depth-0 field heads count).
 */
export function sdlRootOperations(sdl: string): SdlRootOperation[] {
  const clean = sdl
    .replace(/"""[\s\S]*?"""/g, keepNewlines)
    .replace(/"(?:[^"\\\n]|\\.)*"/g, '""')
    .replace(/#[^\n]*/g, '')
  const out = new Map<string, SdlRootOperation>()
  let lineNo = 1
  let counted = 0
  for (const m of clean.matchAll(SDL_ROOT_TYPE_RE)) {
    const kind = m[1] === 'Mutation' ? 'mutation' : 'query'
    const start = m.index + m[0].length
    for (; counted < start; counted += 1) if (clean[counted] === '\n') lineNo += 1
    let fieldLine = lineNo
    let depth = 0
    let line = ''
    for (let i = start; i < clean.length; i += 1) {
      const ch = clean[i]!
      if (ch === '}' && depth === 0) break
      if (ch === '\n') fieldLine += 1
      if (ch === '(') depth += 1
      else if (ch === ')') depth = Math.max(0, depth - 1)
      if (ch === '\n' || ch === ',') line = ''
      else if (depth === 0 || ch === '(') {
        line += ch
        const field = ch === '(' || ch === ':' ? SDL_FIELD_RE.exec(line)?.[1] : undefined
        if (field) {
          const key = `${kind}:${field}`
          if (!out.has(key)) out.set(key, { kind, field, line: fieldLine })
          line = '\u0000'
        }
      }
    }
  }
  return [...out.values()]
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
    const operations = sdlRootOperations(code).map(op => ({
      pathTemplate: `/graphql#gql:${op.kind}:${op.field}`,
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
