/**
 * `$0` advisory SurfaceProjector: writes the secret-free `/surface/` directory for one run, identically for white-box
 * and black-box scans, and reads it back (`readCodingSurface`) for the runtime's `surface` port.
 *
 *   target.json         target origin / path (query dropped), allowed origins, mode, black-box flag;
 *   personas.json       persona name / tenant / role / authenticated flag — NEVER headers, cookies, or tokens;
 *   wire-templates.json `METHOD /path` templates (host-captured, repo-test mined, replay-confirmed);
 *   role-denials.json   live role-denial pairs from the host's authoritative ledger (read after the replay);
 *   route-sink-map.json (accelerated + repo) advisory route -> test source map + per-language stack summary.
 *
 * The projector owns no transport and no role classifier: the safe replay runs through host-built, persona-bound
 * discovery clients, and role-denial pairs come from the host ledger. Projection is advisory (never a verdict); any
 * I/O failure throws. Every path string is query-stripped and redacted against persona secret values.
 */
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type {
  RuntimeSurfaceMiningCoverage,
  RuntimeSurfaceRoleDenial,
  RuntimeSurfaceSnapshot,
  RuntimeSurfaceTemplate,
  RuntimeSurfaceTemplateSource,
  RuntimeSurfaceTestRoute,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
import {
  mineRepoTestRequests,
  plannedReplayRequests,
  replayMinedTemplates,
  type ReplayMinedTemplatesResult,
  type ReplayPersonaClient,
  type RepoTestMiningResult,
} from '../discovery/repo-test-request-miner.ts'
import { redact, type NamedSecret } from '../redact.ts'

const SURFACE_SCHEMA = 'kovo-coding-surface/v1'
export type SurfaceMode = 'minimal' | 'accelerated'
const TEMPLATE_SOURCES: ReadonlySet<string> = new Set<RuntimeSurfaceTemplateSource>([
  'captured',
  'repo_test',
  'replay_2xx',
])

export interface SurfacePersonaInput {
  readonly name: string
  readonly tenant: string | null
  readonly role: string | null
  /** Credential values are used only to redact projected strings; they are never written. */
  readonly headers?: Readonly<Record<string, string>>
  readonly cookies?: Readonly<Record<string, string>>
}

export interface ProjectCodingSurfaceInput {
  readonly outDir: string
  readonly targetUrl: string
  readonly allowedOrigins: readonly string[]
  readonly personas: readonly SurfacePersonaInput[]
  /** Repository root for white-box projection; `null` => black-box. */
  readonly repoDir: string | null
  readonly mode: SurfaceMode
  /** Host-captured wire templates (the runtime vault). */
  readonly capturedWireTemplates: readonly RuntimeWireTemplate[]
  /** Persona-bound replay clients sized for `plannedRequests` (accelerated + repo only); omitted => no replay. */
  readonly replayClients?: (plannedRequests: number) => readonly ReplayPersonaClient[]
  /** Authoritative live role-denial pairs, read after the replay. */
  readonly readRoleDenials: () => readonly RuntimeSurfaceRoleDenial[]
}

export interface ProjectCodingSurfaceResult {
  readonly dir: string
  readonly filesWritten: string[]
  readonly templatesProjected: number
  readonly roleDenialPairs: number
  readonly mode: SurfaceMode
  readonly blackbox: boolean
  readonly mining: Omit<RepoTestMiningResult, 'templates'> | null
  readonly replay: Omit<ReplayMinedTemplatesResult, 'working'> | null
}

interface ProjectedTemplate {
  readonly method: string
  readonly pathTemplate: string
  readonly sources: RuntimeSurfaceTemplateSource[]
  readonly personas2xx: string[]
}

function personaSecrets(personas: readonly SurfacePersonaInput[]): NamedSecret[] {
  const out: NamedSecret[] = []
  for (const p of personas) {
    for (const v of [...Object.values(p.headers ?? {}), ...Object.values(p.cookies ?? {})]) {
      if (v) out.push({ value: v, placeholder: '[redacted]' })
    }
  }
  return out
}

const isAuthenticated = (p: SurfacePersonaInput): boolean =>
  Object.keys(p.headers ?? {}).length + Object.keys(p.cookies ?? {}).length > 0

/** Merge templates by `METHOD path`, unioning sources and 2xx personas (first-seen order). */
function mergeTemplates(all: readonly ProjectedTemplate[]): ProjectedTemplate[] {
  const byKey = new Map<string, ProjectedTemplate>()
  for (const t of all) {
    const key = `${t.method} ${t.pathTemplate}`
    const prev = byKey.get(key)
    if (!prev) {
      byKey.set(key, { ...t, sources: [...t.sources], personas2xx: [...t.personas2xx] })
      continue
    }
    byKey.set(key, {
      ...prev,
      sources: [...new Set([...prev.sources, ...t.sources])],
      personas2xx: [...new Set([...prev.personas2xx, ...t.personas2xx])],
    })
  }
  return [...byKey.values()]
}

/** Write the secret-free `/surface/` projection (see module doc); returns structured projection telemetry. */
export async function projectCodingSurface(
  input: ProjectCodingSurfaceInput,
): Promise<ProjectCodingSurfaceResult> {
  const secrets = personaSecrets(input.personas)
  const clean = (s: string): string => redact(s.split(/[?#]/, 1)[0] ?? '', secrets)
  const target = new URL(input.targetUrl)
  const allowed = new Set([target.origin, ...input.allowedOrigins.map(o => new URL(o).origin)])
  const blackbox = input.repoDir === null
  const filesWritten: string[] = []
  mkdirSync(input.outDir, { recursive: true })
  const write = (name: string, doc: unknown): void => {
    writeFileSync(join(input.outDir, name), `${JSON.stringify(doc, null, 2)}\n`)
    filesWritten.push(name)
  }

  write('target.json', {
    schema: SURFACE_SCHEMA,
    origin: target.origin,
    path: clean(target.pathname),
    allowedOrigins: [...allowed].sort(),
    mode: input.mode,
    blackbox,
    repoMounted: !blackbox,
  })
  write('personas.json', {
    schema: SURFACE_SCHEMA,
    personas: input.personas.map(p => ({
      name: p.name,
      tenant: p.tenant,
      role: p.role,
      authenticated: isAuthenticated(p),
    })),
  })

  const projected: ProjectedTemplate[] = input.capturedWireTemplates.map(t => ({
    method: t.method.toUpperCase(),
    pathTemplate: t.pathTemplate,
    sources: ['captured'],
    personas2xx: [],
  }))
  let mining: RepoTestMiningResult | null = null
  let replay: ReplayMinedTemplatesResult | null = null

  if (input.mode === 'accelerated' && input.repoDir !== null) {
    mining = mineRepoTestRequests(input.repoDir)
    for (const t of mining.templates) {
      projected.push({
        method: t.method,
        pathTemplate: t.path,
        sources: ['repo_test'],
        personas2xx: [],
      })
    }
    if (input.replayClients) {
      const planned = plannedReplayRequests(mining.templates, input.personas.length)
      replay = await replayMinedTemplates({
        origin: target.origin,
        templates: mining.templates,
        clients: input.replayClients(planned),
      })
      for (const w of replay.working) {
        projected.push({
          method: w.method,
          pathTemplate: w.path,
          sources: ['replay_2xx'],
          personas2xx: w.personas,
        })
      }
    }
    write('route-sink-map.json', routeSinkMap(mining, replay, clean))
  }

  const templates = mergeTemplates(
    projected
      .map(t => ({ ...t, pathTemplate: clean(t.pathTemplate) }))
      .filter(t => t.pathTemplate.startsWith('/')),
  )
  write('wire-templates.json', { schema: SURFACE_SCHEMA, templates })
  const denials = input.readRoleDenials()
  write('role-denials.json', {
    schema: SURFACE_SCHEMA,
    pairs: denials.map(d => ({ ...d, path: clean(d.path) })),
  })

  return {
    dir: input.outDir,
    filesWritten,
    templatesProjected: templates.length,
    roleDenialPairs: denials.length,
    mode: input.mode,
    blackbox,
    mining: mining ? (({ templates: _t, ...rest }) => rest)(mining) : null,
    replay: replay ? (({ working: _w, ...rest }) => rest)(replay) : null,
  }
}

/** Advisory route -> test-source summary (where each mined route is exercised) + per-language stack counts. */
function routeSinkMap(
  mining: RepoTestMiningResult,
  replay: ReplayMinedTemplatesResult | null,
  clean: (s: string) => string,
): unknown {
  const live = new Map((replay?.working ?? []).map(w => [`${w.method} ${w.path}`, w.personas]))
  return {
    schema: SURFACE_SCHEMA,
    advisory: true,
    stacks: mining.byLanguage,
    truncated: mining.truncated,
    depthTruncatedDirs: mining.depthTruncatedDirs,
    oversizeSkipped: mining.oversizeSkipped,
    unreadableDirs: mining.unreadableDirs,
    unreadableFiles: mining.unreadableFiles,
    routes: mining.templates.map(t => ({
      method: t.method,
      path: clean(t.path),
      testFile: t.file,
      line: t.line,
      occurrences: t.occurrences,
      live2xxPersonas: live.get(`${t.method} ${t.path}`) ?? [],
    })),
  }
}

// ---- read-back (runtime `surface` port) --------------------------------------------------------------------------

/** Fail-closed shape errors: a projection this run wrote must parse back exactly. */
function readSurfaceDoc(dir: string, name: string): Record<string, unknown> {
  const doc: unknown = JSON.parse(readFileSync(join(dir, name), 'utf8'))
  if (!doc || typeof doc !== 'object' || (doc as { schema?: unknown }).schema !== SURFACE_SCHEMA) {
    throw new Error(`coding surface: ${name} is not a ${SURFACE_SCHEMA} document`)
  }
  return doc as Record<string, unknown>
}

function rows(doc: Record<string, unknown>, key: string, name: string): Record<string, unknown>[] {
  const list = doc[key]
  if (!Array.isArray(list) || list.some(r => !r || typeof r !== 'object')) {
    throw new Error(`coding surface: ${name} '${key}' must be an array of objects`)
  }
  return list as Record<string, unknown>[]
}

function str(row: Record<string, unknown>, key: string, name: string): string {
  const v = row[key]
  if (typeof v !== 'string')
    throw new Error(`coding surface: ${name} row '${key}' must be a string`)
  return v
}

function int(row: Record<string, unknown>, key: string, name: string): number {
  const v = row[key]
  if (typeof v !== 'number' || !Number.isInteger(v)) {
    throw new Error(`coding surface: ${name} row '${key}' must be an integer`)
  }
  return v
}

function bool(row: Record<string, unknown>, key: string, name: string): boolean {
  const v = row[key]
  if (typeof v !== 'boolean') throw new Error(`coding surface: ${name} '${key}' must be a boolean`)
  return v
}

function strList(row: Record<string, unknown>, key: string, name: string): string[] {
  const v = row[key]
  if (!Array.isArray(v) || v.some(x => typeof x !== 'string')) {
    throw new Error(`coding surface: ${name} row '${key}' must be an array of strings`)
  }
  return v as string[]
}

function sourceList(row: Record<string, unknown>, name: string): RuntimeSurfaceTemplateSource[] {
  const v = strList(row, 'sources', name)
  if (v.length === 0 || v.some(x => !TEMPLATE_SOURCES.has(x))) {
    throw new Error(`coding surface: ${name} row 'sources' must list known template sources`)
  }
  return v as RuntimeSurfaceTemplateSource[]
}

function miningCoverage(doc: Record<string, unknown>, name: string): RuntimeSurfaceMiningCoverage {
  const stacks = doc.stacks
  if (!stacks || typeof stacks !== 'object' || Array.isArray(stacks)) {
    throw new Error(`coding surface: ${name} 'stacks' must be an object`)
  }
  const stackCounts: Record<string, number> = {}
  for (const lang of Object.keys(stacks))
    stackCounts[lang] = int(stacks as Record<string, unknown>, lang, name)
  return {
    stacks: stackCounts,
    truncated: bool(doc, 'truncated', name),
    depthTruncatedDirs: int(doc, 'depthTruncatedDirs', name),
    oversizeSkipped: int(doc, 'oversizeSkipped', name),
    unreadableDirs: int(doc, 'unreadableDirs', name),
    unreadableFiles: int(doc, 'unreadableFiles', name),
  }
}

/** Parse a projected `/surface/` directory back into the runtime snapshot (throws on any malformed document). */
export function readCodingSurface(dir: string): RuntimeSurfaceSnapshot {
  const W = 'wire-templates.json'
  const R = 'role-denials.json'
  const M = 'route-sink-map.json'
  const target = readSurfaceDoc(dir, 'target.json')
  const templates: RuntimeSurfaceTemplate[] = rows(readSurfaceDoc(dir, W), 'templates', W).map(
    r => ({
      method: str(r, 'method', W),
      pathTemplate: str(r, 'pathTemplate', W),
      sources: sourceList(r, W),
      personas2xx: strList(r, 'personas2xx', W),
    }),
  )
  const roleDenials: RuntimeSurfaceRoleDenial[] = rows(readSurfaceDoc(dir, R), 'pairs', R).map(
    r => ({
      method: str(r, 'method', R),
      path: str(r, 'path', R),
      allowedPersona: str(r, 'allowedPersona', R),
      deniedPersona: str(r, 'deniedPersona', R),
      deniedStatus: int(r, 'deniedStatus', R),
    }),
  )
  const accelerated = target.mode === 'accelerated' && target.repoMounted === true
  const sinkMap = accelerated ? readSurfaceDoc(dir, M) : null
  const testRoutes: RuntimeSurfaceTestRoute[] = sinkMap
    ? rows(sinkMap, 'routes', M).map(r => ({
        method: str(r, 'method', M),
        path: str(r, 'path', M),
        testFile: str(r, 'testFile', M),
        line: int(r, 'line', M),
        occurrences: int(r, 'occurrences', M),
        live2xxPersonas: strList(r, 'live2xxPersonas', M),
      }))
    : []
  return {
    templates,
    roleDenials,
    testRoutes,
    miningCoverage: sinkMap ? miningCoverage(sinkMap, M) : null,
  }
}
