/**
 * `$0` advisory SurfaceProjector: writes the secret-free `/surface/` directory a coding-swarm worker reads from its
 * `bash` loop, identically for white-box and black-box scans.
 *
 *   target.json         target origin / path (query dropped), allowed origins, mode, black-box flag;
 *   personas.json       persona name / tenant / role / authenticated flag — NEVER headers, cookies, or tokens;
 *   wire-templates.json `METHOD /path` templates (captured, repo-test mined, replay-confirmed, HAR, OpenAPI);
 *   role-denials.json   live `2xx` vs `401/403` persona pairs (caller-provided and/or replay-observed);
 *   route-sink-map.json (accelerated + repo) advisory route -> test source map + per-language stack summary;
 *   blackbox-assets.json (black-box HAR) OpenAPI document and JS bundle metadata.
 *
 * Projection is advisory: it never feeds a verdict, and the route-sink summary never throws or blocks (a failure is
 * reported in `advisoryErrors`). Every path string is query-stripped and redacted against persona secret values.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import type { RuntimeWireTemplate } from '../../core/ports/kovo-scan-runtime.ts'
import {
  mineRepoTestRequests,
  replayMinedTemplates,
  type RepoTestMiningResult,
  type ReplayMinedTemplatesResult,
  type RoleDenialPair,
} from '../../discovery/repo-test-request-miner.ts'
import { redact, type NamedSecret } from '../../redact.ts'

const SURFACE_SCHEMA = 'kovo-coding-surface/v1'
export type SurfaceMode = 'minimal' | 'accelerated'
export type SurfaceTemplateSource = 'captured' | 'repo_test' | 'replay_2xx' | 'har' | 'openapi'

export interface SurfacePersonaInput {
  readonly name: string
  readonly tenant?: string | null
  readonly role?: string | null
  readonly headers?: Readonly<Record<string, string>>
  readonly cookies?: Readonly<Record<string, string>>
}

export interface SurfaceCapturedTemplate {
  readonly method: string
  readonly pathTemplate: string
}

/** Minimal HAR 1.2 subset read from Phase-0 `ScopedBrowser` wire captures (headers / bodies are never written). */
export interface SurfaceHar {
  readonly entries: ReadonlyArray<{
    readonly request: { readonly method: string; readonly url: string }
    readonly response: {
      readonly status: number
      readonly content?: {
        readonly mimeType?: string
        readonly size?: number
        readonly text?: string
      }
    }
  }>
}

export interface SurfaceReplayOptions {
  /** Physical request budget for the safe phased replay. */
  readonly maxRequests: number
  readonly fetchImpl?: typeof fetch
  readonly timeoutMs?: number
}

export interface ProjectCodingSurfaceInput {
  readonly outDir: string
  readonly targetUrl: string
  readonly allowedOrigins: readonly string[]
  readonly personas: readonly SurfacePersonaInput[]
  /** Repository root for white-box projection; `null` => black-box (HAR / OpenAPI / JS bundle projection). */
  readonly repoDir: string | null
  readonly mode: SurfaceMode
  readonly capturedWireTemplates?: readonly SurfaceCapturedTemplate[]
  readonly roleDenials?: readonly RoleDenialPair[]
  readonly blackboxHar?: SurfaceHar | null
  /** Safe replay of mined repo-test templates against `targetUrl` (accelerated + repo only). */
  readonly replay?: SurfaceReplayOptions
}

export interface ProjectCodingSurfaceResult {
  readonly filesWritten: string[]
  readonly templatesProjected: number
  readonly roleDenialPairs: number
  readonly mode: SurfaceMode
  readonly blackbox: boolean
  /** Concrete templates (deduplicated) for seeding the runtime vault (`seedTemplates`). */
  readonly wireTemplates: RuntimeWireTemplate[]
  readonly mining: Omit<RepoTestMiningResult, 'templates'> | null
  readonly replay: Omit<ReplayMinedTemplatesResult, 'working' | 'roleDenialPairs'> | null
  readonly advisoryErrors: string[]
}

interface ProjectedTemplate {
  readonly method: string
  readonly pathTemplate: string
  readonly sources: SurfaceTemplateSource[]
  readonly personas2xx?: string[]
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

/** Numeric / UUID / long hex path segments normalize to `{id}` so captured instances collapse to one template. */
function templatizePath(pathname: string): string {
  return pathname
    .split('/')
    .map(seg =>
      /^\d+$/.test(seg) ||
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg) ||
      /^[0-9a-f]{24,}$/i.test(seg)
        ? '{id}'
        : seg,
    )
    .join('/')
}

/** Static presentation assets (by response MIME type family, else by file extension) carry no wire template. */
const STATIC_ASSET_EXTS: ReadonlySet<string> = new Set([
  'css',
  'png',
  'jpg',
  'jpeg',
  'gif',
  'svg',
  'ico',
  'woff',
  'woff2',
  'ttf',
  'map',
  'webp',
])
function isStaticAsset(pathname: string, mime: string): boolean {
  if (mime.startsWith('image/') || mime.startsWith('font/') || mime.startsWith('text/css'))
    return true
  const last = pathname.substring(pathname.lastIndexOf('/') + 1)
  const dot = last.lastIndexOf('.')
  return dot > 0 && STATIC_ASSET_EXTS.has(last.substring(dot + 1).toLowerCase())
}

interface BlackboxProjection {
  readonly templates: ProjectedTemplate[]
  readonly openapi: Array<{ path: string; version: string; operations: number }>
  readonly jsBundles: Array<{ path: string; bytes: number }>
}

function projectHar(har: SurfaceHar, allowed: ReadonlySet<string>): BlackboxProjection {
  const templates: ProjectedTemplate[] = []
  const openapi: BlackboxProjection['openapi'] = []
  const jsBundles: BlackboxProjection['jsBundles'] = []
  for (const entry of har.entries) {
    let url: URL
    try {
      url = new URL(entry.request.url)
    } catch {
      continue
    }
    if (!allowed.has(url.origin)) continue
    const mime = entry.response.content?.mimeType ?? ''
    if (mime.includes('javascript') || url.pathname.endsWith('.js')) {
      jsBundles.push({ path: url.pathname, bytes: entry.response.content?.size ?? 0 })
      continue
    }
    if (isStaticAsset(url.pathname, mime)) continue
    const spec = openApiOperations(entry.response.content?.text)
    if (spec) {
      openapi.push({ path: url.pathname, version: spec.version, operations: spec.ops.length })
      for (const op of spec.ops) templates.push({ ...op, sources: ['openapi'] })
      continue
    }
    templates.push({
      method: entry.request.method.toUpperCase(),
      pathTemplate: templatizePath(url.pathname),
      sources: ['har'],
    })
  }
  return { templates, openapi, jsBundles }
}

const OPENAPI_METHODS: ReadonlySet<string> = new Set([
  'get',
  'head',
  'options',
  'post',
  'put',
  'patch',
  'delete',
])

function openApiOperations(
  text: string | undefined,
): { version: string; ops: Array<{ method: string; pathTemplate: string }> } | null {
  if (!text || !text.trimStart().startsWith('{')) return null
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch {
    return null
  }
  if (!doc || typeof doc !== 'object') return null
  const rec = doc as { openapi?: unknown; swagger?: unknown; paths?: unknown }
  const version =
    typeof rec.openapi === 'string'
      ? rec.openapi
      : typeof rec.swagger === 'string'
        ? rec.swagger
        : null
  if (version === null || !rec.paths || typeof rec.paths !== 'object') return null
  const ops: Array<{ method: string; pathTemplate: string }> = []
  for (const [path, item] of Object.entries(rec.paths as Record<string, unknown>)) {
    if (!path.startsWith('/') || !item || typeof item !== 'object') continue
    for (const method of Object.keys(item)) {
      if (OPENAPI_METHODS.has(method))
        ops.push({ method: method.toUpperCase(), pathTemplate: path })
    }
  }
  return { version, ops }
}

/** Merge templates by `METHOD path`, unioning sources and 2xx personas (first-seen order). */
function mergeTemplates(all: readonly ProjectedTemplate[]): ProjectedTemplate[] {
  const byKey = new Map<string, ProjectedTemplate>()
  for (const t of all) {
    const key = `${t.method} ${t.pathTemplate}`
    const prev = byKey.get(key)
    if (!prev) {
      byKey.set(key, { ...t, sources: [...t.sources] })
      continue
    }
    const personas = [...new Set([...(prev.personas2xx ?? []), ...(t.personas2xx ?? [])])]
    byKey.set(key, {
      ...prev,
      sources: [...new Set([...prev.sources, ...t.sources])],
      ...(personas.length > 0 ? { personas2xx: personas } : {}),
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
  const advisoryErrors: string[] = []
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
      tenant: p.tenant ?? null,
      role: p.role ?? null,
      authenticated: isAuthenticated(p),
    })),
  })

  const projected: ProjectedTemplate[] = (input.capturedWireTemplates ?? []).map(t => ({
    method: t.method.toUpperCase(),
    pathTemplate: t.pathTemplate,
    sources: ['captured'],
  }))
  const denials: RoleDenialPair[] = [...(input.roleDenials ?? [])]
  let mining: RepoTestMiningResult | null = null
  let replay: ReplayMinedTemplatesResult | null = null

  if (input.mode === 'accelerated' && input.repoDir !== null) {
    mining = mineRepoTestRequests(input.repoDir)
    for (const t of mining.templates) {
      projected.push({ method: t.method, pathTemplate: t.path, sources: ['repo_test'] })
    }
    if (input.replay) {
      replay = await replayMinedTemplates({
        baseUrl: target.origin,
        templates: mining.templates,
        personas: input.personas,
        maxRequests: input.replay.maxRequests,
        fetchImpl: input.replay.fetchImpl,
        timeoutMs: input.replay.timeoutMs,
      })
      for (const w of replay.working) {
        projected.push({
          method: w.method,
          pathTemplate: w.path,
          sources: ['replay_2xx'],
          personas2xx: w.personas,
        })
      }
      denials.push(...replay.roleDenialPairs)
    }
    try {
      write('route-sink-map.json', routeSinkMap(mining, replay))
    } catch (err) {
      advisoryErrors.push(`route-sink-map: ${(err as Error)?.message ?? String(err)}`)
    }
  }

  if (blackbox && input.blackboxHar) {
    const bb = projectHar(input.blackboxHar, allowed)
    projected.push(...bb.templates)
    write('blackbox-assets.json', {
      schema: SURFACE_SCHEMA,
      openapi: bb.openapi.map(o => ({ ...o, path: clean(o.path) })),
      jsBundles: bb.jsBundles.map(j => ({ ...j, path: clean(j.path) })),
    })
  }

  const templates = mergeTemplates(
    projected
      .map(t => ({ ...t, pathTemplate: clean(t.pathTemplate) }))
      .filter(t => t.pathTemplate.startsWith('/')),
  )
  write('wire-templates.json', { schema: SURFACE_SCHEMA, templates })
  write('role-denials.json', {
    schema: SURFACE_SCHEMA,
    pairs: denials.map(d => ({ ...d, path: clean(d.path) })),
  })

  const miningTelemetry = mining ? (({ templates: _t, ...rest }) => rest)(mining) : null
  const replayTelemetry = replay
    ? (({ working: _w, roleDenialPairs: _r, ...rest }) => rest)(replay)
    : null
  return {
    filesWritten,
    templatesProjected: templates.length,
    roleDenialPairs: denials.length,
    mode: input.mode,
    blackbox,
    wireTemplates: templates.map(t => ({ method: t.method, pathTemplate: t.pathTemplate })),
    mining: miningTelemetry,
    replay: replayTelemetry,
    advisoryErrors,
  }
}

/** Advisory route -> test-source summary (where each mined route is exercised) + per-language stack counts. */
function routeSinkMap(
  mining: RepoTestMiningResult,
  replay: ReplayMinedTemplatesResult | null,
): unknown {
  const live = new Map((replay?.working ?? []).map(w => [`${w.method} ${w.path}`, w.personas]))
  return {
    schema: SURFACE_SCHEMA,
    advisory: true,
    stacks: mining.byLanguage,
    truncated: mining.truncated,
    routes: mining.templates.map(t => ({
      method: t.method,
      path: t.path,
      testFile: t.file,
      line: t.line,
      occurrences: t.occurrences,
      live2xxPersonas: live.get(`${t.method} ${t.path}`) ?? [],
    })),
  }
}
