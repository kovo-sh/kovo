/**
 * `$0` advisory SurfaceProjector: writes the secret-free `/surface/` directory for one run, identically for white-box
 * and black-box scans, and reads it back (`readCodingSurface`) for the runtime's `surface` port.
 *
 *   target.json         target origin / path (query dropped), allowed origins, mode, black-box flag;
 *   personas.json       persona name / tenant / role / authenticated flag — NEVER headers, cookies, or tokens;
 *   wire-templates.json `METHOD /path` templates (host-captured, Next.js page actions);
 *   role-denials.json   live role-denial pairs from the host's authoritative ledger;
 *   git-priority-hints.json (repo is a git checkout) release-diff focus (`sinceRef..HEAD`) + unedited variant siblings of
 *                       past fix commits (`buildGitPrioritySurface`); skipped when the repo has no `.git`;
 *   ghsa-variant-leads.json (leads file configured) validated, secret-free copy of pre-computed advisory variant leads;
 *   route-ir.json       (accelerated + repo) Layer 1: declared-spec (OpenAPI) route IR; its spec files boost the git
 *                       release-diff ranking (`routeFiles`);
 *   sink-hypotheses.json (accelerated + repo) Layer 1: route-bound sink hypotheses over that IR (locations only, never
 *                       code slices);
 *   source-modules.json (accelerated + repo) Layer 2: `$0` framework-independent ranked source-module frontier, so a
 *                       custom router / unsupported framework (zero IR routes) never yields an empty white-box surface.
 *
 * The projector owns no transport and no role classifier: role-denial pairs come from the host ledger. Projection is
 * advisory (never a verdict); any I/O failure throws. Every path string is query-stripped and redacted against persona
 * secret values.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import {
  operationProtocolOpId,
  wireTemplateIdentity,
} from '../core/coverage/obligation-priority.ts'
import { indexSourceModules } from '../core/coverage/source-map-frontier.ts'
import { splitLeadOperationKey } from '../core/url/lead-operation-key.ts'
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import type {
  RuntimeSurfacePriorityHints,
  RuntimeSurfaceRoleDenial,
  RuntimeSurfaceSnapshot,
  RuntimeSurfaceTemplate,
  RuntimeSurfaceTemplateSource,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
import {
  buildGitPrioritySurface,
  type GitPrioritySurface,
} from '../discovery/git-diff-variant-hints.ts'
import {
  buildRepoSourceIndex,
  repoWalkPriority,
} from '../discovery/audit/data-access-obligations.ts'
import { compileSinkHypotheses } from '../discovery/audit/sink-hypothesis-compiler.ts'
import { extractDeclaredRouteIR } from '../discovery/route-ir/declared-spec-routes.ts'
import { redact, redactJsonValue, type NamedSecret } from '../redact.ts'
import { resolveDataAccessObligationScanBudgets } from '../run-safety-budgets.ts'

const SURFACE_SCHEMA = 'kovo-coding-surface/v1'
export type SurfaceMode = 'minimal' | 'accelerated'
const TEMPLATE_SOURCES: ReadonlySet<string> = new Set<RuntimeSurfaceTemplateSource>(['captured'])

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
  /** Authoritative live role-denial pairs from the host ledger. */
  readonly readRoleDenials: () => readonly RuntimeSurfaceRoleDenial[]
  /** Release-diff base ref for `git-priority-hints.json`; omitted => the nearest tag strictly before HEAD. */
  readonly sinceRef?: string
  /** Pre-computed `ghsa-variant-leads.json`; omitted => `KOVO_VARIANT_LEADS_PATH`; neither => not projected. */
  readonly variantLeadsPath?: string
  /** Persona-bound App Router harvest, with same-origin GET paths discovered during projection. */
  readonly harvestNextActions?: (
    getPaths: readonly string[],
  ) => Promise<readonly (RuntimeWireTemplate & { readonly exportName?: string })[]>
}

/** Layer 1 projection outcome: route-guard IR + route-bound sink hypotheses (`null` unless accelerated + repo). */
export interface RouteIrProjection {
  readonly records: number
  readonly filesScanned: number
  /** Distinct repo-relative files declaring >= 1 route (the git release-diff `routeFiles` boost). */
  readonly routeFiles: number
  /** Route-IR budget ceilings hit (records / files / bytes / depth). */
  readonly truncations: number
  readonly sinkHypotheses: number
  readonly sinkTruncated: boolean
}

/** Layer 2 projection outcome: framework-independent source-module frontier (`null` unless accelerated + repo). */
export interface SourceModulesProjection {
  readonly modules: number
  readonly languages: Readonly<Record<string, number>>
  readonly truncated: boolean
  readonly oversizeSkipped: number
}

/** `git-priority-hints.json` projection outcome (`null` on black-box runs). */
export interface GitPriorityProjection {
  readonly written: boolean
  readonly releaseDiffReason: string | null
  readonly fixVariantsReason: string | null
  readonly releaseDiffFiles: number
  readonly fixCommits: number
  readonly variantSiblings: number
  readonly focus: number
  readonly truncated: number
}

/** `ghsa-variant-leads.json` projection outcome (`null` when no leads file is configured). */
export interface VariantLeadsProjection {
  readonly leads: number
  readonly unpatchedLeads: number
}

export interface ProjectCodingSurfaceResult {
  readonly dir: string
  readonly filesWritten: string[]
  readonly templatesProjected: number
  readonly roleDenialPairs: number
  readonly mode: SurfaceMode
  readonly blackbox: boolean
  readonly gitPriority: GitPriorityProjection | null
  readonly variantLeads: VariantLeadsProjection | null
  readonly routeIr: RouteIrProjection | null
  readonly sourceModules: SourceModulesProjection | null
}

interface ProjectedTemplate {
  readonly method: string
  readonly pathTemplate: string
  /** Operation identity (`METHOD /path#<opId>`): keeps multiplexed Server Action / RPC ops apart on one URL. */
  readonly opId?: string
  readonly protocol?: 'next-action'
  readonly exportName?: string
  readonly sources: RuntimeSurfaceTemplateSource[]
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

/**
 * `opId` of a multiplexed operation (`#next-action:` / `#gql:` / … identity from its opId or template suffix), query
 * dropped and persona secrets redacted; `{}` for REST rows (their identity stays `METHOD path`).
 */
function projectedOpId(t: RuntimeWireTemplate, secrets: readonly NamedSecret[]): { opId?: string } {
  if (!operationProtocolOpId(t.pathTemplate, t.opId)) return {}
  const opId = t.opId ?? `${t.method.toUpperCase()} ${t.pathTemplate}`
  return { opId: redact(opId.replace(/\?[^#\s]*/, ''), secrets) }
}

/** Merge templates by `wireTemplateIdentity`, unioning sources (first-seen order). */
function mergeTemplates(all: readonly ProjectedTemplate[]): ProjectedTemplate[] {
  const byKey = new Map<string, ProjectedTemplate>()
  for (const t of all) {
    const key = wireTemplateIdentity(t)
    const prev = byKey.get(key)
    if (!prev) {
      byKey.set(key, { ...t, sources: [...t.sources] })
      continue
    }
    byKey.set(key, {
      ...prev,
      ...(prev.opId === undefined && t.opId !== undefined ? { opId: t.opId } : {}),
      ...(prev.protocol === undefined && t.protocol !== undefined ? { protocol: t.protocol } : {}),
      ...(prev.exportName === undefined && t.exportName !== undefined
        ? { exportName: t.exportName }
        : {}),
      sources: [...new Set([...prev.sources, ...t.sources])],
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
  // Priority docs carry repo paths / git identifiers: redact them structurally (never serialized JSON syntax).
  const writeRedacted = (name: string, doc: unknown): void =>
    write(name, redactJsonValue(doc, secrets))

  const staticLayers =
    input.mode === 'accelerated' && input.repoDir !== null
      ? projectStaticLayers(input.repoDir, writeRedacted)
      : null
  const gitPriority =
    input.repoDir === null
      ? null
      : projectGitPriority(
          await buildGitPrioritySurface(input.repoDir, {
            sinceRef: input.sinceRef ?? '',
            ...(staticLayers ? { routeFiles: staticLayers.routeFiles } : {}),
          }),
          writeRedacted,
        )
  const variantLeads = projectVariantLeads(
    input.variantLeadsPath ?? defaultRuntimeEnv().env.KOVO_VARIANT_LEADS_PATH ?? '',
    writeRedacted,
  )

  write('target.json', {
    schema: SURFACE_SCHEMA,
    origin: target.origin,
    path: clean(target.pathname),
    allowedOrigins: [...allowed].sort(),
    mode: input.mode,
    blackbox,
    repoMounted: !blackbox,
    priorityHints: {
      gitPriorityHints: gitPriority?.written
        ? {
            releaseDiffFiles: gitPriority.releaseDiffFiles,
            variantSiblings: gitPriority.variantSiblings,
          }
        : null,
      ghsaVariantLeads: variantLeads?.leads ?? null,
    },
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
    ...projectedOpId(t, secrets),
    sources: ['captured'],
  }))
  const denials = input.readRoleDenials()
  write('role-denials.json', {
    schema: SURFACE_SCHEMA,
    pairs: denials.map(d => ({ ...d, path: clean(d.path) })),
  })
  for (const t of (await input.harvestNextActions?.(staticLayers?.getPaths ?? [])) ?? []) {
    projected.push({
      method: t.method.toUpperCase(),
      pathTemplate: t.pathTemplate,
      ...projectedOpId(t, secrets),
      protocol: 'next-action',
      ...(t.exportName !== undefined ? { exportName: redact(t.exportName, secrets) } : {}),
      sources: ['captured'],
    })
  }
  const templates = mergeTemplates(
    projected
      .map(t => ({ ...t, pathTemplate: clean(t.pathTemplate) }))
      .filter(t => t.pathTemplate.startsWith('/')),
  )
  write('wire-templates.json', { schema: SURFACE_SCHEMA, templates })

  return {
    dir: input.outDir,
    filesWritten,
    templatesProjected: templates.length,
    roleDenialPairs: denials.length,
    mode: input.mode,
    blackbox,
    gitPriority,
    variantLeads,
    routeIr: staticLayers?.routeIr ?? null,
    sourceModules: staticLayers?.sourceModules ?? null,
  }
}

// ---- white-box static layers (route-guard IR + sink hypotheses, framework-independent source modules) ------------

interface StaticLayers {
  readonly routeIr: RouteIrProjection
  readonly sourceModules: SourceModulesProjection
  readonly routeFiles: ReadonlySet<string>
  readonly getPaths: readonly string[]
}

/**
 * Layer 1 (`route-ir.json`, `sink-hypotheses.json`) + Layer 2 (`source-modules.json`). Both walks are the shared
 * bounded repo walkers; every ceiling hit is carried in the doc and the projection outcome (never silent). Sink
 * hypotheses are advisory leads: locations, operation keys, and unbound parameter names only (no code slices).
 */
function projectStaticLayers(
  repoDir: string,
  write: (name: string, doc: unknown) => void,
): StaticLayers {
  // The bounded walkers below skip unreadable subtrees; an unreadable root must fail fast, never project empty layers.
  try {
    readdirSync(repoDir)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? 'error'
    throw new Error(`coding surface: repository root is not readable (${code})`, { cause: err })
  }
  const ir = extractDeclaredRouteIR({
    source: { kind: 'root', root: repoDir, allowedRelRoots: null },
    signal: null,
  })
  const routeFiles = new Set(ir.records.map(r => r.sourceFile))
  write('route-ir.json', {
    schema: SURFACE_SCHEMA,
    advisory: true,
    filesScanned: ir.filesScanned,
    truncated: ir.truncated,
    records: ir.records.map(r => ({
      opKey: r.opKey,
      protocol: r.protocol,
      framework: r.framework,
      method: r.method,
      pathTemplate: r.pathTemplate,
      sourceFile: r.sourceFile,
      line: r.line,
      guardChain: r.guardChain,
      provenance: r.provenance,
    })),
  })
  const sinks = compileSinkHypotheses({ repoDir, routeIr: ir.records })
  write('sink-hypotheses.json', {
    schema: SURFACE_SCHEMA,
    advisory: true,
    entrypoints: sinks.entrypoints,
    unresolvedEntrypoints: sinks.unresolvedEntrypoints,
    byKind: sinks.byKind,
    truncated: sinks.truncated,
    hypotheses: sinks.hypotheses.map(h => ({
      id: h.id,
      family: h.family,
      kind: h.kind,
      file: h.file,
      line: h.line,
      entrypointFile: h.entrypointFile,
      entrypointLine: h.entrypointLine,
      operationKey: h.operationKey,
      hops: h.hops,
      unboundParams: h.unboundParams,
      suggestedOracle: h.suggestedOracle,
    })),
  })
  const index = indexSourceModules(repoDir, buildRepoSourceIndex, repoWalkPriority)
  write('source-modules.json', { schema: SURFACE_SCHEMA, advisory: true, ...index })
  return {
    routeFiles,
    getPaths: ir.records
      .filter(r => r.protocol === 'http' && r.method === 'GET')
      .map(r => r.pathTemplate),
    routeIr: {
      records: ir.records.length,
      filesScanned: ir.filesScanned,
      routeFiles: routeFiles.size,
      truncations: ir.truncated.length,
      sinkHypotheses: sinks.hypotheses.length,
      sinkTruncated: sinks.truncated,
    },
    sourceModules: {
      modules: index.modules.length,
      languages: index.languages,
      truncated: index.truncated,
      oversizeSkipped: index.oversizeSkipped,
    },
  }
}

// ---- priority hints (release diff, fix-commit variant siblings, pre-computed advisory variant leads) -------------

/** Writes `git-priority-hints.json` unless the repo is not a git checkout (structured reasons stay in the doc). */
function projectGitPriority(
  surface: GitPrioritySurface,
  write: (name: string, doc: unknown) => void,
): GitPriorityProjection {
  const { releaseDiff, fixVariants } = surface
  const notGit = releaseDiff.reason === 'not_a_git_repo' && fixVariants.reason === 'not_a_git_repo'
  if (!notGit) write('git-priority-hints.json', { ...surface, advisory: true })
  return {
    written: !notGit,
    releaseDiffReason: releaseDiff.reason ?? null,
    fixVariantsReason: fixVariants.reason ?? null,
    releaseDiffFiles: releaseDiff.files.length,
    fixCommits: fixVariants.fixCommits.length,
    variantSiblings: fixVariants.siblings.length,
    focus: surface.focus.length,
    truncated: releaseDiff.truncated.length + fixVariants.truncated.length,
  }
}

const VARIANT_LEADS_SCHEMA = 'kovo-ghsa-variant-leads/v1'
const GIT_PRIORITY_SCHEMA: GitPrioritySurface['schema'] = 'kovo.git-priority-hints/v1'
const L = 'ghsa-variant-leads.json'

function nullableStr(row: Record<string, unknown>, key: string): string | null {
  return row[key] === null || row[key] === undefined ? null : str(row, key, L)
}

function repoRelative(row: Record<string, unknown>, key: string): string {
  const v = str(row, key, L)
  if (v === '' || isAbsolute(v) || v.split(/[\\/]/).includes('..')) {
    throw new Error(`coding surface: ${L} row '${key}' must be a repo-relative path`)
  }
  return v
}

function finite(row: Record<string, unknown>, key: string): number {
  const v = row[key]
  if (typeof v !== 'number' || !Number.isFinite(v)) {
    throw new Error(`coding surface: ${L} row '${key}' must be a finite number`)
  }
  return v
}

/**
 * Validates a configured `ghsa-variant-leads.json` and writes its secret-free lead summary (structured fields only;
 * free-text hints and advisory summaries are dropped). A configured file that is missing, oversize (registered
 * white-box `maxTotalBytes`), or malformed throws: a misconfigured leads handoff never degrades silently.
 */
function projectVariantLeads(
  path: string,
  write: (name: string, doc: unknown) => void,
): VariantLeadsProjection | null {
  if (path === '') return null
  if (!existsSync(path) || !statSync(path).isFile()) {
    throw new Error(`coding surface: configured ${L} is not a readable file`)
  }
  const maxBytes = resolveDataAccessObligationScanBudgets().maxTotalBytes
  if (statSync(path).size > maxBytes) {
    throw new Error(
      `coding surface: configured ${L} exceeds the registered ${maxBytes}-byte ceiling`,
    )
  }
  const doc: unknown = JSON.parse(readFileSync(path, 'utf8'))
  if (
    !doc ||
    typeof doc !== 'object' ||
    (doc as { schema?: unknown }).schema !== VARIANT_LEADS_SCHEMA
  ) {
    throw new Error(`coding surface: ${L} is not a ${VARIANT_LEADS_SCHEMA} document`)
  }
  const leads = rows(doc as Record<string, unknown>, 'leads', L).map(r => ({
    sibling: repoRelative(r, 'sibling'),
    patchedFile: repoRelative(r, 'patched_file'),
    status: str(r, 'status', L),
    score: finite(r, 'score'),
    advisoryId: nullableStr(r, 'advisory_id'),
    severity: nullableStr(r, 'severity'),
    fixCommit: nullableStr(r, 'fix_commit'),
    siblingLayer: nullableStr(r, 'sibling_layer'),
    sharedImports: strList(r, 'shared_imports', L),
    sharedHelpers: strList(r, 'shared_helpers', L),
    missingFixTokens: strList(r, 'missing_fix_tokens', L),
  }))
  const unpatchedLeads = leads.filter(l => l.status === 'unpatched').length
  write(L, {
    schema: VARIANT_LEADS_SCHEMA,
    advisory: true,
    summary: { leads: leads.length, unpatchedLeads },
    leads,
  })
  return { leads: leads.length, unpatchedLeads }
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

/** Optional string field: absent -> `{}`, present -> `{ [key]: value }`, any other type throws. */
function optStr(row: Record<string, unknown>, key: string, name: string): Record<string, string> {
  return row[key] === undefined ? {} : { [key]: str(row, key, name) }
}

function actionMeta(row: Record<string, unknown>, name: string) {
  const protocol = row.protocol
  if (protocol !== undefined && protocol !== 'next-action')
    throw new Error(`coding surface: ${name} row 'protocol' must be next-action`)
  return {
    ...(protocol === 'next-action' ? { protocol } : {}),
    ...optStr(row, 'exportName', name),
  }
}

function int(row: Record<string, unknown>, key: string, name: string): number {
  const v = row[key]
  if (typeof v !== 'number' || !Number.isInteger(v)) {
    throw new Error(`coding surface: ${name} row '${key}' must be an integer`)
  }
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

/** Parse a projected `/surface/` directory back into the runtime snapshot (throws on any malformed document). */
export function readCodingSurface(dir: string): RuntimeSurfaceSnapshot {
  const W = 'wire-templates.json'
  const R = 'role-denials.json'
  const target = readSurfaceDoc(dir, 'target.json')
  const templates: RuntimeSurfaceTemplate[] = rows(readSurfaceDoc(dir, W), 'templates', W).map(
    r => ({
      method: str(r, 'method', W),
      pathTemplate: str(r, 'pathTemplate', W),
      ...optStr(r, 'opId', W),
      ...actionMeta(r, W),
      sources: sourceList(r, W),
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
  if (target.mode === 'accelerated' && target.repoMounted === true)
    templates.push(...routeIrTemplates(dir, templates))
  return {
    templates,
    roleDenials,
    priorityHints: readPriorityHints(dir, target),
  }
}

/**
 * Repo-discovered `route-ir.json` operations missing from the wire templates, one per `opId || METHOD path`: REST
 * routes plus every multiplexed op (`#action:<export>` Server Actions, `#trpc:` / `#gql:`) keyed by its full `opKey`
 * path as `opId`. Static rows carry no live provenance (`sources: []`, never a captured claim).
 */
function routeIrTemplates(
  dir: string,
  wire: readonly RuntimeSurfaceTemplate[],
): RuntimeSurfaceTemplate[] {
  const I = 'route-ir.json'
  const seen = new Set<string>(wire.map(wireTemplateIdentity))
  const out: RuntimeSurfaceTemplate[] = []
  for (const r of rows(readSurfaceDoc(dir, I), 'records', I)) {
    const method = str(r, 'method', I).toUpperCase()
    const pathTemplate = str(r, 'pathTemplate', I)
    const { path } = splitLeadOperationKey(str(r, 'opKey', I))
    if (!path.startsWith(pathTemplate))
      throw new Error(`coding surface: ${I} row 'opKey' must name its template`)
    const opId = path === pathTemplate ? undefined : `${method} ${path}`
    const key = opId ?? wireTemplateIdentity({ method, pathTemplate })
    if (seen.has(key)) continue
    seen.add(key)
    out.push({ method, pathTemplate, ...(opId ? { opId } : {}), sources: [] })
  }
  return out
}

/** Reads back the priority docs `target.json` `priorityHints` says were written (a recorded doc must parse). */
function readPriorityHints(
  dir: string,
  target: Record<string, unknown>,
): RuntimeSurfacePriorityHints {
  const G = 'git-priority-hints.json'
  const hints = target.priorityHints
  if (!hints || typeof hints !== 'object' || Array.isArray(hints)) {
    throw new Error(`coding surface: target.json 'priorityHints' must be an object`)
  }
  const { gitPriorityHints, ghsaVariantLeads } = hints as Record<string, unknown>
  const readJson = (name: string): Record<string, unknown> => {
    const doc: unknown = JSON.parse(readFileSync(join(dir, name), 'utf8'))
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
      throw new Error(`coding surface: ${name} must be a JSON object`)
    }
    return doc as Record<string, unknown>
  }
  const git = gitPriorityHints === null ? null : readJson(G)
  if (git && git.schema !== GIT_PRIORITY_SCHEMA) {
    throw new Error(`coding surface: ${G} is not a ${GIT_PRIORITY_SCHEMA} document`)
  }
  const leads = ghsaVariantLeads === null ? null : readJson(L)
  if (leads && leads.schema !== VARIANT_LEADS_SCHEMA) {
    throw new Error(`coding surface: ${L} is not a ${VARIANT_LEADS_SCHEMA} document`)
  }
  return {
    focus: git ? strList(git, 'focus', G) : [],
    variantLeads: leads
      ? rows(leads, 'leads', L).map(r => ({
          sibling: str(r, 'sibling', L),
          patchedFile: str(r, 'patchedFile', L),
          status: str(r, 'status', L),
          score: finite(r, 'score'),
        }))
      : [],
  }
}
