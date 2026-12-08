/**
 * `$0` advisory SurfaceProjector: writes the secret-free `/surface/` directory for one run, identically for white-box
 * and black-box scans, and reads it back (`readCodingSurface`) for the runtime's `surface` port.
 *
 *   target.json         target origin / path (query dropped), allowed origins, mode, black-box flag;
 *   personas.json       persona name / tenant / role / authenticated flag — NEVER headers, cookies, or tokens;
 *   wire-templates.json `METHOD /path` templates (host-captured, repo-test mined, replay-confirmed);
 *   role-denials.json   live role-denial pairs from the host's authoritative ledger (read after the replay);
 *   route-sink-map.json (accelerated + repo) advisory route -> test source map + per-language stack summary;
 *   git-priority-hints.json (repo is a git checkout) release-diff focus (`sinceRef..HEAD`) + unedited variant siblings of
 *                       past fix commits (`buildGitPrioritySurface`); skipped when the repo has no `.git`;
 *   ghsa-variant-leads.json (leads file configured) validated, secret-free copy of pre-computed advisory variant leads.
 *
 * `target.json` carries the manifest counts of both priority projections (`priorityHints`).
 *
 * The projector owns no transport and no role classifier: the safe replay runs through host-built, persona-bound
 * discovery clients, and role-denial pairs come from the host ledger. Projection is advisory (never a verdict); any
 * I/O failure throws. Every path string is query-stripped and redacted against persona secret values.
 */
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import type {
  RuntimeSurfaceMiningCoverage,
  RuntimeSurfacePriorityHints,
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
import {
  buildGitPrioritySurface,
  type GitPrioritySurface,
} from '../discovery/git-diff-variant-hints.ts'
import {
  compileSecretMatcher,
  redact,
  redactWithMatcher,
  type NamedSecret,
  type SecretMatcher,
} from '../redact.ts'
import { resolveDataAccessObligationScanBudgets } from '../run-safety-budgets.ts'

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
  /** Release-diff base ref for `git-priority-hints.json`; omitted => the nearest tag strictly before HEAD. */
  readonly sinceRef?: string
  /** Pre-computed `ghsa-variant-leads.json`; omitted => `KOVO_VARIANT_LEADS_PATH`; neither => not projected. */
  readonly variantLeadsPath?: string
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
  readonly mining: Omit<RepoTestMiningResult, 'templates'> | null
  readonly replay: Omit<ReplayMinedTemplatesResult, 'working'> | null
  readonly gitPriority: GitPriorityProjection | null
  readonly variantLeads: VariantLeadsProjection | null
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

/**
 * Redact every string (keys and values) inside a structured JSON value against persona secrets, BEFORE serialization.
 * Booleans / numbers / null stay typed and JSON syntax is never regex-edited, so a secret equal to a JSON token
 * (`true`, `null`) or text with escaped quotes cannot corrupt the document. Cycles fail closed (as `JSON.stringify`).
 */
function redactJsonStrings(value: unknown, matcher: SecretMatcher | undefined): unknown {
  const ancestors = new WeakSet<object>()
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') return redactWithMatcher(v, matcher)
    if (!v || typeof v !== 'object') return v
    if (ancestors.has(v))
      throw new Error('coding surface: cannot redact a cyclic priority document')
    ancestors.add(v)
    const out = Array.isArray(v)
      ? v.map(walk)
      : Object.fromEntries(
          Object.entries(v as Record<string, unknown>).map(([k, x]) => [
            redactWithMatcher(k, matcher),
            walk(x),
          ]),
        )
    ancestors.delete(v)
    return out
  }
  return walk(value)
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
  // Priority docs carry repo paths / git identifiers: redact their string values against persona secrets too.
  const matcher = secrets.length > 0 ? compileSecretMatcher(secrets, { minLength: 4 }) : undefined
  const writeRedacted = (name: string, doc: unknown): void =>
    write(name, redactJsonStrings(doc, matcher))

  const gitPriority =
    input.repoDir === null
      ? null
      : projectGitPriority(
          await buildGitPrioritySurface(input.repoDir, { sinceRef: input.sinceRef ?? '' }),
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
    gitPriority,
    variantLeads,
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
    priorityHints: readPriorityHints(dir, target),
  }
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
