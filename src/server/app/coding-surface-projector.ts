/**
 * `$0` advisory SurfaceProjector: writes the secret-free `/surface/` directory for one run, identically for white-box
 * and black-box scans (the live seam serves the runtime `surface` port from its own vault and role-denial ledger).
 *
 *   target.json         target origin / path (query dropped), allowed origins, mode, black-box flag;
 *   personas.json       persona name / tenant / role / authenticated flag — NEVER headers, cookies, or tokens;
 *   wire-templates.json `METHOD /path` templates (host-captured);
 *   role-denials.json   live role-denial pairs from the host's authoritative ledger;
 *   repo-files.txt /    (any mode + repo) `$0` universal repo topology digest (`discovery/repo-topology.ts`): every
 *   repo-tree.md        non-binary text file (code + executable templates / schemas / specs) and a byte-budgeted
 *                       directory x extension histogram; the SAME walk + writer the live execution seam mounts
 *                       (`buildSurfaceTopology` / `writeSurfaceTopologyDocs`);
 *   openapi-routes.jsonl (any mode + repo) advisory declared-spec (OpenAPI / Swagger) routes read from that ONE walk's
 *                       file list — leads for the agent, never coverage obligations.
 *
 * The projector owns no transport and no role classifier: role-denial pairs come from the host ledger. Projection is
 * advisory (never a verdict); any I/O failure throws. Every path string is query-stripped and redacted against persona
 * secret values.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  operationProtocolOpId,
  wireTemplateIdentity,
} from '../core/coverage/obligation-priority.ts'
import type {
  RuntimeSurfaceRoleDenial,
  RuntimeSurfaceTemplateSource,
  RuntimeWireTemplate,
} from '../core/ports/kovo-scan-runtime.ts'
import type { RepoTopologyTelemetry } from '../discovery/repo-topology.ts'
import type { RouteIRDiagnostics } from '../discovery/route-ir/types.ts'
import { buildSurfaceTopology, type SurfaceTopology } from '../discovery/surface-topology.ts'
import {
  repoSpecRows,
  SURFACE_TOPOLOGY_DOCS,
  writeSurfaceTopologyDocs,
} from '../engine/coding-swarm/seam-surface.ts'
import { redact, redactJsonValue, type NamedSecret } from '../redact.ts'

const SURFACE_SCHEMA = 'kovo-coding-surface/v1'
export type SurfaceMode = 'minimal' | 'accelerated'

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
}

/** Advisory `openapi-routes.jsonl` outcome (`null` for black-box scans). */
export interface RouteIrProjection {
  readonly records: number
  /** Spec-marked documents read from the topology walk. */
  readonly filesScanned: number
  /** Distinct repo-relative files declaring >= 1 route. */
  readonly routeFiles: number
  /** Declared-spec ceilings hit (records / file bytes / total bytes / unreadable). */
  readonly truncations: number
  /** Spec-marked documents that did not parse (never a silent drop). */
  readonly parseFailures: number
  /** `$ref`s of those documents that resolved to nothing (operations or parameters may be missing). */
  readonly unresolvedPathRefs: number
  /** Operations whose request body may declare more keys than were read. */
  readonly incompleteBodies: number
  /** Why some declared servers were not fully read (their routes may sit under the wrong prefix). */
  readonly serverMountGaps: RouteIRDiagnostics['serverMountGaps']
}

export interface ProjectCodingSurfaceResult {
  readonly dir: string
  readonly filesWritten: string[]
  readonly templatesProjected: number
  readonly roleDenialPairs: number
  readonly mode: SurfaceMode
  readonly blackbox: boolean
  readonly routeIr: RouteIrProjection | null
  /** `$0` repo topology digest telemetry (`null` for black-box scans). */
  readonly repoTopology: RepoTopologyTelemetry | null
}

interface ProjectedTemplate {
  readonly method: string
  readonly pathTemplate: string
  /** Operation identity (`METHOD /path#<opId>`): keeps multiplexed Server Action / RPC ops apart on one URL. */
  readonly opId?: string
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
  // ONE repo walk (unreadable root throws): topology docs + advisory declared-spec routes from its file list.
  const topology = input.repoDir === null ? null : buildSurfaceTopology(input.repoDir, null)
  if (topology) {
    const repoRows = repoSpecRows(topology.openapiRoutes.records, [target.origin, ...allowed])
    writeSurfaceTopologyDocs(topology, repoRows, input.outDir, row => redactJsonValue(row, secrets))
    filesWritten.push(...SURFACE_TOPOLOGY_DOCS)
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
    ...projectedOpId(t, secrets),
    sources: t.provenance === 'captured' ? ['captured'] : [],
  }))
  const denials = input.readRoleDenials()
  write('role-denials.json', {
    schema: SURFACE_SCHEMA,
    pairs: denials.map(d => ({ ...d, path: clean(d.path) })),
  })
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
    routeIr: topology === null ? null : routeIrProjection(topology),
    repoTopology: topology?.digest.telemetry ?? null,
  }
}

function routeIrProjection(t: SurfaceTopology): RouteIrProjection {
  const ir = t.openapiRoutes
  return {
    records: ir.records.length,
    filesScanned: ir.filesScanned,
    routeFiles: new Set(ir.records.map(r => r.sourceFile)).size,
    truncations: ir.truncated.length,
    parseFailures: ir.diagnostics.parseFailures,
    unresolvedPathRefs: ir.diagnostics.unresolvedPathRefs,
    incompleteBodies: ir.diagnostics.incompleteBodies,
    serverMountGaps: ir.diagnostics.serverMountGaps,
  }
}
