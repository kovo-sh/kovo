/**
 * Single raw `/kovo-scratch/surface.jsonl` writer: one JSON line per distinct operation the host knows about (open
 * coverage obligations, broker-captured wire templates, projected `/surface/` templates), with the verbatim
 * param-preserving path template, the `canonicalRoute` shape, the opId-aware family, the protocol, the LLM triage rank
 * (`llm-route-triage.ts`; `null` when unranked) and provenance.
 *
 * Raw host facts, not a ranking: operations are ordered by a stable lexical key only. The model filters and orders
 * them itself (`jq -c 'select(.rank != null)' surface.jsonl | sort_by(.rank)`, `rg '"method":"DELETE"'`). No item caps;
 * exact duplicates (same method + path template + opId) merge their provenance.
 */
import { writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import type {
  OpenFrontierSnapshot,
  RuntimeSurfaceTemplate,
  RuntimeWireTemplate,
} from '../ports/kovo-scan-runtime.ts'
import { canonicalRoute } from '../url/route-shape.ts'
import {
  byString,
  detectOperationProtocol,
  extractRouteFamily,
  type FamilyPriorityRanks,
  type OperationProtocol,
} from './obligation-priority.ts'

/** File name of the raw operation dump inside a worker's scratch dir. */
const SURFACE_JSONL_FILE = 'surface.jsonl'

/** Where the host learned about an operation. */
export type SurfaceOpSource = 'obligation' | 'wire' | 'surface:captured'

/** One raw operation line of `surface.jsonl`. */
export interface SurfaceJsonlOp {
  readonly method: string | null
  /** Verbatim path template (`/orgs/{orgId}/items/:itemId`), parameters preserved. */
  readonly pathTemplate: string
  /** `canonicalRoute` shape: placeholders verbatim, concrete id segments folded to `{id}`. */
  readonly shape: string
  readonly opId: string | null
  readonly protocol: OperationProtocol
  readonly family: string
  /** 0-based LLM triage rank of the family, `null` when unranked. */
  readonly rank: number | null
  readonly sources: readonly SurfaceOpSource[]
  /** Open (pending + blocked) coverage obligations on this exact operation. */
  readonly openObligations: number
  readonly exportName: string | null
}

export interface SurfaceJsonlInput {
  readonly frontier?: OpenFrontierSnapshot | null
  readonly wireTemplates?: readonly RuntimeWireTemplate[]
  readonly surfaceTemplates?: readonly RuntimeSurfaceTemplate[]
  readonly familyPriorityRanks?: FamilyPriorityRanks
}

interface OpAccumulator {
  readonly method: string | null
  readonly pathTemplate: string
  readonly opId: string | null
  readonly sources: Set<SurfaceOpSource>
  exportName: string | null
  openObligations: number
}

/** Every distinct operation, merged by exact identity, in stable lexical order (path, method, opId). */
export function collectSurfaceJsonlOps(input: SurfaceJsonlInput): SurfaceJsonlOp[] {
  const ops = new Map<string, OpAccumulator>()
  const add = (
    t: { readonly method?: string; readonly pathTemplate: string; readonly opId?: string },
    source: SurfaceOpSource,
  ): OpAccumulator | null => {
    if (!t.pathTemplate) return null
    const method = t.method?.trim().toUpperCase() || null
    const opId = t.opId?.trim() || null
    const key = JSON.stringify([method, t.pathTemplate, opId])
    let acc = ops.get(key)
    if (acc === undefined) {
      acc = {
        method,
        pathTemplate: t.pathTemplate,
        opId,
        sources: new Set(),
        exportName: null,
        openObligations: 0,
      }
      ops.set(key, acc)
    }
    acc.sources.add(source)
    return acc
  }
  for (const o of [...(input.frontier?.pending ?? []), ...(input.frontier?.blocked ?? [])]) {
    const acc = add(o, 'obligation')
    if (acc) acc.openObligations += 1
  }
  for (const t of input.wireTemplates ?? []) add(t, 'wire')
  for (const t of input.surfaceTemplates ?? []) {
    for (const s of t.sources) {
      const acc = add(t, `surface:${s}`)
      if (!acc) continue
      const exportName =
        'exportName' in t && typeof t.exportName === 'string' ? t.exportName.trim() : ''
      if (exportName) acc.exportName = exportName
    }
  }
  const ranks = input.familyPriorityRanks
  return [...ops.values()]
    .map((a): SurfaceJsonlOp => {
      const family = extractRouteFamily(a.pathTemplate, a.opId ?? undefined)
      return {
        method: a.method,
        pathTemplate: a.pathTemplate,
        shape: canonicalRoute(a.pathTemplate),
        opId: a.opId,
        protocol: detectOperationProtocol(a.pathTemplate, a.opId ?? undefined),
        family,
        rank: ranks?.get(family) ?? null,
        sources: [...a.sources].sort(byString),
        openObligations: a.openObligations,
        exportName: a.exportName,
      }
    })
    .sort(
      (a, b) =>
        byString(a.pathTemplate, b.pathTemplate) ||
        byString(a.method ?? '', b.method ?? '') ||
        byString(a.opId ?? '', b.opId ?? ''),
    )
}

/** One JSON object per line (newline-terminated), untruncated. */
function renderSurfaceJsonl(ops: readonly SurfaceJsonlOp[]): string {
  return ops.map(op => `${JSON.stringify(op)}\n`).join('')
}

/** Write `surface.jsonl` into `dir`; returns the host path and the number of operation lines written. */
export async function writeSurfaceJsonl(
  dir: string,
  ops: readonly SurfaceJsonlOp[],
): Promise<{ readonly path: string; readonly opsWritten: number }> {
  const path = join(dir, SURFACE_JSONL_FILE)
  await writeFile(path, renderSurfaceJsonl(ops))
  return { path, opsWritten: ops.length }
}
