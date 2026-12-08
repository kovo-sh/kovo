/**
 * v11 Stage-Ablation seed surface (dev-only `kovo scan --seed-surface <json>` / `--seed-surface-only`).
 *
 * Seeded leads are DISCOVERY HINTS only: they enter the Lead Market as top-priority code-audit hypotheses at T=0 and
 * still need live brokered probing + the untouched confirmation kernel to confirm anything. Nothing here touches
 * verification, scope, or the kernel; origins outside the run's approved set are dropped (fail closed). The CLI arms a
 * run in-process before `Execution.start()`; the agentic turn source (`run-session-turn-sources.ts`) reads the armed
 * `only` flag to skip the pre-swarm floor stage.
 */

/** DoS bound on one seed surface (the ablation use case is 1-5 routes). */
export const MAX_SEED_SURFACE_LEADS = 32
export interface SeedSurfaceLead {
  readonly method: string; readonly path: string; readonly vulnClass: string
  readonly opId?: string; readonly origin?: string; readonly notes?: string
}
export interface SeedSurfaceConfig { readonly leads: readonly SeedSurfaceLead[]; readonly only: boolean }

const SEED_METHODS: ReadonlySet<string> = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'])
const SEED_KEYS: ReadonlySet<string> = new Set(['method', 'path', 'opId', 'vulnClass', 'origin', 'notes'])
const SEED_PATH_RE = /^\/(?!\/)[A-Za-z0-9._~!$&'()*+,;=:@%{}[\]/-]{0,511}$/
const SEED_CLASS_RE = /^[a-z][a-z0-9_]{1,63}$/
const SEED_OPID_RE = /^[A-Za-z0-9_.:/-]{1,200}$/

/** Strict, fail-closed seed-surface validator (unknown keys, bad paths / origins / classes all throw with the entry index). */
export function parseSeedSurfaceLeads(raw: unknown): SeedSurfaceLead[] {
  if (!Array.isArray(raw)) throw new Error('seed surface must be a JSON array of lead objects')
  if (raw.length === 0 || raw.length > MAX_SEED_SURFACE_LEADS) throw new Error(`seed surface must hold 1..${MAX_SEED_SURFACE_LEADS} leads (got ${raw.length})`)
  return raw.map((entry, i) => {
    const bad = (why: string): never => { throw new Error(`seed surface lead #${i}: ${why}`) }
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return bad('must be an object')
    const rec = entry as Record<string, unknown>
    const unknown = Object.keys(rec).filter(k => !SEED_KEYS.has(k))
    if (unknown.length > 0) bad(`unknown key(s) ${unknown.slice(0, 4).join(', ')} (allowed: ${[...SEED_KEYS].join(', ')})`)
    const str = (k: string, required: boolean): string | undefined => {
      const v = rec[k]
      if (v === undefined && !required) return undefined
      if (typeof v !== 'string' || v.trim().length === 0) return bad(`"${k}" must be a non-empty string`)
      return v.trim()
    }
    const method = str('method', true)!.toUpperCase()
    if (!SEED_METHODS.has(method)) bad(`unsupported method "${method}"`)
    const path = str('path', true)!
    if (!SEED_PATH_RE.test(path) || path.split('/').some(s => s === '.' || s === '..')) bad('"path" must be an origin-relative path template (no scheme, query, fragment, whitespace, or dot segments)')
    const vulnClass = str('vulnClass', true)!.toLowerCase()
    if (!SEED_CLASS_RE.test(vulnClass)) bad('"vulnClass" must be a snake_case class id')
    const opId = str('opId', false)
    if (opId !== undefined && !SEED_OPID_RE.test(opId)) bad('"opId" has unsupported characters')
    const notes = str('notes', false)
    if (notes !== undefined && notes.length > 500) bad('"notes" exceeds 500 characters')
    const originRaw = str('origin', false)
    let origin: string | undefined
    if (originRaw !== undefined) {
      let parsed: URL | null = null
      try { parsed = new URL(originRaw) } catch { /* rejected below */ }
      if (!parsed || (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || parsed.origin !== originRaw.replace(/\/$/, '').toLowerCase()) bad('"origin" must be a bare http(s) origin')
      origin = parsed!.origin.toLowerCase()
    }
    return { method, path, vulnClass, ...(opId ? { opId } : {}), ...(origin ? { origin } : {}), ...(notes ? { notes } : {}) }
  })
}

const SEED_SURFACE_REGISTRY = new Map<string, SeedSurfaceConfig>()
/** Arm a run's seed surface (in-process, before the engine starts); re-validates so no caller can smuggle an unchecked lead. */
export function armRunSeedSurface(runId: string, config: SeedSurfaceConfig): void {
  SEED_SURFACE_REGISTRY.set(runId, Object.freeze({ leads: Object.freeze(parseSeedSurfaceLeads(config.leads)), only: config.only === true }))
}
export function disarmRunSeedSurface(runId: string): void { SEED_SURFACE_REGISTRY.delete(runId) }
export function armedRunSeedSurface(runId: string): SeedSurfaceConfig | null { return SEED_SURFACE_REGISTRY.get(runId) ?? null }
