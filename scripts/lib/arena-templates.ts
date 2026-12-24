/**
 * Arena `--templates-json` wire-template seeds: a flat array, or a `{ <target>: [...] }` / `{ templates: [...] }` map
 * normalized into `RuntimeWireTemplate`s for one cell's `vault.listTemplates()`.
 */
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import type { RuntimeWireTemplate } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { ArenaUsageError } from './arena-cell-runtime.ts'

function normalizeTemplates(raw: unknown): RuntimeWireTemplate[] {
  if (!Array.isArray(raw)) return []
  const out: RuntimeWireTemplate[] = []
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue
    const rec = item as Record<string, unknown>
    const method = typeof rec.method === 'string' ? rec.method.toUpperCase() : 'GET'
    const rawPath = typeof rec.pathTemplate === 'string' ? rec.pathTemplate : rec.path
    const pathTemplate = typeof rawPath === 'string' ? rawPath : null
    if (!pathTemplate) continue
    out.push({
      method,
      pathTemplate,
      ...(typeof rec.opId === 'string' ? { opId: rec.opId } : {}),
      provenance: 'captured', // operator-recorded wire templates
    })
  }
  return out
}

/** Load optional wire template seeds for `target` from `--templates-json`. */
export function loadTemplatesForTarget(
  opts: { readonly templatesJson: string | null },
  target: string,
): RuntimeWireTemplate[] {
  if (!opts.templatesJson) return []
  const filePath = resolve(opts.templatesJson)
  if (!existsSync(filePath))
    throw new ArenaUsageError(`--templates-json not found: ${opts.templatesJson}`)
  const parsed: unknown = JSON.parse(readFileSync(filePath, 'utf8'))
  if (Array.isArray(parsed)) return normalizeTemplates(parsed)
  if (parsed && typeof parsed === 'object') {
    const rec = parsed as Record<string, unknown>
    if (Array.isArray(rec[target])) return normalizeTemplates(rec[target])
    if (Array.isArray(rec.templates)) return normalizeTemplates(rec.templates)
  }
  return []
}
