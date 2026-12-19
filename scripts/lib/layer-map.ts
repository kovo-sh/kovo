/**
 * Layer-map schema (`scripts/layer-map.json`): types, minimal POSIX glob matching, and fail-closed
 * structural validation. TypeScript-compiler-free so `check-extension-footprint.ts --self-check`
 * stays well under 100ms; `check-layer-boundaries.ts` consumes the same loader for the DAG ratchet.
 */
import { readFileSync } from 'node:fs'

// ---------------------------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------------------------

export interface LayerDef {
  readonly rank?: number
  readonly globs: readonly string[]
  readonly description?: string
  readonly forbidNodeBuiltins?: boolean
  readonly purity?: 'strict'
  readonly dbWriter?: boolean
  readonly isolated?: boolean
  readonly fileAcyclic?: boolean
  /** Report only SCCs touching these globs while traversing the whole layer. */
  readonly fileAcyclicGlobs?: readonly string[]
  readonly sublayers?: Readonly<Record<string, SublayerDef>>
  readonly forbidDeclareModule?: readonly string[]
}

export interface SublayerDef {
  readonly rank: number
  readonly globs: readonly string[]
  readonly forbidPeerOracleImports?: boolean
}

export interface LayerAllow {
  readonly value: readonly string[]
  readonly typeOnly: readonly string[]
}

export interface SeamDef {
  readonly files: readonly string[]
  readonly registry: string
  readonly maxRegistryLines: number
  readonly secondaryRegistry?: string
  readonly description?: string
}

export interface WorkerProtocolRule {
  readonly file: string
  readonly typeOnlyImporters: readonly string[]
}

export interface LayerMap {
  readonly version: 1
  readonly layers: Readonly<Record<string, LayerDef>>
  readonly allow: Readonly<Record<string, LayerAllow>>
  readonly workerProtocol: WorkerProtocolRule
  readonly legacyAssign: Readonly<Record<string, string>>
  readonly entrypoints: readonly string[]
  readonly seams: Readonly<Record<string, SeamDef>>
  readonly fileCaps: { readonly default: number; readonly data: readonly string[] }
  readonly maxFlatServerFiles: number
}

export const REQUIRED_SEAMS = ['auth', 'discovery', 'verification', 'sandbox', 'provider'] as const
export const DEFAULT_LAYER_MAP = 'scripts/layer-map.json'

// ---------------------------------------------------------------------------------------------
// Globs
// ---------------------------------------------------------------------------------------------

const GLOB_CACHE = new Map<string, RegExp>()

/** Minimal POSIX glob: `**` spans segments, `*` / `?` stay within one segment, `{a,b}` alternation. */
export function globToRegExp(glob: string): RegExp {
  const cached = GLOB_CACHE.get(glob)
  if (cached) return cached
  let re = ''
  for (let i = 0; i < glob.length; i += 1) {
    const c = glob[i]!
    if (c === '*') {
      if (glob[i + 1] === '*') {
        const slash = glob[i + 2] === '/'
        re += slash ? '(?:.*/)?' : '.*'
        i += slash ? 2 : 1
      } else re += '[^/]*'
    } else if (c === '?') re += '[^/]'
    else if (c === '{') {
      const end = glob.indexOf('}', i)
      if (end < 0) throw new Error(`unbalanced '{' in glob '${glob}'`)
      re += `(?:${glob
        .slice(i + 1, end)
        .split(',')
        .map(escapeRe)
        .join('|')})`
      i = end
    } else re += escapeRe(c)
  }
  const out = new RegExp(`^${re}$`)
  GLOB_CACHE.set(glob, out)
  return out
}

function escapeRe(s: string): string {
  return s.replace(/[.+^${}()|[\]\\*?]/g, '\\$&')
}

export function matchesGlob(path: string, glob: string): boolean {
  return globToRegExp(glob).test(path)
}

export function matchesAnyGlob(path: string, globs: readonly string[]): boolean {
  return globs.some(g => matchesGlob(path, g))
}

export function isGlobPattern(s: string): boolean {
  return /[*?{]/.test(s)
}

// ---------------------------------------------------------------------------------------------
// Schema validation
// ---------------------------------------------------------------------------------------------

function isStringArray(v: unknown, nonEmpty = false): v is string[] {
  return (
    Array.isArray(v) &&
    v.every(x => typeof x === 'string' && x.trim() !== '') &&
    (!nonEmpty || v.length > 0)
  )
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function validGlob(g: string): boolean {
  if (g.startsWith('/') || g.split('/').includes('..')) return false
  try {
    globToRegExp(g)
    return true
  } catch {
    return false // malformed glob reported as a schema error by the caller
  }
}

/** Validate the seams section; returns human-readable errors (empty = valid). */
export function validateSeams(seams: unknown): string[] {
  const errors: string[] = []
  if (!isRecord(seams)) return ['seams: must be an object keyed by seam id']
  for (const id of REQUIRED_SEAMS)
    if (!(id in seams)) errors.push(`seams: missing required seam '${id}'`)
  for (const [id, raw] of Object.entries(seams)) {
    if (!isRecord(raw)) {
      errors.push(`seams.${id}: must be an object`)
      continue
    }
    if (!isStringArray(raw.files, true))
      errors.push(`seams.${id}.files: must be a non-empty array of glob strings`)
    else
      for (const g of raw.files)
        if (!validGlob(g)) errors.push(`seams.${id}.files: invalid glob '${g}'`)
    if (
      typeof raw.registry !== 'string' ||
      raw.registry.trim() === '' ||
      isGlobPattern(raw.registry) ||
      !validGlob(raw.registry)
    ) {
      errors.push(`seams.${id}.registry: must be a non-empty repo-relative file path`)
    }
    if (!Number.isInteger(raw.maxRegistryLines) || (raw.maxRegistryLines as number) <= 0) {
      errors.push(`seams.${id}.maxRegistryLines: must be a positive integer`)
    }
    if (
      raw.secondaryRegistry !== undefined &&
      (typeof raw.secondaryRegistry !== 'string' || isGlobPattern(raw.secondaryRegistry))
    ) {
      errors.push(`seams.${id}.secondaryRegistry: must be a repo-relative file path when present`)
    }
    for (const k of Object.keys(raw)) {
      if (
        !['files', 'registry', 'maxRegistryLines', 'secondaryRegistry', 'description'].includes(k)
      )
        errors.push(`seams.${id}: unknown key '${k}'`)
    }
  }
  return errors
}

function validateFileRules(raw: Record<string, unknown>, path: string, errors: string[]): void {
  for (const key of ['fileAcyclicGlobs', 'forbidDeclareModule'] as const) {
    const globs = raw[key]
    if (globs !== undefined && (!isStringArray(globs, true) || !globs.every(validGlob)))
      errors.push(`${path}.${key}: must be a non-empty array of valid globs`)
  }
  if (
    raw.fileAcyclic !== true &&
    (raw.fileAcyclicGlobs !== undefined || raw.sublayers !== undefined)
  )
    errors.push(`${path}: fileAcyclicGlobs and sublayers require fileAcyclic: true`)
  if (raw.sublayers === undefined) return
  if (!isRecord(raw.sublayers) || Object.keys(raw.sublayers).length === 0) {
    errors.push(`${path}.sublayers: must be a non-empty object`)
    return
  }
  const ranks = new Set<unknown>()
  for (const [name, sublayer] of Object.entries(raw.sublayers)) {
    const label = `${path}.sublayers.${name}`
    if (!isRecord(sublayer)) {
      errors.push(`${label}: must be an object`)
      continue
    }
    if (!isStringArray(sublayer.globs, true) || !sublayer.globs.every(validGlob))
      errors.push(`${label}.globs: must be a non-empty array of valid globs`)
    if (
      !Number.isInteger(sublayer.rank) ||
      (sublayer.rank as number) < 0 ||
      ranks.has(sublayer.rank)
    )
      errors.push(`${label}.rank: must be a unique non-negative integer in this layer`)
    ranks.add(sublayer.rank)
    if (
      sublayer.forbidPeerOracleImports !== undefined &&
      typeof sublayer.forbidPeerOracleImports !== 'boolean'
    )
      errors.push(`${label}.forbidPeerOracleImports: must be boolean`)
    for (const key of Object.keys(sublayer)) {
      if (!['rank', 'globs', 'forbidPeerOracleImports'].includes(key))
        errors.push(`${label}: unknown key '${key}'`)
    }
  }
}

function validateLayers(map: Record<string, unknown>, errors: string[]): string[] {
  if (!isRecord(map.layers) || Object.keys(map.layers).length === 0) {
    errors.push('layers: must be a non-empty object')
    return []
  }
  const names = Object.keys(map.layers)
  for (const [name, raw] of Object.entries(map.layers)) {
    if (!/^[a-z][a-z0-9-]*$/.test(name)) errors.push(`layers.${name}: invalid layer name`)
    if (!isRecord(raw)) {
      errors.push(`layers.${name}: must be an object`)
      continue
    }
    if (!isStringArray(raw.globs, true))
      errors.push(`layers.${name}.globs: must be a non-empty glob array`)
    else
      for (const g of raw.globs)
        if (!validGlob(g)) errors.push(`layers.${name}.globs: invalid glob '${g}'`)
    if (raw.rank !== undefined && (!Number.isInteger(raw.rank) || (raw.rank as number) < 0))
      errors.push(`layers.${name}.rank: must be a non-negative integer`)
    if (raw.rank === undefined && raw.isolated !== true)
      errors.push(`layers.${name}.rank: required unless the layer is isolated`)
    for (const flag of ['forbidNodeBuiltins', 'dbWriter', 'isolated', 'fileAcyclic'] as const) {
      if (raw[flag] !== undefined && typeof raw[flag] !== 'boolean')
        errors.push(`layers.${name}.${flag}: must be boolean`)
    }
    if (raw.purity !== undefined && raw.purity !== 'strict')
      errors.push(`layers.${name}.purity: only 'strict' is supported`)
    validateFileRules(raw, `layers.${name}`, errors)
  }
  return names
}

function validateAllow(
  map: Record<string, unknown>,
  names: readonly string[],
  errors: string[],
): void {
  if (!isRecord(map.allow)) {
    errors.push('allow: must be an object')
    return
  }
  const layers = map.layers as Record<string, LayerDef>
  for (const name of names)
    if (!(name in map.allow)) errors.push(`allow: missing entry for layer '${name}'`)
  for (const [from, raw] of Object.entries(map.allow)) {
    if (!names.includes(from)) {
      errors.push(`allow.${from}: unknown layer`)
      continue
    }
    if (!isRecord(raw) || !isStringArray(raw.value) || !isStringArray(raw.typeOnly)) {
      errors.push(`allow.${from}: must be { value: string[], typeOnly: string[] }`)
      continue
    }
    if (!raw.value.includes(from)) errors.push(`allow.${from}.value: must include its own layer`)
    for (const to of [...raw.value, ...raw.typeOnly]) {
      if (!names.includes(to)) {
        errors.push(`allow.${from}: references unknown layer '${to}'`)
        continue
      }
      if (to === from) continue
      if (layers[from]?.isolated || layers[to]?.isolated) {
        errors.push(`allow.${from}: isolated layers admit no cross-layer edge ('${to}')`)
        continue
      }
      const rf = layers[from]?.rank
      const rt = layers[to]?.rank
      if (rf !== undefined && rt !== undefined && rt >= rf)
        errors.push(`allow.${from} -> ${to}: target rank ${rt} must be strictly below ${rf} (DAG)`)
    }
    for (const to of raw.typeOnly)
      if (raw.value.includes(to))
        errors.push(`allow.${from}: '${to}' listed in both value and typeOnly`)
  }
}

/** Structural validation of a parsed layer map (version, layers, allow DAG, seams, caps, legacy map). */
export function validateLayerMap(raw: unknown): string[] {
  const errors: string[] = []
  if (!isRecord(raw)) return ['layer map: must be a JSON object']
  if (raw.version !== 1) errors.push('version: must be 1')
  const names = validateLayers(raw, errors)
  validateAllow(raw, names, errors)
  if (!isRecord(raw.legacyAssign)) errors.push('legacyAssign: must be an object')
  else
    for (const [k, v] of Object.entries(raw.legacyAssign)) {
      if (!validGlob(k)) errors.push(`legacyAssign: invalid path/glob '${k}'`)
      if (typeof v !== 'string' || !names.includes(v))
        errors.push(`legacyAssign.${k}: unknown layer '${String(v)}'`)
    }
  const wp = raw.workerProtocol
  if (!isRecord(wp) || typeof wp.file !== 'string' || !isStringArray(wp.typeOnlyImporters, true)) {
    errors.push('workerProtocol: must be { file: string, typeOnlyImporters: string[] }')
  }
  if (!isStringArray(raw.entrypoints, true))
    errors.push('entrypoints: must be a non-empty glob array')
  errors.push(...validateSeams(raw.seams))
  const caps = raw.fileCaps
  if (
    !isRecord(caps) ||
    !Number.isInteger(caps.default) ||
    (caps.default as number) <= 0 ||
    !isStringArray(caps.data)
  ) {
    errors.push('fileCaps: must be { default: positive integer, data: string[] }')
  }
  if (!Number.isInteger(raw.maxFlatServerFiles) || (raw.maxFlatServerFiles as number) < 0) {
    errors.push('maxFlatServerFiles: must be a non-negative integer')
  }
  return errors
}

export function loadLayerMap(path: string): LayerMap {
  const parsed = JSON.parse(readFileSync(path, 'utf8')) as unknown
  const errors = validateLayerMap(parsed)
  if (errors.length > 0)
    throw new Error(`${path}: invalid layer map:\n  - ${errors.join('\n  - ')}`)
  return parsed as LayerMap
}
