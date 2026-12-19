/**
 * Contract-Change Diff Lint: kernel-manifest / parity-corpus membership, protected-file
 * classification, and commit-trailer parsing + per-ID trailer matching.
 */
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  GATE_TEST_EXACT,
  KERNEL_TEST_RE,
  hasProtectedTestTag,
  parseTestFileTags,
  readTestFileTags,
} from './test-tiers.ts'
import { loadKernelManifestStrict } from './gen-kernel-manifest.ts'
import type {
  ContractChangeHit,
  ParityCorpusCaseMeta,
  ParityCorpusCovers,
} from './contract-change-types.ts'

export const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

export const EXTENDED_CONTRACT_TEST_RE = /^tests\/(?:r2-|r3-|.*security).*\.test\.ts$/

const CONTRACT_CHANGE_TRAILER_RE = /^\s*Contract-change:\s*(.+)$/im
const CONTRACT_CHANGE_TRAILER_ALL_RE = /^\s*Contract-change:\s*(.+)$/gim
const PARITY_CASE_TRAILER_ALL_RE = /^\s*Parity-case:\s*(.+)$/gim
const KERNEL_CHANGE_TRAILER_ALL_RE = /^\s*Kernel-change:\s*(.+)$/gim
const REVIEWED_BY_TRAILER_ALL_RE = /^\s*Reviewed-by:\s*(.+)$/gim
const KERNEL_GATE_OVERRIDE_TRAILER_ALL_RE = /^\s*Kernel-gate-override:\s*(.+)$/gim

export const KERNEL_TEST_FILE_RE = /(?:\.test|\.spec)\.[^./]+$/i

export function normalizeRel(relPath: string): string {
  return relPath.replace(/\\/g, '/').replace(/^\.\//, '')
}

/**
 * Load the generated confirmation-kernel file manifest (`scripts/kernel-manifest.json`) — the single
 * authoritative membership source (W0-B). FAILS CLOSED: throws `KernelManifestError` when the
 * manifest is missing, unreadable, malformed, or empty (no regex / hardcoded fallback).
 */
export function loadKernelManifestFiles(rootDir: string = REPO_ROOT): ReadonlySet<string> {
  return loadKernelManifestStrict(rootDir).files
}

export function isConfirmationKernelFile(relPath: string, rootDir: string = REPO_ROOT): boolean {
  const norm = normalizeRel(relPath)
  if (/(?:\.test|\.spec)\.[^./]+$/i.test(norm)) return false
  return loadKernelManifestFiles(rootDir).has(norm)
}

export function isParityCorpusFile(relPath: string): boolean {
  const norm = normalizeRel(relPath)
  return norm.startsWith('tests/parity/corpus/') && norm.endsWith('.json')
}

export function parseCorpusCaseObject(raw: unknown, relFile: string): ParityCorpusCaseMeta | null {
  if (!raw || typeof raw !== 'object') return null
  const obj = raw as {
    id?: unknown
    side?: unknown
    covers?: { files?: unknown; classes?: unknown }
  }
  if (typeof obj.id !== 'string' || obj.id.trim().length === 0) return null
  const side = obj.side === 'tp' || obj.side === 'fp' || obj.side === 'retest' ? obj.side : null
  let covers: ParityCorpusCovers | undefined
  if (obj.covers && typeof obj.covers === 'object') {
    const files = Array.isArray(obj.covers.files)
      ? obj.covers.files
          .filter((f): f is string => typeof f === 'string' && f.trim().length > 0)
          .map(f => normalizeRel(f.trim()))
      : []
    const classes = Array.isArray(obj.covers.classes)
      ? obj.covers.classes
          .filter((c): c is string => typeof c === 'string' && c.trim().length > 0)
          .map(c => c.trim())
      : []
    covers = { files, classes }
  }
  return {
    id: obj.id.trim(),
    file: normalizeRel(relFile),
    side,
    ...(covers ? { covers } : {}),
  }
}

export function loadParityCorpusCases(
  rootDir: string = REPO_ROOT,
): Map<string, ParityCorpusCaseMeta> {
  const corpusDir = join(rootDir, 'tests', 'parity', 'corpus')
  const cases = new Map<string, ParityCorpusCaseMeta>()
  if (!existsSync(corpusDir)) return cases
  let files: string[]
  try {
    files = readdirSync(corpusDir)
      .filter(f => f.endsWith('.json'))
      .sort()
  } catch {
    return cases
  }
  for (const file of files) {
    try {
      const parsed = JSON.parse(readFileSync(join(corpusDir, file), 'utf8')) as unknown
      const meta = parseCorpusCaseObject(parsed, `tests/parity/corpus/${file}`)
      if (meta) cases.set(meta.id, meta)
    } catch {
      // Ignore unreadable/invalid JSON here; path-parity.test.ts validates corpus schema.
    }
  }
  return cases
}

export function loadParityCorpusIds(rootDir: string = REPO_ROOT): Set<string> {
  return new Set(loadParityCorpusCases(rootDir).keys())
}

export function parseParityCaseTrailers(commitMessages: string): string[] {
  const ids: string[] = []
  PARITY_CASE_TRAILER_ALL_RE.lastIndex = 0
  for (const m of commitMessages.matchAll(PARITY_CASE_TRAILER_ALL_RE)) {
    const raw = (m[1] ?? '').trim()
    if (!raw) continue
    const token = raw
      .split(/\s+/)[0]!
      .replace(/[,;:]+$/, '')
      .trim()
    if (token.length > 0) ids.push(token)
  }
  return ids
}

export function parseKernelChangeTrailers(commitMessages: string): string[] {
  const vals: string[] = []
  KERNEL_CHANGE_TRAILER_ALL_RE.lastIndex = 0
  for (const m of commitMessages.matchAll(KERNEL_CHANGE_TRAILER_ALL_RE)) {
    const raw = (m[1] ?? '').trim()
    if (raw.length > 0) vals.push(raw)
  }
  return vals
}

export function isKernelLooseningChange(commitMessages: string): boolean {
  return parseKernelChangeTrailers(commitMessages).some(v => /^loosening\b/i.test(v))
}

export function parseReviewedByTrailers(commitMessages: string): string[] {
  const vals: string[] = []
  REVIEWED_BY_TRAILER_ALL_RE.lastIndex = 0
  for (const m of commitMessages.matchAll(REVIEWED_BY_TRAILER_ALL_RE)) {
    const raw = (m[1] ?? '').trim()
    if (raw.length > 0) vals.push(raw)
  }
  return vals
}

/**
 * Parse audited operator override trailers (`Kernel-gate-override: <ticket> <reason>`).
 * Requires at least 2 tokens and >= 12 chars so trivial/empty overrides are rejected.
 */
export function parseKernelGateOverrideTrailers(commitMessages: string): string[] {
  const valid: string[] = []
  KERNEL_GATE_OVERRIDE_TRAILER_ALL_RE.lastIndex = 0
  for (const m of commitMessages.matchAll(KERNEL_GATE_OVERRIDE_TRAILER_ALL_RE)) {
    const raw = (m[1] ?? '').trim()
    const tokens = raw.split(/\s+/).filter(Boolean)
    if (raw.length >= 12 && tokens.length >= 2) {
      valid.push(raw)
    }
  }
  return valid
}

export function isGateOrKernelTestFile(
  relPath: string,
  opts?: { rootDir?: string; sourceText?: string },
): boolean {
  const norm = normalizeRel(relPath)
  if (
    GATE_TEST_EXACT.has(norm) ||
    KERNEL_TEST_RE.test(norm) ||
    EXTENDED_CONTRACT_TEST_RE.test(norm)
  ) {
    return true
  }
  if (!norm.startsWith('tests/') || !norm.endsWith('.test.ts')) return false
  const tags =
    opts?.sourceText !== undefined
      ? parseTestFileTags(opts.sourceText)
      : readTestFileTags(norm, opts?.rootDir ?? REPO_ROOT)
  return hasProtectedTestTag(tags)
}

export function isTunableSourceFile(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, '/').replace(/^\.\//, '')
  if (
    norm === 'scripts/benchmark-core.ts' ||
    norm === 'src/domain.ts' ||
    /^src\/domain\/[^/]+\.ts$/.test(norm)
  )
    return true
  if (!norm.startsWith('src/server/')) return false
  if (/(?:\.test|\.spec)\.[^./]+$/i.test(norm)) return false
  return norm.endsWith('.ts')
}

export function parseContractChangeTrailers(commitMessages: string): string[] {
  const trailers: string[] = []
  CONTRACT_CHANGE_TRAILER_ALL_RE.lastIndex = 0
  for (const m of commitMessages.matchAll(CONTRACT_CHANGE_TRAILER_ALL_RE)) {
    const val = (m[1] ?? '').trim()
    if (val.length >= 6) trailers.push(val)
  }
  return trailers
}

export function hasContractChangeTrailer(commitMessages: string): {
  present: boolean
  trailer: string | null
} {
  const m = CONTRACT_CHANGE_TRAILER_RE.exec(commitMessages)
  if (!m) return { present: false, trailer: null }
  const val = m[1]!.trim()
  if (val.length < 6) return { present: false, trailer: null }
  return { present: true, trailer: val }
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

function trailerMatchesHitId(trailer: string, hit: ContractChangeHit): boolean {
  if (hit.kind === 'tunable_constant_change' && hit.symbol) {
    const symRe = new RegExp(`(?<![A-Za-z0-9_$])${escapeRegExp(hit.symbol)}(?![A-Za-z0-9_$])`)
    return symRe.test(trailer)
  }
  const fileNorm = hit.file.replace(/\\/g, '/')
  const base = basename(fileNorm)
  const fileRe = new RegExp(`(?<![A-Za-z0-9_./-])${escapeRegExp(fileNorm)}(?![A-Za-z0-9_./-])`)
  const baseRe = new RegExp(`(?<![A-Za-z0-9_./-])${escapeRegExp(base)}(?![A-Za-z0-9_./-])`)
  return fileRe.test(trailer) || baseRe.test(trailer)
}

const EXPLICIT_TRAILER_TARGET_RE =
  /^(?:(tests\/[A-Za-z0-9_./-]+\.test\.ts)|([A-Z][A-Z0-9_]{3,})|((?:default|max)[A-Z][A-Za-z0-9]+))(?:\s*[:—–-]|\s)/

export function matchPerIdTrailers(
  hits: readonly ContractChangeHit[],
  trailers: readonly string[],
  mode: boolean | 'strict',
): { ok: boolean; missingIds: string[] } {
  // Deduplicate required IDs in encounter order.
  const hitById = new Map<string, ContractChangeHit>()
  for (const h of hits) {
    if (!hitById.has(h.id)) hitById.set(h.id, h)
  }
  const required = [...hitById.values()]
  if (required.length === 0) return { ok: true, missingIds: [] }
  if (trailers.length === 0) return { ok: false, missingIds: required.map(r => r.id) }

  // Backward-compatible single-ID allowance when `mode === true` (non-strict):
  // 1 changed ID + >=1 trailer passes UNLESS the trailer explicitly targets a DIFFERENT ID.
  if (mode === true && required.length === 1) {
    const onlyHit = required[0]!
    if (trailers.some(t => trailerMatchesHitId(t, onlyHit))) {
      return { ok: true, missingIds: [] }
    }
    const anyGeneric = trailers.some(t => !EXPLICIT_TRAILER_TARGET_RE.test(t.trim()))
    if (anyGeneric) return { ok: true, missingIds: [] }
    return { ok: false, missingIds: [onlyHit.id] }
  }

  // Strict per-ID matching (ALWAYS enforced when >1 distinct ID changed, or when mode === 'strict'):
  // Each distinct changed ID requires its own dedicated `Contract-change:` trailer line naming that ID.
  const usedTrailerIdx = new Set<number>()
  const missingIds: string[] = []
  for (const hit of required) {
    let matched = false
    for (let i = 0; i < trailers.length; i += 1) {
      if (usedTrailerIdx.has(i)) continue
      if (trailerMatchesHitId(trailers[i]!, hit)) {
        usedTrailerIdx.add(i)
        matched = true
        break
      }
    }
    if (!matched) missingIds.push(hit.id)
  }
  return { ok: missingIds.length === 0, missingIds }
}
