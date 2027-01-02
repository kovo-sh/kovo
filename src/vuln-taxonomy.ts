/**
 * Single canonical vulnerability-class taxonomy (`R3-11`).
 *
 * Authoritative source of truth for:
 *   - receipt/finding class -> canonical CWE, accepted CWE family, OWASP coverage cell, and
 *     reporting attribution (`label`, `impact`, `remediation`);
 *   - canonical class -> OWASP coverage cell map shared with `src/server/coverage-category.ts`;
 *   - derived CWE-family sets enforced by the semantic deduplication veto in `src/server/dedupe.ts`
 *     (derived directly from `VULN_TAXONOMY` with explicit documented veto exceptions — zero parallel
 *     hand-maintained CWE tables).
 *
 * Unknown receipt classes map explicitly to `'unclassified'` so they stay visible as a taxonomy
 * gap instead of silently falling through to `CWE-200` / `misconfig-exposure`.
 *
 * Keep this module browser-safe (zero `node:*` and zero `src/server/*` imports).
 */
import type { OwaspCategory } from './domain.ts'
import { normalizeCwe } from './finding-keys.ts'
import { DEDUPE_FAMILY_EXCEPTIONS, VULN_TAXONOMY } from './vuln-taxonomy-table.ts'
import {
  UNCLASSIFIED_TAXONOMY_KEY,
  type ReceiptCweFamily,
  type VulnProofAttribution,
  type VulnTaxonomyEntry,
} from './vuln-taxonomy-types.ts'

export { DEDUPE_FAMILY_EXCEPTIONS, VULN_TAXONOMY } from './vuln-taxonomy-table.ts'
export { UNCLASSIFIED_TAXONOMY_KEY } from './vuln-taxonomy-types.ts'
export type { DedupeFamilyException, ReceiptCweFamily, TaxonomyCategory, TaxonomyReviewScope, VulnProofAttribution, VulnTaxonomyEntry } from './vuln-taxonomy-types.ts'

function normalizeSnakeKey(raw: string): string {
  return raw.trim().toLowerCase().replace(/[\s/-]+/g, '_').replace(/_+/g, '_').replace(/^_|_$/g, '')
}

function normalizeKebabKey(raw: string): string {
  return raw.trim().toLowerCase().replace(/[\s_/]+/g, '-').replace(/-+/g, '-').replace(/^-|-$/g, '')
}

const TAXONOMY_BY_SNAKE_KEY: ReadonlyMap<string, VulnTaxonomyEntry> = (() => {
  const map = new Map<string, VulnTaxonomyEntry>()
  for (const entry of VULN_TAXONOMY) {
    map.set(normalizeSnakeKey(entry.id), entry)
    for (const alias of entry.aliases) {
      map.set(normalizeSnakeKey(alias), entry)
    }
  }
  return map
})()

/**
 * Canonical class -> OWASP coverage cell table derived directly from `VULN_TAXONOMY`
 * (kebab-case keys). Consumed by `src/server/coverage-category.ts` so coverage cells and
 * finding binding share a single authoritative mapping.
 */
export const CANONICAL_CLASS_TO_OWASP: Readonly<Record<string, OwaspCategory>> = (() => {
  const out: Record<string, OwaspCategory> = {}
  for (const entry of VULN_TAXONOMY) {
    out[normalizeKebabKey(entry.id)] = entry.owaspCategory
    for (const alias of entry.aliases) {
      out[normalizeKebabKey(alias)] = entry.owaspCategory
    }
  }
  return Object.freeze(out)
})()

const UNCLASSIFIED_CWE_FAMILY: ReceiptCweFamily = Object.freeze({
  cwe: UNCLASSIFIED_TAXONOMY_KEY,
  family: Object.freeze([]),
  category: UNCLASSIFIED_TAXONOMY_KEY,
  unclassified: true,
})

const UNCLASSIFIED_ATTRIBUTION: VulnProofAttribution = Object.freeze({
  label: 'unclassified finding',
  cwe: UNCLASSIFIED_TAXONOMY_KEY,
  category: UNCLASSIFIED_TAXONOMY_KEY,
  unclassified: true,
  impact: 'A verified security boundary violation occurred for a receipt class not yet mapped in the canonical taxonomy.',
  remediation: 'Review the verified transcript and classify this receipt class in src/vuln-taxonomy.ts before applying class-specific remediation.',
})

/** Registered taxonomy key (normalized id/alias) of a class label, or `null` when it is not a registered class. */
export function vulnTaxonomyKey(vulnClass: string | null | undefined): string | null {
  if (!vulnClass || typeof vulnClass !== 'string') return null
  const key = normalizeSnakeKey(vulnClass)
  return key && TAXONOMY_BY_SNAKE_KEY.has(key) ? key : null
}

/** Resolve any receipt/finding vulnerability class label to its canonical taxonomy entry. */
export function lookupVulnTaxonomy(vulnClass: string | null | undefined): VulnTaxonomyEntry | null {
  if (!vulnClass || typeof vulnClass !== 'string') return null
  const key = normalizeSnakeKey(vulnClass)
  if (!key) return null
  return TAXONOMY_BY_SNAKE_KEY.get(key) ?? null
}

/**
 * Resolve a receipt `vulnClass` into its canonical CWE, accepted CWE family, and OWASP cell.
 * Unknown classes map explicitly to `'unclassified'` (never silently to `CWE-200`).
 */
export function cweFamilyFromTaxonomy(vulnClass: string): ReceiptCweFamily {
  const entry = lookupVulnTaxonomy(vulnClass)
  if (!entry) return UNCLASSIFIED_CWE_FAMILY
  return {
    cwe: entry.canonicalCwe,
    family: entry.cweFamily,
    category: entry.owaspCategory,
    unclassified: false,
  }
}

/**
 * Resolve reporting attribution for a confirmed proof receipt class from `VULN_TAXONOMY`.
 * Unknown classes stay visible as `'unclassified'` instead of silently reporting `CWE-200`.
 */
export function attributionFromTaxonomy(vulnClass: string): VulnProofAttribution {
  const entry = lookupVulnTaxonomy(vulnClass)
  if (!entry) return UNCLASSIFIED_ATTRIBUTION
  return {
    label: entry.label,
    cwe: entry.canonicalCwe,
    category: entry.owaspCategory,
    unclassified: false,
    impact: entry.impact,
    remediation: entry.remediation,
  }
}

const CONCRETE_CWE_RE = /^CWE-[1-9]\d{0,4}$/

/** True iff `value` is a concrete normalized `CWE-<digits>` identifier. */
export function isConcreteCwe(value: string | null | undefined): boolean {
  if (!value || typeof value !== 'string') return false
  return CONCRETE_CWE_RE.test(value.trim().toUpperCase())
}

const DEDUPE_EXCEPTION_KEYS: ReadonlySet<string> = new Set(
  DEDUPE_FAMILY_EXCEPTIONS.map(ex => `${ex.entryId}::${ex.cwe.trim().toUpperCase()}`),
)

/**
 * Semantic dedupe CWE-family membership derived strictly from `VULN_TAXONOMY` (minus explicit
 * `DEDUPE_FAMILY_EXCEPTIONS`). Single source of truth: no separate hand-maintained CWE family map.
 */
export const DEDUPE_CWE_FAMILIES_BY_CWE: ReadonlyMap<string, ReadonlySet<string>> = (() => {
  const map = new Map<string, Set<string>>()
  const add = (cwe: string, family: string) => {
    const norm = cwe.trim().toUpperCase()
    if (!CONCRETE_CWE_RE.test(norm)) return
    let set = map.get(norm)
    if (!set) {
      set = new Set<string>()
      map.set(norm, set)
    }
    set.add(family)
  }
  for (const entry of VULN_TAXONOMY) {
    add(entry.canonicalCwe, entry.dedupeFamily)
    for (const memberCwe of entry.cweFamily) {
      const norm = memberCwe.trim().toUpperCase()
      if (DEDUPE_EXCEPTION_KEYS.has(`${entry.id}::${norm}`)) continue
      add(norm, entry.dedupeFamily)
    }
  }
  return map
})()

/** Return the derived taxonomy dedupe family set for a CWE, or `null` if unlisted in `VULN_TAXONOMY`. */
export function dedupeCweFamiliesFor(cwe: string | null | undefined): ReadonlySet<string> | null {
  if (!cwe) return null
  const normalized = normalizeCwe(cwe)
  if (!isConcreteCwe(normalized)) return null
  return DEDUPE_CWE_FAMILIES_BY_CWE.get(normalized) ?? null
}

// ---------------------------------------------------------------- resolution + display (single source)

/** Resolved canonical taxonomy view of a receipt / finding class (reporting only — never a verification input). */
export interface ResolvedVulnTaxonomy {
  readonly id: string
  readonly cwe: string
  readonly cweFamily: readonly string[]
  readonly owaspCategory: OwaspCategory
  /** Lower-case attribution label (`broken object-level authorization`). */
  readonly label: string
  /** Sentence-case label for titles and SARIF rule names (`Broken object-level authorization`). */
  readonly title: string
  /** Canonical OWASP coverage-cell title (`Broken Access Control`). */
  readonly categoryTitle: string
  readonly impact: string
  readonly remediation: string
}

/**
 * Resolve any class label (snake, kebab, or spaced) to its canonical taxonomy view, or `null` when the class is not
 * mapped. Consumers that persist a CWE must treat `null` as a visible taxonomy gap, never fabricate `CWE-200`.
 */
export function resolveVulnTaxonomy(vulnClass: string | null | undefined): ResolvedVulnTaxonomy | null {
  const entry = lookupVulnTaxonomy(vulnClass)
  if (!entry) return null
  return {
    id: entry.id,
    cwe: entry.canonicalCwe,
    cweFamily: entry.cweFamily,
    owaspCategory: entry.owaspCategory,
    label: entry.label,
    title: entry.label.charAt(0).toUpperCase() + entry.label.slice(1),
    categoryTitle: OWASP_CATEGORY_LABELS[entry.owaspCategory],
    impact: entry.impact,
    remediation: entry.remediation,
  }
}

/** Per-cell display vocabulary for the 11 OWASP coverage cells: report title, UI label, matrix letter, short chip. */
export interface OwaspCategoryMeta {
  readonly title: string
  readonly label: string
  readonly letter: string
  readonly short: string
}

/** Canonical OWASP coverage-cell display table, in coverage-matrix column order (letters A–K). */
export const OWASP_CATEGORY_META: Readonly<Record<OwaspCategory, OwaspCategoryMeta>> = Object.freeze({
  'auth-identity': { title: 'Auth & Identity', label: 'Auth & identity', letter: 'A', short: 'Auth' },
  'broken-access-control': { title: 'Broken Access Control', label: 'Access control', letter: 'B', short: 'Access' },
  'injection-input': { title: 'Injection & Input', label: 'Injection & input', letter: 'C', short: 'Injection' },
  'cors-client-side': { title: 'Browser & Client-Side', label: 'Browser & client-side', letter: 'D', short: 'Browser' },
  'misconfig-exposure': { title: 'Misconfiguration & Exposure', label: 'Misconfig & exposure', letter: 'E', short: 'Config' },
  'crypto-tls-transport': { title: 'Crypto, TLS & Transport', label: 'TLS & transport', letter: 'F', short: 'TLS' },
  'dns-takeover-infra': { title: 'DNS Takeover & Infra', label: 'DNS & infra', letter: 'G', short: 'DNS' },
  'ssrf-redirects': { title: 'SSRF & Redirects', label: 'SSRF & redirects', letter: 'H', short: 'SSRF' },
  'upload-storage': { title: 'Upload & Storage', label: 'Upload & storage', letter: 'I', short: 'Upload' },
  'business-logic-race': { title: 'Business Logic & Race', label: 'Logic & race', letter: 'J', short: 'Logic' },
  'llm-ai-security': { title: 'LLM & AI Security', label: 'LLM & AI', letter: 'K', short: 'LLM' },
})

/** Canonical OWASP coverage-cell titles (reports, SARIF, run summaries). */
export const OWASP_CATEGORY_LABELS: Readonly<Record<OwaspCategory, string>> = Object.freeze(
  Object.fromEntries(Object.entries(OWASP_CATEGORY_META).map(([id, meta]) => [id, meta.title])) as Record<OwaspCategory, string>,
)

const OWASP_SHORT_LABEL_BY_ID: ReadonlyMap<string, string> = new Map(Object.entries(OWASP_CATEGORY_META).map(([id, meta]) => [id, meta.label]))

/** Display labels for legacy grader-key categories and oracle ids persisted on `Finding.category`. */
export const CATEGORY_DISPLAY_LABELS: Readonly<Record<string, string>> = Object.freeze({
  rate_limit_bypass: 'Rate-limit bypass',
  unrestricted_upload: 'Unrestricted upload',
  vulnerable_component: 'Vulnerable component',
  cross_tenant_data_access: 'Cross-tenant data access',
  missing_authentication: 'Missing authentication',
  broken_object_level_authorization: 'Broken object-level authorization',
  signed_url_upload_policy: 'Signed-URL upload policy',
  xff_ratelimit_bypass: 'X-Forwarded-For rate-limit bypass',
  idor: 'IDOR',
  bola: 'Broken object-level authorization',
  xss: 'XSS',
  sqli: 'SQL injection',
  ssrf: 'SSRF',
  csrf: 'CSRF',
  xxe: 'XXE',
  ssti: 'Template injection',
  cors: 'CORS',
  jwt: 'JWT',
  oauth: 'OAuth',
})

/** Lower-case tokens rendered upper-case when humanizing snake/kebab-case labels. */
export const DISPLAY_ACRONYMS: ReadonlySet<string> = new Set(['api', 'jwt', 'xss', 'sql', 'ssrf', 'csrf', 'cors', 'idor', 'bola', 'xxe', 'ssti', 'url', 'ip', 'xff', 'dns', 'tls', 'llm', 'ai', 'saml', 'oidc', 'gcs', 's3', 'cve', 'rce'])

/**
 * Human label for a finding category: OWASP cell id → UI label (`broken-access-control` → `Access control`), known
 * class / grader key → curated label, other snake/kebab-case → sentence-cased words. Free text passes through.
 */
export function humanizeCategoryLabel(category: string | null | undefined): string {
  const c = (category ?? '').trim()
  if (!c) return '—'
  const owasp = OWASP_SHORT_LABEL_BY_ID.get(c)
  if (owasp) return owasp
  const curated = CATEGORY_DISPLAY_LABELS[c.toLowerCase()]
  if (curated) return curated
  if (!/[_-]/.test(c) || /\s/.test(c)) return c
  const words = c.split(/[_-]+/).filter(Boolean).map(w => (DISPLAY_ACRONYMS.has(w.toLowerCase()) ? w.toUpperCase() : w.toLowerCase()))
  if (!words.length) return c
  words[0] = words[0]!.charAt(0).toUpperCase() + words[0]!.slice(1)
  return words.join(' ')
}
