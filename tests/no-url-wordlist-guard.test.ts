/**
 * Static guard: URL-segment function-surface wordlists stay deleted from `src/server/` (C53-K2, SE-53-08).
 *
 * `FUNCTION_SURFACE_RE` (`oracle-invariants.ts`) and `ADMIN_FUNCTION_SURFACE_RE` (`evidence-provenance.ts`) marked
 * any `/admin`, `/roles`, `/manage`, ... route as a role-exclusive function and granted BFLA / disclosure-boundary
 * credit from route wording alone. Function-surface authority is now ONLY a `hostVerified: true` role premise bound to
 * the probe's exact method + route (`ImpactInput.verifiedRolePremise`). This guard bans both identifiers and any
 * regex literal re-encoding a privileged URL-segment wordlist (a path-separator anchor plus several of the deleted
 * vocabulary tokens), so a rename cannot resurrect the heuristic.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const SCAN_ROOT = join(ROOT, 'src/server')
const SOURCE_EXT = /\.(?:ts|mts|cts|js|mjs|cjs)$/
const BANNED_IDENTIFIERS: ReadonlySet<string> = new Set([
  'FUNCTION_SURFACE_RE',
  'ADMIN_FUNCTION_SURFACE_RE',
])
/** Vocabulary of the deleted wordlists besides `admin` (a literal needs `admin` + 2 of these + a path anchor). */
const WORDLIST_TOKENS = [
  'manage',
  'staff',
  'superuser',
  'backoffice',
  'impersonat',
  'privileged',
  'internal',
  'operator',
] as const
const MIN_EXTRA_TOKENS = 2
/**
 * Frozen pre-existing URL-segment wordlists outside the confirmation kernel (counts may only go down; a shrunk entry
 * must be pruned). Identifier hits are never baselined. `graph-coordinator.ts` `ROLE_PATH_RE` only orders advisory
 * coordinator scheduling (`isRoleExclusive`); its deletion is a separate stream outside this guard's lease.
 */
const LEGACY_WORDLIST_REGEXES: Readonly<Record<string, number>> = {
  'src/server/graph-coordinator.ts': 1,
}

function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(d => {
    const p = join(dir, d.name)
    if (d.isDirectory()) return d.name === 'node_modules' ? [] : sourceFiles(p)
    return SOURCE_EXT.test(d.name) && !d.name.endsWith('.d.ts') ? [p] : []
  })
}

/** True when a regex literal's text anchors on a URL path separator and names the privileged-surface vocabulary. */
function isUrlSegmentWordlistRegex(literal: string): boolean {
  const lower = literal.toLowerCase()
  if (!lower.includes('\\/') || !lower.includes('admin')) return false
  return WORDLIST_TOKENS.filter(t => lower.includes(t)).length >= MIN_EXTRA_TOKENS
}

interface Hit {
  readonly file: string
  readonly line: number
  readonly kind: 'identifier' | 'wordlist'
  readonly what: string
}

function scanFile(file: string): Hit[] {
  const text = readFileSync(file, 'utf8')
  const rel = relative(ROOT, file)
  const hits: Hit[] = []
  const hasIdent = [...BANNED_IDENTIFIERS].some(id => text.includes(id))
  const maybeWordlist = text.includes('\\/') && /admin/i.test(text)
  if (!hasIdent && !maybeWordlist) return hits
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true)
  const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const visit = (node: ts.Node): void => {
    if (ts.isIdentifier(node) && BANNED_IDENTIFIERS.has(node.text)) {
      hits.push({
        file: rel,
        line: lineOf(node),
        kind: 'identifier',
        what: `identifier ${node.text}`,
      })
    } else if (ts.isRegularExpressionLiteral(node) && isUrlSegmentWordlistRegex(node.text)) {
      hits.push({
        file: rel,
        line: lineOf(node),
        kind: 'wordlist',
        what: `URL-segment wordlist ${node.text}`,
      })
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return hits
}

test('src/server never resurrects FUNCTION_SURFACE_RE / ADMIN_FUNCTION_SURFACE_RE or a URL-segment role wordlist', () => {
  const hits = sourceFiles(SCAN_ROOT).flatMap(scanFile)
  const identifierHits = hits.filter(h => h.kind === 'identifier')
  assert.deepEqual(
    identifierHits.map(h => `${h.file}:${h.line} ${h.what}`),
    [],
    'FUNCTION_SURFACE_RE / ADMIN_FUNCTION_SURFACE_RE were deleted in C53-K2: gate function surfaces on a ' +
      'hostVerified role premise (ImpactInput.verifiedRolePremise), never URL wording.',
  )
  const counts = new Map<string, number>()
  for (const h of hits) if (h.kind === 'wordlist') counts.set(h.file, (counts.get(h.file) ?? 0) + 1)
  const files = new Set([...counts.keys(), ...Object.keys(LEGACY_WORDLIST_REGEXES)])
  const drift = [...files]
    .map(f => ({ f, actual: counts.get(f) ?? 0, allowed: LEGACY_WORDLIST_REGEXES[f] ?? 0 }))
    .filter(d => d.actual !== d.allowed)
  assert.deepEqual(
    drift.map(d => `${d.f}: ${d.actual} URL-segment wordlist regex(es), baseline ${d.allowed}`),
    [],
    'Route wording is never authority evidence. Above baseline: delete the new wordlist. Below baseline: prune ' +
      'LEGACY_WORDLIST_REGEXES. Offending literals:\n' +
      hits
        .filter(h => h.kind === 'wordlist')
        .map(h => `${h.file}:${h.line} ${h.what}`)
        .join('\n'),
  )
})

test('wordlist detector flags the deleted regex shapes and spares field-name and non-path regexes', () => {
  const deletedFunctionSurface =
    '/(?:^|\\/)(?:admin(?:istrator)?|internal|manage|management|staff|superuser|privileged|backoffice|' +
    'permissions?|roles?|grants?|scopes?|impersonate|feature[-_]?flags?)(?:\\/|$)/i'
  const deletedAdminSurface =
    '/\\/(?:admin|manage|staff|internal|system|superuser|operator|roles?|permissions?|grants?|impersonat)\\b/i'
  assert.equal(isUrlSegmentWordlistRegex(deletedFunctionSurface), true)
  assert.equal(isUrlSegmentWordlistRegex(deletedAdminSurface), true)
  // Field-name classifiers carry no path anchor; a lone `/admin` segment names no wordlist.
  assert.equal(isUrlSegmentWordlistRegex('/^(?:is_?admin|admin|impersonat\\w*)$/i'), false)
  assert.equal(isUrlSegmentWordlistRegex('/^\\/admin$/'), false)
})
