/**
 * Advisory OpenAPI structural reader (grammar only, zero role or privilege guessing, zero policy-file dependencies):
 *   - `jsdocOpenApiDocs`: `@openapi` / `@swagger` JSDoc YAML blocks (swagger-jsdoc), parsed by the shared bounded
 *     `parseJsonOrYaml` (YAML 1.2 engine; malformed / over-ceiling bodies fail closed to `null`, never a partial prefix);
 *   - `readOpenApiSpecFiles`: standalone spec files under a repo root, bounded by the policy walk budget.
 * Role semantics live with the callers (`policy-schema-premises.ts`, `restricted-field-premises.ts`).
 */
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import type { DataAccessObligationScanBudgets } from '../../run-safety-budgets.ts'
import { isSecretWorkspacePath } from '../../static-workspace-snapshot.ts'
import { parseJsonOrYaml } from '../providers/phase0/surface-parsers.ts'
import { orderRepoWalkEntries } from './data-access-obligations.ts'

/** A schema / spec source file (`ext` lower-cased with its dot). */
export interface SchemaFile {
  readonly rel: string
  readonly ext: string
  readonly text: string
}

export const isRec = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === 'object' && !Array.isArray(v)
const JSDOC_OPENAPI_RE =
  /\/\*\*((?:(?!\*\/)[\s\S])*?@(?:openapi|swagger)\b(?:(?!\*\/)[\s\S])*)\*\//g
/** `@openapi` / `@swagger` JSDoc YAML blocks (swagger-jsdoc): top-level path keys, or a full document with `paths`. */
export function jsdocOpenApiDocs(text: string): unknown[] {
  const out: unknown[] = []
  for (const m of text.matchAll(JSDOC_OPENAPI_RE)) {
    const body = m[1]!.split('\n').map(l => l.replace(/^\s*\*\s?/, ''))
    const doc = parseJsonOrYaml(
      body.slice(body.findIndex(l => /@(?:openapi|swagger)\b/.test(l)) + 1).join('\n'),
    )
    out.push(
      isRec(doc) && !doc.paths && Object.keys(doc).some(k => k.startsWith('/'))
        ? { paths: doc }
        : doc,
    )
  }
  return out
}
export const SPEC_TEXT_RE = /^\s*\{?\s*["']?(?:openapi|swagger)["']?\s*:/m

// Case-folded by caller; no /i and `-` kept out of \w* so separators are unambiguous (no ReDoS).
export const SPEC_NAME_RE = /(?:^|[._-])(?:openapi|swagger)(?:[._-]\w*)*\.(?:json|ya?ml)$/
const SPEC_SKIP_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  'vendor',
  'dist',
  'build',
  'coverage',
])
/**
 * Standalone OpenAPI spec files (`openapi.yaml`, `swagger.json`, `api.openapi.yml`) under `repoRoot`, which the source index
 * does not carry. Bounded by the policy walk budget (entries visited, depth, per-file and total bytes); `truncated` when hit.
 */
export function readOpenApiSpecFiles(
  repoRoot: string,
  walk: DataAccessObligationScanBudgets,
): { readonly files: SchemaFile[]; readonly truncated: boolean } {
  const files: SchemaFile[] = []
  let root: string,
    visited = 0,
    bytes = 0,
    truncated = false
  try {
    root = realpathSync(repoRoot)
  } catch {
    return { files, truncated }
  }
  const visit = (abs: string, rel: string, depth: number): void => {
    let names: string[]
    try {
      names = orderRepoWalkEntries(readdirSync(abs))
    } catch {
      return
    }
    for (const name of names) {
      if ((visited += 1) > walk.maxFiles || bytes >= walk.maxTotalBytes) {
        truncated = true
        return
      }
      if (name.startsWith('.') || SPEC_SKIP_DIRS.has(name)) continue
      const childAbs = join(abs, name),
        childRel = rel ? `${rel}/${name}` : name
      let st
      try {
        st = lstatSync(childAbs, { throwIfNoEntry: false })
      } catch {
        continue
      }
      if (!st || st.isSymbolicLink()) continue // never follow links out of the repo
      if (st.isDirectory()) {
        if (depth < walk.maxDepth) visit(childAbs, childRel, depth + 1)
        if (truncated) return
        continue
      }
      if (
        !SPEC_NAME_RE.test(name.toLowerCase()) ||
        !st.isFile() ||
        st.size > walk.maxFileBytes ||
        isSecretWorkspacePath(childRel)
      )
        continue
      try {
        const text = readFileSync(childAbs, 'utf8')
        bytes += text.length
        files.push({ rel: childRel, ext: name.slice(name.lastIndexOf('.')).toLowerCase(), text })
      } catch {
        /* unreadable */
      }
    }
  }
  visit(root, '', 0)
  return { files, truncated }
}
