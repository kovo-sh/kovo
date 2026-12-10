/**
 * Advisory OpenAPI / YAML structural reader (grammar only, zero role or privilege guessing, zero policy-file dependencies):
 *   - `parseYamlSubset`: a minimal YAML subset (block maps / lists, flow lists, quoted / plain / block scalars);
 *   - `jsdocOpenApiDocs`: `@openapi` / `@swagger` JSDoc YAML blocks (swagger-jsdoc);
 *   - `readOpenApiSpecFiles`: standalone spec files under a repo root, bounded by the policy walk budget.
 * Role semantics live with the callers (`policy-schema-premises.ts`, `restricted-field-premises.ts`).
 */
import { lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import type { DataAccessObligationScanBudgets } from '../../run-safety-budgets.ts'
import { isSecretWorkspacePath } from '../../static-workspace-snapshot.ts'
import { orderRepoWalkEntries } from './data-access-obligations.ts'

/** A schema / spec source file (`ext` lower-cased with its dot). */
export interface SchemaFile {
  readonly rel: string
  readonly ext: string
  readonly text: string
}

/** Minimal YAML subset (block maps / lists, flow `[a, b]` lists, quoted / plain scalars): enough for OpenAPI `paths`. */
type Yaml = string | Yaml[] | { [k: string]: Yaml }
interface YLine {
  readonly ind: number
  readonly t: string
}
const unquote = (s: string): string => s.trim().replace(/^(['"])([\s\S]*)\1$/, '$2')
const yamlScalar = (s: string): Yaml =>
  /^\[[^\]]*\]$/.test(s.trim())
    ? s.trim().slice(1, -1).split(',').map(unquote).filter(Boolean)
    : unquote(s)
const YAML_KEY_RE = /^("[^"]*"|'[^']*'|[^\s"'#][^:#]*?)\s*:(?:\s+(.*))?$/
const YAML_BLOCK_SCALAR_RE = /^[|>][+-]?\d*[+-]?$/
/**
 * An inline value at line `i` plus its deeper-indented continuation lines (a `|` / `>` block scalar body or a multi-line
 * plain scalar). Consuming them keeps the parent block's indentation walk intact (BH21-03): leaving them behind would
 * end every enclosing block early and silently drop later sibling keys (`security: []`) and paths.
 */
function yamlInlineValue(ls: YLine[], i: number, ind: number, raw: string): [Yaml, number] {
  let n = i + 1
  while (n < ls.length && ls[n]!.ind > ind) n += 1
  const more = ls.slice(i + 1, n).map(l => l.t)
  if (YAML_BLOCK_SCALAR_RE.test(raw.trim()))
    return [more.join(raw.trim().startsWith('|') ? '\n' : ' '), n]
  return [more.length ? [unquote(raw), ...more].join(' ') : yamlScalar(raw), n]
}
function yamlBlock(ls: YLine[], i: number, ind: number): [Yaml, number] {
  if (ls[i]!.t === '-' || ls[i]!.t.startsWith('- ')) {
    const list: Yaml[] = []
    while (i < ls.length && ls[i]!.ind === ind && (ls[i]!.t === '-' || ls[i]!.t.startsWith('- '))) {
      const rest = ls[i]!.t.slice(1).trimStart()
      if (!rest) {
        if (ls[i + 1] && ls[i + 1]!.ind > ind) {
          const [v, n] = yamlBlock(ls, i + 1, ls[i + 1]!.ind)
          list.push(v)
          i = n
        } else i += 1
        continue
      }
      if (YAML_KEY_RE.test(rest)) {
        ls[i] = { ind: ind + ls[i]!.t.length - rest.length, t: rest }
        const [v, n] = yamlBlock(ls, i, ls[i]!.ind)
        list.push(v)
        i = n
        continue
      }
      const [v, n] = yamlInlineValue(ls, i, ind, rest)
      list.push(v)
      i = n
    }
    return [list, i]
  }
  const obj: { [k: string]: Yaml } = {}
  while (i < ls.length && ls[i]!.ind === ind) {
    const m = YAML_KEY_RE.exec(ls[i]!.t)
    if (!m) {
      i += 1
      continue
    }
    const key = unquote(m[1]!),
      next = ls[i + 1]
    if (m[2]) {
      const [v, n] = yamlInlineValue(ls, i, ind, m[2])
      obj[key] = v
      i = n
    } else if (next && (next.ind > ind || (next.ind === ind && next.t.startsWith('-')))) {
      const [v, n] = yamlBlock(ls, i + 1, next.ind)
      obj[key] = v
      i = n
    } else {
      obj[key] = ''
      i += 1
    }
  }
  return [obj, i]
}
export function parseYamlSubset(src: string): Yaml | undefined {
  const ls = src
    .split('\n')
    .map(l => l.replace(/\s+#.*$/, '').replace(/\t/g, '  '))
    .filter(l => l.trim() && !/^\s*#/.test(l) && !/^\s*(?:---|\.\.\.)\s*$/.test(l))
    .map(l => ({ ind: l.length - l.trimStart().length, t: l.trim() }))
  return ls.length ? yamlBlock(ls, 0, ls[0]!.ind)[0] : undefined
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
    const doc = parseYamlSubset(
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
