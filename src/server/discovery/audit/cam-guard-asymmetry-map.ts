/**
 * Turn-0 polyglot sibling-guard asymmetry map (`layer: discovery`): `/kovo-shared/ast-guard-asymmetry.txt`, a `$0`
 * pure projection of the run's ALREADY-published Track d `entrypoint-sink-index.jsonl` (the session static pass's ONE
 * policy walk + polyglot syntax IR: TS / JS, Python, Ruby, Go, Java, PHP, Rust); never a second walk or parse, so it
 * can never delay scan startup.
 *
 * Purely structural, zero wordlists: handlers group by their enclosing controller / router (the source file, plus the
 * class of a `Class.method` handler symbol). A group is asymmetric when >= 1 handler carries a policy-model role guard
 * (`policyGuards` non-empty, anchored by a same-file `guard` row: `--guard-anchor file:line`) and >= 1 sibling carries
 * none (`policyGuards: []`) whose registration chain adds nothing its guarded siblings lack (an extra chain entry may
 * be an unresolved guard: that sibling is withheld, fail closed toward silence). A degraded policy model
 * (`policyGuards: null`) is unknown, never "unguarded". Route and handler names are rendered verbatim, never read.
 *
 * Advisory leads only (never evidence, never a premise): a worker proves one with
 * `kovo-run --premise '<METHOD> <path>' --as <persona> --guard-anchor <file:line> --guard-scope sibling`, where the
 * host re-verifies the anchor. Groups render most-guarded first, bounded by the registered
 * `AST_GUARD_ASYMMETRY_MAX_BYTES` (omitted groups are counted in a trailer line and in the publication result).
 */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { AST_GUARD_ASYMMETRY_MAX_BYTES } from '../../core/budgets/run-safety-budgets-whitebox.ts'
import { SHARED_FILE_MODE, writeFileAtomic } from '../../core/scratch/shared-plane-files.ts'
import { ENTRYPOINT_SINK_INDEX_DOC } from '../surface-entrypoint-sink-index.ts'

/** The plane doc name (`/kovo-shared/ast-guard-asymmetry.txt`). */
export const AST_GUARD_ASYMMETRY_DOC = 'ast-guard-asymmetry.txt'

/** One publication: what the plane now holds (each kind is one `workspace.ast_guard_asymmetry.<kind>` counter). */
export type GuardAsymmetryPublication =
  | { readonly kind: 'no_index' }
  | { readonly kind: 'policy_degraded' }
  | { readonly kind: 'no_asymmetry' }
  | {
      readonly kind: 'published'
      readonly controllers: number
      readonly unguardedSiblings: number
      /** Groups past `AST_GUARD_ASYMMETRY_MAX_BYTES` (truncation telemetry; `0` = complete). */
      readonly omittedControllers: number
    }

interface Handler {
  readonly file: string
  readonly line: number
  readonly symbol: string
  readonly hint: string
  readonly chain: readonly string[]
}
interface GuardedHandler extends Handler {
  readonly anchor: string
  readonly roles: readonly string[]
  readonly guardKinds: readonly string[]
}
interface Controller {
  readonly key: string
  readonly guarded: readonly GuardedHandler[]
  readonly unguarded: readonly Handler[]
}
interface GuardRow {
  readonly file: string
  readonly line: number
  readonly symbol: string
  readonly roles: readonly string[]
}
/** One index entrypoint: `policyGuards: null` = the policy model degraded (unknown). */
type Entry = Handler & { readonly policyGuards: readonly string[] | null }
interface ParsedIndex {
  readonly entries: readonly Entry[]
  readonly guards: readonly GuardRow[]
  readonly truncated: boolean
}

const strs = (v: unknown): readonly string[] | null =>
  Array.isArray(v) && v.every(x => typeof x === 'string') ? (v as string[]) : null
const lastSeg = (s: string): string => s.slice(s.lastIndexOf('.') + 1)
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const byLine = (a: Handler, b: Handler): number => a.line - b.line || cmp(a.symbol, b.symbol)

/** `file:line` of an index row (the file part may itself hold `:` only before the last one). */
function located(at: unknown): { readonly file: string; readonly line: number } | null {
  if (typeof at !== 'string') return null
  const cut = at.lastIndexOf(':')
  const line = Number(at.slice(cut + 1))
  return cut > 0 && Number.isInteger(line) && line > 0 ? { file: at.slice(0, cut), line } : null
}

/** Parse the index JSONL (host-written: a malformed line throws, never skipped silently). */
function parseIndex(text: string): ParsedIndex {
  const entries: Entry[] = []
  const guards: GuardRow[] = []
  let truncated = false
  for (const raw of text.split('\n')) {
    if (raw.trim() === '') continue
    const row = JSON.parse(raw) as Record<string, unknown>
    if (row.kind === 'truncated') truncated = true
    if (row.kind !== 'entrypoint' && row.kind !== 'guard') continue
    const at = located(row.at)
    if (at === null || typeof row.symbol !== 'string')
      throw new Error(
        `${ENTRYPOINT_SINK_INDEX_DOC}: ${String(row.kind)} row without file:line / symbol`,
      )
    if (row.kind === 'guard') {
      guards.push({ ...at, symbol: row.symbol, roles: strs(row.roles) ?? [] })
      continue
    }
    const chain = strs(row.chain)
    if (typeof row.hint !== 'string' || chain === null)
      throw new Error(
        `${ENTRYPOINT_SINK_INDEX_DOC}: entrypoint row ${String(row.at)} without hint / chain`,
      )
    const policyGuards = row.policyGuards === null ? null : strs(row.policyGuards)
    if (policyGuards === null && row.policyGuards !== null)
      throw new Error(
        `${ENTRYPOINT_SINK_INDEX_DOC}: entrypoint row ${String(row.at)} without policyGuards`,
      )
    entries.push({ ...at, symbol: row.symbol, hint: row.hint, chain, policyGuards })
  }
  return { entries, guards, truncated }
}

/** The enclosing controller / router: the file, plus the class of a `Class.method` handler symbol. */
function controllerKey(e: Handler): string {
  const dot = e.symbol.lastIndexOf('.')
  return dot > 0 ? `${e.file} :: ${e.symbol.slice(0, dot)}` : e.file
}

/** Asymmetric controllers, most guarded siblings first (then most unguarded, then key). */
function asymmetricControllers(index: ParsedIndex): Controller[] {
  const groups = new Map<string, Entry[]>()
  for (const e of index.entries) {
    const k = controllerKey(e)
    groups.set(k, [...(groups.get(k) ?? []), e])
  }
  const out: Controller[] = []
  for (const [key, hs] of groups) {
    if (hs.some(h => h.policyGuards === null)) continue // degraded policy model: unknown, never unguarded
    const guarded: GuardedHandler[] = []
    for (const h of hs) {
      if ((h.policyGuards?.length ?? 0) === 0) continue
      const own = index.guards
        .filter(g => g.file === h.file && lastSeg(g.symbol) === lastSeg(h.symbol))
        .sort((a, b) => a.line - b.line)
      const first = own[0]
      if (first === undefined) continue // no anchor row (clipped by the index budget): nothing to cite
      const roles = [...new Set(own.flatMap(g => g.roles))].sort(cmp)
      guarded.push({
        ...h,
        anchor: `${first.file}:${first.line}`,
        roles,
        guardKinds: h.policyGuards ?? [],
      })
    }
    if (guarded.length === 0) continue
    const guardedChain = new Set(guarded.flatMap(g => g.chain))
    const unguarded = hs.filter(
      h => h.policyGuards?.length === 0 && h.chain.every(c => guardedChain.has(c)),
    )
    if (unguarded.length === 0) continue
    out.push({ key, guarded: guarded.sort(byLine), unguarded: unguarded.sort(byLine) })
  }
  return out.sort(
    (a, b) =>
      b.guarded.length - a.guarded.length ||
      b.unguarded.length - a.unguarded.length ||
      cmp(a.key, b.key),
  )
}

function renderController(c: Controller): string {
  const lines = [`## ${c.key} (${c.guarded.length} guarded / ${c.unguarded.length} unguarded)`]
  for (const g of c.guarded) {
    const roles = g.roles.length > 0 ? g.roles.join('|') : '-'
    lines.push(
      `  guarded   ${g.hint}  handler ${g.file}:${g.line}  roles=${roles} via ${g.guardKinds.join(',')}` +
        `  --guard-anchor ${g.anchor}`,
    )
  }
  const anchor = c.guarded[0]!.anchor
  for (const u of c.unguarded)
    lines.push(
      `  unguarded ${u.hint}  handler ${u.file}:${u.line}  chain=${u.chain.join(',') || '-'}` +
        `  sibling --guard-anchor ${anchor} --guard-scope sibling`,
    )
  return `${lines.join('\n')}\n`
}

/** The doc text within `maxBytes` (whole groups only; omitted groups counted in a trailer line). */
function renderMap(
  controllers: readonly Controller[],
  truncatedIndex: boolean,
  maxBytes: number,
): { readonly text: string; readonly omitted: number } {
  const unguarded = controllers.reduce((n, c) => n + c.unguarded.length, 0)
  const head =
    `# ${AST_GUARD_ASYMMETRY_DOC}: $0 structural sibling-guard asymmetry (advisory leads, never evidence)\n` +
    `# controllers=${controllers.length} unguarded_siblings=${unguarded}` +
    `${truncatedIndex ? ` (source ${ENTRYPOINT_SINK_INDEX_DOC} was truncated)` : ''}\n` +
    `# per controller / router: handlers with a policy-model role guard beside siblings with none (${ENTRYPOINT_SINK_INDEX_DOC})\n` +
    "# prove: kovo-run --premise '<METHOD> <path>' --as <persona> --guard-anchor <file:line> --guard-scope sibling\n"
  const trailerOf = (n: number): string =>
    `# …${n} controller(s) omitted (AST_GUARD_ASYMMETRY_MAX_BYTES); rows: jq on ${ENTRYPOINT_SINK_INDEX_DOC}\n`
  const reserve = Buffer.byteLength(trailerOf(controllers.length), 'utf8')
  let text = head
  let bytes = Buffer.byteLength(head, 'utf8')
  let kept = 0
  for (const c of controllers) {
    const block = renderController(c)
    const size = Buffer.byteLength(block, 'utf8')
    const last = kept === controllers.length - 1
    if (bytes + size + (last ? 0 : reserve) > maxBytes) break
    text += block
    bytes += size
    kept += 1
  }
  const omitted = controllers.length - kept
  return { text: omitted > 0 ? text + trailerOf(omitted) : text, omitted }
}

/**
 * Project the plane's published `entrypoint-sink-index.jsonl` into `<planeDir>/ast-guard-asymmetry.txt` (atomic, shared
 * mode). Writes only when >= 1 controller is asymmetric; a malformed index or a failed write throws.
 */
export function publishGuardAsymmetryMap(planeDir: string): GuardAsymmetryPublication {
  const source = join(planeDir, ENTRYPOINT_SINK_INDEX_DOC)
  if (!existsSync(source)) return { kind: 'no_index' }
  const index = parseIndex(readFileSync(source, 'utf8'))
  if (index.entries.length > 0 && index.entries.every(e => e.policyGuards === null))
    return { kind: 'policy_degraded' }
  const controllers = asymmetricControllers(index)
  if (controllers.length === 0) return { kind: 'no_asymmetry' }
  const map = renderMap(controllers, index.truncated, AST_GUARD_ASYMMETRY_MAX_BYTES)
  writeFileAtomic(join(planeDir, AST_GUARD_ASYMMETRY_DOC), map.text, SHARED_FILE_MODE)
  return {
    kind: 'published',
    controllers: controllers.length,
    unguardedSiblings: controllers.reduce((n, c) => n + c.unguarded.length, 0),
    omittedControllers: map.omitted,
  }
}
