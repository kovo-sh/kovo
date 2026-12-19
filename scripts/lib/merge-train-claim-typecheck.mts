/**
 * Typecheck blame for the merge train (GATE-FAIL-SOURCES b): branches that typecheck green alone break once a newer
 * <base> or a queued sibling joins them, and the tsc output already names the erroring files.
 *
 *   - `tscErrorFiles`: the erroring files of tsc `--pretty false` output (`<file>(<line>,<col>): error TS<n>: ...`).
 *     Fail closed: a diagnostic line without a relative file position, or no diagnostic at all, is `unparsable`.
 *   - `attributeTypecheckErrors`: each erroring file -> the ONE member whose diff (vs base) touches it; a missing-module
 *     diagnostic (TS2307 / TS2305 / TS2724) -> the ONE member deleting / renaming away the relative module it names.
 *     Any error no member owns, or one 2+ members own, keeps today's path (`kept`), never a guess.
 *   - Red merge-batch gates (typecheck and static-check findings) are attributed by merge-batch-static-findings.mts
 *     `redGateOwnership` on `tscErrorFiles` positions.
 *   - The queued recheck (merge-train-queued-recheck.mts): `foldTypecheckGroup` merges every mergeable queued ticket
 *     onto <base> as ONE tree (git plumbing), `groupTypecheckScript` typechecks it in the recheck batch through the
 *     repo's own entry (`scripts/lib/incremental-tsc.mts`: the gate's base-keyed warm buildinfo cache on that node,
 *     under the gate's tsc heap plan `worker-gate.sh --print-parallelism`), and `groupTypecheckVerdict` names the
 *     owners of its error files (a red <base> typecheck, or every member owning an error file, blames nobody).
 *     Owners are only candidates (`regate`): the REST of the group (folded again without them) is typechecked in a
 *     second batch, and `restTypecheckVerdict` settles them `STATIC_COLLISION` only on a green rest (batch-gate parity,
 *     merge-batch-static-findings `redGateOwnership`): a sibling that broke an owner's file keeps the rest red.
 * Every ejection note names the error files and the <base> sha / siblings the member conflicted with.
 */
import { isAbsolute, posix } from 'node:path'
import { assertNever, childVerdict, shellExit } from './merge-infra-verdict.mts'
import { shellQuote } from './pool-remote-run.mts'

/** tsc `--pretty false` diagnostic head: `<file>(<line>,<col>): error TS<code>: <message>`. */
const TSC_DIAGNOSTIC_RE = /^(.+?)\((\d+),(\d+)\): error TS\d+: /
const TSC_ERROR_TOKEN_RE = /\berror TS\d+\b/
/** tsc exit codes with diagnostics (1 outputs skipped, 2 outputs generated); anything else is no verdict. */
const TSC_ERROR_EXITS: readonly number[] = [1, 2]

export type TscErrorFiles =
  | {
      readonly kind: 'files'
      readonly files: readonly string[]
      readonly lines: ReadonlyMap<string, readonly string[]>
      /** Every diagnostic's position, in output order (merge-batch-static-findings line-level blame). */
      readonly at: ReadonlyArray<{ readonly file: string; readonly line: number }>
    }
  | { readonly kind: 'unparsable'; readonly reason: string }

const short = (sha: string) => sha.slice(0, 12)

/** The erroring files (repo-relative, sorted) of tsc output, each with its diagnostic lines. Pure. */
export function tscErrorFiles(output: string): TscErrorFiles {
  const lines = new Map<string, string[]>()
  const at: Array<{ file: string; line: number }> = []
  for (const raw of output.split('\n')) {
    const line = raw.replace(/\r$/, '')
    if (!TSC_ERROR_TOKEN_RE.test(line)) continue
    const m = TSC_DIAGNOSTIC_RE.exec(line)
    const file = m?.[1]
    if (!m || !file)
      return {
        kind: 'unparsable',
        reason: `tsc diagnostic without a file position: ${line.trim()}`,
      }
    if (isAbsolute(file) || file.split(/[\\/]/).includes('..'))
      return { kind: 'unparsable', reason: `tsc diagnostic outside the repo: ${file}` }
    lines.set(file, [...(lines.get(file) ?? []), line.trim()])
    at.push({ file, line: Number(m[2]) })
  }
  if (!lines.size) return { kind: 'unparsable', reason: 'no tsc error diagnostic in the output' }
  return { kind: 'files', files: [...lines.keys()].sort(), lines, at }
}

/** A group member, the files its diff (vs base) touches, and the paths it deletes or renames away. */
export interface TypecheckMember<M> {
  readonly member: M
  readonly name: string
  readonly touched: ReadonlySet<string>
  readonly deleted: ReadonlySet<string>
}
export type TypecheckBlame<M> =
  | {
      readonly kind: 'eject'
      readonly owners: ReadonlyArray<{ readonly member: M; readonly files: readonly string[] }>
    }
  | { readonly kind: 'kept'; readonly reason: string }

/**
 * tsc missing-module / missing-export diagnostics (`TS2307 Cannot find module './x.ts'`, `TS2305 Module '"./x.ts"'
 * has no exported member`, `TS2724 '"./x.ts"' has no exported member named`): the module specifier they quote.
 */
const MISSING_MODULE_RE =
  /error TS(?:2307|2305|2724): (?:Cannot find module |Module )?'"?([^'"]+)"?'/
/** TypeScript's emitted-extension -> source-extension substitutions for a relative specifier. */
const SOURCE_EXTS: ReadonlyArray<readonly [string, readonly string[]]> = [
  ['.js', ['.ts', '.tsx', '.d.ts']],
  ['.jsx', ['.tsx']],
  ['.mjs', ['.mts', '.d.mts']],
  ['.cjs', ['.cts', '.d.cts']],
]
const RESOLVED_EXT_RE = /\.(?:[cm]?[jt]sx?|json)$/

/** The repo paths a relative specifier of `importer` may resolve to (TS module resolution candidates). Pure. */
function specifierCandidates(importer: string, specifier: string): readonly string[] {
  if (!specifier.startsWith('./') && !specifier.startsWith('../')) return []
  const target = posix.normalize(posix.join(posix.dirname(importer), specifier))
  if (target.startsWith('../') || posix.isAbsolute(target)) return []
  const out = [target]
  for (const [emitted, sources] of SOURCE_EXTS)
    if (target.endsWith(emitted))
      out.push(...sources.map(e => target.slice(0, -emitted.length) + e))
  if (!RESOLVED_EXT_RE.test(target))
    for (const e of ['.ts', '.tsx', '.mts', '.d.ts', '/index.ts', '/index.tsx'])
      out.push(target + e)
  return out
}

/**
 * The ONE member whose diff deletes / renames away the module a missing-module diagnostic of `importer` names, `none`
 * (not such a diagnostic, an unresolvable specifier, or no deleter) or `ambiguous` (2+ deleters). Pure.
 */
function deletionOwner<M>(
  importer: string,
  diagnostic: string,
  members: readonly TypecheckMember<M>[],
): TypecheckMember<M> | 'none' | 'ambiguous' {
  const spec = MISSING_MODULE_RE.exec(diagnostic)?.[1]
  if (!spec) return 'none'
  const paths = specifierCandidates(importer, spec)
  const deleters = members.filter(m => paths.some(p => m.deleted.has(p)))
  return deleters.length === 0 ? 'none' : deleters.length === 1 ? deleters[0]! : 'ambiguous'
}

/**
 * Every error diagnostic -> exactly one member; else `kept` (today's path). A missing-module diagnostic belongs to the
 * ONE member deleting / renaming away the module it names (the importer is often a <base> file nobody touched); any
 * other diagnostic belongs to the ONE member touching its file. Zero or 2+ candidates keep the group. Pure.
 */
export function attributeTypecheckErrors<M>(
  errors: Extract<TscErrorFiles, { kind: 'files' }>,
  members: readonly TypecheckMember<M>[],
): TypecheckBlame<M> {
  if (!errors.files.length) return { kind: 'kept', reason: 'no error file' }
  const owned = new Map<TypecheckMember<M>, string[]>()
  const own = (m: TypecheckMember<M>, f: string) => {
    const fs = owned.get(m) ?? []
    if (!fs.includes(f)) owned.set(m, [...fs, f])
  }
  for (const f of errors.files) {
    for (const diagnostic of errors.lines.get(f) ?? []) {
      const deleter = deletionOwner(f, diagnostic, members)
      if (deleter === 'ambiguous')
        return { kind: 'kept', reason: `the module ${f} imports is deleted by 2+ members` }
      if (deleter !== 'none') {
        own(deleter, f)
        continue
      }
      const owners = members.filter(m => m.touched.has(f))
      if (owners.length === 0) return { kind: 'kept', reason: `no member touches ${f}` }
      if (owners.length > 1)
        return { kind: 'kept', reason: `${f} touched by ${owners.map(o => o.name).join(',')}` }
      own(owners[0]!, f)
    }
  }
  return { kind: 'eject', owners: [...owned].map(([m, fs]) => ({ member: m.member, files: fs })) }
}

/** The conflict summary of an ejected member: its error files and the <base> sha / siblings it was merged with. */
function ejectionNote(
  files: readonly string[],
  baseSha: string,
  siblings: readonly string[],
): string {
  const sibs = siblings.length ? ` + sibling(s) ${siblings.join(',')}` : ''
  return `typecheck errors in ${files.join(',')} merged with ${short(baseSha)}${sibs}`
}

// --- Queued recheck: ONE typecheck of <base> + every mergeable queued ticket ------------------------------------

/** A queued ticket of the recheck batch: its batch id, merged commit (onto <base>) and touched files. */
export interface RecheckTicket {
  readonly id: string
  readonly branch: string
  readonly sha: string
  readonly rev: string
  readonly files: readonly string[]
  /** Paths its diff (merge base..branch, no rename detection) deletes: a rename's source is deleted too. */
  readonly deleted: readonly string[]
  /** Generated-JSON paths left conflicted in `rev` (merge-tree markers): never part of the typecheck tree. */
  readonly conflicted: readonly string[]
}
/** The combined tree: `rev` = <base> + `members` (a ticket conflicting with the members so far is left out). */
export interface TypecheckGroup {
  readonly rev: string
  readonly members: readonly RecheckTicket[]
  readonly left: ReadonlyArray<{ readonly id: string; readonly reason: string }>
}
type GitPlumbing = (args: readonly string[]) => {
  readonly status: number | null
  readonly out: string
  readonly err: string
}

/**
 * Merge every typecheckable ticket's merged commit into ONE commit on `mainSha` (successive `merge-tree`, merge base =
 * <base>); null when no ticket is typecheckable. A merge-tree run that is neither clean nor conflicted throws.
 */
export function foldTypecheckGroup(
  git: GitPlumbing,
  mainSha: string,
  tickets: readonly RecheckTicket[],
): TypecheckGroup | null {
  const members: RecheckTicket[] = []
  const left: Array<{ id: string; reason: string }> = []
  let rev = ''
  for (const t of tickets) {
    if (t.conflicted.length) {
      left.push({ id: t.id, reason: `generated-JSON conflict in ${t.conflicted.join(',')}` })
      continue
    }
    if (!rev) {
      rev = t.rev
      members.push(t)
      continue
    }
    const m = git(['merge-tree', '--write-tree', '--name-only', '--no-messages', rev, t.rev])
    const [tree, ...paths] = m.out.split('\n').filter(Boolean)
    if (m.status === 1) {
      left.push({ id: t.id, reason: `conflicts with queued siblings in ${paths.join(',')}` })
      continue
    }
    if (m.status !== 0 || !tree)
      throw new Error(`git merge-tree (typecheck group) rc=${m.status}: ${m.err}`)
    const c = git([
      'commit-tree',
      tree,
      '-p',
      mainSha,
      '-m',
      `queued recheck typecheck group + ${t.branch}`,
    ])
    if (c.status !== 0 || !c.out)
      throw new Error(`git commit-tree (typecheck group) rc=${c.status}: ${c.err}`)
    rev = c.out
    members.push(t)
  }
  return members.length ? { rev, members, left } : null
}

/** stdin = `worker-gate.sh --print-parallelism` JSON; stdout = its tsc heap (MB), empty when the gate inherits one. */
const HEAP_PLAN_JS =
  "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{" +
  "const h=JSON.parse(s.trim().split('\\n').pop()).tscHeapMb;" +
  "if(h!==null&&!Number.isSafeInteger(h))throw new Error('tscHeapMb '+h);process.stdout.write(h===null?'':String(h))})"

/**
 * Batch-script lines (after the per-ticket checks; `f` / `r` / `$N` / `$M` from the recheck's `batchScript`): load
 * the group tree, typecheck it through the tree's own `scripts/lib/incremental-tsc.mts` (warm per-node cache) under
 * the gate's tsc heap plan; on a red group, typecheck <base> itself. Frames `tsc:<group|base>[:load|:absent|:heap|
 * :secs]`. `side = 'rest'` (the second batch: the group without its candidate owners) typechecks only that tree,
 * frames `tsc:rest[...]`. A tree without `tsconfig.json` / the entry / the gate reports `:absent` (nothing to typecheck).
 * `$GTC` / `$RTC` keep the group / rest tsc exit (`x`: not run) for the static step (merge-train-group-precheck.mts).
 */
export function groupTypecheckScript(rev: string, side: 'group' | 'rest'): string[] {
  const run =
    side === 'group'
      ? [
          'GTC=x',
          `if r tsc:group:load git read-tree -u --reset ${shellQuote(rev)}; then t group; tc=$?; GTC=$tc`,
          '  case "$tc" in 1|2) r tsc:base:load git read-tree -u --reset "$M" && t base ;; esac',
          'fi',
        ]
      : [
          'RTC=x',
          `if r tsc:rest:load git read-tree -u --reset ${shellQuote(rev)}; then t rest; RTC=$?; fi`,
        ]
  return [
    `TH=${shellQuote(HEAP_PLAN_JS)}`,
    't() {',
    '  if [ ! -f tsconfig.json ] || [ ! -f scripts/lib/incremental-tsc.mts ] || [ ! -f scripts/worker-gate.sh ]; then',
    `    f "tsc:$1:absent" 0 ''; return 0; fi`,
    '  h=$(bash scripts/worker-gate.sh --print-parallelism | "$N" -e "$TH" 2>&1); hc=$?',
    '  if [ "$hc" -ne 0 ]; then f "tsc:$1:heap" "$hc" "$h"; return 0; fi',
    '  no="${NODE_OPTIONS:-}"; [ -z "$h" ] || no="${no:+$no }--max-old-space-size=$h"',
    '  s=$SECONDS',
    '  r "tsc:$1" env NODE_OPTIONS="$no" KOVO_GATE_BASE_REF="$M" "$N" scripts/lib/incremental-tsc.mts; tc=$?',
    '  f "tsc:$1:secs" 0 "$((SECONDS - s))"; return "$tc"',
    '}',
    ...run,
  ]
}

/** One recorded batch frame (merge-train-queued-recheck `Frame`). */
export type FrameRead = (
  key: string,
) => { readonly rc: number; readonly output: string } | 'duplicate' | undefined
type TscRun =
  | { readonly kind: 'absent' }
  | { readonly kind: 'pass'; readonly secs: number | null }
  | { readonly kind: 'fail'; readonly secs: number | null; readonly output: string }
  | { readonly kind: 'error'; readonly detail: string }

/** One side's (`group` / `base`) recorded typecheck. Missing / duplicate / signaled frames are `error`. */
function tscRun(read: FrameRead, side: 'group' | 'base' | 'rest'): TscRun {
  const frame = (key: string) => {
    const f = read(key)
    return f === 'duplicate' ? { rc: -1, output: `${key}: duplicate result frame` } : f
  }
  const load = frame(`tsc:${side}:load`)
  if (load?.rc !== 0)
    return { kind: 'error', detail: `tsc:${side}:load: ${load?.output ?? 'no result frame'}` }
  if (read(`tsc:${side}:absent`) !== undefined) return { kind: 'absent' }
  const heap = frame(`tsc:${side}:heap`)
  if (heap) return { kind: 'error', detail: `tsc heap plan failed (rc=${heap.rc}): ${heap.output}` }
  const tsc = frame(`tsc:${side}`)
  if (!tsc) return { kind: 'error', detail: `tsc:${side}: no result frame` }
  const raw = frame(`tsc:${side}:secs`)?.output ?? ''
  const secs = /^\d+$/.test(raw) ? Number(raw) : null
  const v = childVerdict(shellExit(tsc.rc), `tsc:${side}`, code =>
    code === 0 ? ('pass' as const) : TSC_ERROR_EXITS.includes(code) ? ('fail' as const) : null,
  )
  if (v.kind === 'inconclusive') return { kind: 'error', detail: `${v.detail}: ${tsc.output}` }
  return v.value === 'pass' ? { kind: 'pass', secs } : { kind: 'fail', secs, output: tsc.output }
}

/** The group typecheck's outcome; `secs` = its added wall time (the group run only; null when unmeasured). */
export type GroupTypecheck =
  | { readonly kind: 'none'; readonly reason: string }
  | { readonly kind: 'pass'; readonly secs: number | null }
  | {
      readonly kind: 'eject'
      readonly secs: number | null
      /** Ticket id -> its STATIC_COLLISION detail (error files, conflicting <base> / siblings, diagnostics). */
      readonly ejected: ReadonlyMap<string, string>
    }
  | { readonly kind: 'kept'; readonly secs: number | null; readonly reason: string }
  | { readonly kind: 'error'; readonly detail: string }
  | RestRegate

/**
 * A red group whose error files each have ONE owning member (not every member): candidates only, until the `rest`
 * (the group without them, folded again by `foldTypecheckGroup`) typechecks green (`restTypecheckVerdict`).
 */
export interface RestRegate {
  readonly kind: 'regate'
  readonly secs: number | null
  /** Candidate ticket id -> its STATIC_COLLISION detail, settled only on a green rest. */
  readonly ejected: ReadonlyMap<string, string>
  readonly owners: readonly RecheckTicket[]
  readonly rest: readonly RecheckTicket[]
  /** Static checks (registry labels) the rest must also pass; empty for a typecheck-only regate. */
  readonly checks: readonly string[]
}
/** The group typecheck once any rest re-check settled: what each ticket's verdict reads. */
export type SettledTypecheck = Exclude<GroupTypecheck, RestRegate>

/** Settle the group typecheck from the batch frames. Pure. */
export function groupTypecheckVerdict(
  read: FrameRead,
  group: TypecheckGroup | null,
  mainSha: string,
): GroupTypecheck {
  if (!group) return { kind: 'none', reason: 'no typecheckable queued ticket' }
  const run = tscRun(read, 'group')
  switch (run.kind) {
    case 'absent':
      return {
        kind: 'none',
        reason: 'merged tree has no tsconfig.json / incremental-tsc / worker-gate entry',
      }
    case 'error':
    case 'pass':
      return run
    case 'fail':
      break
    default:
      return assertNever(run)
  }
  const kept = (reason: string): GroupTypecheck => ({ kind: 'kept', secs: run.secs, reason })
  const base = tscRun(read, 'base')
  if (base.kind === 'error') return base
  if (base.kind !== 'pass') return kept(`typecheck of ${short(mainSha)} itself: ${base.kind}`)
  const errors = tscErrorFiles(run.output)
  if (errors.kind === 'unparsable') return kept(errors.reason)
  const members = group.members.map(t => ({
    member: t,
    name: t.branch,
    touched: new Set(t.files),
    deleted: new Set(t.deleted),
  }))
  const blame = attributeTypecheckErrors(errors, members)
  if (blame.kind === 'kept') return kept(blame.reason)
  const owners = blame.owners.map(o => o.member)
  const rest = group.members.filter(m => !owners.includes(m))
  if (!rest.length) return kept('every member owns a typecheck error file')
  const ejected = new Map<string, string>()
  for (const { member: t, files } of blame.owners) {
    const sibs = group.members.filter(m => m !== t).map(m => `${m.branch}@${short(m.sha)}`)
    const diagnostics = files.flatMap(f => errors.lines.get(f) ?? [])
    ejected.set(t.id, `${ejectionNote(files, mainSha, sibs)}:\n${diagnostics.join('\n')}`)
  }
  return { kind: 'regate', secs: run.secs, ejected, owners, rest, checks: [] }
}

/** The rest re-check of a `regate`: its batch's frames, or why it never ran (fold / placement / transport). */
export type RestTypecheckRun =
  | { readonly kind: 'ran'; readonly read: FrameRead }
  | { readonly kind: 'unchecked'; readonly reason: string }
/** `green` ejects the candidates; `red` / `error` / `unchecked` keep everyone (the gate decides). */
export type RestOutcome = 'green' | 'red' | 'error' | 'unchecked'

/** Settle a `regate` from the rest's typecheck: eject only on a green rest, else `kept`. Pure. */
export function restTypecheckVerdict(
  regate: RestRegate,
  rest: RestTypecheckRun,
): { readonly outcome: RestOutcome; readonly tc: SettledTypecheck } {
  const without = regate.owners.map(o => o.branch).join(',')
  const kept = (outcome: RestOutcome, why: string) => ({
    outcome,
    tc: { kind: 'kept' as const, secs: regate.secs, reason: `rest without ${without} ${why}` },
  })
  if (rest.kind === 'unchecked') return kept('unchecked', `not re-typechecked: ${rest.reason}`)
  const run = tscRun(rest.read, 'rest')
  switch (run.kind) {
    case 'pass': {
      const secs = regate.secs === null || run.secs === null ? null : regate.secs + run.secs
      return { outcome: 'green', tc: { kind: 'eject', secs, ejected: regate.ejected } }
    }
    case 'fail':
      return kept('red', 'still fails the typecheck (a sibling broke the error files)')
    case 'error':
      return kept('error', `re-typecheck failed: ${run.detail}`)
    case 'absent':
      return kept(
        'error',
        're-typecheck found no tsconfig.json / incremental-tsc / worker-gate entry',
      )
    default:
      return assertNever(run)
  }
}

/** `typecheck=<kind> typecheck_s=<secs> typecheck_group=<n>` for the recheck summary line. */
export function formatGroupTypecheck(tc: SettledTypecheck, group: TypecheckGroup | null): string {
  const secs = 'secs' in tc && tc.secs !== null ? String(tc.secs) : '-'
  const why =
    tc.kind === 'kept' || tc.kind === 'none' ? ` typecheck_reason=${JSON.stringify(tc.reason)}` : ''
  return `typecheck=${tc.kind} typecheck_s=${secs} typecheck_group=${group?.members.length ?? 0}${why}`
}
