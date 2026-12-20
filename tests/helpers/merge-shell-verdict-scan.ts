/**
 * Shell half of tests/merge-infra-verdict-guard.test.ts (QA 12c462955): merge-tooling shell (scripts/merge-stream.sh,
 * scripts/lib/merge-*.sh) may produce a failure label (`GATE_FAILED`, `KERNEL_REVIEW_FAILED`, `TRAIN_GATE FAIL`) only
 * through the exit classifier: inside a function that calls `rc_verdict` (scripts/lib/merge-rc-verdict.sh ->
 * merge-infra-verdict.mts gateVerdict), or on a line that calls such a function. Anything else maps a raw child exit
 * straight to a verdict (75 / 137 / a missing rc read as blame) and is reported with its exact line.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

export const CLASSIFIER_FN = 'rc_verdict'
const LABEL_RE = /"(GATE_FAILED|KERNEL_REVIEW_FAILED)"|\b(TRAIN_GATE FAIL)\b/
const FN_START_RE = /^(\s*)([A-Za-z_][\w]*)\(\)\s*\{\s*$/
/** `name() { ...; }` on one line: its own body. */
const FN_ONE_LINE_RE = /^(\s*)([A-Za-z_][\w]*)\(\)\s*\{.*\}\s*$/

/** Merge-tooling shell files, repo-relative and sorted. */
export function mergeShellFiles(root: string): string[] {
  const lib = readdirSync(join(root, 'scripts/lib'))
    .filter(f => /^merge-.*\.sh$/.test(f))
    .map(f => `scripts/lib/${f}`)
  return ['scripts/merge-stream.sh', ...lib].sort()
}

export type ShellSite = { readonly key: string; readonly line: number; readonly label: string }

type Fn = { readonly name: string; readonly indent: string; readonly start: number; end: number }

function functionsOf(lines: readonly string[]): Fn[] {
  const fns: Fn[] = []
  const open: Fn[] = []
  lines.forEach((l, i) => {
    const one = FN_ONE_LINE_RE.exec(l)
    if (one) {
      fns.push({ name: one[2]!, indent: one[1]!, start: i, end: i })
      return
    }
    const m = FN_START_RE.exec(l)
    if (m) {
      const fn: Fn = { name: m[2]!, indent: m[1]!, start: i, end: lines.length - 1 }
      fns.push(fn)
      open.push(fn)
      return
    }
    const top = open.at(-1)
    if (top && l === `${top.indent}}`) {
      top.end = i
      open.pop()
    }
  })
  return fns
}

/** Functions of `src` that call the classifier (directly): a call to one of them is a routed exit. */
export function routedFunctions(src: string): string[] {
  const lines = src.split('\n')
  const calls = new RegExp(`\\b${CLASSIFIER_FN}\\b`)
  return functionsOf(lines)
    .filter(f => calls.test(lines.slice(f.start + 1, f.end).join('\n')))
    .map(f => f.name)
}

/**
 * Unrouted failure-label sites of one shell source: `file::<function | top>` keys with 1-based lines. `sourced`: routed
 * helper names defined in files this one sources (merge-stream.sh sources scripts/lib/merge-rc-verdict.sh).
 */
export function scanShellSource(
  src: string,
  file = 'x.sh',
  sourced: readonly string[] = [],
): ShellSite[] {
  const lines = src.split('\n')
  const fns = functionsOf(lines)
  const routed = new Set([CLASSIFIER_FN, ...sourced, ...routedFunctions(src)])
  const callsRouted = (l: string) =>
    [...routed].some(n => new RegExp(`(^|[\\s;(|&])${n}\\b`).test(l))
  const out: ShellSite[] = []
  lines.forEach((l, i) => {
    if (/^\s*#/.test(l)) return
    const label = LABEL_RE.exec(l)
    if (!label || callsRouted(l)) return
    const enclosing = fns.filter(f => f.start < i && i < f.end).at(-1)
    if (enclosing && routed.has(enclosing.name)) return
    out.push({
      key: `${file}::${enclosing?.name ?? '<top>'}`,
      line: i + 1,
      label: label[1] ?? label[2]!,
    })
  })
  return out
}

export function scanShellTree(root: string): ShellSite[] {
  const files = mergeShellFiles(root).map(f => [f, readFileSync(join(root, f), 'utf8')] as const)
  const sourced = files.flatMap(([, src]) => routedFunctions(src))
  return files.flatMap(([f, src]) => scanShellSource(src, f, sourced))
}

// --- worker-gate.sh phase exits (QA 12c462955, aa7824a8a) ------------------------------------------------------------
/**
 * worker-gate.sh and the scripts/lib/gate-*.sh it sources may blame the branch (`fail=1`, `phase_record FAIL`) only
 * inside a function that reaches the shared rc classifier (`phase_status` / `merge-gate-phases.mts static-rc`, the
 * gateVerdict rc table), directly or through another such function (static_checks_report -> static_lane_statuses).
 * A raw child exit read as FAIL elsewhere (75 / 124 / 137 / a missing rc blamed) is reported with its exact line;
 * a top-level site is keyed by its enclosing `step "<phase>"`.
 */
const GATE_CLASSIFIER_RE = /\bphase_status\b|merge-gate-phases\.mts (?:static|phase)-rc/
const GATE_BLAME_RE = /(^|[\s;{(])(fail=1|phase_record "?FAIL\b)/
const STEP_RE = /^\s*step "([^"$]+)"/

/** worker-gate.sh + its sourced gate-*.sh libraries, repo-relative and sorted. */
export function gateShellFiles(root: string): string[] {
  const lib = readdirSync(join(root, 'scripts/lib'))
    .filter(f => /^gate-.*\.sh$/.test(f))
    .map(f => `scripts/lib/${f}`)
  return ['scripts/worker-gate.sh', ...lib].sort()
}

const bodyOf = (lines: readonly string[], f: Fn) =>
  (f.start === f.end ? [lines[f.start]!] : lines.slice(f.start + 1, f.end)).join('\n')

/** Functions (across `srcs`) that reach the classifier, transitively. */
export function gateRoutedFunctions(srcs: readonly string[]): string[] {
  const all = srcs.flatMap(src => {
    const lines = src.split('\n')
    return functionsOf(lines).map(f => ({ name: f.name, body: bodyOf(lines, f) }))
  })
  const routed = new Set(all.filter(f => GATE_CLASSIFIER_RE.test(f.body)).map(f => f.name))
  for (let grew = true; grew;) {
    grew = false
    for (const f of all) {
      if (routed.has(f.name)) continue
      if ([...routed].some(n => new RegExp(`(^|[\\s;(|&!])${n}\\b`, 'm').test(f.body))) {
        routed.add(f.name)
        grew = true
      }
    }
  }
  return [...routed].sort()
}

/** Unrouted blame sites of one gate shell source (`routed`: gateRoutedFunctions over every gate file). */
export function scanGateSource(src: string, file: string, routed: readonly string[]): ShellSite[] {
  const lines = src.split('\n')
  const fns = functionsOf(lines)
  const ok = new Set(routed)
  let phase = '<top>'
  const out: ShellSite[] = []
  lines.forEach((l, i) => {
    const step = STEP_RE.exec(l)
    if (step) phase = step[1]!
    if (/^\s*#/.test(l)) return
    const label = GATE_BLAME_RE.exec(l)
    if (!label) return
    if ([...ok].some(n => new RegExp(`(^|[\\s;(|&!])${n}\\b`).test(l))) return
    const enclosing = fns.filter(f => f.start <= i && i <= f.end).at(-1)
    if (enclosing && ok.has(enclosing.name)) return
    out.push({
      key: `${file}::${enclosing?.name ?? `<top>@${phase}`}`,
      line: i + 1,
      label: label[2]!,
    })
  })
  return out
}

export function scanGateTree(root: string): ShellSite[] {
  const files = gateShellFiles(root).map(f => [f, readFileSync(join(root, f), 'utf8')] as const)
  const routed = gateRoutedFunctions(files.map(([, src]) => src))
  return files.flatMap(([f, src]) => scanGateSource(src, f, routed))
}
