/**
 * Proof Kernel — boolean-differential exact baseline veto (`C71-W2-M3`).
 *
 * `bodySignature` compares arms through coarse buckets (a 32-char leaf cliff, 64/1024-char body length cliffs), so a
 * false arm whose response equals the baseline except for measured drift or the echoed probe value can still land in a
 * different bucket and read as a structural divergence. This veto compares the raw responses leaf-for-leaf instead:
 * leaves are case-folded, every wire form of every request parameter value of the round (base, true and false; raw,
 * percent-, `+`-, JSON- and `\u`-escaped) is subtracted as reflected echo, and every leaf that differs across the
 * baseline rounds or between a round's baseline and true arm is measured drift. A round whose false arm then equals its baseline carries
 * no boolean divergence. Narrowing only: the veto can only withdraw credit `assessBooleanDifferential` would grant.
 */
import { decodeHtmlCharRefs } from '../core/http/html-char-refs.ts'

/** Response fields the veto reads (structurally a `BooleanDifferentialArm`). */
export interface ExactnessArm {
  readonly status: number | null
  readonly json?: unknown
  readonly body?: string
}

export interface BooleanExactnessRound {
  readonly baseline: ExactnessArm
  readonly trueArm: ExactnessArm
  readonly falseArm: ExactnessArm
  /** Decoded injected predicate values of this round (`true` and `false`); every wire form is subtracted as echo. */
  readonly injected: readonly string[]
  /** Decoded baseline value; subtracted only on leaves that echoed an injected value (never erases baseline drift). */
  readonly baseValue?: string
}

const hex4 = (c: string) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`
const isAlnum = (c: string) =>
  (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')

/** Case-folded wire forms one reflected value can take in a response, longest first. */
function echoForms(values: readonly string[]): string[] {
  const forms = new Set<string>()
  for (const v of values) {
    if (!v) continue
    const uri = encodeURI(v)
    const pct = encodeURIComponent(v)
    const pctAll = [...pct]
      .map(c => ("!'()*".includes(c) ? `%${c.charCodeAt(0).toString(16)}` : c))
      .join('')
    const json = JSON.stringify(v).slice(1, -1)
    const uEsc = [...v].map(c => (isAlnum(c) || c === ' ' ? c : hex4(c))).join('')
    const uAll = [...v].map(hex4).join('')
    for (const f of [
      v,
      uri,
      uri.split('%20').join('+'),
      v.split(' ').join('+'),
      v.split("'").join("\\'"),
      pct,
      pctAll,
      pct.split('%20').join('+'),
      pctAll.split('%20').join('+'),
      json,
      uEsc,
      uAll,
    ])
      forms.add(f.toLowerCase())
  }
  return [...forms].sort((a, b) => b.length - a.length)
}

/** Case-folded HTML-decoded raw leaves of one response with every `forms` echo removed from every key and value. */
function echoFreeLeaves(arm: ExactnessArm, forms: readonly string[]): Map<string, string> {
  const strip = (text: string) =>
    forms.reduce((acc, v) => acc.split(v).join(''), decodeHtmlCharRefs(text, 'text').toLowerCase())
  const leaves = new Map<string, string>([['$status', String(arm.status)]])
  if (arm.json === undefined) {
    // Tag- and line-delimited text segments, so drift in one segment never masks the rest of the page.
    const text = strip(String(arm.body ?? ''))
    let start = 0,
      index = 0
    for (let i = 0; i <= text.length; i += 1) {
      if (i < text.length && text[i] !== '\n' && text[i] !== '>') continue
      leaves.set(`text[${index}]`, text.slice(start, i + 1))
      index += 1
      start = i + 1
    }
    return leaves
  }
  const stack: Array<readonly [string, unknown]> = [['$', arm.json]]
  for (let next = stack.pop(); next; next = stack.pop()) {
    const [path, node] = next
    if (Array.isArray(node)) {
      leaves.set(`${path}#`, `array:${node.length}`)
      node.forEach((child, i) => stack.push([`${path}[${i}]`, child]))
    } else if (node !== null && typeof node === 'object') {
      leaves.set(`${path}#`, 'object')
      for (const [key, child] of Object.entries(node))
        stack.push([`${path}.${JSON.stringify(strip(key))}`, child])
    } else {
      leaves.set(path, `${node === null ? 'null' : typeof node}:${strip(String(node))}`)
    }
  }
  return leaves
}

const unionKeys = (a: Map<string, string>, b: Map<string, string>) =>
  new Set([...a.keys(), ...b.keys()])

/**
 * `true` when some round's false arm equals its baseline modulo measured drift and reflected echo, i.e. the claimed
 * true/false divergence is not a boolean evaluation. Pure, deterministic, and only ever used to veto credit.
 */
export function booleanDivergenceIsDriftOrEcho(rounds: readonly BooleanExactnessRound[]): boolean {
  const arms = rounds.map(r => {
    const probeForms = echoForms(r.injected)
    const allForms = r.baseValue ? echoForms([...r.injected, r.baseValue]) : probeForms
    return {
      base: echoFreeLeaves(r.baseline, probeForms),
      truth: echoFreeLeaves(r.trueArm, probeForms),
      falsity: echoFreeLeaves(r.falseArm, probeForms),
      rawTruth: echoFreeLeaves(r.trueArm, []),
      rawFalsity: echoFreeLeaves(r.falseArm, []),
      allBase: echoFreeLeaves(r.baseline, allForms),
      allTruth: echoFreeLeaves(r.trueArm, allForms),
      allFalsity: echoFreeLeaves(r.falseArm, allForms),
    }
  })
  const first = arms[0]
  if (!first) return false
  const drift = new Set<string>()
  const sameModuloEcho = (
    k: string,
    base: Map<string, string>,
    arm: Map<string, string>,
    rawArm: Map<string, string>,
    allBase: Map<string, string>,
    allArm: Map<string, string>,
  ) =>
    base.get(k) === arm.get(k) || (rawArm.get(k) !== arm.get(k) && allBase.get(k) === allArm.get(k))
  for (const a of arms) {
    for (const k of unionKeys(first.base, a.base))
      if (first.base.get(k) !== a.base.get(k)) drift.add(k)
    for (const k of unionKeys(a.base, a.truth))
      if (!sameModuloEcho(k, a.base, a.truth, a.rawTruth, a.allBase, a.allTruth)) drift.add(k)
  }
  return arms.some(a =>
    [...unionKeys(a.base, a.falsity)].every(
      k =>
        drift.has(k) || sameModuloEcho(k, a.base, a.falsity, a.rawFalsity, a.allBase, a.allFalsity),
    ),
  )
}
