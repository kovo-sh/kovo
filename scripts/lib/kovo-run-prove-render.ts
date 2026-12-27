/**
 * Rendering half of the `kovo-run --prove` script builder (`kovo-run-prove-script.ts`): value and capture expressions,
 * request arms and the `user.fetch(...)` calls the phase blocks mark.
 */
import {
  ANONYMOUS_PERSONA,
  isUnauthenticatedPersonaId,
} from '../../src/server/core/auth/unauthenticated-persona.ts'
import type { JsonRecord } from './synth-llm/types.ts'

/** Kernel exchange roles a proof script may tag (`CODING_SWARM_PROOF_API_PREAMBLE`). */
export type ProveExchangeRole =
  | 'victimSetup'
  | 'beforeRead'
  | 'probe'
  | 'afterRead'
  | 'attackerBaseline'
  | 'control'
  | 'privilegedControl'
  | 'baseline'
  | 'benignControl'
  | 'trueArm'
  | 'falseArm'
  | 'variant'

export interface ProveScriptRequest {
  readonly principalId: string
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly role?: ProveExchangeRole
}

const CAPTURE_RE = /<capture:(\d+):([^<>]+)>|\{\{step(\d+)\.([^{}]+)\}\}/g
export const CAP_HELPER =
  'const cap = async (r, p) => String(p.split(".").reduce((o, k) => (o == null ? o : o[k]), await r.json()))'
const QUOTE_WRAPPERS = ['%22', '%27', '"', "'"] as const

export const str = (v: unknown): string | undefined => (typeof v === 'string' && v ? v : undefined)
export const asRecord = (v: unknown): JsonRecord | null =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as JsonRecord) : null
export const normalizePersona = (v: unknown): string => {
  const p = str(v)
  return !p || isUnauthenticatedPersonaId(p) ? ANONYMOUS_PERSONA : p
}

export function stringHeaders(v: unknown): Readonly<Record<string, string>> | undefined {
  const rec = asRecord(v)
  if (!rec) return undefined
  const entries = Object.entries(rec).filter((e): e is [string, string] => typeof e[1] === 'string')
  return entries.length > 0 ? Object.fromEntries(entries) : undefined
}

/** A string with capture placeholders -> a JS expression reading the captured response fields. */
function bindExpr(value: string): string {
  const parts: string[] = []
  let last = 0
  for (const m of value.matchAll(CAPTURE_RE)) {
    if (m.index > last) parts.push(JSON.stringify(value.slice(last, m.index)))
    parts.push(`(await cap(r${m[1] ?? m[3]}, ${JSON.stringify(m[2] ?? m[4])}))`)
    last = m.index + m[0].length
  }
  if (last < value.length || parts.length === 0) parts.push(JSON.stringify(value.slice(last)))
  return parts.join(' + ')
}

/** Owner-setup (`victimSetup`) JSON object body with host-minted `victimCanary` appended to its first string field (`null` if N/A). */
function canaryBodyExpr(body: string): string | null {
  if (body.search(CAPTURE_RE) !== -1) return null
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    return null
  }
  const rec = asRecord(parsed)
  const key = rec ? Object.keys(rec).find(k => typeof rec[k] === 'string') : undefined
  if (!rec || key === undefined) return null
  const seeded = `${JSON.stringify(`${rec[key] as string} `)} + canary`
  return `JSON.stringify({ ...${JSON.stringify(rec)}, ${JSON.stringify(key)}: ${seeded} })`
}

/**
 * One proof script: request `i` is bound to `r<i>`, so a later request may read `<capture:i:field>`. A `victimSetup`
 * request with a JSON object body carries a host-minted `victimCanary` (tenancy settlement needs one).
 */
export function renderProveScript(requests: readonly ProveScriptRequest[]): string {
  const lines = [CAP_HELPER]
  const probeAt = requests.findIndex(r => r.role === 'probe')
  // A script has one unnamed control, before its probe: any other control request is sent unmarked.
  const controlAt = requests.findLastIndex(
    (r, i) => r.role === 'control' && (probeAt < 0 || i < probeAt),
  )
  let minted = false
  requests.forEach((r, i) => {
    const canaryBody =
      r.role === 'victimSetup' && r.body !== undefined ? canaryBodyExpr(r.body) : null
    if (canaryBody && !minted) {
      lines.push("const canary = kovo.mint('victimCanary')")
      minted = true
    }
    const fields = [
      `method: ${JSON.stringify(r.method.toUpperCase())}`,
      ...(r.headers ? [`headers: ${JSON.stringify(r.headers)}`] : []),
      ...(r.body !== undefined ? [`body: ${canaryBody ?? bindExpr(r.body)}`] : []),
    ]
    const call = fetchExpr(normalizePersona(r.principalId), bindExpr(r.path), fields)
    const role = r.role === 'control' && i !== controlAt ? undefined : r.role
    lines.push(`const r${i} = ${slottedCallExpr(call, role)}`)
  })
  return `${lines.join('\n')}\n`
}

export interface ParsedArm {
  readonly persona: string
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
}

interface ArmDefaults {
  readonly persona?: string
  readonly method?: string
  readonly headers?: Readonly<Record<string, string>>
}

export interface ExprMatch {
  readonly expr: string
  readonly matched: boolean
}

export const armDefaults = (args: JsonRecord): ArmDefaults => ({
  persona: str(args.persona),
  method: str(args.method),
  headers: stringHeaders(args.headers),
})

export function parseArm(raw: unknown, defaults: ArmDefaults = {}): ParsedArm | null {
  if (typeof raw === 'string' && raw) {
    return {
      persona: normalizePersona(defaults.persona),
      method: (defaults.method ?? 'GET').toUpperCase(),
      path: raw,
      ...(defaults.headers ? { headers: defaults.headers } : {}),
    }
  }
  const rec = asRecord(raw)
  const opts = asRecord(rec?.options)
  const path =
    str(rec?.target) ??
    str(rec?.path) ??
    str(rec?.route) ??
    str(rec?.url) ??
    str(opts?.target) ??
    str(opts?.path) ??
    str(opts?.url)
  if (!rec || !path) return null
  const method = (str(opts?.method) ?? str(rec.method) ?? defaults.method ?? 'GET').toUpperCase()
  const persona = normalizePersona(str(opts?.persona) ?? str(rec.persona) ?? defaults.persona)
  const headers = stringHeaders(opts?.headers) ?? stringHeaders(rec.headers) ?? defaults.headers
  const rawBody =
    typeof opts?.body === 'string'
      ? opts.body
      : typeof rec.body === 'string'
        ? rec.body
        : opts?.json !== undefined
          ? JSON.stringify(opts.json)
          : rec.json !== undefined
            ? JSON.stringify(rec.json)
            : undefined
  return {
    persona,
    method,
    path,
    ...(headers ? { headers } : {}),
    ...(rawBody !== undefined ? { body: rawBody } : {}),
  }
}

function replaceTokensExpr(
  text: string,
  tokens: readonly string[],
  expr: string,
  encode = false,
): ExprMatch {
  const piece = encode ? `encodeURIComponent(${expr})` : expr
  const parts: string[] = []
  let cursor = 0
  let matched = false
  while (cursor < text.length) {
    let bestIdx = -1
    let bestTok = ''
    for (const tok of tokens) {
      const idx = text.indexOf(tok, cursor)
      if (idx >= 0 && (bestIdx < 0 || idx < bestIdx)) [bestIdx, bestTok] = [idx, tok]
    }
    if (bestIdx < 0) break
    if (bestIdx > cursor) parts.push(JSON.stringify(text.slice(cursor, bestIdx)))
    parts.push(piece)
    cursor = bestIdx + bestTok.length
    matched = true
  }
  if (!matched) return { expr: JSON.stringify(text), matched: false }
  if (cursor < text.length) parts.push(JSON.stringify(text.slice(cursor)))
  return { expr: parts.join(' + '), matched: true }
}

export function parseJsonSafe(
  raw: string,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false } {
  try {
    return { ok: true, value: JSON.parse(raw) }
  } catch {
    return { ok: false }
  }
}

export function renderJsonTreeExpr(node: unknown, onStr: (s: string) => ExprMatch): ExprMatch {
  if (typeof node === 'string') return onStr(node)
  if (Array.isArray(node)) {
    const rows = node.map(item => renderJsonTreeExpr(item, onStr))
    return { expr: `[${rows.map(r => r.expr).join(',')}]`, matched: rows.some(r => r.matched) }
  }
  const rec = asRecord(node)
  if (rec) {
    const rows = Object.entries(rec).map(([k, v]) => [k, renderJsonTreeExpr(v, onStr)] as const)
    return {
      expr: `{${rows.map(([k, r]) => `${JSON.stringify(k)}:${r.expr}`).join(',')}}`,
      matched: rows.some(([, r]) => r.matched),
    }
  }
  return { expr: JSON.stringify(node), matched: false }
}

function renderBodyExpr(body: string, tokens: readonly string[], expr: string): ExprMatch {
  if (!tokens.some(t => body.includes(t))) return { expr: JSON.stringify(body), matched: false }
  const parsed = parseJsonSafe(body)
  if (parsed.ok) {
    const tree = renderJsonTreeExpr(parsed.value, s => replaceTokensExpr(s, tokens, expr))
    if (tree.matched) return { expr: `JSON.stringify(${tree.expr})`, matched: true }
  }
  return replaceTokensExpr(body, tokens, expr)
}

export function formatHttpCall(
  persona: string,
  method: string,
  urlExpr: string,
  hdrExpr: string | null,
  bodyExpr: string | null,
  role?: ProveExchangeRole,
): string {
  const fields = [
    `method: ${JSON.stringify(method)}`,
    ...(hdrExpr ? [`headers: ${hdrExpr}`] : []),
    ...(bodyExpr ? [`body: ${bodyExpr}`] : []),
  ]
  return slottedCallExpr(fetchExpr(persona, urlExpr, fields), role)
}

const fetchExpr = (persona: string, urlExpr: string, init: readonly string[]): string =>
  `kovo.user(${JSON.stringify(persona)}).fetch(${urlExpr}, { ${init.join(', ')} })`

/**
 * The awaited response expression of one `user.fetch` call in its phase block: `kovo.probe`, the unnamed `kovo.control`,
 * or the named control that fills any other slot. The thunk is `async`: its call args may `await cap(rN, ...)` a prior
 * step's capture (`await` is illegal in a sync arrow).
 */
function slottedCallExpr(call: string, role: ProveExchangeRole | undefined): string {
  if (role === undefined) return `await ${call}`
  if (role === 'probe') return `(await kovo.probe(async () => ${call})).probe`
  if (role === 'control') return `await kovo.control(async () => ${call})`
  return `await kovo.control(${JSON.stringify(role)}, async () => ${call})`
}

export function renderHttpCall(
  arm: ParsedArm,
  role: ProveExchangeRole | undefined,
  subst?: {
    readonly tokens: readonly string[]
    readonly expr: string
    readonly encodeUrl?: boolean
  },
): { readonly line: string; readonly matched: boolean } {
  const urlSub = subst
    ? replaceTokensExpr(arm.path, subst.tokens, subst.expr, subst.encodeUrl === true)
    : { expr: JSON.stringify(arm.path), matched: false }
  const hdrRows = arm.headers
    ? Object.entries(arm.headers).map(
        ([k, v]) =>
          [
            k,
            subst
              ? replaceTokensExpr(v, subst.tokens, subst.expr)
              : { expr: JSON.stringify(v), matched: false },
          ] as const,
      )
    : null
  const bodySub =
    arm.body === undefined
      ? null
      : subst
        ? renderBodyExpr(arm.body, subst.tokens, subst.expr)
        : { expr: JSON.stringify(arm.body), matched: false }
  const hdrExpr = hdrRows
    ? `{ ${hdrRows.map(([k, r]) => `${JSON.stringify(k)}: ${r.expr}`).join(', ')} }`
    : null
  return {
    line: formatHttpCall(
      arm.persona,
      arm.method,
      urlSub.expr,
      hdrExpr,
      bodySub?.expr ?? null,
      role,
    ),
    matched:
      urlSub.matched || Boolean(hdrRows?.some(([, r]) => r.matched)) || Boolean(bodySub?.matched),
  }
}

/** Replace the benign literal slot in `control` (aligned with `probe`'s `{{expr}}` slot) with `benignExpr`. */
export function renderControlBenignString(
  control: string,
  probe: string,
  benignExpr: string,
): ExprMatch {
  for (const tok of ['{{benign}}', '{{expr}}']) {
    if (control.includes(tok)) return replaceTokensExpr(control, [tok], benignExpr)
  }
  const wrap = (pre: string, inner: string, suf: string): string => {
    const q = QUOTE_WRAPPERS.find(
      w => inner.length >= w.length * 2 && inner.startsWith(w) && inner.endsWith(w),
    )
    const [left, right] = q ? [`${pre}${q}`, `${q}${suf}`] : [pre, suf]
    return [
      ...(left ? [JSON.stringify(left)] : []),
      benignExpr,
      ...(right ? [JSON.stringify(right)] : []),
    ].join(' + ')
  }
  const idx = probe.indexOf('{{expr}}')
  if (idx >= 0) {
    const [pre, suf] = [probe.slice(0, idx), probe.slice(idx + '{{expr}}'.length)]
    if (
      control.startsWith(pre) &&
      control.endsWith(suf) &&
      control.length >= pre.length + suf.length
    ) {
      return {
        expr: wrap(pre, control.slice(pre.length, control.length - suf.length), suf),
        matched: true,
      }
    }
  }
  let [p, s] = [0, 0]
  const maxP = Math.min(control.length, probe.length)
  while (p < maxP && control.charCodeAt(p) === probe.charCodeAt(p)) p += 1
  const maxS = Math.min(control.length - p, probe.length - p)
  while (
    s < maxS &&
    control.charCodeAt(control.length - 1 - s) === probe.charCodeAt(probe.length - 1 - s)
  )
    s += 1
  if (p === 0 && s === 0) return { expr: JSON.stringify(control), matched: false }
  const suf = s > 0 ? control.slice(control.length - s) : ''
  return {
    expr: wrap(control.slice(0, p), control.slice(p, control.length - s), suf),
    matched: true,
  }
}

export function renderControlBenignBody(
  controlBody: string,
  probeBody: string,
  benignExpr: string,
): ExprMatch {
  try {
    const walk = (c: unknown, p: unknown): ExprMatch => {
      if (typeof c === 'string' && typeof p === 'string' && p.includes('{{expr}}')) {
        const sub = renderControlBenignString(c, p, benignExpr)
        return sub.matched ? sub : { expr: benignExpr, matched: true }
      }
      if (Array.isArray(c) && Array.isArray(p) && c.length === p.length) {
        const rows = c.map((ci, i) => walk(ci, p[i]))
        return { expr: `[${rows.map(r => r.expr).join(',')}]`, matched: rows.some(r => r.matched) }
      }
      const [cr, pr] = [asRecord(c), asRecord(p)]
      if (cr && pr) {
        const rows = Object.entries(cr).map(
          ([k, v]) =>
            [k, k in pr ? walk(v, pr[k]) : { expr: JSON.stringify(v), matched: false }] as const,
        )
        return {
          expr: `{${rows.map(([k, r]) => `${JSON.stringify(k)}:${r.expr}`).join(',')}}`,
          matched: rows.some(([, r]) => r.matched),
        }
      }
      return { expr: JSON.stringify(c), matched: false }
    }
    const res = walk(JSON.parse(controlBody), JSON.parse(probeBody))
    if (res.matched) return { expr: `JSON.stringify(${res.expr})`, matched: true }
  } catch {
    // Non-JSON body: fall back to string diff.
  }
  return renderControlBenignString(controlBody, probeBody, benignExpr)
}
