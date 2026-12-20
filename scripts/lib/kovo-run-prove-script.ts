/**
 * Unified `kovo-run --prove` script builder for scripted Synth-LLM drivers (upper-bound runner, cutover e2e tests).
 *
 * The coding swarm's only verdict channel is `kovo-run --prove <oracle>` with a proof script replayed in two isolated
 * rounds. This module lifts:
 *   - Mode A (exchange citations) & Mode C (reproducers) onto ONE `kovo.http(...)` proof script;
 *   - Mode D (`ctx.prove.*`: `booleanDiff`, `timingDiff`, `oob`, `injection` inline/stored, `isolation`, `mutation`,
 *     `headerContract`) onto their real `kovo-run --prove <oracle>` SDK primitives (`kovo.mint`, `kovo.http`,
 *     `kovo.bind`).
 *
 * Only the untouched confirmation kernel settles every verdict.
 */
import {
  booleanPairBaseValueRejection,
  type BooleanPairStyle,
} from '../../src/server/kernel/support/boolean-pair.ts'
import {
  ANONYMOUS_PERSONA,
  isUnauthenticatedPersonaId,
} from '../../src/server/core/auth/unauthenticated-persona.ts'
import type { JsonRecord, SynthChainStep } from './synth-llm/types.ts'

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

export type ProveGuardScope = 'target' | 'sibling'
export interface ProveGuardAnchorOptions {
  readonly guardAnchor?: string
  readonly guardScope?: ProveGuardScope
}
export interface ProveScriptRequest {
  readonly principalId: string
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly role?: ProveExchangeRole
}

const CAPTURE_RE = /<capture:(\d+):([^<>]+)>|\{\{step(\d+)\.([^{}]+)\}\}/g
const EXCHANGE_RE = /^<exchange:(\d+)>$/
const GUARD_ANCHOR_RE = /^[^\s:][^\s]*:[1-9]\d*$/
const BOOLEAN_STYLES: ReadonlySet<string> = new Set(['numeric', 'single_quote', 'double_quote'])
const QUERY_DIFF_MODES: ReadonlySet<string> = new Set(['sqli_boolean', 'sqli_error', 'nosqli'])
const COMPUTE_EXPR_MODES: ReadonlySet<string> = new Set(['ssti', 'code_eval', 'cmdi'])
const TIMING_MODES: ReadonlySet<string> = new Set([
  'mysql_sleep',
  'pg_sleep',
  'mssql_waitfor_delay',
  'oracle_dbms_sleep',
  'shell_sleep',
])
const STATE_CHANGING_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])
const CTX_HTTP_GET_RE = /^\s*(?:await\s+)?ctx\.http\.get\((.+)\)\s*;?\s*$/
const CTX_PROVE_CALL_RE = /^\s*(?:await\s+)?ctx\.prove\.([A-Za-z_$][\w$]*)\((.+)\)\s*;?\s*$/
const OOB_LIVE_TOKENS = [
  '{{canaryJsonUrl}}',
  '{{readbackJsonUrl}}',
  '{{canaryUrl}}',
  '{{readbackUrl}}',
  '{{oobUrl}}',
] as const
const OOB_JSON_TOKENS = ['{{canaryJsonUrl}}', '{{readbackJsonUrl}}'] as const
const TIMING_TOKENS = ['{{timingDose}}', '{{dose}}', '{{delay}}'] as const
/** `{{created.<path>}}` in an OOB `trigger` arm: a dotted JSON path of the SAME arm's create response. */
const CREATED_RE = /\{\{created\.([^{}]+)\}\}/g
const CAP_HELPER =
  'const cap = async (r, p) => String(p.split(".").reduce((o, k) => (o == null ? o : o[k]), await r.json()))'
const QUOTE_WRAPPERS = ['%22', '%27', '"', "'"] as const

const str = (v: unknown): string | undefined => (typeof v === 'string' && v ? v : undefined)
const asRecord = (v: unknown): JsonRecord | null =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as JsonRecord) : null
const normalizePersona = (v: unknown): string => {
  const p = str(v)
  return !p || isUnauthenticatedPersonaId(p) ? ANONYMOUS_PERSONA : p
}

function stringHeaders(v: unknown): Readonly<Record<string, string>> | undefined {
  const rec = asRecord(v)
  if (!rec) return undefined
  const entries = Object.entries(rec).filter((e): e is [string, string] => typeof e[1] === 'string')
  return entries.length > 0 ? Object.fromEntries(entries) : undefined
}

/** Validate `--guard-anchor` (`relPath:line`) and `--guard-scope` (`target` | `sibling`), failing closed. */
export function resolveProveGuardAnchor(
  rawAnchor: unknown,
  rawScope: unknown,
): ProveGuardAnchorOptions {
  const anchor = typeof rawAnchor === 'string' ? rawAnchor.trim() : undefined
  const scope = typeof rawScope === 'string' ? rawScope.trim() : undefined
  if (!anchor) {
    if (scope) throw new Error('--guard-scope is only valid with --guard-anchor <relPath:line>')
    return {}
  }
  if (!GUARD_ANCHOR_RE.test(anchor)) {
    throw new Error(`--guard-anchor must be <relPath:line> (got '${anchor}')`)
  }
  if (scope && scope !== 'target' && scope !== 'sibling') {
    throw new Error(`--guard-scope must be target or sibling (got '${scope}')`)
  }
  return { guardAnchor: anchor, ...(scope ? { guardScope: scope as ProveGuardScope } : {}) }
}

const guardBindLine = (g: ProveGuardAnchorOptions): string | null =>
  g.guardAnchor
    ? `kovo.bind(${JSON.stringify({ guardAnchor: g.guardAnchor, ...(g.guardScope ? { guardScope: g.guardScope } : {}) })})`
    : null

const guardArgsOf = (g: ProveGuardAnchorOptions): JsonRecord =>
  g.guardAnchor
    ? { guardAnchor: g.guardAnchor, ...(g.guardScope ? { guardScope: g.guardScope } : {}) }
    : {}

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
  if (CAPTURE_RE.test(body)) return null
  CAPTURE_RE.lastIndex = 0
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
export function renderProveScript(
  requests: readonly ProveScriptRequest[],
  guard: ProveGuardAnchorOptions = {},
): string {
  const lines = [CAP_HELPER]
  const bind = guardBindLine(guard)
  if (bind) lines.push(bind)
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
      `url: ${bindExpr(r.path)}`,
      ...(r.headers ? [`headers: ${JSON.stringify(r.headers)}`] : []),
      ...(r.body !== undefined ? [`body: ${canaryBody ?? bindExpr(r.body)}`] : []),
    ]
    const call = `kovo.http(${JSON.stringify(normalizePersona(r.principalId))}, { ${fields.join(', ')} })`
    lines.push(`const r${i} = ${slottedCallExpr(call, r.role)}`)
  })
  return `${lines.join('\n')}\n`
}

function requestOf(raw: unknown): ProveScriptRequest | null {
  const r = asRecord(raw)
  const principalId = str(r?.principalId)
  const method = str(r?.method)
  const path = str(r?.path)
  if (!r || !principalId || !method || !path) return null
  const headers = stringHeaders(r.headers)
  return {
    principalId,
    method,
    path,
    ...(headers ? { headers } : {}),
    ...(typeof r.body === 'string' ? { body: r.body } : {}),
  }
}

function citedRole(
  r: ProveScriptRequest,
  first: boolean,
  terminal: boolean,
): ProveExchangeRole | undefined {
  if (terminal) return 'probe'
  if (first) return 'victimSetup'
  return isUnauthenticatedPersonaId(r.principalId) ? 'control' : undefined
}

const exchangeStep = (ref: unknown): number | null => {
  const m = EXCHANGE_RE.exec(str(ref) ?? '')
  return m ? Number(m[1]) : null
}

// ---------------------------------------------------------------------------------------------
// Mode-D (`ctx.prove.*`) compiler -> real `kovo-run --prove <oracle>` SDK primitives
// ---------------------------------------------------------------------------------------------

interface ParsedArm {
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

interface ExprMatch {
  readonly expr: string
  readonly matched: boolean
}

const armDefaults = (args: JsonRecord): ArmDefaults => ({
  persona: str(args.persona),
  method: str(args.method),
  headers: stringHeaders(args.headers),
})

function parseArm(raw: unknown, defaults: ArmDefaults = {}): ParsedArm | null {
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

function parseJsonSafe(
  raw: string,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false } {
  try {
    return { ok: true, value: JSON.parse(raw) }
  } catch {
    return { ok: false }
  }
}

function renderJsonTreeExpr(node: unknown, onStr: (s: string) => ExprMatch): ExprMatch {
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

function formatHttpCall(
  persona: string,
  method: string,
  urlExpr: string,
  hdrExpr: string | null,
  bodyExpr: string | null,
  role?: ProveExchangeRole,
): string {
  const fields = [
    `method: ${JSON.stringify(method)}`,
    `url: ${urlExpr}`,
    ...(hdrExpr ? [`headers: ${hdrExpr}`] : []),
    ...(bodyExpr ? [`body: ${bodyExpr}`] : []),
  ]
  return slottedCallExpr(`kovo.http(${JSON.stringify(persona)}, { ${fields.join(', ')} })`, role)
}

/**
 * The awaited response expression of one `kovo.http` call filling settlement slot `role`: the probe is a `kovo.diff`
 * probe arm (the host arms its pre-probe controls on it), any other slot a `kovo.bind` of the response. The probe
 * thunk is `async`: its call args may `await cap(rN, ...)` a prior step's capture (`await` is illegal in a sync arrow).
 */
function slottedCallExpr(call: string, role: ProveExchangeRole | undefined): string {
  if (role === undefined) return `await ${call}`
  if (role === 'probe') return `(await kovo.diff({ probe: async () => ${call} })).probe`
  return `await ${call}.then(res => (kovo.bind({ ${role}: res }), res))`
}

function renderHttpCall(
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
function renderControlBenignString(control: string, probe: string, benignExpr: string): ExprMatch {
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

function renderControlBenignBody(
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

interface CompiledModeDProve {
  readonly oracle: string
  readonly mode?: string
  readonly lines: readonly string[]
}

function compileBooleanDiff(args: JsonRecord, stepOracle?: string): CompiledModeDProve | null {
  const d = armDefaults(args)
  const [baseArm, trueArm, falseArm] = [
    parseArm(args.baseline, d),
    parseArm(args.control ?? args.trueArm, d),
    parseArm(args.variant ?? args.falseArm, d),
  ]
  if (!baseArm || !trueArm || !falseArm) return null
  const baseVal = str(args.booleanBase) ?? '1'
  const rawStyle = str(args.booleanStyle) ?? 'numeric'
  const style: BooleanPairStyle = BOOLEAN_STYLES.has(rawStyle)
    ? (rawStyle as BooleanPairStyle)
    : 'numeric'
  const rawClass = str(args.vulnClass) ?? stepOracle ?? 'sqli_boolean'
  const mode = QUERY_DIFF_MODES.has(rawClass) ? rawClass : 'sqli_boolean'
  const lines: string[] = []
  let [baseExpr, trueExpr, falseExpr] = ['bp.base', 'bp.trueArm', 'bp.falseArm']
  if (booleanPairBaseValueRejection(baseVal, style) === null) {
    lines.push(
      `const bp = kovo.mint("booleanPair", ${JSON.stringify({ baseValue: baseVal, style })})`,
    )
  } else {
    const q = style === 'single_quote' ? "'" : style === 'double_quote' ? '"' : ''
    const [opPre, eqOp, tail] = [
      JSON.stringify(`${baseVal}${q} AND ${q}`),
      JSON.stringify(`${q}=${q}`),
      q ? ` + ${JSON.stringify(q)}` : '',
    ]
    lines.push(
      'const ops = kovo.mint("booleanOperands", { format: "numeric" })',
      `const boolBase = ${JSON.stringify(baseVal)}`,
      `const boolTrue = ${opPre} + ops.a + ${eqOp} + ops.bEqual${tail}`,
      `const boolFalse = ${opPre} + ops.a + ${eqOp} + ops.bUnequal${tail}`,
    )
    ;[baseExpr, trueExpr, falseExpr] = ['boolBase', 'boolTrue', 'boolFalse']
  }
  const b = renderHttpCall(baseArm, 'baseline', {
    tokens: ['{{boolBase}}'],
    expr: baseExpr,
    encodeUrl: true,
  })
  const t = renderHttpCall(trueArm, 'trueArm', {
    tokens: ['{{boolTrue}}'],
    expr: trueExpr,
    encodeUrl: true,
  })
  const f = renderHttpCall(falseArm, 'falseArm', {
    tokens: ['{{boolFalse}}'],
    expr: falseExpr,
    encodeUrl: true,
  })
  if (!t.matched || !f.matched) return null
  return { oracle: 'query_differential', mode, lines: [...lines, b.line, t.line, f.line] }
}

function compileTimingDiff(args: JsonRecord, stepOracle?: string): CompiledModeDProve | null {
  const probeArm = parseArm(args.probe ?? args.variant ?? args, armDefaults(args))
  if (!probeArm) return null
  const rawMech = str(args.mechanism) ?? str(args.mode) ?? stepOracle ?? 'mysql_sleep'
  const mechanism = TIMING_MODES.has(rawMech) ? rawMech : 'mysql_sleep'
  const unitSeconds =
    typeof args.unitSeconds === 'number' && args.unitSeconds > 0 ? args.unitSeconds : 1
  const probe = renderHttpCall(probeArm, 'probe', {
    tokens: TIMING_TOKENS,
    expr: 'dose',
    encodeUrl: true,
  })
  if (!probe.matched) return null
  return {
    oracle: 'timing_dose',
    mode: mechanism,
    lines: [
      `const dose = kovo.mint("timingDose", ${JSON.stringify({ unitSeconds, mechanism })})`,
      probe.line,
    ],
  }
}

/** `text` with each `{{created.<path>}}` -> a read of `createdVar`'s JSON response (URL-encoded in a URL). */
function createdExpr(text: string, createdVar: string, encode = false): ExprMatch {
  const parts: string[] = []
  let last = 0
  for (const m of text.matchAll(CREATED_RE)) {
    if (m.index > last) parts.push(JSON.stringify(text.slice(last, m.index)))
    const read = `(await cap(${createdVar}, ${JSON.stringify(m[1])}))`
    parts.push(encode ? `encodeURIComponent(${read})` : read)
    last = m.index + m[0].length
  }
  if (parts.length === 0) return { expr: JSON.stringify(text), matched: false }
  if (last < text.length) parts.push(JSON.stringify(text.slice(last)))
  return { expr: parts.join(' + '), matched: true }
}

/** One arm's trigger continuation: reads that arm's create response; its response is the arm's readback. */
function renderTriggerCall(arm: ParsedArm, createdVar: string): string {
  const sub = (s: string): ExprMatch => createdExpr(s, createdVar)
  const hdrs = arm.headers ? Object.entries(arm.headers) : null
  const json = arm.body === undefined ? null : parseJsonSafe(arm.body)
  const body =
    arm.body === undefined
      ? null
      : json?.ok
        ? `JSON.stringify(${renderJsonTreeExpr(json.value, sub).expr})`
        : sub(arm.body).expr
  const urlExpr = createdExpr(arm.path, createdVar, true).expr
  const hdrExpr = hdrs
    ? `{ ${hdrs.map(([k, v]) => `${JSON.stringify(k)}: ${sub(v).expr}`).join(', ')} }`
    : null
  return formatHttpCall(arm.persona, arm.method, urlExpr, hdrExpr, body, 'afterRead')
}

/**
 * `ctx.prove.oob`: an inert-control arm, then the live probe arm, each the SAME sequence on independent carriers:
 * create (`inject`) [-> `trigger` reading `{{created.<path>}}` of that arm's own create response] [-> `readback`].
 * A trigger carrying an OOB token is refused (a second live send makes the callback unattributable).
 */
function compileOob(args: JsonRecord): CompiledModeDProve | null {
  const injectArm = parseArm(args.inject ?? args.probe, armDefaults(args))
  if (!injectArm) return null
  const isJson =
    str(args.carrier) === 'json' || OOB_JSON_TOKENS.some(t => JSON.stringify(injectArm).includes(t))
  const readArm =
    (args.readback ?? args.afterRead)
      ? parseArm(args.readback ?? args.afterRead, { persona: injectArm.persona, method: 'GET' })
      : null
  const rawTrigger = args.trigger ?? args.followUp
  const triggerArm =
    rawTrigger === undefined
      ? null
      : parseArm(rawTrigger, { persona: injectArm.persona, method: injectArm.method })
  if (rawTrigger !== undefined && !triggerArm) return null
  if (triggerArm && OOB_LIVE_TOKENS.some(t => JSON.stringify(triggerArm).includes(t))) return null
  const encodeUrl = injectArm.path.includes('?')
  const control = renderHttpCall(injectArm, 'control', {
    tokens: OOB_LIVE_TOKENS,
    expr: 'oobInert',
    encodeUrl,
  })
  const probe = renderHttpCall(injectArm, 'probe', {
    tokens: OOB_LIVE_TOKENS,
    expr: 'oobLive',
    encodeUrl,
  })
  if (!control.matched || !probe.matched) return null
  const liveMint = isJson
    ? 'const oobLive = kovo.mint("oobCanary", { carrier: "json" })'
    : 'const oobLive = kovo.mint("oobCanary")'
  const readLines = readArm ? [renderHttpCall(readArm, 'afterRead').line] : []
  const armLines = (create: string, createdVar: string): string[] =>
    triggerArm
      ? [`const ${createdVar} = ${create}`, renderTriggerCall(triggerArm, createdVar), ...readLines]
      : [create, ...readLines]
  return {
    oracle: 'oob_custody',
    mode: str(args.vulnClass) ?? 'ssrf',
    lines: [
      ...(triggerArm ? [CAP_HELPER] : []),
      liveMint,
      'const oobInert = kovo.mint("oobCanary", { carrier: "inert" })',
      ...armLines(control.line, 'oobControlCreated'),
      ...armLines(probe.line, 'oobProbeCreated'),
    ],
  }
}

function compileInjection(args: JsonRecord, stepOracle?: string): CompiledModeDProve | null {
  const rawClass = str(args.vulnClass) ?? str(args.expressionFamily) ?? stepOracle ?? 'ssti'
  const vulnClass = COMPUTE_EXPR_MODES.has(rawClass) ? rawClass : 'ssti'
  const openDelim = typeof args.openDelim === 'string' ? args.openDelim : ''
  const closeDelim = typeof args.closeDelim === 'string' ? args.closeDelim : ''
  const d = armDefaults(args)
  if (args.storeRequest && args.triggerRequest) {
    const storeArm = parseArm(args.storeRequest, { ...d, method: d.method ?? 'POST' })
    const readArm = parseArm(args.triggerRequest, { ...d, method: 'GET' })
    if (!storeArm || !readArm) return null
    const store = (handle: string) =>
      renderHttpCall(storeArm, undefined, { tokens: ['{{expr}}'], expr: handle })
    if (!store('stA.benign').matched) return null
    const baselineArm = args.baselineRequest
      ? parseArm(args.baselineRequest, { ...d, method: 'GET' })
      : null
    const render = `await ${renderHttpCall(readArm, 'afterRead').line}`
    // Stored order the kernel reads: baseline render > store benign + render > store A + render > store B + render.
    // Two round mints carry 4 distinct operands (the host round mint enforces A / B distinctness).
    const mint = `kovo.mint('mathChallenge', ${JSON.stringify({ openDelim, closeDelim, mode: vulnClass })})`
    return {
      oracle: 'compute_expr',
      mode: vulnClass === 'ssti' ? 'stored' : vulnClass,
      lines: [
        `const stA = ${mint}`,
        `const stB = ${mint}`,
        baselineArm ? `await ${renderHttpCall(baselineArm, 'afterRead').line}` : render,
        ...['stA.benign', 'stA.expr', 'stB.expr'].flatMap(h => [`await ${store(h).line}`, render]),
      ],
    }
  }
  const [controlArm, probeArm] = [parseArm(args.control, d), parseArm(args.probe, d)]
  if (!controlArm || !probeArm) return null
  const probeCall = renderHttpCall(probeArm, 'probe', { tokens: ['{{expr}}'], expr: 'm.expr' })
  if (!probeCall.matched) return null
  const ctlUrl = probeArm.path.includes('{{expr}}')
    ? renderControlBenignString(controlArm.path, probeArm.path, 'm.benign')
    : { expr: JSON.stringify(controlArm.path), matched: false }
  const ctlBody =
    controlArm.body !== undefined
      ? probeArm.body?.includes('{{expr}}')
        ? renderControlBenignBody(controlArm.body, probeArm.body, 'm.benign')
        : { expr: JSON.stringify(controlArm.body), matched: false }
      : null
  let ctlHdrMatched = false
  const ctlHdr = controlArm.headers
    ? `{ ${Object.entries(controlArm.headers)
        .map(([k, v]) => {
          const pv = probeArm.headers?.[k]
          if (!pv?.includes('{{expr}}')) return `${JSON.stringify(k)}: ${JSON.stringify(v)}`
          const sub = renderControlBenignString(v, pv, 'm.benign')
          if (sub.matched) ctlHdrMatched = true
          return `${JSON.stringify(k)}: ${sub.expr}`
        })
        .join(', ')} }`
    : null
  if (!ctlUrl.matched && !ctlBody?.matched && !ctlHdrMatched) return null
  return {
    oracle: 'compute_expr',
    mode: vulnClass,
    lines: [
      `const m = kovo.mint("mathChallenge", ${JSON.stringify({ openDelim, closeDelim, mode: vulnClass })})`,
      formatHttpCall(
        controlArm.persona,
        controlArm.method,
        ctlUrl.expr,
        ctlHdr,
        ctlBody?.expr ?? null,
        'benignControl',
      ),
      probeCall.line,
    ],
  }
}

function compileIsolation(args: JsonRecord, stepOracle?: string): CompiledModeDProve | null {
  const route = str(args.route) ?? str(args.path) ?? str(args.target)
  if (!route) return null
  const method = (str(args.method) ?? 'GET').toUpperCase()
  const [controlPersona, probePersona] = [
    normalizePersona(args.controlPersona),
    normalizePersona(args.probePersona),
  ]
  const ctlArm = parseArm({
    path: route,
    method,
    persona: controlPersona,
    options: asRecord(args.controlOptions),
  })
  const prbArm = parseArm({
    path: route,
    method,
    persona: probePersona,
    options: asRecord(args.probeOptions),
  })
  if (!ctlArm || !prbArm) return null
  const vulnClass = str(args.vulnClass)
  const isMissingAuth = vulnClass === 'missing_authentication' || probePersona === 'anonymous'
  const isRbac =
    stepOracle === 'intra_tenant_rbac_bfla' ||
    stepOracle === 'intra_tenant_rbac' ||
    stepOracle === 'bfla' ||
    vulnClass === 'bfla'
  const oracle =
    stepOracle ??
    (isMissingAuth
      ? 'missing_authentication'
      : isRbac
        ? 'intra_tenant_rbac_bfla'
        : STATE_CHANGING_METHODS.has(method)
          ? 'cross_tenant_write'
          : 'cross_tenant_read')
  return {
    oracle,
    lines: [
      renderHttpCall(ctlArm, isRbac ? 'privilegedControl' : 'control').line,
      renderHttpCall(prbArm, 'probe').line,
    ],
  }
}

function compileMutation(args: JsonRecord, stepOracle?: string): CompiledModeDProve | null {
  const readRoute = str(args.readRoute) ?? str(args.read)
  const mutRaw = asRecord(args.mutation ?? args.write)
  if (!readRoute || !mutRaw) return null
  const persona = normalizePersona(args.persona ?? args.probePersona)
  const readArm = parseArm({
    path: readRoute,
    method: (str(args.readMethod) ?? 'GET').toUpperCase(),
    persona,
  })
  const mutArm = parseArm(mutRaw, { persona, method: 'POST' })
  if (!readArm || !mutArm) return null
  return {
    oracle: stepOracle ?? 'missing_authentication',
    lines: [
      renderHttpCall(readArm, 'beforeRead').line,
      renderHttpCall(mutArm, 'probe').line,
      renderHttpCall(readArm, 'afterRead').line,
    ],
  }
}

function compileHeaderContract(args: JsonRecord, stepOracle?: string): CompiledModeDProve | null {
  const rawMode = str(args.mode) ?? str(args.vulnClass) ?? stepOracle
  const d = armDefaults(args)
  if (rawMode === 'open_redirect') {
    const [ctlArm, varArm] = [
      parseArm(args.control ?? args.benignControl, d),
      parseArm(args.variant ?? args.probe, d),
    ]
    if (!ctlArm || !varArm) return null
    const variant = renderHttpCall(varArm, 'variant', {
      tokens: ['{{redirectCanary}}', '{{canaryUrl}}'],
      expr: 'redirectCanary',
      encodeUrl: true,
    })
    if (!variant.matched) return null
    return {
      oracle: 'header_contract',
      mode: 'open_redirect',
      lines: [
        'const redirectCanary = kovo.mint("redirectCanary")',
        renderHttpCall(ctlArm, 'control').line,
        variant.line,
      ],
    }
  }
  const targetArm = parseArm(args.variant ?? args.probe ?? args.route ?? args, d)
  if (!targetArm) return null
  const varCall = renderHttpCall(
    { ...targetArm, headers: { ...(targetArm.headers ?? {}), Origin: '{{corsCanaryOrigin}}' } },
    'variant',
    { tokens: ['{{corsCanaryOrigin}}'], expr: 'corsOrigin' },
  )
  return {
    oracle: 'header_contract',
    mode: 'cors_credentialed_read',
    lines: [
      'const corsOrigin = kovo.mint("corsCanaryOrigin")',
      renderHttpCall({ ...targetArm, persona: 'anonymous' }, 'control').line,
      varCall.line,
    ],
  }
}

type ParsedModeDLine =
  | { readonly kind: 'credentialFreeGet'; readonly path: string }
  | { readonly kind: 'prove'; readonly method: string; readonly args: JsonRecord }

function parseModeDScript(script: string): ParsedModeDLine[] | null {
  const out: ParsedModeDLine[] = []
  for (const line of script.split('\n')) {
    const getMatch = CTX_HTTP_GET_RE.exec(line)
    if (getMatch) {
      const p = parseJsonSafe(getMatch[1]!)
      if (!p.ok || typeof p.value !== 'string' || !p.value) return null
      out.push({ kind: 'credentialFreeGet', path: p.value })
      continue
    }
    const proveMatch = CTX_PROVE_CALL_RE.exec(line)
    if (proveMatch) {
      const p = parseJsonSafe(proveMatch[2]!)
      const rec = p.ok ? asRecord(p.value) : null
      if (!rec) return null
      out.push({ kind: 'prove', method: proveMatch[1]!, args: rec })
    }
  }
  return out.some(e => e.kind === 'prove') ? out : null
}

const MODE_D_COMPILERS: Readonly<
  Record<string, (args: JsonRecord, stepOracle?: string) => CompiledModeDProve | null>
> = {
  booleanDiff: compileBooleanDiff,
  timingDiff: compileTimingDiff,
  oob: compileOob,
  injection: compileInjection,
  isolation: compileIsolation,
  mutation: compileMutation,
  headerContract: compileHeaderContract,
}

function proveModeDStep(
  step: SynthChainStep,
  guard: ProveGuardAnchorOptions,
): SynthChainStep | null {
  const parsed = str(step.args.script) ? parseModeDScript(str(step.args.script)!) : null
  if (!parsed) return null
  const stepOracle = str(step.args.oracle)
  const hypothesis = str(step.args.title) ?? str(step.args.hypothesis) ?? 'synth verdict claim'
  const lines: string[] = [...(guardBindLine(guard) ? [guardBindLine(guard)!] : [])]
  let oracle: string | undefined
  let mode: string | undefined
  for (const entry of parsed) {
    if (entry.kind === 'credentialFreeGet') {
      lines.push(formatHttpCall('anonymous', 'GET', JSON.stringify(entry.path), null, null))
      continue
    }
    const compiled = MODE_D_COMPILERS[entry.method]?.(entry.args, stepOracle) ?? null
    if (!compiled) return null
    oracle ??= compiled.oracle
    mode ??= compiled.mode
    lines.push(...compiled.lines)
  }
  if (!oracle) return null
  return {
    tool: 'kovo_prove',
    args: {
      oracle,
      hypothesis,
      ...(mode ? { mode } : {}),
      ...guardArgsOf(guard),
      script: `${lines.join('\n')}\n`,
    },
  }
}

const stepGuardOf = (
  args: JsonRecord,
  fallback: ProveGuardAnchorOptions,
): ProveGuardAnchorOptions =>
  resolveProveGuardAnchor(
    args.guardAnchor ?? args['guard-anchor'] ?? fallback.guardAnchor,
    args.guardScope ?? args['guard-scope'] ?? fallback.guardScope,
  )

/** A legacy Mode A / Mode C / Mode D `verify_finding` claim -> one `kovo_prove` step (`null`: not expressible). */
function proveStep(
  step: SynthChainStep,
  chain: readonly SynthChainStep[],
  fallbackGuard: ProveGuardAnchorOptions,
): SynthChainStep | null {
  const a = step.args
  if (step.tool !== 'verify_finding') return null
  const guard = stepGuardOf(a, fallbackGuard)
  if (a.script !== undefined) return proveModeDStep(step, guard)
  const oracle = str(a.oracle)
  if (!oracle) return null
  const hypothesis = str(a.title) ?? str(a.hypothesis) ?? 'synth verdict claim'
  let requests: (ProveScriptRequest | null)[]
  let cited: number[]
  let terminal: number
  if (Array.isArray(a.reproducer)) {
    requests = a.reproducer.map(requestOf)
    cited = requests.map((_, i) => i)
    terminal = requests.length - 1
  } else if (Array.isArray(a.exchangeIds)) {
    const steps = a.exchangeIds.map(exchangeStep)
    if (steps.length === 0 || steps.some(n => n === null)) return null
    cited = [...new Set(steps as number[])].sort((x, y) => x - y)
    terminal = exchangeStep(a.terminalExchangeId) ?? cited.at(-1)!
    requests = chain
      .slice(0, Math.max(terminal, cited.at(-1)!) + 1)
      .map(s => (s.tool === 'http_send' ? requestOf(s.args) : null))
  } else return null
  if (requests.length === 0 || requests.some(r => r === null)) return null
  const roled = (requests as ProveScriptRequest[]).map((r, i) => {
    const role = cited.includes(i) ? citedRole(r, i === cited[0], i === terminal) : undefined
    return role ? { ...r, role } : r
  })
  return {
    tool: 'kovo_prove',
    args: { oracle, hypothesis, ...guardArgsOf(guard), script: renderProveScript(roled, guard) },
  }
}

function withExistingProveGuard(
  step: SynthChainStep,
  fallbackGuard: ProveGuardAnchorOptions,
): SynthChainStep {
  if (step.tool !== 'kovo_prove') return step
  const guard = stepGuardOf(step.args, fallbackGuard)
  const bind = guardBindLine(guard)
  if (!bind) return step
  const existing = str(step.args.script)
  const script = existing && !existing.includes('guardAnchor') ? `${bind}\n${existing}` : existing
  return {
    tool: 'kovo_prove',
    args: { ...step.args, ...guardArgsOf(guard), ...(script !== undefined ? { script } : {}) },
  }
}

/**
 * A scripted chain on the unified `kovo-run` surface: Mode A/C citation claims and Mode D `ctx.prove.*` traces become
 * `kovo_prove` proof scripts targeting their real confirmation-kernel oracles.
 */
export function kovoRunChain(
  chain: readonly SynthChainStep[],
  options: ProveGuardAnchorOptions = {},
): SynthChainStep[] {
  const guard = resolveProveGuardAnchor(options.guardAnchor, options.guardScope)
  return chain.map(step => proveStep(step, chain, guard) ?? withExistingProveGuard(step, guard))
}
