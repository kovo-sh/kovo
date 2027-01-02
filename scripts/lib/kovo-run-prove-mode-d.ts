/**
 * Mode-D (`ctx.prove.*`) compilers of the `kovo-run --prove` script builder (`kovo-run-prove-script.ts`): one compiler
 * per primitive, each lowering its args onto the real `kovo-run --prove <oracle>` SDK primitives.
 */
import {
  booleanPairBaseValueRejection,
  type BooleanPairStyle,
} from '../../src/server/kernel/support/boolean-pair.ts'
import type { JsonRecord } from './synth-llm/types.ts'
import {
  armDefaults,
  asRecord,
  CAP_HELPER,
  type ExprMatch,
  formatHttpCall,
  normalizePersona,
  parseArm,
  type ParsedArm,
  parseJsonSafe,
  renderControlBenignBody,
  renderControlBenignString,
  renderHttpCall,
  renderJsonTreeExpr,
  str,
} from './kovo-run-prove-render.ts'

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

export const MODE_D_COMPILERS: Readonly<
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
