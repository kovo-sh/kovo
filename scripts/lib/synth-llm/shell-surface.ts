/**
 * Synth-LLM codec for the coding swarm's single-tool `bash` surface (`CODING_SWARM_TOOLS`).
 *
 * The product offers one structured tool (`{ command, stdin? }`) whose unified host builtin `kovo-run` carries the
 * probe / verdict channels, script on stdin or a heredoc: explore mode (`kovo-run`: one zero-custody round, prints the
 * `[r<N>] explore` table of `kovo-run-render.ts` with one `#i persona METHOD path -> status (n B) preview` row per
 * exchange and an `ids: #i=<exchangeId>` line) and prove mode (`kovo-run --prove <oracle> [--mode <m>]` with a script
 * or `--from r<N>`: two isolated kernel rounds, prints the plain-text verdict). Policies keep reasoning over structured tool
 * schemas, so this module presents a VIRTUAL surface to them and translates both directions on the wire:
 *
 *   - request:  `bash` calls / `exit=<n>` outputs -> virtual `http_send` / `kovo_prove` calls + structured results;
 *   - reply:    virtual calls -> `bash` command lines (quoted for the product's builtin command parser). A virtual
 *     `http_send` becomes a one-expression explore script `await kovo.user(<persona>).fetch(<url>, <init>)` whose
 *     arguments are JSON literals, so the decoder reads them back without evaluating any script. A virtual `kovo_prove` becomes
 *     `kovo-run --prove` with its script, else `--from <r<N>>`, else (an exchange citation alone: `kovo-run` has no
 *     citation flag) a proof script that only returns the cited ids, so the kernel settles the claim on the wire.
 *
 * Only wire structure is read (the tool schema, argv, the builtin status line and the verdict header), never prompt prose.
 */
import { CANONICAL_PROVE_ORACLES } from '../../../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { parseCodingSwarmCommand } from '../../../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { parseProveHeader } from '../../../src/server/engine/coding-swarm/kovo-run-prove-text.ts'
import type {
  AdvertisedToolSchema,
  JsonRecord,
  JsonSchemaNode,
  ObservedToolCall,
  ObservedToolResult,
  SynthChainStep,
  SynthRequestView,
  SynthTargetManifest,
  SynthToolCall,
} from './types.ts'
import { asRecord, extractResult } from './world-tracker.ts'

export const SHELL_HTTP_TOOL = 'http_send'
export const SHELL_PROVE_TOOL = 'kovo_prove'

function tool(name: string, parameters: JsonSchemaNode): AdvertisedToolSchema {
  const properties = Object.keys(asRecord(parameters.properties) ?? {})
  const required = Array.isArray(parameters.required) ? (parameters.required as string[]) : []
  return { name, parameters, properties, required }
}

const STR = { type: 'string' }
const VIRTUAL_TOOLS: readonly AdvertisedToolSchema[] = [
  tool(SHELL_HTTP_TOOL, {
    type: 'object',
    properties: {
      principalId: STR,
      origin: STR,
      method: { type: 'string', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] },
      path: STR,
      headers: { type: 'object', additionalProperties: STR },
      body: STR,
    },
    required: ['principalId', 'method', 'path'],
  } as JsonSchemaNode),
  tool(SHELL_PROVE_TOOL, {
    type: 'object',
    properties: {
      oracle: STR,
      hypothesis: STR,
      exchangeIds: { type: 'array', items: STR },
      script: STR,
      /** Explore round (`r<N>`, an `http_send` result's `scriptId`) whose script the proof replays. */
      from: STR,
      mode: STR,
      path: STR,
    },
    required: ['oracle'],
  } as JsonSchemaNode),
]

/**
 * Structural detection: the offered tool that takes a required string `command` (the coding swarm's `bash`), or
 * `null` when the request offers none. A child session offers it alone; the fused Root offers it beside its control
 * tools (`spawn_worker` / `finish_scan` / ...), which stay on the planning view untouched.
 */
export function shellSurfaceTool(view: SynthRequestView): string | null {
  const shell = view.tools.find(t => {
    const command = asRecord(asRecord(t.parameters.properties)?.command)
    return t.required.includes('command') && command?.type === 'string'
  })
  return shell ? shell.name : null
}

const quote = (s: string): string => `'${s.replaceAll("'", `'\\''`)}'`

interface ShellArgs {
  readonly command: string
  readonly stdin?: string
}

function parseShellArgs(json: string): ShellArgs | null {
  try {
    const rec = asRecord(JSON.parse(json))
    if (!rec || typeof rec.command !== 'string') return null
    return { command: rec.command, ...(typeof rec.stdin === 'string' ? { stdin: rec.stdin } : {}) }
  } catch {
    return null
  }
}

/** `--flag value` pairs of one `kovo-run` argv. */
function parseFlags(argv: readonly string[]): Map<string, string> {
  const flags = new Map<string, string>()
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a.startsWith('--') && i + 1 < argv.length) flags.set(a, argv[++i]!)
  }
  return flags
}

/** The unified host builtin and its prove-mode flag (`--prove <oracle>` or `--prove=<oracle>`). */
const RUN_BUILTIN = 'kovo-run'
const PROVE_FLAG = '--prove'

/** `argv` with any `--prove=<oracle>` normalized to `--prove <oracle>`. */
const splitInlineFlags = (argv: readonly string[]): string[] =>
  argv.flatMap(a =>
    a.startsWith(`${PROVE_FLAG}=`) ? [PROVE_FLAG, a.slice(PROVE_FLAG.length + 1)] : [a],
  )

/** The canonical explore probe this codec emits: `await kovo.user(<json>).fetch(<json>, <json>)` (one expression). */
const EXPLORE_PROBE_RE = /^await kovo\.user\(("(?:[^"\\]|\\.)*")\)\.fetch\((.*)\);?$/s

/** An explore script -> the virtual `http_send` args it encodes (`null`: not this codec's canonical probe). */
function decodeExploreProbe(script: string): JsonRecord | null {
  const m = EXPLORE_PROBE_RE.exec(script.trim())
  let parsed: unknown
  try {
    parsed = m ? JSON.parse(`[${m[1]},${m[2]}]`) : null
  } catch {
    return null // not JSON-literal arguments: a model-authored script, not this codec's probe
  }
  if (!Array.isArray(parsed) || parsed.length !== 3 || typeof parsed[0] !== 'string') return null
  const target = str(parsed[1])
  const req = asRecord(parsed[2])
  if (!req || !target) return null
  let origin: string | undefined
  let path = target
  try {
    const url = new URL(target)
    origin = url.origin
    path = `${url.pathname}${url.search}`
  } catch {
    // A path relative to the run target.
  }
  const headers = asRecord(req.headers)
  return {
    principalId: parsed[0],
    method: (str(req.method) ?? 'GET').toUpperCase(),
    path,
    ...(origin ? { origin } : {}),
    ...(headers && Object.keys(headers).length > 0 ? { headers } : {}),
    ...(typeof req.body === 'string' ? { body: req.body } : {}),
  }
}

/** One product `bash` call -> its virtual call (`null`: not a `kovo-run` probe / verdict). */
function decodeCall(call: ObservedToolCall): ObservedToolCall | null {
  const args = parseShellArgs(call.argumentsJson)
  const parsed = args ? parseCodingSwarmCommand(args.command, args.stdin) : null
  if (parsed?.kind !== 'builtin' || parsed.builtin !== RUN_BUILTIN) return null
  const flags = parseFlags(splitInlineFlags(parsed.argv))
  const oracle = flags.get(PROVE_FLAG)
  if (oracle === undefined) {
    const probe = parsed.stdin === undefined ? null : decodeExploreProbe(parsed.stdin)
    return probe
      ? { callId: call.callId, name: SHELL_HTTP_TOOL, argumentsJson: JSON.stringify(probe) }
      : null
  }
  const out: JsonRecord = { oracle, ...(parsed.stdin ? { script: parsed.stdin } : {}) }
  for (const key of ['hypothesis', 'mode', 'path', 'from']) {
    const v = flags.get(`--${key}`)
    if (v !== undefined) out[key] = v
  }
  return { callId: call.callId, name: SHELL_PROVE_TOOL, argumentsJson: JSON.stringify(out) }
}

/** A JSON object body (`{}` on a usage / non-JSON line: the exit code alone carries the outcome). */
function jsonBody(body: string): JsonRecord {
  try {
    return asRecord(JSON.parse(body)) ?? {}
  } catch {
    return {}
  }
}

/** `why: stage <failedStage> reason ...`: the rejected verdict's settling stage. */
const PROVE_WHY_STAGE_RE = /^why: stage (\S+) /m

/**
 * A `--prove` body -> its structured verdict: the `--json` / usage / dry-run JSON document as is, else the plain-text
 * verdict's header line (`parseProveHeader`, the renderer's own grammar) plus its `why: stage` line.
 */
function decodeProveBody(body: string): JsonRecord {
  const json = jsonBody(body)
  if (Object.keys(json).length > 0) return json
  const header = parseProveHeader(body.split('\n', 1)[0] ?? '')
  if (header === null) return {}
  if (header.kind === 'confirmed') return { confirmed: true, oracle: header.oracle }
  return {
    confirmed: false,
    oracle: header.oracle,
    disposition: header.kind,
    failedStage: PROVE_WHY_STAGE_RE.exec(body)?.[1] ?? 'settlement',
    ...(header.reasonCode === null ? {} : { reasonCode: header.reasonCode }),
  }
}

/** `[r<N>] explore ok|failed: <k> exchange(s)` (the round's script id leads the table). */
const EXPLORE_HEAD_RE = /^\[(r\d+)\] explore (ok|failed): \d+ exchange\(s\)$/
/** `#<i> <persona> <METHOD> <path> -> <status> (<bytes> B)[ <one-line preview>]`. */
const EXPLORE_ROW_RE = /^#(\d+) \S+ \S+ \S+ -> (\d+) \(\d+ B\)(?: (.*))?$/
/** `ids: #<i>=<exchangeId> ...`: host exchange ids keyed by row number. */
const EXPLORE_IDS_RE = /^ids: (.+)$/

/**
 * The rendered explore table -> the probe's structured result. The probe's exchange is the round's last row
 * (`<capture:...>` reads its preview body, `scriptId` names the round a `--from` proof replays). Rows are the host's
 * recorded exchanges, so a failed round without one (broker refusal, unknown persona, ...) never reached the wire.
 */
function decodeExploreTable(body: string): JsonRecord {
  const lines = body.split('\n')
  const head = EXPLORE_HEAD_RE.exec(lines[0] ?? '')
  if (!head) return {}
  const out: JsonRecord = { scriptId: head[1]! }
  let last: RegExpExecArray | null = null
  const ids = new Map<string, string>()
  for (const line of lines.slice(1)) {
    const row = EXPLORE_ROW_RE.exec(line)
    if (row) last = row
    const idLine = EXPLORE_IDS_RE.exec(line)
    for (const tok of idLine ? idLine[1]!.split(' ') : []) {
      const eq = tok.indexOf('=')
      if (tok.startsWith('#') && eq > 1) ids.set(tok.slice(1, eq), tok.slice(eq + 1))
    }
  }
  if (last) {
    out.status = Number(last[2])
    out.wireSent = true
    const exchangeId = ids.get(last[1]!)
    if (exchangeId) out.exchangeId = exchangeId
    out.body = last[3] ?? ''
  } else if (head[2] === 'failed') out.wireSent = false
  return out
}

/**
 * The worker loop's `shapeOutput` header: `exit=<n>`, plus ` (output <B> bytes spilled to <path>)` when the output
 * exceeded the inline budget (the body is then a head + tail preview; the decoders read whatever rows survive).
 */
const EXIT_HEADER_RE = /^exit=(-?\d+)(?: \(output \d+ bytes spilled to [^)\n]+\))?$/

/** One `exit=<n>`-framed builtin output -> a structured result for the virtual call. */
function decodeResult(r: ObservedToolResult, name: string): ObservedToolResult {
  const nl = r.output.indexOf('\n')
  const head = nl < 0 ? r.output : r.output.slice(0, nl)
  const body = nl < 0 ? '' : r.output.slice(nl + 1)
  const exit = EXIT_HEADER_RE.exec(head)
  if (!exit) return { ...r, toolName: name }
  const json: JsonRecord = { exitCode: Number(exit[1]) }
  if (name === SHELL_HTTP_TOOL) Object.assign(json, decodeExploreTable(body))
  else if (name === SHELL_PROVE_TOOL) {
    Object.assign(json, decodeProveBody(body))
    if (typeof json.confirmed !== 'boolean') json.confirmed = false
  }
  return { ...extractResult(r.callId, name, JSON.stringify(json)), output: r.output }
}

/** The view policies plan over: virtual tools, decoded calls and structured results (wire hashes untouched). */
export function virtualizeShellView(view: SynthRequestView): SynthRequestView {
  const decoded = new Map<string, ObservedToolCall>()
  const priorCalls = view.priorCalls.map(c => {
    const v = decodeCall(c)
    if (v) decoded.set(c.callId, v)
    return v ?? c
  })
  const results = view.results.map(r => {
    const v = decoded.get(r.callId)
    return decodeResult(r, v ? v.name : r.toolName)
  })
  const shell = shellSurfaceTool(view)
  const tools = [...VIRTUAL_TOOLS, ...view.tools.filter(t => t.name !== shell)]
  return {
    ...view,
    tools,
    toolNames: tools.map(t => t.name),
    wireToolNames: view.toolNames,
    priorCalls,
    results,
    exchangeIds: results
      .map(r => r.exchangeId)
      .filter((id): id is string => typeof id === 'string'),
  }
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v ? v : undefined
}

/** One virtual call -> the product `bash` command line (+ stdin). */
function encodeArgs(name: string, args: JsonRecord): ShellArgs {
  if (name === SHELL_HTTP_TOOL) {
    const method = (str(args.method) ?? 'GET').toUpperCase()
    const path = str(args.path) ?? '/'
    const origin = str(args.origin)
    const url = origin && path.startsWith('/') ? `${origin}${path}` : path
    const headers = Object.entries(asRecord(args.headers) ?? {}).filter(
      ([, v]) => typeof v === 'string',
    )
    const init: JsonRecord = {
      method,
      ...(headers.length > 0 ? { headers: Object.fromEntries(headers) } : {}),
      ...(str(args.body) ? { body: str(args.body)! } : {}),
    }
    const persona = JSON.stringify(str(args.principalId) ?? 'anon')
    const probe = `await kovo.user(${persona}).fetch(${JSON.stringify(url)}, ${JSON.stringify(init)})`
    return { command: RUN_BUILTIN, stdin: probe }
  }
  if (name === SHELL_PROVE_TOOL) {
    // An omitted oracle auto-selects the first canonical route.
    const parts = [RUN_BUILTIN, PROVE_FLAG, quote(str(args.oracle) ?? CANONICAL_PROVE_ORACLES[0]!)]
    const from = str(args.script) ? undefined : str(args.from)
    if (from) parts.push('--from', quote(from))
    const refs = Array.isArray(args.exchangeIds)
      ? args.exchangeIds.filter(r => typeof r === 'string')
      : []
    // `kovo-run` has no citation flag: a citation-only claim rides a proof script that just returns the cited ids.
    const script = str(args.script) ?? (from ? undefined : `return ${JSON.stringify(refs)}`)
    const hypothesis =
      str(args.hypothesis) ?? (str(args.script) ? undefined : 'synth verdict claim')
    if (hypothesis) parts.push('--hypothesis', quote(hypothesis))
    for (const key of ['mode', 'path'])
      if (str(args[key])) parts.push(`--${key}`, quote(str(args[key])!))
    return { command: parts.join(' '), ...(script ? { stdin: script } : {}) }
  }
  throw new Error(`shell-surface: no encoding for virtual tool '${name}'`)
}

const VIRTUAL_NAMES: ReadonlySet<string> = new Set(VIRTUAL_TOOLS.map(t => t.name))

/**
 * Virtual calls -> product `bash` calls, keeping every call id. A string-argument (L3 malformed-args fault) call is
 * sent verbatim so the product's own malformed-args guard answers it; a non-virtual name (the L3 `unoffered_tool`
 * fault) stays unoffered on the wire so the product's tool dispatcher answers it.
 */
export function encodeShellCalls(
  shellTool: string,
  calls: readonly SynthToolCall[],
): SynthToolCall[] {
  return calls.map(c => {
    if (!VIRTUAL_NAMES.has(c.name)) return c
    const args =
      typeof c.arguments === 'string' ? c.arguments : { ...encodeArgs(c.name, c.arguments) }
    return { ...c, name: shellTool, arguments: args }
  })
}

/** The deleted Option-7 verdict tool legacy manifests still script (`exchangeIds` / `reproducer` claims). */
const LEGACY_VERDICT_TOOL = 'verify_finding'
const REPRODUCER_STEP_RE = /\{\{step(\d+)\.([^{}]+)\}\}/g
/** A whole `<exchange:<step>>` chain placeholder. */
const EXCHANGE_STEP_RE = /^<exchange:(\d+)>$/

/** A legacy `verify_finding` claim -> its bash-surface steps (`null`: not expressible, e.g. a legacy script). */
function shellVerdictSteps(step: SynthChainStep, base: number): SynthChainStep[] | null {
  const a = step.args
  const oracle = str(a.oracle)
  const hypothesis = str(a.title) ?? str(a.hypothesis) ?? 'synth verdict claim'
  if (!oracle || a.script !== undefined) return null
  if (Array.isArray(a.reproducer)) {
    // Mode C: replay every reproducer request as a brokered probe (binding captures), then prove `--from` the
    // terminal probe's explore round.
    const sends = a.reproducer.map(raw => {
      const r = asRecord(raw) ?? {}
      const bind = (v: unknown): unknown =>
        typeof v === 'string'
          ? v.replace(
              REPRODUCER_STEP_RE,
              (_m, n: string, f: string) => `<capture:${base + Number(n)}:${f}>`,
            )
          : v
      const args: JsonRecord = {}
      for (const key of ['principalId', 'origin', 'method', 'path', 'body', 'headers'])
        if (r[key] !== undefined) args[key] = bind(r[key])
      return { tool: SHELL_HTTP_TOOL, args }
    })
    if (sends.length === 0) return null
    const from = `<capture:${base + sends.length - 1}:scriptId>`
    return [...sends, { tool: SHELL_PROVE_TOOL, args: { oracle, hypothesis, from } }]
  }
  if (!Array.isArray(a.exchangeIds)) return null
  // Mode A: the terminal (acting-principal) exchange, else the last cited one, names the explore round to replay. Chain step
  // `n` is result `n` (one result per step), so `<exchange:n>` is `<capture:n:scriptId>`'s round.
  const refs = a.exchangeIds.filter((r): r is string => typeof r === 'string')
  const at = EXCHANGE_STEP_RE.exec(str(a.terminalExchangeId) ?? refs.at(-1) ?? '')?.[1]
  if (at === undefined) return null
  return [
    { tool: SHELL_PROVE_TOOL, args: { oracle, hypothesis, from: `<capture:${at}:scriptId>` } },
  ]
}

function shellSteps(steps: readonly SynthChainStep[]): SynthChainStep[] {
  const out: SynthChainStep[] = []
  for (const step of steps) {
    if (step.tool !== LEGACY_VERDICT_TOOL) {
      out.push(step)
      continue
    }
    // An inexpressible claim stays on the (unoffered) legacy tool, so the policy settles instead of mis-proving.
    out.push(...(shellVerdictSteps(step, out.length) ?? [step]))
  }
  return out
}

/** A manifest as the bash surface serves it: legacy verdict claims become `kovo_prove` (+ reproducer probes). */
export function shellManifest(manifest: SynthTargetManifest): SynthTargetManifest {
  return {
    ...manifest,
    ...(manifest.chain ? { chain: shellSteps(manifest.chain) } : {}),
    ...(manifest.leads ? { leads: shellSteps(manifest.leads) } : {}),
    verdictTools: [...new Set([...(manifest.verdictTools ?? []), SHELL_PROVE_TOOL])],
  }
}
