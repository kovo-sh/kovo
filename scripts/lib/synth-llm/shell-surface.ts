/**
 * Synth-LLM codec for the coding swarm's single-tool `bash` surface (`CODING_SWARM_TOOLS`).
 *
 * The product offers one structured tool (`{ command, stdin? }`) whose host builtins carry the probe / verdict
 * channels: `kovo-http` (brokered request, prints `HTTP <status> (persona <p>, exchangeId <id>)`) and `kovo-prove`
 * (kernel verdict, prints the verdict JSON). Policies keep reasoning over structured tool schemas, so this module
 * presents a VIRTUAL surface to them and translates both directions on the wire:
 *
 *   - request:  `bash` calls / `exit=<n>` outputs -> virtual `http_send` / `kovo_prove` calls + structured results;
 *   - reply:    virtual calls -> `bash` command lines (quoted for the product's POSIX-ish argv split).
 *
 * Only wire structure is read (the tool schema, argv, the builtin status line and verdict JSON), never prompt prose.
 */
import { CANONICAL_PROVE_ORACLES } from '../../../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { splitCommandLine } from '../../../src/server/engine/coding-swarm/tool-surface.ts'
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
      mode: STR,
      path: STR,
    },
    required: ['oracle'],
  } as JsonSchemaNode),
]

/** Structural detection: the request offers exactly one tool and it takes a required string `command`. */
export function isShellSurface(view: SynthRequestView): boolean {
  if (view.tools.length !== 1) return false
  const t = view.tools[0]!
  const command = asRecord(asRecord(t.parameters.properties)?.command)
  return t.required.includes('command') && command?.type === 'string'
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

/** `--flag value` pairs + repeated `--ref`s / `-H`s + positionals of one builtin argv. */
function parseFlags(argv: readonly string[]) {
  const flags = new Map<string, string>()
  const refs: string[] = []
  const headers: JsonRecord = {}
  const positional: string[] = []
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a === '--ref' && i + 1 < argv.length) refs.push(argv[++i]!)
    else if ((a === '-H' || a === '--header') && i + 1 < argv.length) {
      const h = argv[++i]!
      const colon = h.indexOf(':')
      if (colon > 0) headers[h.slice(0, colon).trim()] = h.slice(colon + 1).trim()
    } else if ((a.startsWith('--') || a === '-d') && i + 1 < argv.length) flags.set(a, argv[++i]!)
    else positional.push(a)
  }
  return { flags, refs, headers, positional }
}

/** One product `bash` call -> its virtual call (`null`: not a probe / verdict builtin). */
function decodeCall(call: ObservedToolCall): ObservedToolCall | null {
  const args = parseShellArgs(call.argumentsJson)
  const argv = args ? splitCommandLine(args.command.trim()) : null
  if (!args || !argv || argv.length === 0) return null
  const { flags, refs, headers, positional } = parseFlags(argv.slice(1))
  if (argv[0] === 'kovo-http') {
    const [method, target] = positional
    if (!method || !target) return null
    let origin: string | undefined
    let path = target
    try {
      const url = new URL(target)
      origin = url.origin
      path = `${url.pathname}${url.search}`
    } catch {
      // A path relative to the run target.
    }
    const out: JsonRecord = {
      principalId: flags.get('--as') ?? 'anon',
      method: method.toUpperCase(),
      path,
      ...(origin ? { origin } : {}),
      ...(Object.keys(headers).length > 0 ? { headers } : {}),
      ...(flags.has('-d') ? { body: flags.get('-d')! } : {}),
    }
    return { callId: call.callId, name: SHELL_HTTP_TOOL, argumentsJson: JSON.stringify(out) }
  }
  if (argv[0] === 'kovo-prove') {
    const out: JsonRecord = {
      ...(positional[0] ? { oracle: positional[0] } : {}),
      ...(refs.length > 0 ? { exchangeIds: refs } : {}),
      ...(args.stdin ? { script: args.stdin } : {}),
    }
    for (const key of ['hypothesis', 'mode', 'path']) {
      const v = flags.get(`--${key}`)
      if (v !== undefined) out[key] = v
    }
    return { callId: call.callId, name: SHELL_PROVE_TOOL, argumentsJson: JSON.stringify(out) }
  }
  return null
}

const HTTP_STATUS_LINE_RE = /^HTTP (\d{3}) \(persona [^,]*, exchangeId (\S+)\)$/
/** The builtin's broker-refusal line: the request never left the host broker. */
const HTTP_BROKER_REFUSED_PREFIX = 'kovo-http: broker refused:'

/** One `exit=<n>`-framed builtin output -> a structured result for the virtual call. */
function decodeResult(r: ObservedToolResult, name: string): ObservedToolResult {
  const nl = r.output.indexOf('\n')
  const head = nl < 0 ? r.output : r.output.slice(0, nl)
  const body = nl < 0 ? '' : r.output.slice(nl + 1)
  const exit = /^exit=(-?\d+)$/.exec(head)
  if (!exit) return { ...r, toolName: name }
  const json: JsonRecord = { exitCode: Number(exit[1]) }
  if (name === SHELL_HTTP_TOOL) {
    const m = HTTP_STATUS_LINE_RE.exec(body.split('\n', 1)[0] ?? '')
    if (m) {
      json.status = Number(m[1])
      json.wireSent = true
      if (m[2] !== 'none') json.exchangeId = m[2]!
      // Status line + header lines, one blank line, then the response body (`<capture:...>` reads it).
      const sep = body.indexOf('\n\n')
      json.body = sep < 0 ? '' : body.slice(sep + 2)
    } else if (body.startsWith(HTTP_BROKER_REFUSED_PREFIX)) json.wireSent = false
  } else if (name === SHELL_PROVE_TOOL) {
    try {
      Object.assign(json, asRecord(JSON.parse(body)) ?? {})
    } catch {
      // A usage / kernel error line: the exit code alone carries the outcome.
    }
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
  return {
    ...view,
    tools: VIRTUAL_TOOLS,
    toolNames: VIRTUAL_TOOLS.map(t => t.name),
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
    const parts = ['kovo-http', '--as', quote(str(args.principalId) ?? 'anon'), method, quote(url)]
    for (const [k, v] of Object.entries(asRecord(args.headers) ?? {}))
      if (typeof v === 'string') parts.push('-H', quote(`${k}: ${v}`))
    if (str(args.body)) parts.push('-d', quote(str(args.body)!))
    return { command: parts.join(' ') }
  }
  if (name === SHELL_PROVE_TOOL) {
    // The builtin takes the oracle positionally: an omitted one auto-selects the first canonical route.
    const parts = ['kovo-prove', quote(str(args.oracle) ?? CANONICAL_PROVE_ORACLES[0]!)]
    const script = str(args.script)
    const refs = Array.isArray(args.exchangeIds)
      ? args.exchangeIds.filter(r => typeof r === 'string')
      : []
    for (const ref of script ? [] : refs) parts.push('--ref', quote(ref as string))
    const hypothesis = str(args.hypothesis) ?? (script ? undefined : 'synth verdict claim')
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

/** A legacy `verify_finding` claim -> its bash-surface steps (`null`: not expressible, e.g. a legacy script). */
function shellVerdictSteps(step: SynthChainStep, base: number): SynthChainStep[] | null {
  const a = step.args
  const oracle = str(a.oracle)
  const hypothesis = str(a.title) ?? str(a.hypothesis) ?? 'synth verdict claim'
  if (!oracle || a.script !== undefined) return null
  if (Array.isArray(a.reproducer)) {
    // Mode C: replay every reproducer request as a brokered probe, then cite their exchanges in order.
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
    const exchangeIds = sends.map((_s, i) => `<exchange:${base + i}>`)
    return [...sends, { tool: SHELL_PROVE_TOOL, args: { oracle, hypothesis, exchangeIds } }]
  }
  if (!Array.isArray(a.exchangeIds)) return null
  const refs = a.exchangeIds.filter((r): r is string => typeof r === 'string')
  const terminal = str(a.terminalExchangeId)
  // `kovo-prove --ref` cites evidence in order: the terminal (attacker) exchange rides last.
  const exchangeIds = terminal && !refs.includes(terminal) ? [...refs, terminal] : refs
  return [{ tool: SHELL_PROVE_TOOL, args: { oracle, hypothesis, exchangeIds } }]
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
