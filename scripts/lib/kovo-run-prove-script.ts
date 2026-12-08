/**
 * Unified `kovo-run --prove` script builder for scripted Synth-LLM drivers (upper-bound runner, cutover e2e tests).
 *
 * The coding swarm's only verdict channel is `kovo-run --prove <oracle>` with a proof script that the host replays in
 * two fresh isolated rounds; exchange citations (`exchangeIds` / `terminalExchangeId`) and `--from` a single explore
 * round no longer carry the victim setup a multi-step chain needs. This module renders a chain of brokered requests as
 * ONE `kovo.http(...)` proof script whose exchanges carry the kernel roles (`victimSetup`, `probe`, `control`, ...),
 * and lifts legacy `verify_finding` Mode A (exchange citation) / Mode C (reproducer) claims onto it as virtual
 * `kovo_prove` steps. Request arguments are emitted as JSON literals; only the host kernel settles the verdict.
 */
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

export interface ProveScriptRequest {
  readonly principalId: string
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly role?: ProveExchangeRole
}

/** Chain placeholders: `<capture:<step>:<field>>` (Mode A chains) and `{{step<N>.<field>}}` (Mode C reproducers). */
const CAPTURE_RE = /<capture:(\d+):([^<>]+)>|\{\{step(\d+)\.([^{}]+)\}\}/g
const EXCHANGE_RE = /^<exchange:(\d+)>$/
const ANON_PRINCIPALS: ReadonlySet<string> = new Set(['anon', 'anonymous'])

/** A string with capture placeholders -> a JS expression reading the captured response fields. */
function bindExpr(value: string): string {
  const parts: string[] = []
  let last = 0
  for (const m of value.matchAll(CAPTURE_RE)) {
    if (m.index > last) parts.push(JSON.stringify(value.slice(last, m.index)))
    parts.push(`cap(r${m[1] ?? m[3]}, ${JSON.stringify(m[2] ?? m[4])})`)
    last = m.index + m[0].length
  }
  if (last < value.length || parts.length === 0) parts.push(JSON.stringify(value.slice(last)))
  return parts.join(' + ')
}

/**
 * The victim-setup JSON object body with a host-minted `victimCanary` handle appended to its first string field, so the
 * kernel can bind the setup to the probe's observation (`null`: no placeholder-free JSON object with a string field).
 */
function canaryBodyExpr(body: string): string | null {
  if (CAPTURE_RE.test(body)) return null
  CAPTURE_RE.lastIndex = 0
  let parsed: unknown
  try {
    parsed = JSON.parse(body)
  } catch {
    return null
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null
  const rec = parsed as JsonRecord
  const key = Object.keys(rec).find(k => typeof rec[k] === 'string')
  if (key === undefined) return null
  const seeded = `${JSON.stringify(`${rec[key] as string} `)} + canary`
  return `JSON.stringify({ ...${JSON.stringify(rec)}, ${JSON.stringify(key)}: ${seeded} })`
}

/**
 * One proof script: request `i` is bound to `r<i>`, so a later request may read `<capture:i:field>`. A `victimSetup`
 * request with a JSON object body carries a host-minted `victimCanary` (tenancy settlement needs one).
 */
export function renderProveScript(requests: readonly ProveScriptRequest[]): string {
  const lines = [
    'const cap = (r, p) => String(p.split(".").reduce((o, k) => (o == null ? o : o[k]), r.json()))',
  ]
  let minted = false
  requests.forEach((r, i) => {
    const canaryBody =
      r.role === 'victimSetup' && r.body !== undefined ? canaryBodyExpr(r.body) : null
    if (canaryBody && !minted) {
      lines.push("const canary = kovo.mint('victimCanary')")
      minted = true
    }
    const persona = ANON_PRINCIPALS.has(r.principalId) ? 'anonymous' : r.principalId
    const fields = [
      `method: ${JSON.stringify(r.method.toUpperCase())}`,
      `url: ${bindExpr(r.path)}`,
      ...(r.headers ? [`headers: ${JSON.stringify(r.headers)}`] : []),
      ...(r.body !== undefined ? [`body: ${canaryBody ?? bindExpr(r.body)}`] : []),
      ...(r.role ? [`role: ${JSON.stringify(r.role)}`] : []),
    ]
    lines.push(
      `const r${i} = await kovo.http(${JSON.stringify(persona)}, { ${fields.join(', ')} })`,
    )
  })
  return `${lines.join('\n')}\n`
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v ? v : undefined
}

function requestOf(raw: unknown): ProveScriptRequest | null {
  const r = raw && typeof raw === 'object' ? (raw as JsonRecord) : null
  const principalId = str(r?.principalId)
  const method = str(r?.method)
  const path = str(r?.path)
  if (!r || !principalId || !method || !path) return null
  const headers = r.headers && typeof r.headers === 'object' ? r.headers : undefined
  return {
    principalId,
    method,
    path,
    ...(headers ? { headers: headers as Record<string, string> } : {}),
    ...(typeof r.body === 'string' ? { body: r.body } : {}),
  }
}

/**
 * Citation-convention role (`citeExchanges` / `citeReproducer`): the first cited request is the victim setup, the
 * terminal one is the attacker probe, and any other unauthenticated cited request is the anonymous control.
 */
function citedRole(
  r: ProveScriptRequest,
  first: boolean,
  terminal: boolean,
): ProveExchangeRole | undefined {
  if (terminal) return 'probe'
  if (first) return 'victimSetup'
  return ANON_PRINCIPALS.has(r.principalId) ? 'control' : undefined
}

function exchangeStep(ref: unknown): number | null {
  const m = EXCHANGE_RE.exec(str(ref) ?? '')
  return m ? Number(m[1]) : null
}

/** A legacy Mode A / Mode C `verify_finding` claim -> one `kovo_prove` step (`null`: not a citation claim). */
function proveStep(step: SynthChainStep, chain: readonly SynthChainStep[]): SynthChainStep | null {
  const a = step.args
  const oracle = str(a.oracle)
  if (step.tool !== 'verify_finding' || !oracle || a.script !== undefined) return null
  const hypothesis = str(a.title) ?? str(a.hypothesis) ?? 'synth verdict claim'
  let requests: (ProveScriptRequest | null)[]
  let cited: number[]
  let terminal: number
  if (Array.isArray(a.reproducer)) {
    // Mode C: the reproducer is the whole chain (`{{stepN.field}}` reads request N).
    requests = a.reproducer.map(requestOf)
    cited = requests.map((_, i) => i)
    terminal = requests.length - 1
  } else if (Array.isArray(a.exchangeIds)) {
    // Mode A: replay the chain prefix through the last cited step, so `<capture:n:..>` keeps reading request n.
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
  return { tool: 'kovo_prove', args: { oracle, hypothesis, script: renderProveScript(roled) } }
}

/** A scripted chain on the unified `kovo-run` surface: citation claims become `kovo_prove` proof scripts. */
export function kovoRunChain(chain: readonly SynthChainStep[]): SynthChainStep[] {
  return chain.map(step => proveStep(step, chain) ?? step)
}
