/**
 * Chain half of the `kovo-run --prove` script builder (`kovo-run-prove-script.ts`): maps each scripted `verify_finding`
 * claim (Mode A citations, Mode C reproducers, Mode D `ctx.prove.*` traces) to one `kovo_prove` step.
 */
import { isUnauthenticatedPersonaId } from '../../src/server/core/auth/unauthenticated-persona.ts'
import type { JsonRecord, SynthChainStep } from './synth-llm/types.ts'
import { MODE_D_COMPILERS } from './kovo-run-prove-mode-d.ts'
import {
  asRecord,
  formatHttpCall,
  parseJsonSafe,
  type ProveExchangeRole,
  type ProveScriptRequest,
  renderProveScript,
  str,
  stringHeaders,
} from './kovo-run-prove-render.ts'

const EXCHANGE_RE = /^<exchange:(\d+)>$/
const CTX_HTTP_GET_RE = /^\s*(?:await\s+)?ctx\.http\.get\((.+)\)\s*;?\s*$/
const CTX_PROVE_CALL_RE = /^\s*(?:await\s+)?ctx\.prove\.([A-Za-z_$][\w$]*)\((.+)\)\s*;?\s*$/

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

function proveModeDStep(step: SynthChainStep): SynthChainStep | null {
  const parsed = str(step.args.script) ? parseModeDScript(str(step.args.script)!) : null
  if (!parsed) return null
  const stepOracle = str(step.args.oracle)
  const hypothesis = str(step.args.title) ?? str(step.args.hypothesis) ?? 'synth verdict claim'
  const lines: string[] = []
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
      script: `${lines.join('\n')}\n`,
    },
  }
}

/** A legacy Mode A / Mode C / Mode D `verify_finding` claim -> one `kovo_prove` step (`null`: not expressible). */
function proveStep(step: SynthChainStep, chain: readonly SynthChainStep[]): SynthChainStep | null {
  const a = step.args
  if (step.tool !== 'verify_finding') return null
  if (a.script !== undefined) return proveModeDStep(step)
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
    args: { oracle, hypothesis, script: renderProveScript(roled) },
  }
}

/**
 * A scripted chain on the unified `kovo-run` surface: Mode A/C citation claims and Mode D `ctx.prove.*` traces become
 * `kovo_prove` proof scripts targeting their real confirmation-kernel oracles.
 */
export function kovoRunChain(chain: readonly SynthChainStep[]): SynthChainStep[] {
  return chain.map(step => proveStep(step, chain) ?? step)
}
