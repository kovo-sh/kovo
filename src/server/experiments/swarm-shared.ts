/**
 * Shared primitives for the quarantined coding-swarm experiments (`coding-swarm-minimal`, `coding-swarm-high-coord`).
 * Lives at the experiments root (like `registry.ts`) so both engines route through ONE implementation instead of
 * per-engine copies; it never imports an experiment directory (no composition).
 *
 * - `runSwarmDeterministicFloor`: the mode-parity floor every swarm engine runs in BOTH `--no-llm` and agentic mode
 *   (agentic strictly adds to it): control vs. variant GET liveness of parameter-free read templates across every
 *   configured persona, then one `rt.kernel.prove` differential per operation that ≥2 personas reach with a 2xx. The
 *   confirmation kernel alone decides (fail-closed on clean twins: same-tenant authorized controls never promote).
 * - `renderNewestWithinBytes`: bounded renderer for run-scoped logs replayed into fresh session opening turns.
 */
import type { KovoScanRuntime } from '../core/ports/kovo-scan-runtime.ts'

/** Host broker exchange-id response header (the fact-log id `rt.kernel.prove` accepts as an evidence ref). */
export const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'
/** Kernel oracle for the floor's cross-persona differential (the kernel's single-hop authz family). */
export const FLOOR_DIFFERENTIAL_ORACLE = 'bola'

export interface SwarmFloorPersona {
  readonly id: string
  readonly authenticated: boolean
}

/** Run ledger the floor writes into (both engines keep their own ledgers with these fields). */
export interface SwarmFloorLedger {
  sends: number
  sends2xx: number
  readonly ok2xxOps: Set<string>
  readonly confirmedByOracle: Record<string, number>
}

export interface SwarmFloorConfirmation {
  readonly opId: string
  readonly oracle: string
  readonly receiptId: string
  readonly personas: readonly string[]
}

export interface SwarmFloorResult {
  readonly opsProbed: number
  readonly proveCalls: number
  readonly confirmations: readonly SwarmFloorConfirmation[]
}

export interface SwarmFloorInput {
  readonly rt: KovoScanRuntime
  readonly personas: readonly SwarmFloorPersona[] | undefined
  readonly target: string
  readonly ledger: SwarmFloorLedger
  /** Operator stop gate (USD budget / turn budget / abort); checked before every send. */
  readonly shouldStop: () => boolean
  /** Telemetry counter namespace (the engine id with `_`), e.g. `coding_swarm_minimal`. */
  readonly counterPrefix: string
}

const is2xx = (status: number): boolean => status >= 200 && status < 300

/** Parameter-free GET operations from the broker vault + host surface projection; the seed path when both are empty. */
function floorOps(rt: KovoScanRuntime, target: string): string[] {
  const paths = new Set<string>()
  const add = (method: string, pathTemplate: string) => {
    if (method.toUpperCase() !== 'GET' || pathTemplate.includes('{') || pathTemplate.includes(':'))
      return
    paths.add(pathTemplate)
  }
  for (const t of rt.vault.listTemplates()) add(t.method, t.pathTemplate)
  for (const t of rt.surface.read()?.templates ?? []) add(t.method, t.pathTemplate)
  if (paths.size === 0) paths.add(new URL(target).pathname || '/')
  return [...paths].sort()
}

/** Deterministic control-vs-variant floor (identical in `--no-llm` and agentic mode). */
export async function runSwarmDeterministicFloor(
  input: SwarmFloorInput,
): Promise<SwarmFloorResult> {
  const { rt, target, ledger, shouldStop, counterPrefix } = input
  const counter = (name: string, delta = 1) =>
    rt.telemetry.recordCounter(`${counterPrefix}.floor.${name}`, delta)
  const personas: readonly SwarmFloorPersona[] =
    input.personas && input.personas.length > 0
      ? input.personas
      : [{ id: 'anonymous', authenticated: false }]
  const confirmations: SwarmFloorConfirmation[] = []
  let opsProbed = 0
  let proveCalls = 0
  for (const path of floorOps(rt, target)) {
    if (shouldStop()) {
      counter('stopped')
      break
    }
    const opId = `GET ${path}`
    const ok: { persona: string; authenticated: boolean; exchangeId: string }[] = []
    for (const p of personas) {
      if (shouldStop()) break
      const res = await rt.broker.send(p.id, { method: 'GET', url: new URL(path, target).href })
      ledger.sends += 1
      counter('sends')
      if (!is2xx(res.status)) continue
      ledger.sends2xx += 1
      ledger.ok2xxOps.add(opId)
      const exchangeId = res.headers[EXCHANGE_ID_HEADER]
      if (exchangeId) ok.push({ persona: p.id, authenticated: p.authenticated, exchangeId })
      else counter('missing_exchange_id')
    }
    opsProbed += 1
    // Differential only: ≥2 personas reached the same operation and at least one was credentialed.
    if (ok.length < 2 || !ok.some(o => o.authenticated)) continue
    proveCalls += 1
    const verdict = await rt.kernel.prove({
      oracle: FLOOR_DIFFERENTIAL_ORACLE,
      hypothesis: `persona differential on ${opId}: ${ok.map(o => o.persona).join(' vs ')} all 2xx`,
      opId,
      evidenceRefs: ok.map(o => o.exchangeId),
    })
    counter(`prove.${verdict.confirmed ? 'confirmed' : verdict.reasonCode}`)
    if (!verdict.confirmed) continue
    if (!verdict.receiptId) {
      // A confirmation without a host receipt id cannot be audited: fail closed (count, never score).
      counter('prove.confirmed_without_receipt')
      continue
    }
    ledger.confirmedByOracle[verdict.oracle] = (ledger.confirmedByOracle[verdict.oracle] ?? 0) + 1
    confirmations.push({
      opId,
      oracle: verdict.oracle,
      receiptId: verdict.receiptId,
      personas: ok.map(o => o.persona),
    })
  }
  counter('ops_probed', opsProbed)
  counter('prove_calls', proveCalls)
  return { opsProbed, proveCalls, confirmations }
}

/** One-line, secret-free floor coverage summary posted on each engine's board (agentic sessions start from it). */
export function floorSummaryFact(floor: SwarmFloorResult): string {
  const { opsProbed, proveCalls, confirmations } = floor
  const probed = `${opsProbed} parameter-free GET op(s) probed across personas`
  return `deterministic floor: ${probed}, ${proveCalls} kernel differential(s), ${confirmations.length} confirmed`
}

export interface BoundedRender {
  readonly text: string
  /** Entries dropped (oldest first) to stay within the byte ceiling. */
  readonly omitted: number
}

/**
 * Render `lines` newest-last within `maxBytes` (UTF-8), dropping the OLDEST lines first and prefixing an explicit
 * `…N older entries omitted` marker. Never silent: callers record `omitted` in telemetry.
 */
export function renderNewestWithinBytes(
  lines: readonly string[],
  maxBytes: number,
  omittedHint = '',
): BoundedRender {
  const kept: string[] = []
  let used = 0
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const bytes = Buffer.byteLength(lines[i]!, 'utf8') + 1
    if (used + bytes > maxBytes) break
    kept.push(lines[i]!)
    used += bytes
  }
  kept.reverse()
  const omitted = lines.length - kept.length
  if (omitted === 0) return { text: kept.join('\n'), omitted }
  const marker = `…${omitted} older entries omitted${omittedHint ? ` (${omittedHint})` : ''}`
  return { text: [marker, ...kept].join('\n'), omitted }
}
