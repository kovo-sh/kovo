/**
 * `--focus-report` boot of the coding-swarm engine (a seeded-lead micro-run over the operator's `--report`, staged at
 * `/kovo-shared/<sharedDoc>` and stamped `scoredBenchmarkEligible: false`): the full-repo deterministic floor crawl and
 * the depth-0 browser seed are skipped, so Root Turn 0 starts right after ONE brokered GET of the target per admitted
 * persona. Those sends fold into the run ledger exactly like floor sends, so the engine's `$0` persona-auth preflight
 * (`personaAuthPreflight`: broker custody health + all-401 sessions) reads the same raw facts before any LLM turn.
 * A send throw is never absorbed: the run fails closed before the Root.
 */
import { HOST_PROBE_CALLER } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { KovoScanRuntime } from '../../core/ports/kovo-scan-runtime.ts'
import { ANONYMOUS_PERSONA } from '../../core/auth/unauthenticated-persona.ts'
import { assertNever } from './seam-contracts.ts'
import {
  personaAdmitsUrl,
  tallyLedgerSend,
  type SwarmFloorLedger,
  type SwarmFloorPersona,
  type SwarmFloorPersonas,
} from './swarm-floor.ts'

interface FocusReportPreflightInput {
  readonly rt: KovoScanRuntime
  readonly personas: SwarmFloorPersonas
  readonly target: string
  readonly ledger: SwarmFloorLedger
  /** Operator stop gate (USD budget / deadline / abort); checked before every send. */
  readonly shouldStop: () => boolean
  readonly counter: (name: string, delta?: number) => void
  /** Plane doc of the staged report (`/kovo-shared/<sharedDoc>`). */
  readonly sharedDoc: string
}

/** The personas the preflight sends as: the roster, or the unauthenticated persona when the run configured none. */
function preflightRoster(roster: SwarmFloorPersonas): readonly SwarmFloorPersona[] {
  switch (roster.kind) {
    case 'roster':
      return roster.personas
    case 'anonymous_only':
      return [{ id: ANONYMOUS_PERSONA, authenticated: false, tenant: null, role: null }]
    default:
      return assertNever(roster, 'SwarmFloorPersonas')
  }
}

/**
 * One GET of `target` per distinct persona the broker admits on it (tallied into the run ledger). Returns the board's
 * secret-free boot fact (persona ids + HTTP statuses), which replaces the floor summary on the Root's orientation card.
 */
export async function runFocusReportAuthPreflight(i: FocusReportPreflightInput): Promise<string> {
  const url = new URL(i.target).href
  const personas = [...new Map(preflightRoster(i.personas).map(p => [p.id, p])).values()].filter(
    p => personaAdmitsUrl(p, url),
  )
  const answers: string[] = []
  for (const p of personas) {
    if (i.shouldStop()) break
    let status: number
    try {
      ;({ status } = await i.rt.broker.send(p.id, {
        method: 'GET',
        url,
        round: { kind: 'no_round', reason: 'focus_report_preflight' },
        caller: HOST_PROBE_CALLER,
      }))
    } catch (err) {
      i.counter('focus_report.preflight_send_failed')
      throw new Error(`FOCUS_REPORT_PREFLIGHT_SEND_FAILED: persona ${p.id} GET ${url}`, {
        cause: err,
      })
    }
    tallyLedgerSend(i.ledger, p.id, status, null) // an auth preflight, never a surface op
    i.counter('focus_report.preflight_sends')
    answers.push(`${p.id}=${status}`)
  }
  const sent = answers.length > 0 ? answers.join(', ') : 'none sent'
  return (
    `focus-report boot (/kovo-shared/${i.sharedDoc}): deterministic floor crawl and depth-0 browser seed skipped; ` +
    `auth preflight GET ${url} per persona: ${sent}`
  )
}
