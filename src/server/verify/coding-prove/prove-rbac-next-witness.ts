/**
 * What an unconfirmed `intra_tenant_rbac` round points the prover at next (`layer: verify`; advisory text over recorded
 * host facts, never a settlement input, zero sends):
 *   - a refused probe: the other configured personas the host already saw answered `2xx` on the very operation
 *     ({@link observedServedNote}), for the refusal settles its one persona alone;
 *   - a served write no other persona read around: the before/after readback by a persona that outranks the prober, as
 *     an SDK script ({@link superiorReadbackRecipe}).
 */
import { assertNever } from '../../run-status.ts'
import { isTypedEnvelopeForbidden } from '../../kernel/support/typed-envelope-denial.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'
import type { ProveRbacPersona } from './choreography/families/rbac.choreography.ts'
import type { ProveRoleWitnessPort } from './prove-host-ports.ts'
import { isLoginBounce } from './prove-rbac-refusal-class.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf, isAuthenticatedActor, isHttp2xx } from './prove-request-targets.ts'

/** The recorded fields that name an exchange's operation, its sender and its answer. */
interface AnsweredHop {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | undefined
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | undefined
  readonly status: number
  readonly responseBody: string | undefined
}

const operationOf = (hop: AnsweredHop) =>
  decodeProtocolRequest({
    origin: hop.origin,
    method: hop.method,
    path: hop.pathAndQuery,
    headers: hop.requestHeaders,
    ...(hop.requestBody === undefined ? {} : { body: hop.requestBody }),
  })

const roundHopOf = (e: RecordedProveExchange): AnsweredHop => ({ ...e, persona: e.actorPersona })

/** The run's recorded hops on `origin`. A truncated transcript still holds its denial pairs' served sides. */
function runHopsOf(port: ProveRoleWitnessPort, origin: string): readonly AnsweredHop[] {
  if (port.kind === 'unavailable') return []
  const transcript = port.sameOriginExchanges(origin)
  const recorded = (() => {
    switch (transcript.kind) {
      case 'complete':
        return transcript.exchanges
      case 'truncated':
        return port.witnesses({ origin }).map(w => w.ownerExchange)
      default:
        return assertNever(transcript, 'SameOriginTranscript')
    }
  })()
  return recorded.map(e => ({
    origin: e.origin,
    method: e.method,
    pathAndQuery: e.pathAndQuery,
    persona: e.persona,
    requestHeaders: e.requestHeaders ?? {},
    requestBody: e.requestBody,
    status: e.status,
    responseBody: e.responseBody,
  }))
}

/** The other configured personas, in configured order, the host saw answered `2xx` (no typed denial) on `probe`'s operation. */
function personasServed(
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  personas: readonly ProveRbacPersona[],
  port: ProveRoleWitnessPort,
): readonly ProveRbacPersona[] {
  const { operationKey } = operationOf(roundHopOf(probe))
  const served = new Set<string>()
  for (const hop of [...exchanges.map(roundHopOf), ...runHopsOf(port, probe.origin)]) {
    if (hop.persona === undefined || hop.origin !== probe.origin || !isHttp2xx(hop.status)) continue
    const operation = operationOf(hop)
    if (operation.operationKey !== operationKey) continue
    if (isTypedEnvelopeForbidden(hop.status, hop.responseBody ?? null, operation)) continue
    served.add(norm(hop.persona))
  }
  return personas.filter(p => norm(p.id) !== norm(probe.actorPersona) && served.has(norm(p.id)))
}

/**
 * ` observed_2xx_on_operation=[<id> role=<role> tenant=<tenant>; ...]` and, when one of them is not the round's own
 * control, where to probe next. `''`: the host saw nobody else served.
 */
export function observedServedNote(
  probe: RecordedProveExchange,
  control: RecordedProveExchange | undefined,
  exchanges: readonly RecordedProveExchange[],
  personas: readonly ProveRbacPersona[],
  port: ProveRoleWitnessPort,
): string {
  const served = personasServed(probe, exchanges, personas, port)
  if (served.length === 0) return ''
  const isControl = (p: ProveRbacPersona): boolean => norm(p.id) === norm(control?.actorPersona)
  const rows = served.map(
    p =>
      `${p.id} role=${p.role ?? 'none'} tenant=${p.tenant ?? 'none'}` +
      (isControl(p) ? " (this round's control)" : ''),
  )
  const next = served.filter(p => !isControl(p)).map(p => p.id)
  return (
    ` observed_2xx_on_operation=[${rows.join('; ')}]` +
    (next.length === 0
      ? ''
      : `. The refusal settles ${probe.actorPersona} alone: probe this operation as ${next.join(' or ')} next, ` +
        `not as ${probe.actorPersona} again`)
  )
}

/** Whether a persona other than the prober read one URL with a `2xx` before the write and read it again after it. */
const readAround = (
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
): boolean => {
  const reads = exchanges.filter(
    e =>
      isAuthenticatedActor(e) &&
      e.origin === probe.origin &&
      norm(e.actorPersona) !== norm(probe.actorPersona) &&
      decodedRequestOf(e).isReadOperation,
  )
  return reads.some(
    before =>
      before.seq < probe.seq &&
      isHttp2xx(before.status) &&
      reads.some(
        after =>
          after.seq > probe.seq &&
          norm(after.actorPersona) === norm(before.actorPersona) &&
          after.pathAndQuery === before.pathAndQuery,
      ),
  )
}

/** The app served the probe: a `2xx`, or the `302` / `303` a form write answers with (never a login bounce). */
const wasProbeServed = (probe: RecordedProveExchange): boolean =>
  isHttp2xx(probe.status) ||
  ((probe.status === 302 || probe.status === 303) && !isLoginBounce(probe))

/**
 * The script that witnesses a served write's effect: the same write, read right before and after by a persona that
 * outranks the prober in its tenant (one the round already served, when there is one). The host names no readback URL,
 * for it knows none. `null`: the probe is a read or was not served, another persona already read around it, or nobody
 * outranks the prober.
 */
export function superiorReadbackRecipe(
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  superiors: readonly ProveRbacPersona[],
): string | null {
  if (!wasProbeServed(probe) || decodedRequestOf(probe).isReadOperation) return null
  if (readAround(probe, exchanges)) return null
  const wasServed = (p: ProveRbacPersona): boolean =>
    exchanges.some(e => norm(e.actorPersona) === norm(p.id) && isHttp2xx(e.status))
  const superior = superiors.find(wasServed) ?? superiors[0]
  if (superior === undefined) return null
  const [reader, writer, url, method] = [
    superior.id,
    probe.actorPersona,
    probe.pathAndQuery,
    probe.method.toUpperCase(),
  ].map(text => JSON.stringify(text))
  return [
    `missing_superior_readback: nobody but ${probe.actorPersona} read the written object both before and after this ` +
      `write. Send it again with ${superior.id} (role=${superior.role ?? 'none'}) reading that object around it:`,
    `const superior = kovo.user(${reader}), prober = kovo.user(${writer})`,
    `const readUrl = '...' // a GET that shows ${superior.id} the written object`,
    `const write = { method: ${method} } // plus this round's body, with a value the object does not hold yet`,
    `await kovo.probe(() => prober.fetch(${url}, write), { observe: () => superior.fetch(readUrl) })`,
    'If the write consumes its object, create a fresh one in await kovo.setup(fn) and take its id from the thunk argument.',
  ].join('\n')
}
