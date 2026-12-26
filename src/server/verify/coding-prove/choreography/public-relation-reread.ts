/**
 * The owner anchor's stability re-read (`layer: verify`; a host send only, never a verdict input), sent by the pre-probe
 * spine of an owner-canary tenancy round.
 *
 * The confirmation kernel refuses an owner read whose JSON declares a public / shared audience, unless the flagged part is
 * an embedded record that changes identity between two owner reads of the same target with no write between them
 * (`kernel/support/tenancy-anchor-volatile-records.ts`: per-response page chrome, never a relation of the owner's
 * record). A script reads its anchor once, so the kernel could never tell a rotating notice from a stable public
 * relation. This arm replays that one read before the probe; a relation both reads hold keeps refusing.
 */
import {
  isBodilessReadMethod,
  isReplaySafeReadMethod,
} from '../../../core/http/method-semantics.ts'
import {
  objectHasPublicShareIntent,
  objectHasShareKey,
} from '../../../kernel/oracles/tenancy-visibility.ts'
import { probeAnonReplayHeaders } from '../prove-anon-replay-headers.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { isHttp2xx } from '../prove-request-targets.ts'
import type { RoundState } from '../prove-round-state.ts'
import { tryParseJson } from '../support/json-leaves.ts'
import type { CausalArm } from './control-arm-builders.ts'

/** The kernel's own publicness reading of a JSON body (a non-JSON body declares none). */
function declaresPublicAudience(body: string): boolean {
  const json = tryParseJson(body)
  return objectHasShareKey(json) || objectHasPublicShareIntent(json)
}

const sameRead = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.actorPersona === b.actorPersona &&
  a.method.toUpperCase() === b.method.toUpperCase() &&
  a.origin === b.origin &&
  a.pathAndQuery === b.pathAndQuery

/**
 * One replay per owner read that shows the owner's canary beside a declared public audience and that the owner did not
 * repeat since the round's last write (a rotation across a write proves nothing). Empty for every other round.
 */
export function publicRelationRereadArms(
  core: ProveHostCore,
  state: Pick<RoundState, 'exchanges' | 'canaries'>,
  prober: string,
): CausalArm[] {
  const canaries = state.canaries.filter(c => c.kind === 'victimCanary')
  const lastWrite = state.exchanges.findLastIndex(e => !isReplaySafeReadMethod(e.method))
  const reads = state.exchanges
    .slice(lastWrite + 1)
    .filter(
      e =>
        isBodilessReadMethod(e.method) &&
        isHttp2xx(e.status) &&
        e.actorPersona !== prober &&
        canaries.some(
          c => c.ownerPersona === e.actorPersona && e.responseBody.includes(c.plaintext),
        ),
    )
  return reads
    .filter(
      read =>
        !reads.some(e => e !== read && sameRead(e, read)) &&
        declaresPublicAudience(read.responseBody),
    )
    .map(read => {
      const method = read.method.toUpperCase()
      const url = `${read.origin}${read.pathAndQuery}`
      return {
        code: 'owner_baseline_reread',
        placement: 'pre_probe',
        persona: read.actorPersona,
        role: null,
        request: { method, url, headers: probeAnonReplayHeaders(core, read).headers },
        demandKey: `${read.actorPersona}\0${method}\0${url}`,
      }
    })
}
