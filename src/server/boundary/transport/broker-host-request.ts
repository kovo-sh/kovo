/**
 * A request the broker sends on its own account to answer another one: who is signed in, is this session alive, which
 * signing keys does the app publish. It belongs to the request it is sent for, so {@link HostRequest.for} takes the run, the
 * assignment, the scope revision, the custody and the copy of the app from there, and its caller cannot name others.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { JarIsolationScope } from './broker-jar-key.ts'
import type { BrokerHttpRequest } from './broker-types.ts'

type Inherited = 'runId' | 'assignmentId' | 'scopeRevision' | 'hopCustody' | 'forkDial'
type Stated = 'egress' | 'lane' | 'leaseToken' | 'timeoutMs'
type AnyRequest = BrokerHttpRequest & JarIsolationScope

export interface HostRequestInput {
  /** The request it is sent for: run, assignment, scope revision, custody and app copy always come from here. */
  readonly sentFor: BrokerHttpRequest
  readonly round: 'its_round' | 'none'
  readonly lane: 'its_lane' | 'none'
  /** `its_hold_on_its_origin`: it enters the hold only where it goes to the origin of the request it is sent for. */
  readonly hold: 'its_hold' | 'its_hold_on_its_origin' | 'none'
  readonly time: 'its_time' | 'default'
  readonly own: Omit<AnyRequest, Inherited | Stated>
}

/** What a host request takes from the request it is sent for, beside what it always takes. */
export type HostRequestTerms = Pick<HostRequestInput, 'round' | 'lane' | 'hold' | 'time'>

function holdOf({ sentFor, hold, own }: HostRequestInput): string | undefined {
  switch (hold) {
    case 'its_hold':
      return sentFor.leaseToken
    case 'its_hold_on_its_origin':
      return sentFor.origin === own.origin ? sentFor.leaseToken : undefined
    case 'none':
      return undefined
    default:
      return assertNever(hold, 'HostRequestInput.hold')
  }
}

/** `own` without the facts it may not name: a value wider than its type may still carry some. */
function ownFactsOf(
  own: HostRequestInput['own'] & Partial<Pick<AnyRequest, Inherited | Stated>>,
): HostRequestInput['own'] {
  const { runId: _run, assignmentId: _assignment, scopeRevision: _revision, ...a } = own
  const { hopCustody: _custody, forkDial: _copy, egress: _egress, ...b } = a
  const { lane: _lane, leaseToken: _hold, timeoutMs: _time, ...rest } = b
  return rest
}

export class HostRequest {
  readonly request: AnyRequest

  private constructor(request: AnyRequest) {
    this.request = request
  }

  static for(input: HostRequestInput): HostRequest {
    const { sentFor, round, lane, time, own } = input
    const leaseToken = holdOf(input)
    return new HostRequest({
      ...ownFactsOf(own),
      egress: {
        plane: 'auth_handshake',
        roundId: round === 'its_round' ? sentFor.egress.roundId : null,
      },
      hopCustody: sentFor.hopCustody,
      ...(sentFor.runId !== undefined ? { runId: sentFor.runId } : {}),
      ...(sentFor.assignmentId !== undefined ? { assignmentId: sentFor.assignmentId } : {}),
      ...(sentFor.scopeRevision !== undefined ? { scopeRevision: sentFor.scopeRevision } : {}),
      ...(sentFor.forkDial !== undefined ? { forkDial: sentFor.forkDial } : {}),
      ...(lane === 'its_lane' && sentFor.lane !== undefined ? { lane: sentFor.lane } : {}),
      ...(leaseToken !== undefined ? { leaseToken } : {}),
      ...(time === 'its_time' && sentFor.timeoutMs !== undefined
        ? { timeoutMs: sentFor.timeoutMs }
        : {}),
    })
  }
}
