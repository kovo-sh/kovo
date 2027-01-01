/**
 * The effect half of the inline-key webhook proof (`layer: kernel` k2; pure, sync, zero-I/O): one identical GET, recorded
 * between the refused control and the probe without the delivery's identifier, and after the probe with it. The host order
 * is `control < baseline < probe < readback`.
 */
import { headerCI } from '../../../core/http/header-read.ts'
import { stepRequestBody } from '../../../core/receipts/recorded-request-body.ts'
import { isHttp2xx } from '../../fact-graph/predicates.ts'
import type { ImpactStep } from '../../ir/oracle-invariants-types.ts'
import { leafVisitor, walkJsonBounded } from '../../support/bounded-json-walk.ts'
import { hostSpanOf, strictlyBeforeByHostOrder } from '../../support/host-order.ts'
import { readStepJson } from '../../support/json-leaves.ts'
import { normalizeExchangeOrigin } from '../../support/origin-and-body-primitives.ts'
import { requestPlaneParityGap } from '../../support/signed-url-exchange.ts'
import {
  answeredWhole,
  confirmReadbackEffect,
  recordedFact,
  soleRowShowing,
  writesCreditedTarget,
} from '../../support/write-held.ts'

/** One recorded step, and what the transcript around it lets it prove. */
export interface RecordedStep {
  readonly step: ImpactStep
  /** Only a cited step may be the baseline or the readback; an uncited one can still veto. */
  readonly cited: boolean
  /** No other recorded delivery to the hook may have run between this step and the probe, or across this step. */
  readonly followsEveryDelivery: boolean
}

/** An id-named key (`id`, `event_id`, `uuid`, ...). */
const isIdKey = (key: string): boolean => /(?:^|_)(?:id|uuid)$/i.test(key)
/** QA-B5CBADA71 n1: a delivery identifier distinctive enough to bind a readback (never empty / short / repetitive). */
const isBindableDeliveryId = (v: string): boolean => v.length >= 8 && new Set(v).size >= 4
/** `a` completed strictly before `b` was sent, by recorded host spans on BOTH steps (receipt position never orders). */
function stepSpanBefore(a: ImpactStep, b: ImpactStep): boolean {
  const [x, y] = [hostSpanOf(a.startedAt, a.endedAt), hostSpanOf(b.startedAt, b.endedAt)]
  return (
    typeof x === 'object' &&
    typeof y === 'object' &&
    strictlyBeforeByHostOrder({ span: x }, { span: y }, () => true)
  )
}

/**
 * c60-e573a75bad: both reads carried the same recorded request headers, so one tenant's empty list never stands in for
 * another's. Trace ids and transport fields may differ, except a `Host` that names another virtual host. A read with no
 * recorded headers matches nothing.
 */
function sameHeaders(a: ImpactStep, b: ImpactStep): boolean {
  const [x, y] = [a, b].map(({ requestHeaders, origin = '' }) =>
    // The caller already compared origin and target, so only the header plane is left to read.
    requestHeaders
      ? { origin, method: 'GET', pathAndQuery: '/', status: null, requestHeaders }
      : null,
  )
  if (!x || !y) return false
  const hostOf = ({ requestHeaders, origin }: typeof x): string =>
    (headerCI(requestHeaders, 'host') || URL.parse(origin)?.host || '').trim().toLowerCase()
  return hostOf(x) === hostOf(y) && requestPlaneParityGap(x, y) === null
}

/**
 * QA-B5CBADA71 n1: an identifier-bound readback shows that the delivery took effect only when a 2xx GET on the
 * probe's recorded origin, sent after the probe completed (host spans on both steps; an untimed pair or a receipt
 * position never orders), serves ONE record whose id-named field EQUALS a bindable delivery identifier (>= 8 characters,
 * >= 4 distinct) AND that also carries another delivery string the readback request never sent (the server held the
 * delivery: an echo of the readback's own path / query never binds). An empty / short id, a substring hit inside an
 * unrelated body, a pre-probe or off-origin read never binds. c60-08da60764a: the bound id must also be ABSENT from a
 * baseline (the identical readback, 2xx with a readable body) and from every identical read before the probe: a
 * pre-existing id (e.g. a foreign key the server already served) or a missing / unreadable baseline never binds.
 * c60-d506055caf: that baseline completes after the control at `controlIndex` completed and before the probe was sent. A
 * log that lists refused deliveries serves the id because of the control, so an earlier or straddling read shows nothing.
 * c60-ab01e7c82d: the record must hold. A receiver may list a delivery as pending and then drop it, so a later readable
 * answer to the same read without it refutes the effect, unless an accepted write in between names the record.
 */
export function webhookReadbackBound(
  steps: readonly RecordedStep[],
  controlIndex: number,
  probeIndex: number,
  request: unknown,
): boolean {
  const [control, probe] = [steps[controlIndex]?.step, steps[probeIndex]?.step]
  if (control === undefined || probe === undefined || controlIndex === probeIndex) return false
  if (!request || typeof request !== 'object') return false
  const [ids, values] = [new Set<string>(), new Set<string>()]
  // S7-N19: the delivery's ids / strings over the registered kernel walk budget; an unseen remainder never binds.
  const delivery = walkJsonBounded(
    request,
    leafVisitor(
      v => {
        if (typeof v === 'string' && v.trim().length >= 3) values.add(v)
      },
      {
        onEntry: (key, child) => {
          if (typeof child !== 'string' || !isIdKey(key)) return 'descend'
          if (child.length > 128 || !isBindableDeliveryId(child)) return 'descend'
          ids.add(child)
          return 'skip'
        },
      },
    ),
  )
  if (delivery.kind === 'budget_exhausted') return false
  const pOrigin = normalizeExchangeOrigin(probe)
  const sentOf = (step: ImpactStep): string | null => {
    const body = stepRequestBody({ step }) // unreadable readback request: never binds (fail closed)
    return body === null ? null : `${step.pathAndQuery ?? step.route ?? ''}\n${body}`
  }
  const boundIds = (step: ImpactStep, sent: string): string[] => {
    const held = (v: unknown) => typeof v === 'string' && values.has(v) && !sent.includes(v)
    const hits: string[] = []
    const reading = readStepJson(step) // c60-6de1f3a4fb: only the one sealed reading binds
    if (reading.kind !== 'parsed') return hits
    walkJsonBounded(
      reading.value,
      leafVisitor(() => undefined, {
        onObjectEnd: o => {
          const kv = Object.entries(o)
          if (kv.some(([k, v]) => !isIdKey(k) && held(v)))
            for (const [k, v] of kv)
              if (isIdKey(k) && typeof v === 'string' && ids.has(v)) hits.push(v)
        },
      }),
    )
    return hits
  }
  const sameOriginGet = (step: ImpactStep): boolean =>
    step !== probe &&
    (step.method ?? '').toUpperCase() === 'GET' &&
    isHttp2xx(step.status) &&
    normalizeExchangeOrigin(step) === pOrigin
  /** `other` may be `read` sent again: target, body and actor match. Headers are not compared, so it can only veto. */
  const mayRepeat = (other: ImpactStep, read: ImpactStep, sent: string): boolean =>
    sameOriginGet(other) &&
    sentOf(other) === sent &&
    (other.actor?.handle ?? null) === (read.actor?.handle ?? null)
  /**
   * c60-08da60764a: the identical readback, done before the probe was sent, served a JSON object / array (R3-05: a
   * non-JSON, empty or scalar 2xx holds no record plane) WITHOUT `id` in its raw text or its canonical JSON re-serialization.
   * c60-def5d72353: absence is universal over EVERY such pre-probe baseline: one that already served `id` (in any body
   * plane) vetoes the bind, so a stale baseline lacking the id never outvotes a later one that held it.
   * P0 338977a7a1: a JSON-shaped baseline with no single host reading (repeated key, malformed or cut) may serve `id`
   * in any reading, so it vetoes too (fail closed): an unread baseline is never evidence of absence.
   * c60-d506055caf: every pre-probe read may veto, cited or not, but only a cited one inside the window,
   * sent with the readback's headers (c60-e573a75bad), shows absence.
   */
  const absentBefore = (readback: ImpactStep, sent: string, id: string): boolean => {
    const needles = [id, JSON.stringify(id).slice(1, -1)]
    const baselines = steps
      .filter(
        ({ step: b }) => b !== readback && mayRepeat(b, readback, sent) && stepSpanBefore(b, probe),
      )
      .map(b => ({ ...b, reading: readStepJson(b.step) }))
    // c60-6de1f3a4fb: an unread baseline (repeated key) may hold the id JSON-escaped (`evt\/...`): never absent
    if (baselines.some(({ reading }) => reading.kind === 'unread')) return false
    const served = ({ step: b, reading }: (typeof baselines)[number]): boolean =>
      [b.body, reading.kind === 'parsed' ? JSON.stringify(reading.value) : undefined].some(
        t => typeof t === 'string' && needles.some(n => t.includes(n)),
      )
    return (
      baselines.some(
        ({ step: b, cited, followsEveryDelivery, reading: r }) =>
          cited &&
          followsEveryDelivery &&
          sameHeaders(b, readback) &&
          stepSpanBefore(control, b) &&
          r.kind === 'parsed' &&
          typeof r.value === 'object' &&
          r.value !== null,
      ) && !baselines.some(served)
    )
  }
  const round = steps.map(({ step }) => step)
  /** The record of `id` that `read` serves is still served by every later readable answer to the same read. */
  const holds = (read: ImpactStep, sent: string, id: string): boolean => {
    const [sentProbe, readback] = [probe, read].map(s => recordedFact(s))
    // The list may name the record by a primary key of its own (`recall-f04961db50`).
    const leakedRowId = readback ? soleRowShowing(readback, id) : null
    const cited = sentProbe &&
      readback && { probe: sentProbe, readback, before: null, targetId: id, leakedRowId }
    const effect = confirmReadbackEffect({
      read,
      shows: later => boundIds(later, sent).includes(id),
      window: {
        round,
        precedes: stepSpanBefore,
        mayReread: later => mayRepeat(later, read, sent),
        readable: later => answeredWhole(later) && readStepJson(later).kind === 'parsed',
        explains: w => {
          const fact = recordedFact(w)
          return !!cited && fact !== null && writesCreditedTarget(fact, cited)
        },
      },
    })
    return effect !== null
  }
  return (
    pOrigin !== null &&
    ids.size > 0 &&
    steps.some(({ step, cited }) => {
      const sent = sentOf(step)
      return (
        cited &&
        sameOriginGet(step) &&
        stepSpanBefore(probe, step) &&
        sent !== null &&
        boundIds(step, sent).some(id => absentBefore(step, sent, id) && holds(step, sent, id))
      )
    })
  )
}
