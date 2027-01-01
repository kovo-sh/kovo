/**
 * The effect half of the inline-key webhook proof (`layer: kernel` k2; pure, sync, zero-I/O): one identical GET, recorded
 * between the refused control and the probe without the delivery's identifier, and after the probe with it. The host order
 * is `control < baseline < probe < readback`.
 */
import { headerCI } from '../../../core/http/header-read.ts'
import {
  setCookieAttributes,
  setCookieEntries,
  setCookieExpiresAt,
} from '../../../core/http/html-wire-codec.ts'
import type { HostWireAuthCustody } from '../../../core/ports/kernel-host-ports.ts'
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
  selectorPlane,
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
  /** The cookies the broker saw on the wire, by run-scoped HMAC; `null`: the host attested none for this exchange. */
  readonly wireAuthCustody: Readonly<HostWireAuthCustody> | null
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

/** Fields a client writes anew on each request: they describe that request and never choose the list it is served. */
// @syntactic-regex: rfc RFC 9449 §4 DPoP proof, RFC 9218 §4 Priority, W3C Upgrade Insecure Requests — exact field names
const PER_REQUEST_FIELDS: ReadonlySet<string> = new Set([
  'dpop',
  'priority',
  'upgrade-insecure-requests',
])

/** The headers of `step` that may choose which list it is served, cookies apart ({@link sameJar}). */
function selectorsOf(step: ImpactStep): Record<string, string> {
  const plane = { requestHeaders: step.requestHeaders ?? {}, attestedAuthHeaders: [] }
  return Object.fromEntries(
    Object.entries(selectorPlane(plane).requestHeaders).filter(([name]) => {
      const lower = name.trim().toLowerCase()
      return lower !== 'cookie' && !lower.startsWith('sec-') && !PER_REQUEST_FIELDS.has(lower)
    }),
  )
}

/** The authorities `step` names: its virtual host, and the site whose page sent it (its own origin when it names none). */
function authoritiesOf({ requestHeaders, origin = '' }: ImpactStep): string {
  const own = URL.parse(origin)
  const [host, site, page] = ['host', 'origin', 'referer'].map(n => headerCI(requestHeaders, n))
  const siteOf = (value = '', base?: string): string =>
    value === '' ? (own?.origin ?? '') : (URL.parse(value, base)?.origin ?? value)
  // RFC 9110 §10.1.3: a `Referer` may be relative to the target; an `Origin` is never (`null` names no site).
  return JSON.stringify([
    (host || own?.host || '').toLowerCase(),
    siteOf(site),
    siteOf(page, own?.href),
  ])
}

/** One read's cookies by name, each value as text or as its HMAC; `null`: they have no single reading. */
interface CookieTurn {
  readonly sent: ReadonlyMap<string, string> | null
  /** What the answer left in the jar (`undefined`: it cleared the cookie). */
  readonly left: ReadonlyMap<string, string | undefined> | null
}

const cookieLinesOf = (step: ImpactStep): string[] =>
  Object.entries(step.requestHeaders ?? {})
    .filter(([name]) => name.trim().toLowerCase() === 'cookie')
    .map(([, line]) => line.trim())
    .filter(line => line !== '')

/** The cookies `step` sent by name; `null` when a pair has no name, a name repeats or the host redacted a value. */
function cookiesOf(step: ImpactStep): Map<string, string> | null {
  const out = new Map<string, string>()
  for (const pair of cookieLinesOf(step).flatMap(line => line.split(';'))) {
    if (pair.trim() === '') continue
    const eq = pair.indexOf('=')
    const key = pair.slice(0, Math.max(eq, 0)).trim()
    if (key === '' || out.has(key) || pair.toLowerCase().includes('[redacted')) return null
    out.set(key, pair.slice(eq + 1).trim())
  }
  return out
}

/** The turn as the recorded header text shows it. */
function recordedTurn(step: ImpactStep): CookieTurn {
  const left = new Map<string, string | undefined>()
  for (const segments of setCookieEntries(headerCI(step.responseHeaders, 'set-cookie'))) {
    const cookie = segments.length === 1 ? setCookieAttributes(segments[0] ?? '') : null
    // An entry with two readings: which cookie it set is unknown.
    if (cookie === null) return { sent: cookiesOf(step), left: null }
    const now = step.endedAt ?? 0
    const expired = (setCookieExpiresAt(cookie, now) ?? Infinity) <= now
    left.set(cookie.name, expired ? undefined : cookie.value)
  }
  return { sent: cookiesOf(step), left }
}

/**
 * The turn as the broker attested it before redaction. Every cookie counts, also a short `org=a` that the credential
 * fingerprint leaves out. A repeated name (its order is not attested) or a `Cookie` line without an atom has no reading.
 */
function attestedTurn(step: ImpactStep, custody: Readonly<HostWireAuthCustody>): CookieTurn {
  const atoms = custody.wireCredentialAtoms.filter(a => a.carrier === 'cookie')
  const sent = new Map(atoms.map(a => [a.name, a.valueHmac]))
  const isWhole =
    sent.size === atoms.length && (atoms.length > 0 || cookieLinesOf(step).length === 0)
  const left = new Map(
    custody.setCookieTransitions.map(t => [t.name, t.kind === 'minted' ? t.valueHmac : undefined]),
  )
  return { sent: isWhole ? sent : null, left }
}

const turnOf = ({ step, wireAuthCustody }: RecordedStep): CookieTurn =>
  wireAuthCustody === null ? recordedTurn(step) : attestedTurn(step, wireAuthCustody)

/** One read of the list, and the values its client may send next for each cookie it sent or was given. */
interface ListRead {
  readonly read: RecordedStep
  /** `null`: its cookies have no single reading, so only the same recorded text continues it. */
  readonly jar: Map<string, ReadonlySet<string | undefined>> | null
}

const heldIn = (jar: NonNullable<ListRead['jar']>, name: string): ReadonlySet<string | undefined> =>
  jar.get(name) ?? new Set([undefined])

function listRead(read: RecordedStep): ListRead {
  const { sent, left } = turnOf(read)
  if (sent === null || left === null) return { read, jar: null }
  const jar = new Map(
    [...sent].map(([name, value]) => [name, new Set<string | undefined>([value])]),
  )
  for (const [name, value] of left) jar.set(name, new Set([...heldIn(jar, name), value]))
  return { read, jar }
}

/** The answer to `delivery` left its cookies in the jar of `read`, each one it was sent with as that jar held it. */
function carryOver({ read, jar }: ListRead, delivery: RecordedStep): void {
  const { sent, left } = turnOf(delivery)
  if (jar === null || sent === null || left === null) return
  if (read.wireAuthCustody === null || !stepSpanBefore(read.step, delivery.step)) return
  for (const [name, value] of left) {
    const held = heldIn(jar, name)
    if (held.has(sent.get(name))) jar.set(name, new Set([...held, value]))
  }
}

/**
 * `next` sent every cookie as the jar of `read` held it: what `read` sent, or what its answer and then the probe's left.
 * A server that rolls a session on each answer serves the same client. A value from the answer to any other request may
 * have switched the list (`POST /switch-org`), and a value nobody was seen to issue may name another one, so both differ.
 * `recall-80bb45d2d7`: the recorded text shows each cookie as the same `[redacted]` and leaves out one the jar added, so
 * two hops the broker attested compare by its HMACs. A `Cookie` line recorded on one of them only was written by the
 * caller: it asked for another list, whoever issued the value. A pair attested on one side only, or a redacted cookie
 * without that record, never matches.
 */
function sameJar({ read, jar }: ListRead, next: RecordedStep): boolean {
  const isAttested = read.wireAuthCustody !== null
  if (isAttested !== (next.wireAuthCustody !== null)) return false
  const [x, y] = [cookieLinesOf(read.step), cookieLinesOf(next.step)]
  if (isAttested && x.length > 0 !== y.length > 0) return false
  const text = JSON.stringify(x)
  if (!isAttested && text === JSON.stringify(y) && !text.toLowerCase().includes('[redacted'))
    return true
  const { sent } = turnOf(next)
  if (jar === null || sent === null) return false
  return [...new Set([...jar.keys(), ...sent.keys()])].every(name =>
    heldIn(jar, name).has(sent.get(name)),
  )
}

/**
 * c60-e573a75bad: nothing recorded in the headers of the two reads may have chosen another list, so one tenant's empty
 * list never stands in for another's. A tenant, credential or unknown header must match, and so must the named
 * authorities ({@link sameJar} reads the cookies); a field that only describes one request may differ. A read with no
 * recorded headers matches nothing.
 */
function sameHeaders(baseline: ImpactStep, readback: ImpactStep): boolean {
  if (!baseline.requestHeaders || !readback.requestHeaders) return false
  const [x, y] = [baseline, readback].map(step => ({
    // The caller already compared origin and target, so only the header plane is left to read.
    ...{ origin: '', method: 'GET', pathAndQuery: '/', status: null },
    requestHeaders: selectorsOf(step),
  }))
  return (
    x !== undefined &&
    y !== undefined &&
    requestPlaneParityGap(x, y) === null &&
    authoritiesOf(baseline) === authoritiesOf(readback)
  )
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
  const round = steps.map(({ step }) => step)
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
  /** `step` is the probe, or the same delivery sent again. */
  const isProbeDelivery = (step: ImpactStep): boolean =>
    step === probe ||
    ((step.method ?? '').toUpperCase() === (probe.method ?? '').toUpperCase() &&
      normalizeExchangeOrigin(step) === pOrigin &&
      sentOf(step) !== null &&
      sentOf(step) === sentOf(probe))
  /**
   * `readback` asked for the list of `baseline` ({@link sameHeaders}, {@link sameJar}), directly or through the same read
   * sent again in between: each poll must itself continue an earlier read, whole, so one that also sent a cookie of its
   * own carries nothing over. The probe's answer may roll a cookie too; only a hop the broker attested shows which
   * cookies a delivery sent.
   */
  const readSameList = (baseline: RecordedStep, readback: RecordedStep, sent: string): boolean => {
    const reads = [listRead(baseline)]
    const continues = (next: RecordedStep): boolean =>
      reads.some(
        r =>
          stepSpanBefore(r.read.step, next.step) &&
          sameHeaders(r.read.step, next.step) &&
          sameJar(r, next),
      )
    const between = steps
      .filter(
        ({ step }) => stepSpanBefore(baseline.step, step) && stepSpanBefore(step, readback.step),
      )
      .toSorted((a, b) => (a.step.startedAt ?? 0) - (b.step.startedAt ?? 0))
    for (const next of between) {
      if (next.wireAuthCustody !== null && isProbeDelivery(next.step))
        for (const r of reads) carryOver(r, next)
      else if (mayRepeat(next.step, readback.step, sent) && continues(next))
        reads.push(listRead(next))
    }
    return continues(readback)
  }
  /**
   * c60-08da60764a: the identical readback, done before the probe was sent, served a JSON object / array (R3-05: a
   * non-JSON, empty or scalar 2xx holds no record plane) WITHOUT `id` in its raw text or its canonical JSON re-serialization.
   * c60-def5d72353: absence is universal over EVERY such pre-probe baseline: one that already served `id` (in any body
   * plane) vetoes the bind, so a stale baseline lacking the id never outvotes a later one that held it.
   * P0 338977a7a1: a JSON-shaped baseline with no single host reading (repeated key, malformed or cut) may serve `id`
   * in any reading, so it vetoes too (fail closed): an unread baseline is never evidence of absence.
   * c60-d506055caf: every pre-probe read may veto, cited or not, but only a cited one inside the window,
   * sent for the readback's list ({@link readSameList}), shows absence.
   */
  const absentBefore = (readback: RecordedStep, sent: string, id: string): boolean => {
    const needles = [id, JSON.stringify(id).slice(1, -1)]
    const baselines = steps
      .filter(
        ({ step: b }) =>
          b !== readback.step && mayRepeat(b, readback.step, sent) && stepSpanBefore(b, probe),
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
        ({ reading: r, ...b }) =>
          b.cited &&
          b.followsEveryDelivery &&
          readSameList(b, readback, sent) &&
          stepSpanBefore(control, b.step) &&
          r.kind === 'parsed' &&
          typeof r.value === 'object' &&
          r.value !== null,
      ) && !baselines.some(served)
    )
  }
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
    steps.some(read => {
      const { step, cited } = read
      const sent = sentOf(step)
      return (
        cited &&
        sameOriginGet(step) &&
        stepSpanBefore(probe, step) &&
        sent !== null &&
        boundIds(step, sent).some(id => absentBefore(read, sent, id) && holds(step, sent, id))
      )
    })
  )
}
