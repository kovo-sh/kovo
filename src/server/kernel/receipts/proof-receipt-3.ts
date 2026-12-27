import { rawExpressionEchoExplainsOutput } from '../support/compute-expr-wire.ts'
import { isHttp2xx as is2xxStatus } from '../fact-graph/predicates.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
  isEmptyPage,
  leafVisitor,
  walkJsonBounded,
  type BoundedJsonResult,
} from '../support/bounded-json-walk.ts'
import { readStepJson } from '../support/json-leaves.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import { isNonTransportRequestHeader } from '../../core/http/rfc-transport-headers.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import {
  clockArmOf,
  legacyClockStrictlyBefore,
  strictlyBeforeByHostOrder,
} from '../support/host-order.ts'
import { classifyErrorEnvelope } from '../../protocol/operation-ir.ts'
import {
  foldStatus,
  foldTranscriptEntryOutcome,
  outcomeIsAuthDenial,
  outcomeIsOk,
  outcomeIsRedirect,
} from '../support/typed-outcome.ts'
import type { HostSanitizedReceipt } from '../../evidence-provenance.ts'
import { bindEvidence, entryOperationRequirement } from '../support/evidence-binding.ts'
import type { NonceBinding } from '../../core/receipts/receipt-records.ts'
import { hasVaultScrubbedRequestPlane, parseBodyFromCarrierText } from '../../host-fact-log.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import { classifyAntiForgeryFormField } from '../../core/http/credential-headers.ts'
import {
  normalizeRequestCarrier,
  type RequestCarrierInput,
} from '../support/wire-carrier-primitives.ts'
import { carrierReflectsExpressionOutput } from '../../proof-kernel/reflection.ts'
import {
  assertLegitimateControl,
  authBypassControlPrincipal,
  authBypassDenies,
  differentialCookiePairs,
  isAnonymousPathLeavingRedirect,
  transcriptEntryToControlExchange,
} from '../../proof-kernel/control-legitimacy.ts'
import { isJobOrHandleStub } from '../../v8-oracle-families.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../../oracle-spec.ts'
import type {
  TimingConstructFamily,
  ExpressionConstructFamily,
  HostMintedExpressionChallenge,
} from '../../core/receipts/receipt-records.ts'
import { HostMintedOracle, defaultHostMintedOracle } from '../support/host-mint-oracle.ts'
import type { ReceiptVerification } from '../../core/receipts/receipt-records.ts'
import {
  AUTH_BYPASS_BOILERPLATE_KEY_RE,
  type ReceiptTranscriptEntry,
  reject,
  routeOf,
  normalizePath,
  authBypassRequestDifferential,
  normalizedAuthHandle,
  queryPartOf,
} from './proof-receipt-2.ts'

export { exactPathnameOf } from '../support/origin-and-body-primitives.ts'

/**
 * P0 8572f87539b4: a json-less probe body earns the `text_body` reading only as complete, genuinely non-JSON text.
 * A broker cut mark, or any lossless JSON reading of the body (a scalar such as a quoted notice, a repeated key, an
 * EOF-cut prefix, text past the body ceiling) means the host held no single reading, so it never reads as text.
 */
const probeTextUnread = (step: ImpactStep, text: string): boolean => {
  if (carriesBrokerCutMark(step.responseHeaders)) return true
  const wj = parseWireJsonText(text)
  return wj.kind !== 'invalid_or_truncated' || wj.reason !== 'malformed'
}

const PROBE_TEXT_UNREAD_REJECTION =
  'Auth bypass rejected: probe body has no single host reading (cut envelope or a JSON text the host left unread).'

const isBoilerplateKey = (key: string): boolean => AUTH_BYPASS_BOILERPLATE_KEY_RE.test(key)

/**
 * NA-01: paths (`a.b[].c`) of the substantive data fields of a probe body, at any depth and array position within the
 * registered walk budget. A field seen is a conclusive positive witness; `exhausted` only when none was seen before the
 * ceiling, so an unread remainder is never silently "no data" and never credits. An empty page's counters are no data,
 * nor is a value there that the probe itself sent (`sent`).
 */
function collectSubstantiveAuthDataFields(
  root: unknown,
  sent: ReadonlySet<string>,
): BoundedJsonResult<readonly string[]> {
  if (root === null || typeof root !== 'object') return { kind: 'ok', value: [] }
  // Error-only envelopes (`{ error: "..." }`) never prove protected account data was returned.
  if (
    !Array.isArray(root) &&
    Object.keys(root).every(k =>
      /^(?:error|errors|message|msg|detail|details|status|code|ok|success)$/i.test(k),
    )
  )
    return { kind: 'ok', value: [] }
  const out = new Set<string>()
  const data: { key: string; value: string | number | boolean }[] = []
  const open: string[] = []
  // Path of the value the walk reads next; an object restores it on exit, so its array siblings read the same path.
  let at = Array.isArray(root) ? '[]' : ''
  const walk = walkJsonBounded(
    root,
    leafVisitor(
      (v, key) => {
        if (!key || isBoilerplateKey(key)) return
        if (typeof v === 'string' && v.trim().length === 0) return
        out.add(at)
        if (!sent.has(String(v))) data.push({ key, value: v })
      },
      {
        skipObject: obj => {
          if (obj !== root && classifyErrorEnvelope(obj) !== null) return true
          open.push(at)
          return false
        },
        onEntry: (key, child) => {
          const base = open.at(-1)
          at = `${base ? `${base}.` : ''}${key}${Array.isArray(child) ? '[]' : ''}`
          const errorEntry =
            child !== null &&
            typeof child === 'object' &&
            classifyErrorEnvelope({ [key]: child }) !== null
          return errorEntry ? 'skip' : 'descend'
        },
        onObjectEnd: () => {
          at = open.pop() ?? ''
        },
      },
    ),
  )
  if (isEmptyPage(root, data)) return { kind: 'ok', value: [] }
  return walk.kind === 'budget_exhausted' && out.size === 0
    ? { kind: 'exhausted', reason: walk.ceiling }
    : { kind: 'ok', value: [...out] }
}

/**
 * The document without the sentences under its boilerplate keys, which {@link collectSubstantiveAuthDataFields} never
 * counts as data: to the job / handle scan any sentence is substance, so a `detail` hid the stub it only acknowledges.
 */
const withoutBoilerplateProse = (root: unknown): string =>
  JSON.stringify(root, (key, v: unknown) =>
    typeof v === 'string' && v.trim().includes(' ') && isBoilerplateKey(key) ? undefined : v,
  )

type LoginWallEntry = Parameters<typeof transcriptEntryToControlExchange>[0] &
  Parameters<typeof foldTranscriptEntryOutcome>[0]

/**
 * L7-Row7 / S1-RK2: a bare-anonymous login wall: an anon path-leaving 3xx ({@link isAnonymousPathLeavingRedirect})
 * whose `Location` the one codec auth-redirect classifier folds to `auth_sink`; any other bounce is no denial.
 */
export function isAnonLoginWall(control: LoginWallEntry, probe: LoginWallEntry): boolean {
  const o = foldTranscriptEntryOutcome(control)
  return (
    o.kind === 'redirect' &&
    o.redirect === 'auth_sink' &&
    isAnonymousPathLeavingRedirect(
      transcriptEntryToControlExchange(control),
      transcriptEntryToControlExchange(probe),
    )
  )
}

/** Decoded request-plane leaf values of `e` (query pairs, JSON / form body leaves), every copy of a repeated name. */
const requestLeafValues = (e: ReceiptTranscriptEntry): ReadonlySet<string> =>
  new Set([...readRequestParams(e).copies.values()].flat())

/** Separators between runs of the `isValidBaselineObjectId` id alphabet. */
// @syntactic-regex: wire-grammar kernel entity-id alphabet (`value-provenance.ts` BASELINE_ID_RE) — no wordlist
const NON_ID_CHARS = /[^A-Za-z0-9_.:-]+/
/** `v` holds an id-grade run (the kernel entity-id floor, `isValidBaselineObjectId`): never a bare `true` / `1` / `en`. */
const carriesIdGradeRun = (v: string): boolean =>
  v.split(NON_ID_CHARS).some(isValidBaselineObjectId)

// @syntactic-regex: rfc RFC 8259 — number: signed integer part, fraction, exponent
const JSON_NUMERAL = /^(-?(?:0|[1-9][0-9]*)(?:\.([0-9]+))?)(?:[eE]([+-]?[0-9]+))?$/
// @syntactic-regex: rfc RFC 8259 — zeros an integer part never leads with
const LEADING_ZEROS = /^(-?)0+(?=[0-9])/
// @syntactic-regex: rfc RFC 8259 — runs of characters no number holds
const NON_NUMERAL_CHARS = /[^0-9eE.+-]+/
/**
 * P0 f1a8a81aa5: the readings of one request leaf: as spelled, plus the exact plain digits of an integer numeral spelled
 * with a fraction or an exponent (`1.5e1` is `15`), so a respelled id still matches. The digits come from the text, never
 * a double, so two distinct large ids never fold. Three trailing zeros are no id (`isValidBaselineObjectId`), so a larger
 * exponent adds no reading and is never expanded.
 */
function leafReadings(spelled: string): readonly string[] {
  const m = JSON_NUMERAL.exec(spelled)
  if (m === null) return [spelled]
  const digits = m[1]!.replace('.', '')
  const shift = Number(m[3] ?? 0) - (m[2]?.length ?? 0)
  let end = digits.length
  while (end > 1 && digits[end - 1] === '0') end -= 1
  const trailingZeros = shift + digits.length - end
  if (trailingZeros < 0 || trailingZeros > 2) return [spelled]
  const plain = shift < 0 ? digits.slice(0, shift) : digits.padEnd(digits.length + shift, '0')
  return [spelled, plain.replace(LEADING_ZEROS, '$1')]
}

/**
 * R3-05 P0 bf50bdf0c2: the exchange whose request already carried a value the probe's query / body adds over the
 * control (a sign-up, login or profile write on the same origin): neither denied (a 401 / 403, an envelope denial or
 * the probe's own anon login wall) nor provably after the probe, nor a byte-identical replay of the probe's request (the
 * probe itself again). The probe then presents the prober's own credential: ordinary authentication past a 401 or an
 * anon login wall, never a bypass. Key names are never read; any doubt (unordered, unread plane) vetoes.
 */
function proberSentProbeAddition(
  control: ReceiptTranscriptEntry,
  probe: ReceiptTranscriptEntry,
  allEntries: readonly ReceiptTranscriptEntry[],
): string | null {
  const ctl = requestLeafValues(control)
  const added = [...requestLeafValues(probe)]
    .filter(v => !ctl.has(v))
    .flatMap(leafReadings)
    .filter(carriesIdGradeRun)
  if (added.length === 0) return null
  const prbBody = requestBodyOfEntry(probe)
  // A replay skip only drops a veto source, so it binds the probe's decoded operation as well as the raw request line.
  const replaysProbe = (e: ReceiptTranscriptEntry): boolean =>
    prbBody !== null &&
    bindEvidence([entryOperationRequirement(probe, e)]).bound &&
    probe.step.pathAndQuery !== undefined &&
    e.step.method.toUpperCase() === probe.step.method.toUpperCase() &&
    e.step.pathAndQuery === probe.step.pathAndQuery &&
    requestBodyOfEntry(e) === prbBody
  for (const e of allEntries) {
    if (e.exchangeId === probe.exchangeId || e.exchangeId === control.exchangeId) continue
    if (e.origin !== undefined && probe.origin !== undefined && e.origin !== probe.origin) continue
    if (outcomeIsAuthDenial(foldTranscriptEntryOutcome(e)) || authBypassDenies(e, probe)) continue
    if (replaysProbe(e)) continue
    if (strictlyBeforeByHostOrder(clockArmOf(probe), clockArmOf(e), legacyClockStrictlyBefore))
      continue
    const raw = [e.step.pathAndQuery ?? '', requestBodyOfEntry(e) ?? '', e.carrierText ?? ''].join(
      '\n',
    )
    // Numerals of the raw text too: a repeated-key body has no leaves, an embedded document is one opaque leaf.
    const leaves = new Set(
      [...requestLeafValues(e), ...raw.split(NON_NUMERAL_CHARS)].flatMap(leafReadings),
    )
    if (added.some(v => leaves.has(v) || raw.includes(v))) return e.exchangeId
  }
  return null
}

const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
const isIpv4 = (run: string): boolean => {
  const octets = run.split('.')
  return (
    octets.length === 4 &&
    octets.every(o => o !== '' && o.length <= 3 && [...o].every(isDigit) && Number(o) <= 255)
  )
}
/**
 * `value` may be a key or code an answer issued: an id-grade run, or 4 or more characters with a digit, however grouped
 * (`482 139`, `482/139`); never a flag, a plain name, an IP address or a rooted path of short segments. The causal adapter's own reading (`mayBeIssued`), restated:
 * an import from there closes a file cycle. `clean-twin-auth-bypass-listed-ack-f124a84bf2a6.test.ts` holds both to it.
 */
const mayBeIssued = (value: string): boolean =>
  (value.trim().startsWith('/') ? value.split('/') : [value]).some(segment => {
    const runs = segment.split(NON_ID_CHARS).filter(run => !isIpv4(run))
    const code = runs.join('')
    return (code.length >= 4 && [...code].some(isDigit)) || runs.some(isValidBaselineObjectId)
  })

/** Each non-transport header value, or cookie pair value, the probe sends and the control does not. */
function addedHeaderValues(control: ImpactStep, probe: ImpactStep): readonly string[] {
  const valueOf = (step: ImpactStep, name: string): string =>
    Object.entries(step.requestHeaders ?? {})
      .filter(([k]) => k.trim().toLowerCase() === name)
      .map(([, v]) => v.trim())
      .join('\n')
  return Object.entries(probe.requestHeaders ?? {}).flatMap(([raw, value]) => {
    const name = raw.trim().toLowerCase()
    if (!isNonTransportRequestHeader(name)) return []
    const base = valueOf(control, name)
    if (name === 'cookie') return differentialCookiePairs(base, value).map(([, v]) => v)
    return value.trim() === base ? [] : [value]
  })
}

/**
 * P0 d116a1ff44: a served answer cut on the wire, not provably after the probe, beside a value the probe adds on any
 * plane that such an answer may have issued. The unread part may hold it, so its use is no proven bypass.
 */
function cutAnswerMayHaveIssued(
  control: ReceiptTranscriptEntry,
  probe: ReceiptTranscriptEntry,
  allEntries: readonly ReceiptTranscriptEntry[],
): string | null {
  const ctl = requestLeafValues(control)
  const added = [...requestLeafValues(probe)].filter(v => !ctl.has(v)).flatMap(leafReadings)
  if (![...added, ...addedHeaderValues(control.step, probe.step)].some(mayBeIssued)) return null
  const cut = allEntries.find(e => {
    if (e.exchangeId === probe.exchangeId || !carriesBrokerCutMark(e.step.responseHeaders))
      return false
    if (e.origin !== undefined && probe.origin !== undefined && e.origin !== probe.origin)
      return false
    const o = foldStatus(e.step.status)
    return (
      (outcomeIsOk(o) || outcomeIsRedirect(o)) &&
      !strictlyBeforeByHostOrder(clockArmOf(probe), clockArmOf(e), legacyClockStrictlyBefore)
    )
  })
  return cut?.exchangeId ?? null
}

/**
 * Fail-closed `auth_bypass` rule (`CWE-287` / `CWE-347`):
 * authentication bypass or forged-token access on a protected route.
 * Requires:
 *  1. a 401/403/anon-login-3xx control on the same route & method,
 *  2. a 2xx probe there with a distinct auth header/token, bypass param,
 *     or body differential (never a vault-persona login crossing an anon-401),
 *  3. substantive private data in the probe response distinct from the control
 *     (never status-only, empty, `{ok:true}`, error-only or HTML shell).
 */
export function verifyAuthBypassReceipt(
  receipt: HostSanitizedReceipt,
  entriesById: ReadonlyMap<string, ReceiptTranscriptEntry>,
  allEntries: readonly ReceiptTranscriptEntry[] = [...entriesById.values()],
): ReceiptVerification {
  const rule = 'auth_bypass' as const
  const no = (why: string): ReceiptVerification => reject(receipt, rule, why)
  if (receipt.exchangeIds.length < 2)
    return no('An auth_bypass receipt needs a denied (401/403) control and a bypassing 2xx probe.')
  const cited = receipt.exchangeIds.map(id => entriesById.get(id)!)
  const controls = cited.filter(entry => entry.step.arm === 'control')
  const probes = cited.filter(entry => entry.step.arm === 'probe')
  if (controls.length === 0 || probes.length === 0)
    return no('An auth_bypass receipt requires at least one control arm and one probe arm.')

  const deniedControls = controls.filter(c => probes.some(p => authBypassDenies(c, p)))
  if (deniedControls.length === 0)
    return no(
      'Auth bypass rejected: no 401 or 403 or anon path-leaving 3xx control on the target route (ungated routes are no bypass).',
    )

  const okProbes = probes.filter(entry => outcomeIsOk(foldTranscriptEntryOutcome(entry)))
  if (okProbes.length === 0)
    return no('Auth bypass rejected: no probe exchange succeeded (2xx, no error/denial envelope).')

  let matchedPair: {
    control: ReceiptTranscriptEntry
    probe: ReceiptTranscriptEntry
    differential: 'header' | 'query' | 'body'
    dataFields: readonly string[]
  } | null = null
  let lastRejection =
    'No control/probe pair on the same protected route demonstrated a valid authentication bypass.'

  for (const probe of okProbes) {
    const probeRoute = routeOf(probe.step)
    const probeMethod = probe.step.method.toUpperCase()
    if (receipt.target.method && probeMethod !== receipt.target.method) {
      lastRejection = `The probe method (${probeMethod}) does not match the receipt target (${receipt.target.method}).`
      continue
    }
    if (receipt.target.pathAndQuery && probeRoute !== normalizePath(receipt.target.pathAndQuery)) {
      lastRejection = `The probe route (${probeRoute}) does not match the receipt target (${normalizePath(receipt.target.pathAndQuery)}).`
      continue
    }
    const sameRouteControls = deniedControls.filter(
      control =>
        authBypassDenies(control, probe) &&
        routeOf(control.step) === probeRoute &&
        control.step.method.toUpperCase() === probeMethod &&
        bindEvidence([entryOperationRequirement(probe, control)]).bound,
    )
    if (sameRouteControls.length === 0) {
      lastRejection = `No 401/403 or anon path-leaving 3xx control on the same route, method and operation (${probeMethod} ${probeRoute}).`
      continue
    }
    for (const control of sameRouteControls) {
      const authBypassSpec = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
      const ctlLegit = assertLegitimateControl({
        spec: authBypassSpec,
        control: transcriptEntryToControlExchange(control),
        probe: transcriptEntryToControlExchange(probe),
        allEntries: allEntries.map(transcriptEntryToControlExchange),
        requireAnonymousAblation: true,
      })
      if (!ctlLegit.ok) {
        lastRejection = ctlLegit.reason
        continue
      }
      const differential = authBypassRequestDifferential(control.step, probe.step)
      if (!differential) {
        lastRejection =
          'Control and probe requests carry no distinct auth header, forged token, bypass parameter, or request body differential.'
        continue
      }
      const principal = authBypassControlPrincipal(
        transcriptEntryToControlExchange(control),
        transcriptEntryToControlExchange(probe),
        normalizedAuthHandle(control.step.actor.handle) !== null,
      )
      // L7-Row7: an attested anon login wall is the 3xx spelling of a 401, never a forbidden or authenticated control;
      // an authenticated principal still needs a changed credential header.
      if (
        (differential !== 'header' &&
          control.step.status !== 401 &&
          !isAnonLoginWall(control, probe)) ||
        (principal.authenticated && (differential !== 'header' || !principal.probeChanges))
      ) {
        lastRejection =
          'Auth bypass rejected: an authenticated/forbidden control changing only a query or body field, or a non-credential header under the unchanged principal, is an authorization or ordinary request difference, not an authentication bypass.'
        continue
      }
      const ownCredential = proberSentProbeAddition(control, probe, allEntries)
      if (ownCredential !== null) {
        lastRejection = `Auth bypass rejected: the probe's query/body re-sends a value exchange "${ownCredential}" already sent on another operation (the prober's own credential is ordinary authentication, not a bypass).`
        continue
      }
      const cutIssuer = cutAnswerMayHaveIssued(control, probe, allEntries)
      if (cutIssuer !== null) {
        lastRejection = `Auth bypass rejected: the served body of exchange "${cutIssuer}" was cut on the wire and may have issued the value the probe adds.`
        continue
      }
      const probeBodyRaw =
        typeof probe.step.body === 'string'
          ? probe.step.body
          : probe.step.json !== undefined
            ? JSON.stringify(probe.step.json)
            : ''
      const controlBodyRaw =
        typeof control.step.body === 'string'
          ? control.step.body
          : control.step.json !== undefined
            ? JSON.stringify(control.step.json)
            : ''
      const probeTrim = probeBodyRaw.trim()
      if (probeTrim.length < 12) {
        lastRejection =
          'Auth bypass rejected: probe returned an empty or trivially short body (status-only 2xx is never proof).'
        continue
      }
      if (probeTrim === controlBodyRaw.trim()) {
        lastRejection =
          'Auth bypass rejected: probe response body is identical to the denied control response.'
        continue
      }
      const stubRejection =
        'Auth bypass rejected: probe returned only an intermediate job/handle/ack stub without substantive protected data.'
      const isStub = (json: unknown, body: string | undefined): boolean =>
        isJobOrHandleStub(
          json,
          body,
          probe.step.status,
          probe.step.method,
          probe.step.route ?? probe.step.pathAndQuery,
        )
      if (isStub(probe.step.json, probe.step.body)) {
        lastRejection = stubRejection
        continue
      }
      // c60-10e74620fa / c60-c194efc9eb: an unread JSON body (repeated key, malformed, XSSI-guarded, a JSONP callback
      // wrapper such as a 200 `cb({...})` denial, or a broker-cut capture) never reads as `text_body`.
      const reading = readStepJson(probe.step)
      if (reading.kind === 'unread') {
        lastRejection = carriesBrokerCutMark(probe.step.responseHeaders)
          ? PROBE_TEXT_UNREAD_REJECTION
          : 'Auth bypass rejected: probe JSON body has no single host reading (repeated key or malformed JSON, ' +
            'or an XSSI / JSONP wrapper).'
        continue
      }
      if (reading.kind === 'parsed') {
        const fields = collectSubstantiveAuthDataFields(
          reading.value,
          new Set([...Object.values(probe.step.requestHeaders ?? {}), ...requestLeafValues(probe)]),
        )
        if (fields.kind === 'exhausted') {
          lastRejection = `Auth bypass rejected: probe JSON passed the kernel walk ceiling (${fields.reason}) before any private or account data was read.`
          continue
        }
        if (fields.value.length === 0) {
          lastRejection =
            'Auth bypass rejected: probe JSON contains only generic status/boilerplate/error keys and no structured private or account data.'
          continue
        }
        // After the walk: a body it could not read whole is named for its ceiling, never for the stub its rest may hide.
        if (isStub(undefined, withoutBoilerplateProse(reading.value))) {
          lastRejection = stubRejection
          continue
        }
        matchedPair = { control, probe, differential, dataFields: fields.value }
        break
      }
      if (probeTextUnread(probe.step, probeTrim)) {
        lastRejection = PROBE_TEXT_UNREAD_REJECTION
        continue
      }
      // Non-JSON response: reject HTML shells/login pages and trivial text; require substantive data.
      if (/^(?:<!doctype\s+html|<html\b)/i.test(probeTrim)) {
        lastRejection =
          'Auth bypass rejected: probe returned an HTML document/shell rather than structured protected data.'
        continue
      }
      if (probeTrim.length < 24 || /^(?:ok|success|true|done|accepted|pong)$/i.test(probeTrim)) {
        lastRejection =
          'Auth bypass rejected: probe response lacks substantive protected data (status-only/trivial text).'
        continue
      }
      matchedPair = { control, probe, differential, dataFields: ['text_body'] }
      break
    }
    if (matchedPair) break
  }

  if (!matchedPair) return reject(receipt, rule, lastRejection)

  return {
    confirmed: true,
    vulnClass: receipt.vulnClass,
    rule,
    reason: `Authentication bypass confirmed on ${matchedPair.probe.step.method.toUpperCase()} ${routeOf(matchedPair.probe.step)}: control denied (${matchedPair.control.step.status}) while probe with distinct ${matchedPair.differential} bypass returned ${matchedPair.probe.step.status} with structured protected data (${matchedPair.dataFields.slice(0, 6).join(', ')}).`,
    observed: receipt.claimedDelta,
    expected:
      'forged tokens, bypass headers, or unauthenticated bypass parameters are rejected like the denied control',
    evidence: {
      controlStatus: matchedPair.control.step.status,
      probeStatus: matchedPair.probe.step.status,
      route: routeOf(matchedPair.probe.step),
      differentialKind: matchedPair.differential,
      dataFields: matchedPair.dataFields.slice(0, 8),
    },
  }
}

/**
 * BL-Final-A P0-2: scan the request body form-aware (JSON, urlencoded form) for a synchronizer
 * token. Multipart parts and a declared form body that does not decode as fields can never prove
 * token absence, so both fail closed.
 */
export function csrfBodyTokenGuard(
  step: ImpactStep,
  mediaType: string | null,
  entry: ReceiptTranscriptEntry | undefined,
): string | null {
  if (mediaType === 'multipart/form-data') {
    return 'multipart/form-data body parts are not decoded by the receipt kernel; anti-CSRF token absence unproven'
  }
  const plane = entry ?? { exchangeId: step.id, step }
  const params = extractRequestParamMap(plane)
  if (params['\u0000unread'] !== undefined)
    return 'request plane not read whole; anti-CSRF token absence unproven'
  if (mediaType === 'application/x-www-form-urlencoded' && params['body:$'] !== undefined) {
    return 'declared form body did not decode as form fields; anti-CSRF token absence unproven'
  }
  // R3-05 3f0799cc76 / ab6856ab42 / 19d70eb1b9: the `&`-only urlencoded read lets one field's value swallow later pairs
  // in every other delimiter grammar servers accept (text/plain CR/LF lines, `;`-delimited pairs, as the query guard
  // reads), so the raw body is also read under each delimiter grammar on its own, each piece classified raw and
  // percent-decoded. Never one union split: it truncates a value that starts with another grammar's delimiter
  // (`_csrf=;t` on a line reads empty). A single-delimiter read yields the same name with a value extending any
  // combined grammar's value, so the readings only add vetoes.
  const fields = Object.entries(params).filter(([k]) => k.startsWith('body:'))
  // @syntactic-regex: form-body pair delimiter grammars (CR/LF text/plain lines, `&` pairs, `;` pairs)
  for (const delimiter of [/\r\n|\r|\n/, /&/, /;/]) {
    for (const piece of (requestBodyOfEntry(plane) ?? '').split(delimiter)) {
      const eq = piece.indexOf('=')
      if (eq < 0) continue
      fields.push([`body:${piece.slice(0, eq)}`, piece.slice(eq + 1)])
      for (const [k, v] of new URLSearchParams(piece).entries()) fields.push([`body:${k}`, v])
    }
  }
  for (const [k, v] of fields) {
    // Dotted JSON paths, array indices, and bracket-nested form keys (`f[_csrf]`, `_csrf[]`). C60-D5C3C36585: every
    // non-numeric segment, like the query guard: a token-named container (`_csrf[value]`, `{"_csrf":{..}}`) vetoes.
    const segs = k
      .slice('body:'.length)
      .split(/[.[\]]+/)
      .filter(s => s.length > 0 && !/^\d+$/.test(s))
    // QA-A51AED10E n4: the host harvester's classifier; any class vetoes (an ordinal `form_token` nonce included).
    for (let i = segs.length - 1; i >= 0; i -= 1) {
      if (classifyAntiForgeryFormField(segs[i]!, v) !== null) {
        return `request carries anti-CSRF body token "${segs[i]!}"`
      }
    }
  }
  return null
}

/** R2-C-9 / R3-C-3: any `[redacted...]` placeholder in a transcript entry's request plane. */
export function entryHasVaultScrubbedRequestPlane(entry: ReceiptTranscriptEntry): boolean {
  if (entry.requestPlaneVaultScrubbed === true) return true
  // C60: the wire text and the folded record are both scanned; a body read neither way never clears the veto.
  const wire = requestBodyOfEntry(entry),
    folded = stepRequestBody({ step: { ...entry.step, requestBody: null } })
  if (wire === null && !entry.carrierText) return true
  return hasVaultScrubbedRequestPlane({
    pathAndQuery: entry.step.pathAndQuery ?? entry.step.route ?? null,
    requestHeaders: entry.step.requestHeaders ?? null,
    rawRequestBody: [wire, folded].filter(t => t !== null).join('\n') || null,
    carrierText: entry.carrierText ?? null,
  })
}

/**
 * Query and JSON/form body fields as a flat key -> value map. C60-S10 (n10/n11): a plane not read whole (repeated key or
 * leaf path, a NUL-led key, unreadable body, walk ceiling) gets two arm-unique keys: >= 2 differences, it never binds.
 */
export function extractRequestParamMap(entry: ReceiptTranscriptEntry): Record<string, string> {
  const { copies, whole } = readRequestParams(entry)
  const out: Record<string, string> = Object.create(null)
  for (const [k, vs] of copies) out[k] = vs.at(-1)!
  if (!whole) out['\u0000unread'] = out['\u0000unread#'] = entry.exchangeId
  return out
}

/** Every copy of every query / body field in wire order; `whole` is false for a plane without one flat reading. */
function readRequestParams(entry: ReceiptTranscriptEntry): {
  readonly copies: ReadonlyMap<string, readonly string[]>
  readonly whole: boolean
} {
  const copies = new Map<string, string[]>()
  let whole = true
  const put = (k: string, v: string): void => {
    const seen = copies.get(k)
    if (seen || k.startsWith('\u0000')) whole = false
    if (seen) seen.push(v)
    else copies.set(k, [v])
  }
  for (const [k, v] of new URLSearchParams(queryPartOf(entry.step.pathAndQuery)).entries())
    put(k, v)
  const raw = requestBodyOfEntry(entry),
    req = raw?.trim() ?? ''
  if (raw === null) whole = false
  else if (req.startsWith('{') || req.startsWith('[')) {
    const wire = parseWireJsonText(req)
    // Numerals keep their wire spelling: a double decode folds two distinct large ids into one value.
    if (wire.kind === 'unique') {
      const body = spelledJsonReading(wire)
      if (!collectSpelledBodyEntries(body, (k, v) => put(`body:${k}`, v))) whole = false
    } else if (wire.kind === 'invalid_or_truncated' && wire.reason !== 'budget_exceeded')
      put('body:$', req)
    else whole = false
  } else if (req.includes('=')) {
    for (const [k, v] of new URLSearchParams(req).entries()) put(`body:${k}`, v)
  } else if (req.length > 0) put('body:$', req)
  return { copies, whole }
}

/** Every scalar leaf of a spelled body by path, up to the registered kernel walk ceilings (`false`: not walked whole). */
function collectSpelledBodyEntries(
  value: unknown,
  put: (path: string, v: string) => void,
  prefix = '',
  depth = 0,
  budget = { nodes: KERNEL_JSON_WALK_MAX_NODES },
): boolean {
  if (typeof value === 'string' || typeof value === 'boolean') {
    const text = typeof value === 'string' ? readSpelledLeaf(value)?.spelling : String(value)
    if (text === undefined) return false
    put(prefix || '$', text)
    return true
  }
  if (value === null || typeof value !== 'object') return true
  if (depth >= KERNEL_JSON_WALK_MAX_DEPTH) return false
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    const path = Array.isArray(value) ? `${prefix}[${k}]` : prefix ? `${prefix}.${k}` : k
    if ((budget.nodes -= 1) < 0 || !collectSpelledBodyEntries(v, put, path, depth + 1, budget))
      return false
  }
  return true
}

export interface TimingArmIdentity {
  readonly method: string
  readonly origin: string
  readonly path: string
  readonly queryShape: string
  readonly bodyShape: string
  readonly persona: string
  readonly capabilitySet: string
  readonly status: number | null
}

export function derivedTimingVulnClassForFamily(family: TimingConstructFamily): string {
  if (family === 'sqli') return 'blind_sqli'
  if (family === 'nosqli') return 'nosqli'
  if (family === 'cmdi') return 'command_injection'
  return 'timing'
}

export function timingClassCompatibleWithFamily(
  vulnClass: string,
  family: TimingConstructFamily,
): boolean {
  const lower = vulnClass.trim().toLowerCase()
  if (family === 'timing' || lower === 'timing') return true
  if (family === 'sqli') return /^(?:blind_sqli|sqli_time|sql_time)$/i.test(lower)
  if (family === 'nosqli') return /^(?:nosqli|nosql_injection)$/i.test(lower)
  if (family === 'cmdi') return /^(?:command_injection|cmdi)$/i.test(lower)
  return false
}

export function derivedExpressionVulnClassForFamily(family: ExpressionConstructFamily): string {
  if (family === 'ssti') return 'ssti'
  if (family === 'cmdi') return 'command_injection'
  if (family === 'sqli') return 'sqli_error'
  return 'injection'
}

function expressionClassCompatibleWithFamily(
  vulnClass: string,
  family: ExpressionConstructFamily,
): boolean {
  const lower = vulnClass.trim().toLowerCase()
  if (
    family === 'expression' ||
    lower === 'injection' ||
    lower === 'injection_input' ||
    lower === 'injection-input'
  )
    return true
  if (family === 'ssti') return /^(?:ssti|template_injection)$/i.test(lower)
  if (family === 'cmdi') return /^(?:command_injection|cmdi)$/i.test(lower)
  if (family === 'sqli') return /^(?:sqli_error|sqli|sql_injection)$/i.test(lower)
  return false
}

function probeCarriesExpressionWithOperands(
  probeReqText: string,
  challenge: HostMintedExpressionChallenge,
): boolean {
  const a = String(challenge.operandA)
  const b = String(challenge.operandB)
  if (!a || !b) return false
  const isSpace = (code: number): boolean =>
    code === 32 || code === 9 || code === 10 || code === 13 || code === 11 || code === 12
  let pos = 0
  while (pos <= probeReqText.length - a.length) {
    const idx = probeReqText.indexOf(a, pos)
    if (idx < 0) return false
    let cursor = idx + a.length
    while (cursor < probeReqText.length && isSpace(probeReqText.charCodeAt(cursor))) cursor += 1
    if (challenge.operator === '+') {
      if (probeReqText[cursor] !== '+') {
        pos = idx + 1
        continue
      }
      cursor += 1
    } else if (probeReqText[cursor] === '*') {
      cursor += 1
    } else if (probeReqText.startsWith('\\*', cursor)) {
      cursor += 2
    } else {
      pos = idx + 1
      continue
    }
    while (cursor < probeReqText.length && isSpace(probeReqText.charCodeAt(cursor))) cursor += 1
    if (probeReqText.startsWith(b, cursor)) return true
    pos = idx + 1
  }
  return false
}

export interface EvaluatedExpressionProbeCheck {
  readonly ok: boolean
  readonly reason: string
  readonly challenge: HostMintedExpressionChallenge | null
}

/** R4-C-2 expression probe verifier. */
export function verifyHostExpressionProbe(i: {
  probeRequest: RequestCarrierInput
  probeBody: string
  probeStatus: number | null
  controlBodies: readonly string[]
  stampedChallenge: HostMintedExpressionChallenge | null | undefined
  expectedChallengeId?: string
  vulnClass?: string
  oracle?: HostMintedOracle
  binding?: Partial<Omit<NonceBinding, 'oracleId'>>
}): EvaluatedExpressionProbeCheck {
  const fail = (reason: string): EvaluatedExpressionProbeCheck => ({
    ok: false,
    reason,
    challenge: null,
  })
  const o = i.oracle ?? defaultHostMintedOracle
  if (!i.stampedChallenge)
    return fail(
      'Probe exchange lacks a host-stamped hostExpressionChallenge (worker-sent probes citing transcript challenges are rejected).',
    )
  const v = o.verifyExpressionChallenge(i.stampedChallenge, i.binding)
  if (!v)
    return fail('Probe exchange hostExpressionChallenge failed HostMintedOracle verification.')
  if (i.expectedChallengeId && v.challengeId !== i.expectedChallengeId)
    return fail(
      `Probe exchange hostExpressionChallenge (${v.challengeId}) does not match claimed challenge (${i.expectedChallengeId}).`,
    )
  if (i.vulnClass && !expressionClassCompatibleWithFamily(i.vulnClass, v.family))
    return fail(
      `Challenge family (${v.family}) is incompatible with vulnerability class (${i.vulnClass}).`,
    )
  if (!is2xxStatus(i.probeStatus))
    return fail(`Probe returned non-2xx status (${i.probeStatus ?? 'null'}).`)
  const c = normalizeRequestCarrier(i.probeRequest)
  if (c.malformedEscape)
    return fail(
      `Probe request carrier contained a malformed escape (${c.malformedReason}); anti-reflection fails closed.`,
    )
  if (!probeCarriesExpressionWithOperands(c.combinedDecoded, v))
    return fail('Decoded probe request does not carry the host-minted expression operands.')
  const m = v.expectedOutput
  if (!i.probeBody.includes(m))
    return fail('Probe response body does not contain the host-computed expected output.')
  if (i.controlBodies.some(cb => cb.includes(m)))
    return fail('Control response body already contains the expected output (control leakage).')
  if (rawExpressionEchoExplainsOutput(i.probeBody, v.expressionSyntax, m))
    return fail('Probe response echoes the raw host-minted expression.')
  if (carrierReflectsExpressionOutput(c, v))
    return fail(
      'Expected output digits appear in the normalized probe request carrier (anti-reflection fail closed).',
    )
  return { ok: true, reason: 'ok', challenge: v }
}

/** The recorded response text: the raw body, else the serialized JSON record (`null` when neither was recorded). */
export const entryResponseText = (e: ReceiptTranscriptEntry): string | null =>
  typeof e.step.body === 'string'
    ? e.step.body
    : e.step.json !== undefined
      ? JSON.stringify(e.step.json)
      : null
/**
 * C60-S10 (n11): the request body, raw wire text first (`stepRequestBody`, BH67), then the carrier. `''` = no body; `null`
 * = unreadable (lossy JSON, an unframed carrier, an empty raw text beside a non-empty folded record): never empty.
 */
export function requestBodyOfEntry(e: ReceiptTranscriptEntry): string | null {
  const body = stepRequestBody(e),
    folded = stepRequestBody({ ...e, step: { ...e.step, requestBody: null } })
  if (body === '' && folded !== '') return null
  if (body !== null || !e.carrierText) return body
  return parseBodyFromCarrierText(e.carrierText, e.step.requestHeaders, entryResponseText(e))
}
