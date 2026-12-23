import { repeatsJsonKey } from '../support/json-leaves.ts'
import { clockSpanOf, compareHostOrder } from '../support/host-order.ts'
import { stepRequestBody } from '../support/v8-family-evidence.ts'
import * as SC from '../invariants/impact-step-custody.ts'
import { foldStatus, outcomeIsClientRejection, outcomeIsOk } from '../support/typed-outcome.ts'
import { statusContrastNeedsSecondRound } from '../invariants/oracle-invariants-7.ts'
import { deriveCredentialPlacement, parseBodyFromCarrierText } from '../../host-fact-log.ts'
import type { ImpactStep } from '../../oracle-invariants.ts'
import { classifyAntiForgeryFormField } from '../../core/http/credential-headers.ts'
import {
  stepToBooleanArm,
  verifyBooleanTriangleBinding,
  type HostBooleanPairBinding,
} from '../../proof-kernel/boolean-differential.ts'
import { jsonParamHits, parseIndexedJsonPath } from '../../proof-kernel/json-leaf-path.ts'
import { normalizeExchangeOrigin } from '../../v8-oracle-families.ts'
import {
  decodedKeyReadings,
  decodeUrlencodedPlane,
  readDecodedKey,
} from '../support/decoded-request-plane.ts'
import { type ReceiptTranscriptEntry, headerValue, queryPartOf } from './proof-receipt-2.ts'
import {
  SIMPLE_MEDIA,
  corsUnsafeHeaderNames,
  essence,
  isCorsSafelistedMethod,
} from '../support/fetch-cors-safelist.ts'
import { compareSchemefulSite } from '../support/schemeful-site.ts'
import {
  csrfBodyTokenGuard,
  extractRequestParamMap,
  requestBodyOfEntry,
  entryResponseText,
  entryHasVaultScrubbedRequestPlane,
} from './proof-receipt-3.ts'

/**
 * Extract the anti-CSRF token segment from a flat, dotted, or bracket-nested query key
 * (`_csrf`, `profile[_csrf]`, `_csrf[]`, `meta._csrf`, `_csrf[value]`) carrying `value`, classified by the host
 * harvester's shared `classifyAntiForgeryFormField`, or `null` if none matches.
 */
function csrfQueryTokenSegment(rawKey: string, value: string): string | null {
  const segments: string[] = []
  let start = 0
  for (let i = 0; i <= rawKey.length; i += 1) {
    const ch = rawKey[i]
    if (i === rawKey.length || ch === '.' || ch === '[' || ch === ']') {
      const seg = rawKey.slice(start, i).trim()
      if (seg.length > 0) segments.push(seg)
      start = i + 1
    }
  }
  for (let i = segments.length - 1; i >= 0; i -= 1) {
    const seg = segments[i]!
    if (classifyAntiForgeryFormField(seg, value) !== null) return seg
  }
  return null
}

/**
 * H-13: is a host-recorded mutating request cross-site sendable from a browser (CSRF)?
 * Pure cookie placement (no bearer/header mix), SameSite=None (unknown = Lax), a CORS-safelisted method,
 * simple Content-Type, no custom auth/CSRF headers or anti-forgery token,
 * and a provably cross-site Origin/Referer (`compareSchemefulSite`).
 */
export function isCrossSiteSendableCsrfRequest(
  step: ImpactStep,
  targetOrigin: string,
  entry?: ReceiptTranscriptEntry,
): { sendable: boolean; reason?: string } {
  // R3-H-5: re-derive placement from host stamps + signed wire provenance so
  // bearer+cookie mixes or worker-named capability cookies NEVER pass as CSRF.
  if (entry?.credentialPlacement || entry?.wireCredentialProvenance) {
    const placement = deriveCredentialPlacement(
      step.requestHeaders,
      entry.credentialPlacement,
      entry.wireCredentialProvenance,
    )
    if (placement.mixed) {
      return {
        sendable: false,
        reason:
          'mixed credential placement (cookie + bearer/header) is not a pure ambient-cookie CSRF',
      }
    }
    if (placement.personaAuthKind && placement.personaAuthKind !== 'cookie') {
      return {
        sendable: false,
        reason: `host wire credential placement is "${placement.personaAuthKind}" rather than a pure ambient cookie`,
      }
    }
    if (placement.wireAuthHeaders && placement.wireAuthHeaders.length > 0) {
      return {
        sendable: false,
        reason: `wire credential provenance includes explicit auth header(s) (${placement.wireAuthHeaders.join(', ')}) that a cross-site browser form cannot attach`,
      }
    }
    if (
      placement.capabilityAuthInjected &&
      (placement.jarCookieNames?.length ?? 0) === 0 &&
      (placement.vaultCookieNames?.length ?? 0) === 0
    ) {
      return {
        sendable: false,
        reason:
          'worker-chosen capability cookie injection is not an ambient browser session cookie',
      }
    }
  }
  const reqHeaders = step.requestHeaders ?? {}
  if (
    headerValue(reqHeaders, 'authorization') ||
    headerValue(reqHeaders, 'x-api-key') ||
    headerValue(reqHeaders, 'x-auth-token')
  ) {
    return {
      sendable: false,
      reason:
        'request carries an explicit Authorization/API-key header that a cross-site browser form cannot attach',
    }
  }
  if (step.actor.auth !== 'cookie') {
    return {
      sendable: false,
      reason: `actor authenticates with "${step.actor.auth}" rather than a pure ambient cookie`,
    }
  }
  // Bind SameSite strictly: unknown/null defaults to Lax (never None).
  const effectiveSameSite = (step.actor.sameSite ?? 'Lax').trim().toLowerCase()
  if (effectiveSameSite === 'strict') {
    return { sendable: false, reason: 'authenticating cookie is SameSite=Strict' }
  }
  if (effectiveSameSite !== 'none' && !/^(?:GET|HEAD)$/i.test(step.method)) {
    return {
      sendable: false,
      reason: `authenticating cookie is SameSite=${step.actor.sameSite ?? 'Lax (default)'}, which blocks cross-site ${step.method}`,
    }
  }
  // Fetch CORS: a cross-site page sends PUT / PATCH / DELETE only after a credentialed preflight, which this reader
  // never sees cleared, so a non-safelisted method is not sendable even on a SameSite=None cookie (fail closed).
  if (!isCorsSafelistedMethod(step.method.trim().toUpperCase())) {
    return {
      sendable: false,
      reason: `${step.method} is not a CORS-safelisted method, so a cross-site page cannot send it without a credentialed preflight`,
    }
  }
  const rawCt = headerValue(reqHeaders, 'content-type')
  const mediaType = rawCt ? essence(rawCt) : null
  if (mediaType !== null && !SIMPLE_MEDIA.has(mediaType)) {
    return {
      sendable: false,
      reason: `Content-Type "${mediaType}" requires a CORS preflight and is not cross-site sendable without CORS`,
    }
  }
  // C60-D5C3C36585: one Fetch CORS safelist shared with `csrfBrowserGate`: a present non-safelisted name vetoes even
  // with an empty value, and safelisted names must also pass the Fetch value byte rules.
  const unsafeNames = corsUnsafeHeaderNames(reqHeaders)
  if (unsafeNames === null || unsafeNames.length > 0) {
    return {
      sendable: false,
      reason:
        unsafeNames === null
          ? 'request header map is not host-recorded (framing unknown)'
          : `custom request header "${unsafeNames[0]}" triggers CORS preflight / acts as a CSRF guard`,
    }
  }
  // QA-A306F7B55 n11 / R3-05: every decoded query pair in wire order (never a case-folded last-wins map, which let a
  // later case-variant duplicate hide a non-empty token); an unreadable query may carry one, so it is never sendable.
  const csrfQueryPairToken = (k: string, v: string): string | null => {
    if (v.trim().length === 0) return null
    // Leading `?`s (target `/x??k=v`, `/x??%20k=v`, or `;`-delimited `;?_csrf=v`) stay in the key, yet servers strip them.
    const key = k.trim()
    let stripped = key
    while (stripped.startsWith('?')) stripped = stripped.slice(1).trim()
    const names = stripped === key ? [key] : [key, stripped]
    return names.map(n => csrfQueryTokenSegment(n, v)).find(Boolean) ?? null
  }
  const query = decodeUrlencodedPlane(queryPartOf(step.pathAndQuery ?? step.route), 'form')
  if (query.kind === 'unreadable')
    return {
      sendable: false,
      reason: 'query string is not a readable urlencoded plane (may carry a token)',
    }
  for (const [k, v] of query.pairs) {
    const tokenKey = csrfQueryPairToken(k, v)
    if (tokenKey) {
      return { sendable: false, reason: `request carries anti-CSRF query token "${tokenKey}"` }
    }
  }
  // Every raw query pair, unfolded (including `;`-delimited and bracket/dot-nested keys):
  // a last-wins case-folded map lets `?_csrf=tok&_CSRF=` erase the carried token.
  const rawQuery = queryPartOf(step.pathAndQuery ?? step.route).replaceAll(';', '&')
  for (const [k, v] of new URLSearchParams(rawQuery).entries()) {
    const tokenKey = csrfQueryPairToken(k, v)
    if (tokenKey) {
      return { sendable: false, reason: `request carries anti-CSRF query token "${tokenKey}"` }
    }
  }
  const bodyTokenGuard = csrfBodyTokenGuard(step, mediaType, entry)
  if (bodyTokenGuard) return { sendable: false, reason: bodyTokenGuard }
  // Cross-SITE, not merely cross-origin: a same-site sibling host or another port of the target is not a forgery
  // origin (Lax cookies ride it), and an opaque, relative or suffix-ambiguous origin proves nothing (fail closed).
  const originHdr = headerValue(reqHeaders, 'origin') ?? headerValue(reqHeaders, 'referer')
  const site = compareSchemefulSite(originHdr, targetOrigin)
  if (site.kind !== 'cross-site') {
    const why = site.kind === 'indeterminate' ? site.reason : site.kind
    return {
      sendable: false,
      reason: `request Origin/Referer is not provably cross-site to the target (${why})`,
    }
  }
  return { sendable: true }
}

export function diffRequestParams(
  control: ReceiptTranscriptEntry,
  probe: ReceiptTranscriptEntry,
): {
  differingKeys: string[]
  controlValues: Record<string, string>
  probeValues: Record<string, string>
} {
  const controlValues = extractRequestParamMap(control)
  const probeValues = extractRequestParamMap(probe)
  const allKeys = [...new Set([...Object.keys(controlValues), ...Object.keys(probeValues)])].sort()
  const differingKeys = allKeys.filter(k => controlValues[k] !== probeValues[k])
  return { differingKeys, controlValues, probeValues }
}

/**
 * C60: the wire body (`requestBodyOfEntry`) and, when the text is its exact canonical encoding (no bigint / spelling
 * collapse), a JSON object body's record. `null` = none: lost, a repeated key, or a raw step body the host carrier
 * contradicts (both are wire text: what the target received decides, BH67).
 */
export function entryWireBody(e: ReceiptTranscriptEntry): { text: string; record?: object } | null {
  const text = requestBodyOfEntry(e),
    raw = stepRequestBody({ step: { ...e.step, requestJson: undefined } })
  const carried = parseBodyFromCarrierText(
    e.carrierText,
    e.step.requestHeaders,
    entryResponseText(e),
  )
  const reading = text === null ? SC.UNREAD_BODY : SC.stepBodyJson({ requestBody: text })
  if (text === null || reading === SC.UNREAD_BODY || (raw && carried !== null && raw !== carried))
    return null
  return reading !== null && typeof reading === 'object' && JSON.stringify(reading) === text
    ? { text, record: reading }
    : { text }
}

/**
 * C60 / QA-A66FA24EF: dense causal host-order ranks of the entries one sealed legacy host-window view places
 * (`orderDomains`, never raw `seq`). That view's completion-seq order is only the base: `compareHostOrder` over each
 * entry's host clock span keeps a straddling, overlapping, half-stamped or mixed-stamp pair `'concurrent'`. A rank is
 * a contiguous block of the base order, opened only by an entry every earlier one strictly precedes, else merged back
 * to the earliest entry it does not follow: a lower rank strictly precedes a higher one (equal = concurrent). An entry
 * the seal does not admit has none, so callers rank only all-sealed lists.
 */
export function hostOrderRanks(entries: readonly ReceiptTranscriptEntry[]) {
  const steps = entries.map(e => ({ ...e.step, ...e, id: e.exchangeId }))
  const own = SC.orderDomains(steps, []).find(d => d.own !== false)
  const at = (i: number, j: number) => own!.rel(steps[i]!, steps[j]!)
  const arms = entries.map((e, idx) => ({ idx, span: clockSpanOf(e) }))
  const precedes = (i: number, j: number) =>
    compareHostOrder(arms[i]!, arms[j]!, (a, b) => at(a.idx, b.idx)) === 'before'
  const placed = own ? steps.flatMap((st, i) => (own.placed(st) ? [i] : [])) : []
  placed.sort((i, j) => (at(i, j) === 'before' ? -1 : at(i, j) === 'after' ? 1 : 0))
  const block: number[] = []
  for (const [k, i] of placed.entries()) {
    const first = placed.slice(0, k).findIndex(p => !precedes(p, i))
    const merged = first < 0 ? (block[k - 1] ?? 0) + 1 : block[first]!
    block.fill(merged, first < 0 ? k : first).push(merged)
  }
  return new Map(placed.map((i, k) => [entries[i]!, block[k]!] as const))
}

function extractXmlParamValue(body: string, param: string): string | null | undefined {
  const tag = (param.split('.').pop() ?? param).trim().toLowerCase()
  if (!tag || !/^[a-z_][\w:.-]*$/.test(tag)) return undefined
  if (body.length > 65536) return null
  const s = body.trimStart()
  const lo = s.replace(/[A-Z]/g, c => c.toLowerCase())
  const open = `<${tag}`
  const close = `</${tag}>`
  if (lo.includes('<!')) return null
  let pos = 0
  let hit: string | undefined
  if (lo.startsWith('<?')) {
    const dc = lo.indexOf('?>', 5)
    if (
      !lo.startsWith('<?xml') ||
      !' \t\n\r?'.includes(lo[5] ?? '') ||
      dc < 0 ||
      lo.slice(2, dc).includes('<')
    ) {
      return null
    }
    pos = dc + 2
  }
  if (lo.indexOf('<?', pos) >= 0) return null
  while (pos < lo.length) {
    const i = lo.indexOf(open, pos)
    if (i < 0) break
    const ch = lo[i + open.length]
    if (!ch || !'> \t\n\r/'.includes(ch)) {
      pos = i + open.length
      continue
    }
    const gt = lo.indexOf('>', i + open.length)
    if (gt < 0) return null
    if (lo[gt - 1] === '/') {
      if (hit !== undefined) return null
      hit = ''
      pos = gt + 1
      continue
    }
    const end = lo.indexOf(close, gt + 1)
    if (end < 0 || hit !== undefined) return null
    const rv = s.slice(gt + 1, end)
    if (rv.includes('<')) return null
    hit = rv
      .replace(/&lt;/gi, '<')
      .replace(/&gt;/gi, '>')
      .replace(/&quot;/gi, '"')
      .replace(/&apos;|&#0*39;|&#x0*27;/gi, "'")
      .replace(/&amp;/gi, '&')
    pos = end + close.length
  }
  return hit
}

export const stripBodyParamPrefix = (p: string): string => (p.startsWith('body:') ? p.slice(5) : p)
export function extractRequestParamValue(
  entry: ReceiptTranscriptEntry,
  rawParam: string,
): string | null {
  const p = stripBodyParamPrefix(rawParam),
    segs = parseIndexedJsonPath(p)
  const st = entry.step,
    pq = st.pathAndQuery ?? '',
    qi = pq.indexOf('?'),
    h = st.requestHeaders
  const hits: string[] = []
  const push = (v: string[]): boolean => {
    if (v.length > 1) return false
    if (v.length === 1) hits.push(v[0]!)
    return true
  }
  if (qi >= 0) {
    const q = pq.slice(qi + 1).split('#')[0] ?? ''
    if (!push(new URLSearchParams(q).getAll(p))) return null
  }
  const raw = requestBodyOfEntry(entry)
  if (raw === null) return null // C60-S10: a recorded body the kernel cannot read yields no single hit
  if (raw) {
    const ct = (headerValue(h, 'content-type') ?? '').toLowerCase()
    const t = raw.trim()
    if (ct.includes('xml') || t.startsWith('<')) {
      const x = extractXmlParamValue(raw, p)
      if (x === null) return null
      if (x !== undefined) hits.push(x)
    }
    if (
      ct.includes('application/x-www-form-urlencoded') ||
      (!'[{<'.includes(t[0] ?? '') && t.includes('='))
    ) {
      if (!push(new URLSearchParams(raw).getAll(p))) return null
    }
    if (ct.includes('json') || t[0] === '{' || t[0] === '[') {
      let jh: string[] | null
      try {
        jh = repeatsJsonKey(raw) ? null : jsonParamHits(JSON.parse(raw), p, segs)
      } catch {
        return null // unparsable JSON body: fail closed
      }
      if (!jh || !push(jh)) return null
    }
  }
  if (h) {
    const w = p.toLowerCase()
    for (const [k, v] of Object.entries(h)) {
      if (k.toLowerCase() === w && typeof v === 'string') {
        hits.push(v)
      }
    }
  }
  return hits.length === 1 ? hits[0]! : null
}

type StatusRound = Record<'benign' | 'tautology' | 'contradiction', ImpactStep> & {
  readonly hostPair: HostBooleanPairBinding | null
}
/**
 * Rebuild the benign / tautology / contradiction triangle from cited arms; every round goes
 * through the shared kernel `verifyBooleanTriangleBinding` (R3-C-4): identical
 * stripped base values, named-parameter predicates, and request shape.
 */
export function statusDifferentialRounds(
  cited: readonly ReceiptTranscriptEntry[],
  param: string | null,
): { rounds: StatusRound[] } | null {
  // A round binds through its tautology arm's host pair stamp (claimed values; the caller verifies each round's stamps).
  const pairOf = (step: ImpactStep) => cited.find(e => e.step === step)?.hostBooleanPair ?? null
  const entries = cited.map(e => e.step) as Array<ImpactStep & { evidenceRole?: string }>
  const byRole = (role: string): ImpactStep[] => entries.filter(arm => arm.evidenceRole === role)
  const roleBenign = byRole('benign_baseline')
  const roleTautology = byRole('tautology')
  const roleContradiction = byRole('contradiction')
  // R3-05 review (pmr-5e9d59a51bc7): every cited host-stamped arm closes a round; a cited counter-evidence round
  // (inverted, non-reproducing, 5xx baseline) is never silently dropped.
  const closed = (rounds: StatusRound[]): { rounds: StatusRound[] } | null => {
    const used = new Set(rounds.flatMap(r => [r.benign, r.tautology, r.contradiction]))
    return rounds.length > 0 && entries.every(s => !pairOf(s) || used.has(s)) ? { rounds } : null
  }
  const success = (s: number | null): boolean => outcomeIsOk(foldStatus(s)),
    finishing = (s: number | null): boolean => outcomeIsClientRejection(foldStatus(s))
  const verifyRound = (
    benign: ImpactStep,
    tautology: ImpactStep,
    contradiction: ImpactStep,
  ): boolean => {
    // Oracle Shape #7: a 500 contradiction / 302-303 PRG tautology round reaches the kernel, which confirms it only
    // against a second re-instantiated round (predicate lengths swapped or equal across the two rounds).
    const shape7 = statusContrastNeedsSecondRound({ benign, tautology, contradiction })
    if (
      !shape7 &&
      (!success(benign.status) || !success(tautology.status) || !finishing(contradiction.status))
    )
      return false
    // One round never straddles two host pair challenges (claimed ids; the caller verifies every stamp per round).
    const pair = pairOf(tautology)
    const foreign = (arm: ImpactStep) => {
      const own = pairOf(arm)
      return pair !== null && own !== null && own.challengeId !== pair.challengeId
    }
    if (foreign(benign) || foreign(contradiction)) return false
    const binding = verifyBooleanTriangleBinding({
      baseline: stepToBooleanArm(benign),
      armA: stepToBooleanArm(tautology),
      armB: stepToBooleanArm(contradiction),
      param,
      requireNamedParam: false,
      hostPair: pair,
      allowUnequalLength: shape7,
    })
    return binding.ok && binding.trueArm === 'armA'
  }

  if (roleBenign.length > 0 || roleTautology.length > 0 || roleContradiction.length > 0) {
    if (roleBenign.length === 0 || roleTautology.length === 0 || roleContradiction.length === 0)
      return null
    const count = Math.min(roleTautology.length, roleContradiction.length)
    if (count === 0) return null
    const rounds: StatusRound[] = []
    for (let index = 0; index < count; index += 1) {
      const benign = roleBenign[index] ?? roleBenign[roleBenign.length - 1]!
      const tautology = roleTautology[index]!
      const contradiction = roleContradiction[index]!
      if (!verifyRound(benign, tautology, contradiction)) return null
      rounds.push({ benign, tautology, contradiction, hostPair: pairOf(tautology) })
    }
    return closed(rounds)
  }

  // No evidenceRole tags: the shared binding (host pair stamps, predicate truth) assigns the roles. Every 4xx arm must
  // close a 2xx baseline + 2xx tautology round; any other arm joins only when `verifyRound` admits it as an Oracle
  // Shape #7 round (500 contradiction, or 302/303 PRG tautology vs. the benign status), which the kernel confirms
  // only against a second re-instantiated round.
  const okArms = entries.filter(step => success(step.status))
  const usedTautologies = new Set<ImpactStep>()
  const rounds: StatusRound[] = []
  for (const contradiction of entries) {
    const required = finishing(contradiction.status)
    const pool = required ? okArms : entries
    let matched: { benign: ImpactStep; tautology: ImpactStep } | null = null
    const spent = new Set(rounds.map(r => r.benign)) // prefer an uncited-so-far baseline (every stamp must close a round)
    for (const benign of [...pool.filter(a => !spent.has(a)), ...pool.filter(a => spent.has(a))]) {
      for (const tautology of pool) {
        if (tautology === benign || usedTautologies.has(tautology)) continue
        if (benign === contradiction || tautology === contradiction) continue
        if (verifyRound(benign, tautology, contradiction)) {
          matched = { benign, tautology }
          break
        }
      }
      if (matched) break
    }
    if (!matched) {
      if (required) return null
      continue
    }
    usedTautologies.add(matched.tautology)
    const { benign, tautology } = matched
    rounds.push({ benign, tautology, contradiction, hostPair: pairOf(tautology) })
  }
  return closed(rounds)
}

/**
 * C60 / R3-05: each status-differential arm with its wire request body hydrated. Fails closed on a vault-scrubbed
 * request plane, or on any arm body that is unreadable, repeats a key, or contradicts the host carrier (`entryWireBody`).
 */
export function statusDifferentialWireArms(citedEntries: readonly ReceiptTranscriptEntry[]):
  | { ok: false; reason: string }
  | {
      ok: true
      wireEntries: ReceiptTranscriptEntry[]
      entryByStep: Map<ImpactStep, ReceiptTranscriptEntry>
    } {
  if (citedEntries.some(entry => entryHasVaultScrubbedRequestPlane(entry))) {
    return {
      ok: false,
      reason:
        'Kernel request plane contains a vault-scrubbed/redacted placeholder ([redacted...]); status differential fails closed.',
    }
  }
  if (new Set(citedEntries.map(entry => entry.exchangeId)).size !== citedEntries.length) {
    return {
      ok: false,
      reason: 'A status differential receipt must not cite duplicate exchange IDs.',
    }
  }
  const wire = new Map(citedEntries.map(entry => [entry, entryWireBody(entry)] as const))
  if ([...wire.values()].includes(null)) {
    return { ok: false, reason: 'A status differential arm request body was not read whole.' }
  }
  const hydrated = citedEntries.map(entry => {
    const body = wire.get(entry)!
    const step: ImpactStep =
      body.record !== undefined
        ? { ...entry.step, requestJson: body.record }
        : body.text
          ? { ...entry.step, requestBody: body.text }
          : entry.step
    return { entry, wireEntry: step === entry.step ? entry : { ...entry, step } }
  })
  return {
    ok: true,
    wireEntries: hydrated.map(h => h.wireEntry),
    entryByStep: new Map(hydrated.map(h => [h.wireEntry.step, h.entry])),
  }
}

/** Oracle Shape #7: a 500 / PRG round is assessed against a distinct sibling round (next, else previous). */
export function statusRoundEvidence(
  rounds: readonly StatusRound[],
  index: number,
  rawParam: string,
) {
  const param = stripBodyParamPrefix(rawParam)
  const round = rounds[index]!
  const sibling = rounds[index + 1] ?? rounds[index - 1]
  const swap = sibling && statusContrastNeedsSecondRound(round) ? { ...sibling, param } : null
  return { ...round, param, swappedRound: swap }
}

/**
 * The one parameter a control / probe pair differs on: the first decoded probe query key (wire order, through the one
 * `DecodedParamPlane`) whose control reading differs, else the single differing request param. QA-A66FA24EF: a query
 * that repeats any key (case-folded) has no single server reading and an unreadable one may hide a key (`null`, fail
 * closed): never a first-wins `URLSearchParams#get` read that a last-wins server contradicts.
 */
export function deriveDifferingParam(
  control: ReceiptTranscriptEntry,
  probe: ReceiptTranscriptEntry,
): string | null {
  const query = (e: ReceiptTranscriptEntry) =>
    decodeUrlencodedPlane(queryPartOf(e.step.pathAndQuery), 'form')
  const [cq, pq] = [query(control), query(probe)]
  if (cq.kind === 'unreadable' || pq.kind === 'unreadable') return null
  const [cr, pr] = [decodedKeyReadings(cq.pairs), decodedKeyReadings(pq.pairs)]
  if ([...cr.values(), ...pr.values()].some(r => r.kind !== 'single')) return null
  for (const [key, reading] of pr) {
    const other = readDecodedKey(cq.pairs, key)
    if (other.kind !== 'single' || reading.kind !== 'single' || other.value !== reading.value)
      return key
  }
  const diff = diffRequestParams(control, probe)
  return diff.differingKeys.length === 1 ? diff.differingKeys[0]! : null
}

export function normalizeOrigin(origin: string): string {
  return normalizeExchangeOrigin({ origin }) ?? ''
}
