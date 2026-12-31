/**
 * The owner evidence a Tier 1 `auth_bypass` round needs (AUTH-BYPASS-WIRE-CONTENT): an authenticated owner writes one
 * reference and reads the denied operation back as the probe is
 * served it, and every served probe shows that reference. A guard's rejecting case
 * run through it is rejected by that guard alone: the same round without the broken fact confirms.
 */
import type { IncomingMessage, ServerResponse } from 'node:http'
import { settleAuthBypassLedger } from '../../src/server/kernel/causal/adapters/auth-bypass-causal-adapter.ts'
import type { ImpactStep } from '../../src/server/oracle-invariants.ts'
import {
  verifyReceipt,
  type ReceiptTranscript,
  type ReceiptTranscriptEntry,
} from '../../src/server/proof-receipt.ts'

/**
 * The differential the kernel reads between a denied control and a served probe, on a round that otherwise confirms.
 * `null`: it reads none, or refuses the control as another request; any other refusal throws.
 */
export function kernelDifferential(control: ImpactStep, probe: ImpactStep) {
  const denied = { ...control, id: 'ctl', status: 401, body: '{"error":"authentication required"}' }
  const served = { ...probe, id: 'prb', status: 200, body: '{"title":"Quarterly plan"}' }
  const origin = 'https://app-a.example.test'
  const v = settleAuthBypassLedger({
    ...{ targetOrigin: origin, controls: ['ctl'], probes: ['prb'] },
    ...{
      priorRun: [],
      keptAnswers: new Map(),
      keptRequests: new Map(),
      universes: new Map(),
      canaries: [],
      mintedReach: [],
    },
    ledger: withOwnerEvidence([denied, served].map(step => ({ exchangeId: step.id, step }))).map(
      ({ exchangeId, step }, i) => ({
        ...{ exchangeId, seq: i + 1, origin, method: step.method, status: step.status },
        ...{ pathAndQuery: step.pathAndQuery ?? '/', actorPersona: step.actor.handle },
        attestedAuthHeaders: step.actor.handle === null ? null : ['authorization'],
        requestHeaders: step.requestHeaders ?? {},
        ...{ requestBody: step.requestBody ?? '', responseBody: step.body ?? '' },
        responseHeaders: step.responseHeaders ?? { 'content-type': 'application/json' },
      }),
    ),
  })
  if (v.confirmed) return v.differential
  const isNoDifferential =
    v.rejectedBy === 'auth_bypass_differential_missing' ||
    v.rejectedBy === 'auth_bypass_ledger_unsealed' ||
    v.rejectedBy === 'auth_bypass_control_illegitimate' ||
    v.rejectedBy === 'auth_bypass_operation_mismatch'
  if (!isNoDifferential) throw new Error(`${v.rejectedBy}: ${v.reason}`)
  return null
}

export const OWNER_REFERENCE = 'own-7f3a91c2d4'
const OWNER_AUTH = { authorization: 'Bearer owner-a-token-0001' }

const isJsonScalar = (text: string): boolean =>
  text.startsWith('"') || (text !== '' && !Number.isNaN(Number(text)))

/**
 * `body` with the owner's reference: the first member of its first JSON object (a guard or callback around it stays),
 * else one more line of the text. A JSON scalar, whole or cut, has no place for it.
 */
export function showsOwnerReference(body: string): string {
  if (body.trim() === '{}') return `{"reference":"${OWNER_REFERENCE}"}`
  if (body.includes('{"')) return body.replace('{"', `{"reference":"${OWNER_REFERENCE}","`)
  return isJsonScalar(body.trim()) ? body : `${body}\n${OWNER_REFERENCE}`
}

/** The media type alone: the owner's own read was never cut, whatever happened to the probe's. */
const contentTypeOf = (
  headers: Readonly<Record<string, string>> | null | undefined,
): Record<string, string> => ({
  'content-type':
    Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ??
    'application/json',
})

const isServed = ({ step }: ReceiptTranscriptEntry): boolean =>
  step.status !== null && step.status >= 200 && step.status < 300

function servingReference(entry: ReceiptTranscriptEntry): ReceiptTranscriptEntry {
  const { json, body, ...step } = entry.step
  const shown = showsOwnerReference(body ?? JSON.stringify(json ?? {}))
  const parsed =
    json === undefined ? {} : { json: { reference: OWNER_REFERENCE, ...(json as object) } }
  return { ...entry, step: { ...step, ...parsed, body: shown } }
}

/** `entries` after the owner's write and read of the first control's request, each served probe showing the reference. */
export function withOwnerEvidence(
  entries: readonly ReceiptTranscriptEntry[],
): ReceiptTranscriptEntry[] {
  const control = entries.find(e => e.step.arm === 'control')
  if (control === undefined) return [...entries]
  const { origin } = control
  const actor: ReceiptTranscriptEntry['step']['actor'] = {
    ...{ handle: 'owner_a', role: 'owner', tenant: 'tenant-a' },
    ...{ auth: 'bearer', sameSite: null },
  }
  const own = (
    exchangeId: string,
    seq: number,
    step: Partial<ReceiptTranscriptEntry['step']> &
      Pick<ReceiptTranscriptEntry['step'], 'method' | 'status'>,
  ): ReceiptTranscriptEntry => ({
    ...{ exchangeId, ...(origin === undefined ? {} : { origin }) },
    ...(entries.every(e => e.seq !== undefined) ? { seq } : {}),
    step: {
      id: exchangeId,
      arm: 'setup',
      actor,
      responseHeaders: { 'content-type': 'application/json' },
      ...step,
    },
  })
  const body = `{"reference":"${OWNER_REFERENCE}"}`
  const { requestJson, requestBody, requestHeaders, method, route, pathAndQuery } = control.step
  const contentType = Object.entries(requestHeaders ?? {}).filter(
    ([k]) => k.toLowerCase() === 'content-type',
  )
  const seed = own('own_seed', 1, {
    ...{ method: 'POST', route: '/owner-records', pathAndQuery: '/owner-records', status: 201 },
    requestHeaders: { ...OWNER_AUTH, 'content-type': 'application/json' },
    ...{ requestBody: body, json: { saved: true }, body: '{"saved":true}' },
  })
  const shown = entries
    .filter(e => e.step.arm === 'probe' && isServed(e))
    .map(servingReference)[0]?.step
  const read = own('own_read', 2, {
    ...{ method, status: 200, body: shown?.body ?? body },
    ...(shown?.json === undefined ? {} : { json: shown.json }),
    responseHeaders: contentTypeOf(shown?.responseHeaders),
    ...(route === undefined ? {} : { route }),
    ...(pathAndQuery === undefined ? {} : { pathAndQuery: pathAndQuery.split('?')[0]! }),
    ...(requestJson === undefined ? {} : { requestJson }),
    ...(requestBody === undefined ? {} : { requestBody }),
    requestHeaders: { ...Object.fromEntries(contentType), ...OWNER_AUTH },
  })
  const round = entries.map(e => ({
    ...(e.step.arm === 'probe' && isServed(e) ? servingReference(e) : e),
    ...(e.seq === undefined ? {} : { seq: e.seq + 2 }),
  }))
  return [seed, read, ...round]
}

/** {@link verifyReceipt} on the same round with the owner evidence recorded and cited. */
export function verifyWithOwnerEvidence(
  receipt: Parameters<typeof verifyReceipt>[0] & { readonly exchangeIds: readonly string[] },
  transcript: ReceiptTranscript,
  options?: Parameters<typeof verifyReceipt>[2],
): ReturnType<typeof verifyReceipt> {
  const entries = withOwnerEvidence(transcript.entries ?? [])
  const owned = entries.filter(e => e.step.actor.handle === 'owner_a').map(e => e.exchangeId)
  const exchangeIds = [...new Set([...owned, ...receipt.exchangeIds])]
  return verifyReceipt({ ...receipt, exchangeIds }, { ...transcript, entries }, options)
}

/** The fields of a recorded parity-corpus case the owner evidence touches. */
interface OwnableCase {
  readonly personas: readonly { readonly handle: string }[]
  readonly exchanges: readonly {
    readonly arm: string
    readonly method: string
    readonly pathAndQuery: string
    readonly status: number | null
    readonly body?: string
    readonly persona?: string | null
    readonly hostSeq?: number
    readonly requestJson?: unknown
    readonly requestHeaders?: Record<string, string>
    readonly responseHeaders: Record<string, string>
  }[]
}

/** A recorded corpus case with the same owner evidence, as the confirming `auth_bypass` cases of the corpus record it. */
export function withOwnerCase<C extends OwnableCase>(c: C): C {
  const control = c.exchanges.find(e => e.arm === 'control')
  if (control === undefined || c.personas.some(p => p.handle === 'owner_a')) return c
  const isServedProbe = (e: OwnableCase['exchanges'][number]): boolean =>
    e.arm === 'probe' && e.status !== null && e.status >= 200 && e.status < 300
  const round = c.exchanges.map(e => ({
    ...(isServedProbe(e) ? { ...e, body: showsOwnerReference(e.body ?? '') } : e),
    ...(e.hostSeq === undefined ? {} : { hostSeq: e.hostSeq + 2 }),
  }))
  const probe = round.find(isServedProbe)
  const json = { 'content-type': 'application/json' }
  const own = {
    ...{ arm: 'setup', role: 'setup', persona: 'owner_a' },
    ...{ mediaType: 'application/json', responseHeaders: json },
  }
  const reference = { reference: OWNER_REFERENCE }
  const seed = {
    ...own,
    ...{ id: 'own_seed', method: 'POST', pathAndQuery: '/owner-records', status: 201 },
    ...{ requestHeaders: json, requestJson: reference, body: '{"saved":true}' },
  }
  const read = {
    ...own,
    ...{ id: 'own_read', method: control.method, status: 200 },
    pathAndQuery: control.pathAndQuery.split('?')[0]!,
    requestHeaders: control.requestHeaders ?? {},
    ...(control.requestJson === undefined ? {} : { requestJson: control.requestJson }),
    responseHeaders: contentTypeOf(probe?.responseHeaders),
    body: probe?.body ?? JSON.stringify(reference),
  }
  const owner = {
    ...{ handle: 'owner_a', roleLabel: 'owner (tenant-a)', role: 'owner', tenant: 'tenant-a' },
    ...{ auth: 'bearer', headerName: 'authorization', headerValue: OWNER_AUTH.authorization },
  }
  return { ...c, personas: [...c.personas, owner], exchanges: [seed, read, ...round] }
}

/**
 * The case rests on a readback of the probe's write, not on the probe's own answer: an authenticated exchange comes after
 * the last probe. Replacing the probe's body leaves such a proof standing, so a body mutator proves nothing on it.
 */
export function restsOnReadback(c: Pick<OwnableCase, 'exchanges'>): boolean {
  const lastProbe = c.exchanges.findLastIndex(e => e.arm === 'probe')
  return c.exchanges.slice(lastProbe + 1).some(e => (e.persona ?? null) !== null)
}

/** The persona block of a live app whose owner is signed in by a static Bearer. */
export const LIVE_OWNER = { owner: { tenant: 'tenant-a', headers: OWNER_AUTH } }

/** Script steps: the owner writes the reference, then reads `path` back. */
export const ownerSteps = (path: string): string => `
  await kovo.users.owner.fetch('/owner-records', { method: 'POST', json: { reference: '${OWNER_REFERENCE}' } });
  await kovo.users.owner.fetch('${path}');`

/** Answers the owner of a live app (`body` on every read); `false`: the request is not the owner's. */
export function answersOwner(req: IncomingMessage, res: ServerResponse, body: object): boolean {
  if (req.headers.authorization !== OWNER_AUTH.authorization) return false
  req.resume()
  const isWrite = req.method === 'POST' && req.url === '/owner-records'
  res.writeHead(isWrite ? 201 : 200, { 'content-type': 'application/json' })
  res.end(JSON.stringify(isWrite ? { saved: true } : body))
  return true
}
