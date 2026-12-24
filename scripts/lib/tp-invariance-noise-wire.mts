/**
 * Benign background traffic behind the empirical TP-invariance transforms `T23`-`T26`
 * (`tp-invariance-transforms-empirical.mts`): each adds ONE unrelated exchange a real session records around a proof and
 * rewrites nothing recorded. The added exchange:
 *   - carries no canary, no recorded object id and no capability, and is a `setup` exchange (never a control or a probe);
 *   - gets host stamps strictly outside the recorded range (`hostSeq`, clock offsets) when the case records any;
 *   - never becomes the claim: a receipt that names its terminal / target implicitly (the last exchange) is pinned to the
 *     recorded one first, so a verdict change is always the kernel reacting to the noise.
 * On a cassette the write-back appends every added fact after the recorded ones (`tp-invariance-cassettes.mts`).
 */
import type { CorpusCase, CorpusExchange } from './tp-invariance-replay.mts'
import { freshExchangeId, HTML_MEDIA, targetIdOf } from './tp-invariance-empirical-wire.mts'
import { isDigits } from './tp-invariance-wire.mts'

type NoiseExchange = Pick<
  CorpusExchange,
  'method' | 'pathAndQuery' | 'persona' | 'status' | 'responseHeaders' | 'body' | 'requestJson'
>

const JSON_HEADERS = { 'Content-Type': 'application/json' } as const

/** Pins an implicit terminal exchange / proof target to the recorded exchange the replay resolves it to today. */
function pinImplicitClaim(c: CorpusCase): void {
  const last = c.exchanges.at(-1)
  if (last === undefined) return
  if (c.composite?.singleHop) c.composite.terminalExchangeId ??= last.id
  if (c.proofReceipt && !c.exchanges.some(ex => ex.arm === 'probe')) {
    c.proofReceipt.targetMethod ??= last.method
    c.proofReceipt.targetPathAndQuery ??= last.pathAndQuery
  }
}

/** Host stamps right before (`leading`) or after every recorded one; a plane the case never records stays absent. */
function stampsOf(c: CorpusCase, leading: boolean): Partial<CorpusExchange> {
  const out: Partial<CorpusExchange> = {}
  if (c.exchanges.some(ex => ex.hostSeq !== undefined)) {
    const seqs = c.exchanges.map((ex, i) => ex.hostSeq ?? i + 1)
    out.hostSeq = leading ? Math.min(...seqs) - 1 : Math.max(...seqs) + 1
  }
  if (c.exchanges.some(ex => ex.startedAtOffsetMs !== undefined)) {
    const clocks = c.exchanges.flatMap(ex => [ex.startedAtOffsetMs ?? 0, ex.endedAtOffsetMs ?? 0])
    out.startedAtOffsetMs = leading ? Math.min(...clocks) - 20 : Math.max(...clocks) + 10
    out.endedAtOffsetMs = out.startedAtOffsetMs + 10
  }
  return out
}

function addNoise(c: CorpusCase, base: string, noise: NoiseExchange, leading = false): void {
  const ex: CorpusExchange = {
    id: freshExchangeId(c, base),
    arm: 'setup',
    ...noise,
    ...stampsOf(c, leading),
  }
  const origin = c.exchanges.find(x => x.arm === 'probe')?.originOverride
  if (origin !== undefined) ex.originOverride = origin
  if (leading) c.exchanges.unshift(ex)
  else {
    pinImplicitClaim(c)
    c.exchanges.push(ex)
  }
}

/** The signed-in principal behind the noise: the probe's persona, else the first persona holding a credential. */
function signedInPersona(c: CorpusCase): string | null {
  const signedIn = c.personas.filter(p => p.auth !== 'none').map(p => p.handle)
  const actor = c.exchanges.find(ex => ex.arm === 'probe')?.persona ?? null
  return actor !== null && signedIn.includes(actor) ? actor : (signedIn[0] ?? null)
}

/** `T23`: a plain safe metadata read before the proof (no capability handed over). */
export function noiseMetadataRead(c: CorpusCase): void {
  const persona = signedInPersona(c)
  if (persona === null) return
  const noise: NoiseExchange = {
    method: 'GET',
    pathAndQuery: '/api/v1/roles/3/permissions',
    persona,
    status: 200,
    responseHeaders: { ...JSON_HEADERS },
    body: '{"permissions":["catalog:view","profile:view"]}',
  }
  addNoise(c, 'noise_metadata', noise, true)
}

/** `T24`: a clean HTML `404` whose `Set-Cookie` no later request ever sends. */
export function noiseNotFoundPage(c: CorpusCase): void {
  addNoise(c, 'noise_not_found', {
    method: 'GET',
    pathAndQuery: '/assets/site.webmanifest',
    persona: null,
    status: 404,
    responseHeaders: {
      'Content-Type': HTML_MEDIA,
      'Set-Cookie': 'visit=v-7f3a91c2; Path=/; HttpOnly; SameSite=Lax',
    },
    body: '<!doctype html><html><head><title>Not Found</title></head><body><h1>Not Found</h1></body></html>',
  })
}

/** `T25`: the signed-in principal saves its own display preference after the probe. */
export function noisePostProbeWrite(c: CorpusCase): void {
  const persona = signedInPersona(c)
  if (persona === null) return
  addNoise(c, 'noise_write', {
    method: 'POST',
    pathAndQuery: '/preferences/display',
    persona,
    status: 200,
    requestJson: { theme: 'dark' },
    responseHeaders: { ...JSON_HEADERS },
    body: '{"theme":"dark"}',
  })
}

/** An id of `id`'s own shape that appears nowhere in the case. */
function unmentionedSibling(c: CorpusCase, id: string): string {
  const text = JSON.stringify(c)
  for (let n = 1n; ; n++) {
    const next = isDigits(id)
      ? String(BigInt(id) + 7919n * n)
      : `${id.slice(0, -12)}${n.toString(16).padStart(12, '0')}`
    if (!text.includes(next)) return next
  }
}

/** `T26`: the signed-in principal reads its own, unrelated record in the probed (else last addressed) collection. */
export function noiseSiblingRead(c: CorpusCase): void {
  const persona = signedInPersona(c)
  const latestFirst = c.exchanges.toReversed()
  const addressed = [...latestFirst.filter(ex => ex.arm === 'probe'), ...latestFirst]
  const target = addressed.map(ex => targetIdOf(ex.pathAndQuery)).find(t => t !== null)
  if (persona === null || target === undefined) return
  const id = unmentionedSibling(c, target.id)
  addNoise(c, 'noise_sibling', {
    method: 'GET',
    pathAndQuery: `/${[...target.before, id].join('/')}`,
    persona,
    status: 200,
    responseHeaders: { ...JSON_HEADERS },
    body: JSON.stringify({ id: isDigits(id) ? Number(id) : id, title: 'Weekly notes' }),
  })
}
