/**
 * Law: `hydrate(store(sanitize(capture(x))))` spells the same ordered values as `x`.
 *
 * Every repeated query, form and multipart name keeps each of its copies in wire order, and every `Set-Cookie` its line.
 * A plain value survives verbatim; a credential becomes a seal, equal for equal credentials and distinct for distinct ones.
 */
import { setCookieLines } from '../../../src/server/core/http/html-wire-codec.ts'
import { decodeMultipartEnvelope } from '../../../src/server/protocol/multipart-envelope.ts'
import type { TenancyCanaryExchange } from '../../../src/server/kernel/support/tenancy-types.ts'
import {
  captureTenancyCanarySnapshot,
  type KisFact,
} from '../../../src/server/verify/replay/kernel-input-snapshot.ts'
import { toOracleExchange } from '../../../src/server/verify/replay/kernel-input-snapshot-hydrator.ts'
import type { Rng } from '../seeded-rng.mts'
import { storeRoundTrip } from './kis-store.mts'
import { holds, violated, type AlgebraicLaw, type LawCase, type LawOutcome } from './law.mts'
import {
  BODY_ENCODINGS,
  drawField,
  formText,
  labelOf,
  randomSecret,
  type WireField,
} from './wire-fields.mts'

type Plane = 'query' | 'form' | 'multipart' | 'set-cookie'
const PLANES: readonly Plane[] = ['query', 'form', 'multipart', 'set-cookie']
type Pair = readonly [name: string, value: string]

/** One exchange carrying `fields` on `plane`. */
function exchangeOf(plane: Plane, fields: readonly WireField[]): TenancyCanaryExchange {
  const query = plane === 'query' ? `?${formText(fields)}` : ''
  const body = plane === 'form' || plane === 'multipart' ? BODY_ENCODINGS[plane](fields) : undefined
  const cookies = fields.map(f => `${f.name}=${f.value}; Path=/; HttpOnly`).join('\n')
  return {
    exchangeId: 'law-x1',
    seq: 1,
    origin: 'https://app-a.example.test',
    method: body ? 'POST' : 'GET',
    path: `/items${query}`,
    ...(query ? { query: Object.fromEntries(new URLSearchParams(query)) } : {}),
    ...(body
      ? { requestHeaders: { 'content-type': body.contentType }, requestBody: body.text }
      : {}),
    status: 200,
    responseHeaders: {
      'content-type': 'text/plain',
      ...(plane === 'set-cookie' && fields.length > 0 ? { 'set-cookie': cookies } : {}),
    },
    responseBody: 'ok',
    actorPersona: 'persona-a',
    actorTenant: 'tenant-a',
    actorRole: null,
  }
}

/** The ordered pairs the stored exchange spells on `plane`, read by the production wire codecs. */
function pairsOf(plane: Plane, x: TenancyCanaryExchange): readonly Pair[] {
  const text = typeof x.requestBody === 'string' ? x.requestBody : ''
  switch (plane) {
    case 'query':
      return [...new URL(x.path, x.origin).searchParams]
    case 'form':
      return [...new URLSearchParams(text)]
    case 'multipart': {
      const envelope = decodeMultipartEnvelope(x.requestHeaders?.['content-type'] ?? '', text)
      return (envelope?.parts ?? []).map(p => [p.name ?? '', p.rawBody])
    }
    case 'set-cookie':
      return setCookieLines(x.responseHeaders?.['set-cookie'] ?? '').map(line => {
        const pair = line.split(';', 1)[0]!
        const eq = pair.indexOf('=')
        return [pair.slice(0, eq), pair.slice(eq + 1)]
      })
    default:
      return plane satisfies never
  }
}

const verdict = { confirmed: false, rejectedBy: 'law', reason: 'law', operationKey: null }

function compare(
  plane: Plane,
  sent: readonly WireField[],
  got: readonly Pair[],
  bytes: string,
): LawOutcome {
  const names = (xs: readonly string[]) => xs.join(',')
  const [want, have] = [names(sent.map(f => f.name)), names(got.map(([name]) => name))]
  if (want !== have) return violated('names_or_order_lost', `${plane}: [${want}] -> [${have}]`)
  const seals = new Map<string, string>()
  for (const [i, f] of sent.entries()) {
    const value = got[i]![1]
    if (!f.secret && value !== f.value)
      return violated('plain_value_changed', `${plane}: ${labelOf(f)} -> ${value}`)
    if (!f.secret) continue
    if (bytes.includes(f.value)) return violated('secret_stored', `${plane}: ${f.name}`)
    if ((seals.get(f.value) ?? value) !== value)
      return violated('equal_secrets_split', `${plane}: ${f.name}`)
    seals.set(f.value, value)
  }
  if (new Set(seals.values()).size !== seals.size) return violated('distinct_secrets_merged', plane)
  return holds(plane)
}

function drawThrough(tamper: (f: KisFact) => KisFact, rng: Rng, index: number): LawCase {
  const plane = PLANES[index % PLANES.length]!
  const shared = randomSecret(rng)
  const parts = Array.from({ length: rng.int(2, 9) }, () => {
    const f = drawField(rng)
    // Every cookie value is a credential by its plane, whatever its name says.
    if (plane === 'set-cookie' && !f.secret)
      return { name: 'theme', value: randomSecret(rng), secret: true }
    return f.secret && rng.bool(0.3) ? { ...f, value: shared } : f
  })
  return {
    base: `one exchange, ${plane} plane`,
    parts: parts.map(labelOf),
    judge: kept => {
      const sent = kept.map(i => parts[i]!)
      const x = exchangeOf(plane, sent)
      const captured = captureTenancyCanarySnapshot(
        {
          mode: 'read',
          victimCanary: '',
          hostMintLedger: [],
          probeExchange: x,
          priorRunGrants: [],
        },
        verdict as Parameters<typeof captureTenancyCanarySnapshot>[1],
      )
      const { snapshot, bytes } = storeRoundTrip(captured)
      return compare(
        plane,
        sent,
        pairsOf(plane, toOracleExchange(tamper(snapshot.facts[0]!))),
        bytes,
      )
    },
  }
}

/** The pre-seal bug: a single-value record rebuilt the request line, so a repeated name kept its last copy only. */
function collapseRepeats(f: KisFact): KisFact {
  const url = new URL(f.path, f.origin)
  const { queryPairs: _pairs, ...rest } = f
  const last = new URLSearchParams(Object.fromEntries(url.searchParams))
  return { ...rest, path: `${url.pathname}?${last}` }
}

export const law: AlgebraicLaw = {
  id: 'codec-multivalue-roundtrip',
  statement:
    'repeated names, their order and credential equality survive capture, seal and hydrate',
  strata: PLANES,
  draw: drawThrough.bind(null, f => f),
  brokenSeam: drawThrough.bind(null, collapseRepeats),
}
