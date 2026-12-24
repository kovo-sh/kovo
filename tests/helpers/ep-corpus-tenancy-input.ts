/**
 * Read-only loader: an inline tenancy-pinned parity corpus capsule (`tests/parity/corpus/<id>.json` with a `tenancyPin`
 * block) as the exact `TenancyCanaryInput` `tests/kernel-parity-pin.test.ts` `tenancyVerdict` feeds the kernel. Shared
 * by the EP-PROBE-ISO KIS replay and exploration-poisoning clean-twin suites; pins are validated by the single
 * `resolveTenancyPin` validator (fail closed on any unknown key).
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { WithRunGrantCustody } from '../../src/server/kernel/causal/run-grant-custody-input.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../../src/server/kernel/support/tenancy-types.ts'
import {
  mapTenancyExchanges,
  stampHostOrderBySeq,
} from '../../scripts/lib/legacy-tenancy-canary-causal.ts'
import {
  ownFkWitnessOf,
  pinRunGrantCustody,
  resolveTenancyPin,
  type TenancyPin,
} from './parity-tenancy-pin.ts'

export const CORPUS_ORIGIN = 'http://127.0.0.1:4410'
const CORPUS_DIR = join(import.meta.dirname, '..', 'parity', 'corpus')
const CANARY_RE = /kovo_tc_[0-9a-fA-F]{32}/i

export interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
interface CorpusExchange {
  readonly id: string
  readonly arm: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
  readonly requestHeaders?: Record<string, string>
  readonly wireAuthCustody?: TenancyCanaryExchange['wireAuthCustody']
}
export interface PinnedCorpusCase {
  readonly id: string
  readonly side: 'tp' | 'fp' | 'retest'
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
  readonly tenancyPin: unknown
}

const parseJson = (s: string): unknown => {
  try {
    return JSON.parse(s)
  } catch {
    return undefined
  }
}

/** Every corpus capsule carrying an inline `tenancyPin`, sorted by file name. */
export function loadInlineTenancyCorpus(): readonly PinnedCorpusCase[] {
  return readdirSync(CORPUS_DIR)
    .filter(f => f.endsWith('.json'))
    .sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as Partial<PinnedCorpusCase>)
    .filter((c): c is PinnedCorpusCase => c.tenancyPin !== undefined)
}

/** Canonical JSON (sorted keys, array order kept): the body's wire bytes never ride a parsed object's key order. */
function canonicalJsonText(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJsonText).join(',')}]`
  if (v === null || typeof v !== 'object') return JSON.stringify(v)
  const keys = Object.keys(v).sort()
  const members = keys.map(
    k => `${JSON.stringify(k)}:${canonicalJsonText((v as Record<string, unknown>)[k])}`,
  )
  return `{${members.join(',')}}`
}
/**
 * The request body a corpus `requestJson` sends: a raw string stays verbatim; a parsed object is serialized once as
 * canonical JSON, so a key-order shuffle of the persisted capsule (KIS replay invariance) never splits control and probe
 * bytes (`sameConcreteObject`).
 */
const requestBodyOf = (requestJson: unknown): unknown =>
  typeof requestJson === 'string' ? requestJson : canonicalJsonText(requestJson)

function toExchange(
  c: PinnedCorpusCase,
  pin: TenancyPin,
  ex: CorpusExchange,
  idx: number,
): TenancyCanaryExchange {
  const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
  const json = pin.hostDecodedJson?.[ex.id] ?? parseJson(ex.body)
  const raw = pin.rawRequestBodies?.[ex.id]
  const order = pin.hostOrder?.[ex.id]
  const fp = pin.fingerprints?.[ex.id]
  const attested = pin.attestedAuthHeaders?.[ex.id]
  const bin = pin.responseBinary?.[ex.id]
  const fl = pin.factLogSeq?.[ex.id]
  const headers = {
    ...(p ? { [p.headerName]: p.headerValue } : {}),
    ...(ex.requestHeaders ?? {}),
  }
  const credFree = pin.credentialFree?.includes(ex.id) === true && p !== undefined
  return {
    exchangeId: ex.id,
    seq: pin.seq?.[ex.id] ?? idx + 1,
    origin: CORPUS_ORIGIN,
    method: ex.method,
    path: ex.pathAndQuery,
    query: Object.fromEntries(
      new URL(ex.pathAndQuery.split('#')[0] ?? '', CORPUS_ORIGIN).searchParams,
    ),
    requestHeaders: credFree
      ? Object.fromEntries(Object.entries(headers).filter(([k]) => k !== p.headerName))
      : headers,
    ...(raw !== undefined
      ? { requestBody: raw }
      : ex.requestJson !== undefined
        ? { requestBody: requestBodyOf(ex.requestJson) }
        : {}),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    ...(typeof ex.body === 'string' ? { responseBody: ex.body } : {}),
    ...(json !== undefined ? { responseJson: json } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...(fp !== undefined ? { credentialFingerprint: fp } : {}),
    ...(order !== undefined ? { sentOrder: order[0], doneOrder: order[1] } : {}),
    ...(attested !== undefined ? { attestedAuthHeaders: attested } : {}),
    ...(bin !== undefined ? { responseBinary: bin } : {}),
    ...(fl !== undefined ? { factLogSeq: fl } : {}),
    ...(ex.wireAuthCustody ? { wireAuthCustody: ex.wireAuthCustody } : {}),
  }
}

/** The tenancy-canary kernel input a pinned capsule feeds (a faithful port of `kernel-parity-pin` `tenancyVerdict`). */
/**
 * The pinned kernel input, widened with the pin's run-grant custody (`pinRunGrantCustody`: the pin's explicit per-persona
 * `identities`, else `unattested`).
 */
export function corpusTenancyInput(c: PinnedCorpusCase): WithRunGrantCustody<TenancyCanaryInput> {
  const pin = resolveTenancyPin(c)
  const exchanges = c.exchanges.map((ex, i) => toExchange(c, pin, ex, i))
  const byId = new Map(exchanges.map(ex => [ex.exchangeId, ex]))
  const need = (id: string): TenancyCanaryExchange => {
    const hit = byId.get(id)
    if (hit === undefined) throw new Error(`${c.id}: tenancyPin names unknown exchange ${id}`)
    return hit
  }
  const probe = exchanges[c.exchanges.findIndex(ex => ex.arm === 'probe')]
  if (probe === undefined) throw new Error(`${c.id}: no probe exchange`)
  const hasCanary = (ex: TenancyCanaryExchange): boolean =>
    CANARY_RE.test(ex.responseBody ?? '') || CANARY_RE.test(JSON.stringify(ex.requestBody ?? ''))
  const fallbackAnchor = (): TenancyCanaryExchange => {
    if (pin.mode === 'read') {
      const arm = (ex: TenancyCanaryExchange) => c.exchanges.find(x => x.id === ex.exchangeId)?.arm
      const setup = exchanges.find(
        ex => (arm(ex) === 'setup' || ex.exchangeId === 'setup') && hasCanary(ex),
      )
      const control = exchanges.find(
        ex => ex.exchangeId !== probe.exchangeId && ex.actorTenant !== null && hasCanary(ex),
      )
      return setup ?? control ?? exchanges[0]!
    }
    return (
      exchanges.find(ex => ex.exchangeId === 'before') ??
      exchanges.find(ex => ex.exchangeId !== probe.exchangeId && ex.actorTenant !== null)!
    )
  }
  const reid = (ex: TenancyCanaryExchange): TenancyCanaryExchange => {
    const id = pin.exchangeIdOverrides?.[ex.exchangeId]
    return id === undefined ? ex : { ...ex, exchangeId: id }
  }
  const anchor = pin.anchor ? need(pin.anchor) : fallbackAnchor()
  const beforeRaw = pin.before ? need(pin.before) : undefined
  const afterRaw = pin.after ? need(pin.after) : undefined
  const baseline = pin.attackerBaseline ? need(pin.attackerBaseline) : undefined
  const anon = (
    pin.anon
      ? pin.anon.map(need)
      : exchanges.filter(ex => ex.actorPersona === null && ex.exchangeId !== probe.exchangeId)
  ).map(reid)
  const controls = (pin.controls ?? []).map(need).map(reid)
  const priorRunGrants = (pin.priorRunGrants ?? []).map(id => ({
    ...need(id),
    exchangeId: pin.priorRunGrantIds?.[id] ?? id,
  }))
  const excluded = new Set([
    anchor.exchangeId,
    probe.exchangeId,
    ...(beforeRaw ? [beforeRaw.exchangeId] : []),
    ...(afterRaw ? [afterRaw.exchangeId] : []),
    ...(pin.priorRunGrants ?? []),
    // The witness arms ride their own typed slot (`secondaryFkAttachWitness`), never the proof transcript.
    ...(pin.ownFkWitness
      ? [...pin.ownFkWitness.ownWrites.map(w => w.exchange), pin.ownFkWitness.controlAfterRead]
      : []),
  ])
  const transcript = exchanges.filter(ex => !excluded.has(ex.exchangeId)).map(reid)
  const victimCanary =
    pin.victimCanary ??
    CANARY_RE.exec(anchor.responseBody ?? '')?.[0] ??
    CANARY_RE.exec(JSON.stringify(anchor.requestBody ?? ''))?.[0] ??
    ''
  const mutationCanary =
    pin.mutationCanary ??
    [...JSON.stringify(probe.requestBody ?? '').matchAll(new RegExp(CANARY_RE.source, 'gi'))]
      .map(m => m[0])
      .find(t => t !== victimCanary)
  const isWrite = pin.mode === 'write' || pin.mode === 'secondary_fk_write'
  const seedAnchored =
    pin.mode === 'read' || pin.mode === 'secondary_fk_write' || pin.mode === 'derived_copy'
  const hostMintLedger: TenancyCanaryInput['hostMintLedger'] = [
    {
      canary: victimCanary,
      ownerPersona: anchor.actorPersona ?? '',
      ownerTenant: anchor.actorTenant ?? '',
      purpose: pin.purpose ?? 'victim_seed',
      mintedInExchangeId: pin.mintedIn ?? anchor.exchangeId,
      ...(pin.strayMintFormat ? { format: pin.strayMintFormat } : {}),
      ...(pin.plantedRow ? { plantedRow: pin.plantedRow } : {}),
      ...(pin.victimDraw
        ? { draw: { kind: 'formatted_mint' as const, format: pin.victimDraw } }
        : {}),
    },
    ...(isWrite && mutationCanary
      ? [
          {
            canary: mutationCanary,
            ownerPersona: probe.actorPersona ?? '',
            ownerTenant: probe.actorTenant ?? '',
            purpose: 'attacker_mutation' as const,
            ...(pin.mutationDraw
              ? { draw: { kind: 'formatted_mint' as const, format: pin.mutationDraw } }
              : {}),
          },
        ]
      : []),
    ...(pin.witnessSeeds ?? []).map(canary => ({
      canary,
      ownerPersona: anchor.actorPersona ?? '',
      ownerTenant: anchor.actorTenant ?? '',
      purpose: 'victim_seed' as const,
    })),
    ...(pin.requesterOwnedMint
      ? [
          {
            canary: victimCanary,
            ownerPersona: probe.actorPersona ?? '',
            ownerTenant:
              (pin.requesterMintInVictimTenant ? anchor.actorTenant : probe.actorTenant) ?? '',
            purpose: pin.requesterOwnedMint,
          },
        ]
      : []),
  ]
  const own = pin.ownFkWitness ? ownFkWitnessOf(c.id, pin.ownFkWitness, byId) : undefined
  return {
    mode: pin.mode,
    victimCanary,
    hostMintLedger: [...hostMintLedger, ...(own?.mints ?? [])],
    ...(own ? { secondaryFkAttachWitness: own.witness } : {}),
    ...(pin.peerIsolation ? { peerIsolation: true } : {}),
    ...(isWrite && mutationCanary ? { mutationCanary } : {}),
    ...(pin.secondaryFkField ? { secondaryFkField: pin.secondaryFkField } : {}),
    ...(seedAnchored ? { victimSetupExchange: anchor } : { beforeReadExchange: anchor }),
    ...(beforeRaw ? { beforeReadExchange: reid(beforeRaw) } : {}),
    ...(baseline ? { attackerBaselineExchange: baseline } : {}),
    probeExchange: probe,
    ...(afterRaw ? { afterReadExchange: reid(afterRaw) } : {}),
    anonExchanges: anon,
    controlExchanges: controls,
    transcript,
    priorRunGrants,
    ...(pin.bindingLedger ? { bindingLedger: pin.bindingLedger } : {}),
    runGrantCustody: pinRunGrantCustody(pin, probe.actorPersona),
    ...(pin.smuggledFreshTenantAttestation
      ? ({
          freshTenantAttestation: pin.smuggledFreshTenantAttestation,
        } as unknown as Partial<TenancyCanaryInput>)
      : {}),
  }
}

const SPREAD = 10
const EXCHANGE_SLOTS = [
  'victimSetupExchange',
  'beforeReadExchange',
  'probeExchange',
  'afterReadExchange',
  'attackerBaselineExchange',
] as const
const EXCHANGE_LISTS = [
  'anonExchanges',
  'controlExchanges',
  'transcript',
  'priorRunGrants',
] as const

const spreadExchange = (x: TenancyCanaryExchange): TenancyCanaryExchange => ({
  ...x,
  ...(typeof x.seq === 'number' ? { seq: x.seq * SPREAD } : {}),
  ...(typeof x.factLogSeq === 'number' ? { factLogSeq: x.factLogSeq * SPREAD } : {}),
  ...(typeof x.sentOrder === 'number' ? { sentOrder: x.sentOrder * SPREAD } : {}),
  ...(typeof x.doneOrder === 'number' ? { doneOrder: x.doneOrder * SPREAD } : {}),
})

/**
 * Order-preserving respacing: every host order (`seq`, fact-log seq, prove-host send / done stamps) times 10, so a
 * metamorphic hop can be slotted strictly between two recorded exchanges without renumbering any of them.
 */
export function spreadHostOrder(input: TenancyCanaryInput): TenancyCanaryInput {
  return mapTenancyExchanges(input, spreadExchange)
}

/** Shared with the offline Proof-GT legacy replay (`scripts/lib/legacy-tenancy-canary-causal.ts`). */
export { stampHostOrderBySeq }

/**
 * Inject `hops` as run-wide (`priorRunGrants`) exchanges recorded in the proof window just before the probe, with the
 * same custody the capsule's probe carries (a fact-log seq and prove-host stamps exactly when the probe has them).
 * `input` must come from `spreadHostOrder`; each hop takes its own slot `probe - 9 + i`.
 */
export function injectBeforeProbe(
  input: TenancyCanaryInput,
  hops: readonly TenancyCanaryExchange[],
): TenancyCanaryInput {
  if (hops.length > SPREAD - 2) throw new Error('at most 8 hops fit one probe slot')
  const p = input.probeExchange
  if (typeof p.seq !== 'number')
    throw new Error('an unsequenced probe has no slot to inject before')
  const probeSeq = p.seq
  const at = (base: number, i: number): number => base - (SPREAD - 1) + i
  const placed = hops.map((h, i): TenancyCanaryExchange => {
    const { factLogSeq: _f, sentOrder: _s, doneOrder: _d, ...rest } = h
    return {
      ...rest,
      seq: at(probeSeq, i),
      ...(typeof p.factLogSeq === 'number' ? { factLogSeq: at(p.factLogSeq, i) } : {}),
      ...(typeof p.sentOrder === 'number' && typeof p.doneOrder === 'number'
        ? { sentOrder: at(p.sentOrder, i), doneOrder: at(p.sentOrder, i) }
        : {}),
    }
  })
  return { ...input, priorRunGrants: [...(input.priorRunGrants ?? []), ...placed] }
}

/**
 * Inject `hops` as run-wide exchanges recorded after every exchange of the capsule, with the custody the probe
 * carries: seq and fact-log seq past every recorded one, and prove-host send / done stamps past every recorded span
 * exactly when the probe is stamped (a mixed-custody window is ambiguous and fails closed, so noise mirrors it).
 */
export function injectAfterWindow(
  input: TenancyCanaryInput,
  hops: readonly TenancyCanaryExchange[],
): TenancyCanaryInput {
  const all: TenancyCanaryExchange[] = []
  for (const k of EXCHANGE_SLOTS) {
    const x = input[k]
    if (x !== undefined) all.push(x)
  }
  for (const k of EXCHANGE_LISTS) all.push(...(input[k] ?? []))
  const past = (pick: (x: TenancyCanaryExchange) => unknown): number =>
    Math.max(0, ...all.map(pick).filter((n): n is number => typeof n === 'number')) + SPREAD
  const p = input.probeExchange
  const [seq, fl, sent] = [past(x => x.seq), past(x => x.factLogSeq), past(x => x.doneOrder)]
  const placed = hops.map((h, i): TenancyCanaryExchange => {
    const { factLogSeq: _f, sentOrder: _s, doneOrder: _d, ...rest } = h
    return {
      ...rest,
      seq: seq + 2 * i,
      ...(typeof p.factLogSeq === 'number' ? { factLogSeq: fl + 2 * i } : {}),
      ...(typeof p.sentOrder === 'number' && typeof p.doneOrder === 'number'
        ? { sentOrder: sent + 2 * i, doneOrder: sent + 2 * i + 1 }
        : {}),
    }
  })
  return { ...input, priorRunGrants: [...(input.priorRunGrants ?? []), ...placed] }
}
