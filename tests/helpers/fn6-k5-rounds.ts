/**
 * FN6-K5 causal effects spine: one-fact round builders shared by `tests/fn6-k5-causal-effects-spine.test.ts` and its
 * corpus pins (`tests/parity/corpus/fn6-k5-causal-effects-spine-fp.json`). Every builder returns a plain
 * `CausalProofRequest` over a synthetic host ledger; a clean twin differs from its confirming twin in one wire fact.
 */
import type {
  HostWireAuthCustody,
  WireBindingHmac,
} from '../../src/server/core/ports/kernel-host-ports.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import type { CausalProofRequest } from '../../src/server/kernel/index.ts'
import type { HostDeltaMint } from '../../src/server/kernel/causal/delta-witness.ts'
import { buildMixedOpRaceCausalRequest } from '../../src/server/verify/coding-prove/prove-causal-race-producer.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { browserSinkCustody } from './browser-sink-custody.ts'

const ORIGIN = 'https://app.example.test'
const HEX = '0123456789abcdef'
const JSON_CT = { 'content-type': 'application/json' }

export interface Row {
  readonly id: string
  /** The cookie principal (`null`: credential-free). */
  readonly who: string | null
  readonly method?: string
  readonly path: string
  readonly status?: number
  readonly send?: unknown
  readonly body?: unknown
  readonly headers?: Readonly<Record<string, string>>
  readonly tenant?: string
}
const textOf = (v: unknown): string => (typeof v === 'string' ? v : JSON.stringify(v))

/** Rows in host order; `spans` overrides the default disjoint `[10i, 10i + 5]` host span of a row. */
export function ledgerOf(
  rows: readonly Row[],
  spans: Readonly<Record<string, readonly [number, number]>> = {},
): RawFactExchangeInput[] {
  return rows.map((r, i) => {
    const [sentOrder, doneOrder] = spans[r.id] ?? [10 * (i + 1), 10 * (i + 1) + 5]
    return {
      exchangeId: r.id,
      seq: i + 1,
      sentOrder,
      doneOrder,
      origin: ORIGIN,
      method: r.method ?? 'GET',
      pathAndQuery: r.path,
      actorPersona: r.who,
      ...(r.tenant === undefined ? {} : { tenant: r.tenant }),
      requestHeaders: {
        accept: 'application/json',
        ...(r.who === null ? {} : { cookie: `sid=${r.who}` }),
        ...(r.send === undefined ? {} : JSON_CT),
      },
      requestBody: r.send === undefined ? null : textOf(r.send),
      status: r.status ?? 200,
      responseHeaders: r.headers ?? JSON_CT,
      responseBody: r.body === undefined ? '' : textOf(r.body),
    } as RawFactExchangeInput
  })
}

// ---- C-26: a secret planted by the write that created the exposed record ----

export const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
type DisclosureRequest = Extract<CausalProofRequest, { readonly family: 'sensitive_disclosure' }>
export interface CreatedOpts {
  readonly id?: string | number
  /** Rows sealed before the plant, and between the anonymous control and the end. */
  readonly before?: readonly Row[]
  readonly after?: readonly Row[]
  readonly plant?: Partial<Row>
  readonly readPath?: string
  readonly exposure?: Partial<Row>
  readonly anon?: Partial<Row>
  readonly entityKey?: string
}
/** Owner create -> refused other-tenant peer -> viewer read (the secret) -> anonymous read. */
export function createdRecordDisclosure(o: CreatedOpts = {}): DisclosureRequest {
  const id = o.id ?? 'n-77f3a9'
  const path = o.readPath ?? `/api/notes/${id}`
  const rows: Row[] = [
    ...(o.before ?? []),
    {
      id: 'plant',
      who: 'owner',
      method: 'POST',
      path: '/api/notes',
      status: 201,
      send: { memo: SECRET },
      body: { id, ok: true },
      ...o.plant,
    },
    { id: 'peer', who: 'peer', path, status: 403, body: { error: 'denied' } },
    { id: 'exposure', who: 'viewer', path, body: { id, memo: SECRET }, ...o.exposure },
    { id: 'anon', who: null, path, status: 401, body: { error: 'login' }, ...o.anon },
    ...(o.after ?? []),
  ]
  return {
    family: 'sensitive_disclosure',
    ledger: ledgerOf(rows),
    boundary: {
      dimension: 'cross_tenant',
      probe: 'exposure',
      control: { kind: 'peer_denied', ctrl: 'peer', tenancy: 'cross_tenant' },
      entitlement: { kind: 'victim_tenancy', victim: 'plant', tenancy: 'cross_tenant' },
    },
    disclosure: {
      kind: 'secret_mint',
      mint: { mintId: 's-1', alphabet: HEX, length: SECRET.length, value: SECRET },
      plant: 'plant',
      viewerBaseline: {
        kind: 'created_by_plant',
        entityPath: [{ kind: 'key', key: o.entityKey ?? 'id' }],
      },
      exposure: 'exposure',
      fieldPath: [{ kind: 'key', key: 'memo' }],
      anonControl: 'anon',
      otherWrites: [],
    },
    premises: [],
  }
}

// ---- C-24 / C-25: a stored write another principal's page load executed ----

type BrowserRequest = Extract<CausalProofRequest, { readonly family: 'browser_exec' }>
const PAGE = '/notes/n-1'
function wireAuthOf(who: string): RawFactExchangeInput['wireAuthCustody'] {
  const valueHmac = `hmac-${who}` as WireBindingHmac
  const custody: HostWireAuthCustody = {
    wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'persona', personaHandle: who, atomHmacs: [valueHmac] },
  }
  return { kind: 'projected', custody }
}
/** The viewer's silent twin, `extra` ledger rows, the writer's stored comment (`write`), the viewer's executing view. */
export function storedSink(
  nonce: string,
  write: Partial<Row> = {},
  extra: readonly Row[] = [],
): BrowserRequest {
  const page = (id: string): Row => ({
    id,
    who: 'viewer',
    path: PAGE,
    headers: { 'content-type': 'text/html; charset=utf-8' },
    body: '<!doctype html><html><body><main>note</main></body></html>',
  })
  const rows: Row[] = [
    page('twin'),
    ...extra,
    {
      id: 'write',
      who: 'writer',
      method: 'POST',
      path: `${PAGE}/comments`,
      status: 204,
      send: { body: nonce },
      headers: {},
      ...write,
    },
    page('view'),
  ]
  const ledger = ledgerOf(rows).map((r, i) => ({
    ...r,
    wireAuthCustody: wireAuthOf(rows[i]!.who ?? 'nobody'),
  }))
  return {
    family: 'browser_exec',
    delivery: 'authorized_stored_write',
    ledger,
    write: 'write',
    probe: 'view',
    controlTwin: 'twin',
    sinkCustody: browserSinkCustody(ORIGIN, PAGE, { frameLoad: 'view', twinLoad: 'twin' }),
    premises: [],
  }
}

// ---- C-29: a predictable export name another tenant's own export attests ----

type ArtifactRequest = Extract<CausalProofRequest, { readonly family: 'exported_artifact_read' }>
export interface TemplateOpts {
  /** The owner's artifact path, and the path the peer's own export minted. */
  readonly url?: string
  readonly peerUrl?: string
  readonly peerExport?: Partial<Row>
  readonly peerDownload?: Partial<Row>
  /** Rows to move to the front (host order), by id; default: the peer pair. */
  readonly peersAfterPlant?: boolean
  readonly target?: ArtifactRequest['target']
}
export function templatedExport(o: TemplateOpts = {}): ArtifactRequest {
  const url = o.url ?? '/exports/report-318.csv'
  const peerUrl = o.peerUrl ?? '/exports/report-317.csv'
  const canary = SECRET
  const rec = '/api/records/42'
  const record = { id: 42, notes: canary }
  const csv = { 'content-type': 'text/csv', 'content-disposition': 'attachment' }
  const own = { who: 'owner', tenant: 'tenant-a' } as const
  const out = { who: 'outsider', tenant: 'tenant-b' } as const
  const third = { who: 'peer', tenant: 'tenant-c' } as const
  const no = { status: 401, body: { error: 'login' } } as const
  const trigger = { method: 'POST', path: `${rec}/export` } as const
  const peerTrigger = { method: 'POST', path: '/api/records/7/export' } as const
  const plant = { method: 'PUT', path: rec, send: { notes: canary } } as const
  const peers: Row[] = [
    { id: 'peerExport', ...third, ...peerTrigger, body: { url: peerUrl }, ...o.peerExport },
    {
      id: 'peerDownload',
      ...third,
      path: peerUrl,
      headers: csv,
      body: 'id,notes\n7,hello\n',
      ...o.peerDownload,
    },
  ]
  const rows: Row[] = [
    ...(o.peersAfterPlant === true ? [] : peers),
    { id: 'plant', ...own, ...plant, body: record },
    ...(o.peersAfterPlant === true ? peers : []),
    { id: 'anonPlant', who: null, ...plant, ...no },
    { id: 'before', ...own, path: rec, body: record },
    { id: 'anonSource', who: null, path: rec, ...no },
    { id: 'outSource', ...out, path: rec, status: 404, body: { error: 'none' } },
    { id: 'trigger', ...own, ...trigger, body: { url } },
    { id: 'anonExport', who: null, ...trigger, ...no },
    { id: 'outExport', ...out, ...trigger, status: 403, body: { error: 'denied' } },
    { id: 'after', ...own, path: rec, body: record },
    { id: 'anonAfter', who: null, path: rec, ...no },
    { id: 'probe', who: null, path: url, headers: csv, body: `id,notes\n42,${canary}\n` },
  ]
  return {
    family: 'exported_artifact_read',
    // A shaping `accept` would repeat a media type the responses show: these rounds send only the credential.
    ledger: ledgerOf(rows).map(r => {
      const { accept: _dropped, ...requestHeaders } = r.requestHeaders ?? {}
      return { ...r, requestHeaders }
    }),
    premises: [],
    canary: { mintId: 'm1', alphabet: HEX, length: canary.length, value: canary },
    plant: 'plant',
    sourceReadBefore: 'before',
    exportTrigger: 'trigger',
    sourceReadAfter: 'after',
    probe: 'probe',
    anonPlantDenied: 'anonPlant',
    anonExportDenied: 'anonExport',
    anonSourceDenied: 'anonSource',
    anonSourceDeniedAfter: 'anonAfter',
    target: o.target ?? {
      kind: 'cross_tenant_template',
      peerExport: 'peerExport',
      peerDownload: 'peerDownload',
    },
    otherWrites: [],
    exportMint: { kind: 'sync' },
    probeCustody: {
      kind: 'anonymous',
      scope: {
        kind: 'cross_tenant_refused',
        outsiderSourceDenied: 'outSource',
        outsiderExportDenied: 'outExport',
      },
    },
  }
}

// ---- C-23 / C-08: race runs through the live producer ----

const canary = (seed: number): string => {
  let v = ''
  for (let i = 0; i < 32; i++) v += HEX[(seed * 7 + i * 13 + ((i * i) % 5)) % 16]
  return v
}
export type Span = readonly [number, number]
interface RunSpec {
  readonly role: 'serial' | 'parallel'
  /** Each arm: canary seed, status and (burst only) host span offsets from the release. */
  readonly arms: readonly { readonly seed: number; readonly status: number; readonly span?: Span }[]
  readonly shownBefore: readonly number[]
  readonly shownAfter: readonly number[]
}
const LIST = '/api/redemptions'
/** One round through the live producer: each run is its setup, baseline read, arms and settled read, in host order. */
export function raceRequest(runs: readonly RunSpec[]) {
  const rows: Row[] = []
  const meta = new Map<string, { readonly role: string; readonly seed?: number }>()
  const spans: Record<string, Span> = {}
  const releases: { releaseTick: number; exchangeIds: string[] }[] = []
  let tick = 0
  const add = (row: Omit<Row, 'id' | 'who'>, role: string, span?: Span, seed?: number) => {
    const id = `ex-${rows.length + 1}`
    rows.push({ id, who: 'attacker', ...row })
    meta.set(id, { role, ...(seed === undefined ? {} : { seed }) })
    spans[id] = span ?? [(tick += 1), (tick += 1)]
    return id
  }
  const list = (seeds: readonly number[]) => ({
    path: LIST,
    body: { items: seeds.map(s => ({ note: canary(s) })) },
  })
  for (const [i, run] of runs.entries()) {
    add(
      { method: 'POST', path: '/api/coupons', status: 201, send: { slot: i }, body: { id: i } },
      'freshState',
    )
    add(list(run.shownBefore), 'beforeRead')
    const release = (tick += 1)
    const ids = run.arms.map(({ seed, status, span }) => {
      const at: Span | undefined = span && [release + span[0], release + span[1]]
      const body = status === 200 ? { ok: true } : { error: 'spent' }
      const sent = { method: 'POST', path: '/api/redeem', send: { note: canary(seed) } }
      return add({ ...sent, status, body }, run.role, at, seed)
    })
    tick = Math.max(...ids.flatMap(id => spans[id]!), tick)
    if (run.role === 'parallel') releases.push({ releaseTick: release, exchangeIds: ids })
    add(list(run.shownAfter), 'afterRead')
  }
  const ledger = ledgerOf(rows, spans)
  const exchanges = ledger.map(f => {
    const { role, seed } = meta.get(f.exchangeId)!
    return {
      ...f,
      path: f.pathAndQuery,
      roleTag: role,
      usedHandles: seed === undefined ? [] : [`h-${seed}`],
    }
  }) as unknown as RecordedProveExchange[]
  const seeds = runs.flatMap(r => r.arms.map(a => a.seed))
  const mint = (seed: number): HostDeltaMint => ({
    kind: 'string',
    mintId: `h-${seed}`,
    alphabet: HEX,
    length: 32,
    value: canary(seed),
  })
  const arming = buildMixedOpRaceCausalRequest({
    exchanges,
    ledger,
    canaryMints: new Map(seeds.map(s => [`h-${s}`, mint(s)] as const)),
    releases,
    freshStateOf: setup => `fresh:${setup.exchangeId}`,
    batchId: 'fn6-k5',
  })
  if (arming.kind !== 'armed')
    throw new TypeError(`race round not armed: ${JSON.stringify(arming)}`)
  return arming.request
}
/** Overlapping host spans of two burst arms, as offsets from the release. */
export const FIRST: Span = [1, 5]
export const SECOND: Span = [2, 6]
export const seq = (first: number, over: Partial<RunSpec> = {}): RunSpec => ({
  role: 'serial',
  arms: [
    { seed: first, status: 200 },
    { seed: first + 1, status: 409 },
  ],
  shownBefore: [],
  shownAfter: [first],
  ...over,
})
export const burst = (over: Partial<RunSpec> = {}): RunSpec => ({
  role: 'parallel',
  arms: [
    { seed: 31, status: 200, span: FIRST },
    { seed: 32, status: 200, span: SECOND },
  ],
  shownBefore: [11, 21],
  shownAfter: [11, 21, 31, 32],
  ...over,
})
export const second = (over: Partial<RunSpec> = {}) =>
  seq(21, { shownBefore: [11], shownAfter: [11, 21], ...over })
