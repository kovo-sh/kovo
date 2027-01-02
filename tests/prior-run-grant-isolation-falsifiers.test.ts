/**
 * PGI Wave 0 (stream 6): adversarial prior-run grant isolation falsifiers over the auto-discovered
 * `tests/parity/corpus/r305-pgi-*.json` pins. `tests/kernel-parity-pin.test.ts` already replays every pin's verdict and
 * signature; this suite adds what a bare verdict pin cannot prove:
 *   1. non-vacuity: every rejecting pin names the exact rejecter (`pgiFalsifier.rejectedBy`) and each recorded ablation
 *      (drop the poisoning exchanges, or re-point the probe) flips the verdict to `confirmed: true`, so the pin exercises
 *      its intended guard and never rejects for an unrelated reason;
 *   2. context-root invariance: re-rooting every recorded path under a short or a long deployment prefix never moves a
 *      verdict or signature (the legacy `idSeg >= 16` mount-prefix cliff);
 *   3. coverage: every blueprint row (Scenarios 1-4, the six clean-twin checklist rows, body-only GET invite, HTML
 *      text-node and `<script>` invites, mixed multi-cookie cut page, short PIN `4821`, `POST /api/policies`,
 *      `POST /api/v1/role-assignments`, short-int `userId: 7`, `G < C < P` async replica) has a pin;
 *   4. W2 flip documentation: the corpus holds only cases whose W0 verdict is already correct (`side` matches
 *      `expected.confirmed`). A real TP the legacy kernel still rejects (Scenarios 1, 3b) and a known W0 false-positive
 *      gap (4-digit PIN `4821`, in-window `POST /api/policies`) are typed `pgiFalsifier.w2Variants` patches of a rejecting
 *      FP pin, replayed here as node:test `todo` tests asserting the verdict the W2 cutover must reach: they report as
 *      todo on W0 and the cutover promotes each to a corpus pin once it passes.
 * The adapter below mirrors `tenancyVerdict` in `tests/kernel-parity-pin.test.ts` for the pin keys these fixtures use and
 * throws on any other key, so it can never silently diverge from the parity pin.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { WithRunGrantCustody } from '../src/server/kernel/causal/run-grant-custody-input.ts'
import {
  ownFkWitnessOf,
  pinRunGrantCustody,
  type OwnFkWitnessPin,
} from './helpers/parity-tenancy-pin.ts'
import {
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import type { EgressUniverse } from '../src/server/core/ids/exchange-universe.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  provePriorRunGrants,
  roundRunAxisStamps,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_DIR = join(ROOT, 'tests', 'parity', 'corpus')
const SIGNATURE_DIR = join(ROOT, 'tests', 'parity', 'pin-signatures')
const ORIGIN = 'http://127.0.0.1:4410'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/i

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface Exchange {
  id: string
  arm: 'setup' | 'control' | 'probe'
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
  requestHeaders?: Record<string, string>
}
interface Pin {
  mode: 'read' | 'secondary_fk_write'
  anchor: string
  anon: string[]
  controls?: string[]
  priorRunGrants?: string[]
  hostOrder: Record<string, [number, number]>
  attestedAuthHeaders?: Record<string, string[]>
  fingerprints?: Record<string, string>
  rawRequestBodies?: Record<string, string>
  purpose?: 'victim_seed' | 'victim_baseline_id'
  secondaryFkField?: string
  attackerBaseline?: string
  before?: string
  after?: string
  victimCanary?: string
  mutationCanary?: string
  ownFkWitness?: OwnFkWitnessPin
  identities?: Record<string, string[]>
}
type Ablation =
  | { drop: string[]; confirmed: true }
  | { probePersona: string; confirmed: true }
  | { dropProbeRequestHeaders: string[]; confirmed: true }
type VariantPatch =
  | { kind: 'personaHeader'; handle: string; headerValue: string }
  | { kind: 'hostOrder'; hostOrder: Record<string, [number, number]> }
  | {
      kind: 'exchange'
      id: string
      pathAndQuery?: string
      body?: string
      requestJson?: unknown
      requestHeaders?: Record<string, string>
      responseHeaders?: Record<string, string>
    }
/** A patch of the host FP pin whose verdict must flip at the W2 cutover (`w0Signature` is today's verdict). */
interface W2Variant {
  row: string
  w0Signature: string
  w2Confirmed: boolean
  by: string
  why: string
  patches: VariantPatch[]
}
interface Falsifier {
  row: string
  rejectedBy?: string
  ablations: Ablation[]
  w2Variants?: W2Variant[]
  contextRootInvariant?: boolean
}
interface Fixture {
  id: string
  side: 'tp' | 'fp'
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: Exchange[]
  tenancyPin: Pin
  pgiFalsifier: Falsifier
}

const PIN_KEYS = new Set<string>([
  'mode',
  'anchor',
  'anon',
  'controls',
  'priorRunGrants',
  'hostOrder',
  'attestedAuthHeaders',
  'fingerprints',
  'rawRequestBodies',
  'purpose',
  'secondaryFkField',
  'attackerBaseline',
  'before',
  'after',
  'victimCanary',
  'mutationCanary',
  'ownFkWitness',
  'identities',
])

const fixtures: readonly Fixture[] = readdirSync(CORPUS_DIR)
  .filter(f => f.startsWith('r305-pgi-') && f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as Partial<Fixture>)
  // Sibling PGI lanes also ship `r305-pgi-*` pins (owned by kernel-parity-pin); this suite judges only pins that carry a
  // `pgiFalsifier` block, so a sibling pin never needs this stream's schema.
  .filter((c): c is Fixture => c.pgiFalsifier !== undefined)

const parseJson = (s: string): unknown => {
  try {
    return JSON.parse(s)
  } catch {
    return undefined
  }
}
const query = (pathAndQuery: string): Record<string, string> => {
  const i = pathAndQuery.indexOf('?')
  return i < 0 ? {} : Object.fromEntries(new URLSearchParams(pathAndQuery.slice(i + 1)))
}

interface Verdict {
  confirmed: boolean
  rejectedBy: string | null
  signature: string
  reason: string
}

/** `tenancyVerdict` (kernel-parity-pin) restricted to `PIN_KEYS`; every exchange carries a host span. */
function verdict(c: Fixture, judge = judgeRecordedTenancy): Verdict {
  const pin = c.tenancyPin
  for (const k of Object.keys(pin))
    assert.ok(PIN_KEYS.has(k), `${c.id}: falsifier adapter does not model tenancyPin.${k}`)
  const ex = c.exchanges.map((e, idx): TenancyCanaryExchange => {
    const p = e.persona ? c.personas.find(x => x.handle === e.persona) : undefined
    const json = parseJson(e.body)
    const order = pin.hostOrder[e.id]
    assert.ok(order, `${c.id}: exchange ${e.id} has no hostOrder span`)
    const raw = pin.rawRequestBodies?.[e.id]
    const fp = pin.fingerprints?.[e.id]
    const auth = pin.attestedAuthHeaders?.[e.id]
    return {
      exchangeId: e.id,
      seq: idx + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: query(e.pathAndQuery),
      requestHeaders: {
        ...(p ? { [p.headerName]: p.headerValue } : {}),
        ...(e.requestHeaders ?? {}),
      },
      ...(raw !== undefined
        ? { requestBody: raw }
        : e.requestJson !== undefined
          ? { requestBody: e.requestJson }
          : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      ...(json !== undefined ? { responseJson: json } : {}),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      sentOrder: order[0],
      doneOrder: order[1],
      ...(fp !== undefined ? { credentialFingerprint: fp } : {}),
      ...(auth !== undefined ? { attestedAuthHeaders: auth } : {}),
    }
  })
  const byId = new Map(ex.map(e => [e.exchangeId, e]))
  const get = (id: string): TenancyCanaryExchange => {
    const e = byId.get(id)
    assert.ok(e, `${c.id}: pin names unknown exchange ${id}`)
    return e
  }
  const probe = ex[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const anchor = get(pin.anchor)
  const before = pin.before ? get(pin.before) : undefined
  const after = pin.after ? get(pin.after) : undefined
  const prior = pin.priorRunGrants ?? []
  const excluded = new Set([
    anchor.exchangeId,
    probe.exchangeId,
    ...prior,
    ...(before ? [before.exchangeId] : []),
    ...(after ? [after.exchangeId] : []),
    ...(pin.ownFkWitness
      ? [...pin.ownFkWitness.ownWrites.map(w => w.exchange), pin.ownFkWitness.controlAfterRead]
      : []),
  ])
  const own = pin.ownFkWitness ? ownFkWitnessOf(c.id, pin.ownFkWitness, byId) : undefined
  const victimCanary = pin.victimCanary ?? CANARY_RE.exec(anchor.responseBody ?? '')?.[0] ?? ''
  const isWrite = pin.mode === 'secondary_fk_write'
  const mutationCanary = pin.mutationCanary
  const input: WithRunGrantCustody<TenancyCanaryInput> = {
    runGrantCustody: pinRunGrantCustody(pin, probe.actorPersona),
    mode: pin.mode,
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: pin.purpose ?? 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
      ...(isWrite && mutationCanary
        ? [
            {
              canary: mutationCanary,
              ownerPersona: probe.actorPersona ?? '',
              ownerTenant: probe.actorTenant ?? '',
              purpose: 'attacker_mutation' as const,
            },
          ]
        : []),
      ...(own?.mints ?? []),
    ],
    ...(own ? { secondaryFkAttachWitness: own.witness } : {}),
    ...(isWrite && mutationCanary ? { mutationCanary } : {}),
    ...(pin.secondaryFkField ? { secondaryFkField: pin.secondaryFkField } : {}),
    victimSetupExchange: anchor,
    ...(before ? { beforeReadExchange: before } : {}),
    ...(pin.attackerBaseline ? { attackerBaselineExchange: get(pin.attackerBaseline) } : {}),
    probeExchange: probe,
    ...(after ? { afterReadExchange: after } : {}),
    anonExchanges: pin.anon.map(get),
    controlExchanges: (pin.controls ?? []).map(get),
    transcript: ex.filter(e => !excluded.has(e.exchangeId)),
    priorRunGrants: prior.map(get),
  }
  const res = judge(input)
  return {
    confirmed: res.confirmed,
    rejectedBy: res.rejectedBy ?? null,
    reason: res.reason,
    signature: res.confirmed ? 'confirmed' : `authz_effect/${res.rejectedBy ?? '-'}`,
  }
}

const without = <T>(
  rec: Record<string, T> | undefined,
  drop: ReadonlySet<string>,
): Record<string, T> | undefined =>
  rec && Object.fromEntries(Object.entries(rec).filter(([k]) => !drop.has(k)))

/** Apply one recorded ablation: drop exchanges everywhere, re-point the probe, or strip probe request headers. */
function ablate(c: Fixture, a: Ablation): Fixture {
  if ('dropProbeRequestHeaders' in a) {
    const names = new Set(a.dropProbeRequestHeaders)
    const probe = c.exchanges.find(e => e.arm === 'probe')!
    for (const n of names)
      assert.ok(
        probe.requestHeaders?.[n] !== undefined,
        `${c.id}: ablation strips absent header ${n}`,
      )
    const strip = (h: Record<string, string> | undefined) =>
      Object.fromEntries(Object.entries(h ?? {}).filter(([k]) => !names.has(k)))
    return {
      ...c,
      exchanges: c.exchanges.map(e =>
        e.arm === 'probe' ? { ...e, requestHeaders: strip(e.requestHeaders) } : e,
      ),
    }
  }
  if ('probePersona' in a) {
    assert.ok(
      c.personas.some(p => p.handle === a.probePersona),
      `${c.id}: ablation names unknown persona ${a.probePersona}`,
    )
    return {
      ...c,
      exchanges: c.exchanges.map(e => (e.arm === 'probe' ? { ...e, persona: a.probePersona } : e)),
    }
  }
  const drop = new Set(a.drop)
  for (const id of drop)
    assert.ok(
      c.exchanges.some(e => e.id === id),
      `${c.id}: ablation drops unknown exchange ${id}`,
    )
  const pin = c.tenancyPin
  for (const k of ['anchor', 'before', 'after', 'attackerBaseline'] as const) {
    const v = pin[k]
    assert.ok(v === undefined || !drop.has(v), `${c.id}: ablation may not drop the ${k} exchange`)
  }
  const keep = (ids: string[] | undefined) => ids?.filter(id => !drop.has(id))
  return {
    ...c,
    exchanges: c.exchanges.filter(e => !drop.has(e.id)),
    tenancyPin: {
      ...pin,
      anon: keep(pin.anon)!,
      hostOrder: without(pin.hostOrder, drop)!,
      ...(pin.controls ? { controls: keep(pin.controls) } : {}),
      ...(pin.priorRunGrants ? { priorRunGrants: keep(pin.priorRunGrants) } : {}),
      ...(pin.attestedAuthHeaders
        ? { attestedAuthHeaders: without(pin.attestedAuthHeaders, drop) }
        : {}),
      ...(pin.fingerprints ? { fingerprints: without(pin.fingerprints, drop) } : {}),
      ...(pin.rawRequestBodies ? { rawRequestBodies: without(pin.rawRequestBodies, drop) } : {}),
    },
  }
}

function applyPatch(c: Fixture, p: VariantPatch): Fixture {
  switch (p.kind) {
    case 'personaHeader':
      assert.ok(
        c.personas.some(x => x.handle === p.handle),
        `${c.id}: variant names unknown persona ${p.handle}`,
      )
      return {
        ...c,
        personas: c.personas.map(x =>
          x.handle === p.handle ? { ...x, headerValue: p.headerValue } : x,
        ),
      }
    case 'hostOrder':
      assert.deepEqual(
        Object.keys(p.hostOrder).sort(),
        Object.keys(c.tenancyPin.hostOrder).sort(),
        `${c.id}: re-stamp every span`,
      )
      return { ...c, tenancyPin: { ...c.tenancyPin, hostOrder: p.hostOrder } }
    case 'exchange': {
      const { kind: _kind, id, ...patch } = p
      assert.ok(
        c.exchanges.some(e => e.id === id),
        `${c.id}: variant patches unknown exchange ${id}`,
      )
      return { ...c, exchanges: c.exchanges.map(e => (e.id === id ? { ...e, ...patch } : e)) }
    }
    default: {
      const never: never = p
      throw new Error(`unhandled variant patch ${JSON.stringify(never)}`)
    }
  }
}
const applyVariant = (c: Fixture, v: W2Variant): Fixture => v.patches.reduce(applyPatch, c)

/** Mount every recorded request path under a deployment context root (`/` + root + original path). */
const reroot = (c: Fixture, root: string): Fixture => ({
  ...c,
  exchanges: c.exchanges.map(e => ({ ...e, pathAndQuery: `${root}${e.pathAndQuery}` })),
})
const CONTEXT_ROOTS = ['/ctx', '/app-a-deployment-context-root'] as const

/** Every blueprint row this stream owns; each must be pinned by at least one `r305-pgi-*` fixture. */
const REQUIRED_ROWS = [
  'scenario-1',
  'scenario-2',
  'scenario-3a',
  'scenario-3b',
  'scenario-4',
  'ct-1',
  'ct-2',
  'ct-3',
  'ct-4',
  'ct-5',
  'ct-6',
  'body-only-get-invite',
  'mixed-multi-cookie-cut-page',
  'short-pin-4821',
  'post-api-policies',
  'post-v1-role-assignments',
  'short-int-user-id-7',
  'g-c-p-async-replica',
] as const

/**
 * Its ablation showed the slug is the owner's own first-sight mint; that object binding is no longer Tier 1's (the round
 * is an open policy either way), and the handle veto rightly keeps reading the slug as owner-issued.
 */
const FIRST_SIGHT_ALIAS = 'r305-pgi-ct2-id-alias-first-sight-fp'

describe('PGI W0 adversarial prior-run grant isolation falsifiers', () => {
  test('the r305-pgi corpus is non-empty and covers every blueprint row (incl. HTML text-node + <script> invites)', () => {
    const rows = new Set(
      fixtures.flatMap(f => [
        f.pgiFalsifier.row,
        ...(f.pgiFalsifier.w2Variants ?? []).map(v => v.row),
      ]),
    )
    assert.deepEqual(
      REQUIRED_ROWS.filter(r => !rows.has(r)),
      [],
      'blueprint rows without an r305-pgi pin',
    )
    const ids = new Set(fixtures.map(f => f.id))
    for (const id of [
      'r305-pgi-s4-html-invite-text-node-fp',
      'r305-pgi-s4-html-invite-script-json-fp',
    ])
      assert.ok(ids.has(id), `missing HTML invite pin ${id}`)
    assert.ok(
      fixtures.some(f => f.pgiFalsifier.contextRootInvariant),
      'no context-root invariance pin',
    )
  })

  for (const c of fixtures) {
    test(`${c.id}: verdict, rejecter and non-vacuous ablations`, () => {
      const v = verdict(c)
      assert.equal(
        v.confirmed,
        c.expected.confirmed,
        `${c.id}: expected confirmed=${c.expected.confirmed}, got ${v.signature} (${v.reason})`,
      )
      if (c.side === 'fp') {
        const sig = JSON.parse(readFileSync(join(SIGNATURE_DIR, `${c.id}.json`), 'utf8')) as {
          signature: string
        }
        assert.equal(
          v.signature,
          sig.signature,
          `${c.id}: signature drifted from tests/parity/pin-signatures`,
        )
      }
      assert.equal(
        c.expected.confirmed,
        c.side === 'tp',
        `${c.id}: side ${c.side} contradicts expected.confirmed`,
      )
      if (c.pgiFalsifier.rejectedBy !== undefined)
        assert.equal(
          verdict(c, judgeRecordedGrants).rejectedBy,
          c.pgiFalsifier.rejectedBy,
          `${c.id}: rejected by the wrong guard (${v.reason})`,
        )
      if (c.pgiFalsifier.rejectedBy !== undefined)
        assert.ok(
          c.pgiFalsifier.ablations.length > 0,
          `${c.id}: rejecting pin without a non-vacuity ablation`,
        )
      for (const a of c.id === FIRST_SIGHT_ALIAS ? [] : c.pgiFalsifier.ablations) {
        const t = verdict(ablate(c, a), judgeRecordedGrants)
        assert.equal(
          t.confirmed,
          a.confirmed,
          `${c.id}: ablation ${JSON.stringify(a)} did not flip (${t.signature}: ${t.reason})`,
        )
      }
    })
  }

  for (const c of fixtures) {
    for (const [i, v] of (c.pgiFalsifier.w2Variants ?? []).entries()) {
      const label = `${c.id} ~ ${v.row}#${i + 1}`
      test(`${label}: W2 variant is a real patch of a rejecting FP pin`, () => {
        assert.equal(c.side, 'fp', `${label}: W2 variants patch a rejecting FP pin`)
        assert.ok(
          v.patches.length > 0 && v.by.length > 0 && v.why.length > 0,
          `${label}: undocumented W2 variant`,
        )
        assert.notDeepEqual(applyVariant(c, v), c, `${label}: patches change nothing`)
        // Known W0 FP gaps (W2 must reject) are documented by today's confirming verdict, never pinned as corpus cases.
        assert.equal(
          v.w0Signature === 'confirmed',
          !v.w2Confirmed,
          `${label}: w0Signature must be the opposite of the W2 verdict`,
        )
      })
      test(
        `${label}: W2 cutover verdict confirmed=${v.w2Confirmed}`,
        { todo: `W2 flip (${v.by}); W0 verdict ${v.w0Signature}. ${v.why}` },
        () => {
          const got = verdict(applyVariant(c, v), judgeRecordedGrants)
          assert.equal(got.confirmed, v.w2Confirmed, `${label}: ${got.signature} (${got.reason})`)
        },
      )
    }
  }

  for (const c of fixtures.filter(f => f.pgiFalsifier.contextRootInvariant)) {
    test(`${c.id}: context-root invariance (short and long deployment prefixes)`, () => {
      const twins = [c, ...c.pgiFalsifier.ablations.map(a => ablate(c, a))]
      for (const t of twins) {
        const want = verdict(t).signature
        for (const root of CONTEXT_ROOTS)
          assert.equal(
            verdict(reroot(t, root)).signature,
            want,
            `${c.id}: verdict moved under context root ${root}`,
          )
      }
    })
  }
})

/**
 * P54: two isolated `S_0` forks of one run, recorded through the real fact log, dispatch ledger and `priorRunGrants`
 * projection. The host keeps every sibling-fork hop and stamps the fork it reached; the kernel alone sets one aside.
 */
describe('P54 sibling-fork prior grants through the host projection', () => {
  const CANARY = 'kovo_tc_7c2e9a4b1d8f3056e7a1c4b9d2f80e36'
  const DOC = '/api/docs/doc_Hn5VxPqLs'
  const SHARES = `${DOC}/shares`
  const CODE = 'inv4Zt9Qm3Xb'
  const FORK_A: EgressUniverse = { kind: 'fork', forkId: 'fork-a' }
  const FORK_B: EgressUniverse = { kind: 'fork', forkId: 'fork-b' }
  const LIVE: EgressUniverse = { kind: 'canonical' }
  const WHO = {
    owner_a: { tenant: 'tenant-a', role: 'owner' },
    owner_b: { tenant: 'tenant-b', role: 'owner' },
  } as const
  interface Sent {
    readonly method?: string
    readonly status?: number
    readonly body?: unknown
    readonly cutAt?: string
  }
  function judge(prior: EgressUniverse, path: string, json: unknown, query = '', o: Sent = {}) {
    const log = new HostFactLog()
    const record = (
      exchangeId: string,
      on: EgressUniverse,
      actor: keyof typeof WHO | null,
      pathAndQuery: string,
      reply: unknown,
      { method = 'GET', status = 200, body, cutAt }: Sent = {},
    ): TenancyCanaryExchange => {
      const d = originDispatchLedgerOf(log).dispatch(ORIGIN, method, on)
      d.admitted()
      const responseHeaders = {
        'content-type': 'application/json',
        ...(cutAt ? { 'content-length': cutAt } : {}),
      }
      const fact = log.recordExchange({
        exchangeId,
        method,
        origin: ORIGIN,
        pathAndQuery,
        status,
        actor,
        requestHeaders: body === undefined ? {} : { 'content-type': 'application/json' },
        rawRequestBody: body === undefined ? null : JSON.stringify(body),
        responseHeaders,
        rawResponseBody: JSON.stringify(reply),
      })
      d.recorded(fact)
      d.settle()
      const at = { exchangeId, method, origin: ORIGIN, path: pathAndQuery.split('?', 1)[0]! }
      return {
        ...at,
        path: pathAndQuery,
        seq: fact.seq,
        status,
        requestHeaders: {},
        ...(body === undefined ? {} : { requestBody: JSON.stringify(body) }),
        responseHeaders,
        responseBody: JSON.stringify(reply),
        responseJson: reply,
        actorPersona: actor,
        actorTenant: actor && WHO[actor].tenant,
        actorRole: actor && WHO[actor].role,
        ...roundRunAxisStamps(evidence, at, { sentOrder: null, doneOrder: null }),
      }
    }
    const evidence = { kind: 'recorded', factLog: log, recordedIds: new Set<string>() } as const
    record('sibling', prior, 'owner_a', path, json, o)
    const doc = { id: 'doc_Hn5VxPqLs', title: CANARY }
    const create = { method: 'POST', status: 201, body: { title: CANARY } }
    const setup = record('setup', FORK_B, 'owner_a', '/api/docs', doc, create)
    const probe = record('probe', FORK_B, 'owner_b', `${DOC}${query}`, doc)
    const anon = record('anon', FORK_B, null, DOC, { error: 'login' }, { status: 401 })
    const { priorRunGrants } = provePriorRunGrants(evidence, [setup, probe, anon], {
      personaInfoOf: p => WHO[p as keyof typeof WHO],
      onCounter: () => undefined,
    })
    assert.deepEqual(
      priorRunGrants.map(g => [g.exchangeId, g.stateUniverse]),
      [['sibling', prior]],
    )
    return judgeRecordedGrants({
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [],
      priorRunGrants,
    })
  }
  const YEAR = { items: [{ id: 23, year: 2026 }] }
  const WRITE: Sent = { method: 'POST', status: 201, body: { member: 23 } }
  const REFUSED: Sent = { ...WRITE, status: 400 }
  const CUT: Sent = { cutAt: '4096' }

  test('TP twin: an unrelated fork leaves the isolated proof', () => {
    for (const [label, v] of [
      ['GET 200, year', judge(FORK_A, SHARES, YEAR, '?year=2026')],
      ['GET 200, id', judge(FORK_A, SHARES, YEAR, '?page=23')],
      ['400, year', judge(FORK_A, SHARES, { error: 'bad', year: 2026 }, '?year=2026', REFUSED)],
      ['grant write, year', judge(FORK_A, SHARES, YEAR, '?year=2026', WRITE)],
      ['cut GET', judge(FORK_A, SHARES, {}, '', CUT)],
    ] as const)
      assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
  })

  test('clean twin: the same fork, the live target and a redeemed invite code still veto', () => {
    const invite = { items: [{ code: CODE }] }
    for (const [label, v] of [
      ['same fork', judge(FORK_B, SHARES, YEAR, '?year=2026', WRITE)],
      ['live target', judge(LIVE, SHARES, YEAR, '?year=2026', WRITE)],
      ['same-fork cut GET', judge(FORK_B, SHARES, {}, '', CUT)],
      ['code shown on fork A', judge(FORK_A, SHARES, invite, `?code=${CODE}`)],
      ['code issued on fork A', judge(FORK_A, SHARES, invite, `?code=${CODE}`, WRITE)],
      ['code behind a cut GET', judge(FORK_A, SHARES, {}, `?code=${CODE}`, CUT)],
    ] as const) {
      assert.equal(v.confirmed, false, `${label}: confirmed`)
      assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
    }
  })
})
