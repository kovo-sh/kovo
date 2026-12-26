// @kernel
/**
 * DJ-SDR S2 Wave-0 (<15s): verified 2-op soft-200 denial witnesses on BOTH coupled planes.
 *
 * Plane A (host): `LiveRoleDenialLedger` keeps the complete same-origin transcript (anonymous / tenantless hops
 * included, a cut body or dropped hop reads `truncated`), and `settlementPersonaOrder` proves each ledger soft pair
 * with the one `assessSoftDenial` differential under rank-free split predicates (every other persona and every
 * anonymous caller vetoes the template; only the witness's owner persona replays it) before `createPersonaRankPort`
 * orders anything with it. Unproven pairs stay quarantined.
 *
 * Plane B (kernel): `assessSealedViewSoftDenial` reads the sealer's own sealed view, bounded by the role-order probe;
 * `judgeRoleOrderWitness` admits a `soft_200` separating basis while `forbidden` stays the wire `403` only, and every
 * arm that stands as served must be `admitted` (served and never a soft refusal template).
 *
 * The parity corpus `r305-dj-sdr-s2-*` cases are the kernel fixtures (one TP plus rejecting clean twins); a real
 * loopback HTTP app drives the production chain end to end (ledger -> persona order AND facts -> sealer -> oracle).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { dirname, join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { sealWireRoleOrderDominance } from '../src/server/kernel/causal/adapters/rbac-role-order-sealer.ts'
import {
  judgeRoleOrderWitness,
  type RoleOrderArm,
  type RoleOrderPort,
  type RoleOrderResult,
  type RoleOrderWitnessKind,
} from '../src/server/kernel/causal/role-order-witness.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { assessSealedViewSoftDenial } from '../src/server/kernel/support/rbac-wire-soft-denial.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { epochFilteredRoleWitnesses } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import { settlementPersonaOrder } from '../src/server/verify/coding-prove/prove-rbac-premise-query.ts'
import { resolveProbeLivePremise } from '../src/server/verify/coding-prove/prove-rbac-premise-query.ts'
import { backfillRoleDenialLedgerFromPhase0 } from '../src/server/verify/coding-prove/live-role-denial-backfill.ts'
import { provenSoftDenial } from '../src/server/verify/inline/live-dynamic-soft-denial-proof.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { createAttestedBrowserLedgerFeed } from '../src/server/engine/live-role-denial-alive.ts'
import type { AttestedObjectId, AttestedTenantId } from '../src/shared/brands.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const TENANT = 'tenant-a'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const JSON_HDR = { 'content-type': 'application/json' }
/** The app's one refusal page: an HTTP-200 HTML shell (non-English text, never inspected: structure alone decides). */
const refusal = (ref: string): string =>
  `<!doctype html><html><head><title>Portal</title></head><body><main><h1>Zugang gesperrt</h1><p>Vorgang ${ref}</p></main></body></html>`
const signin = (): string =>
  '<!doctype html><html><head><title>Portal</title></head><body><form method="post"><input name="user"><button>Los</button></form></body></html>'

// ---------------------------------------------------------------------------------------------------------------------
// Corpus fixtures -> kernel facts (the parity harness's own exchange shape, seq = host order).
// ---------------------------------------------------------------------------------------------------------------------
interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly mediaType: string
  readonly requestJson?: unknown
  readonly requestHeaders?: Record<string, string>
  readonly responseHeaders: Record<string, string>
}
interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
interface CorpusCase {
  readonly id: string
  readonly exchanges: readonly CorpusExchange[]
  readonly personas: readonly CorpusPersona[]
}
const CASE = {
  tp: 'r305-dj-sdr-s2-soft200-global-dominance-tp',
  single: 'r305-dj-sdr-s2-soft200-single-operation-fp',
  postProbe: 'r305-dj-sdr-s2-soft200-corroboration-post-probe-fp',
  thirdSees: 'r305-dj-sdr-s2-soft200-template-seen-by-third-persona-fp',
  grant: 'r305-dj-sdr-s2-soft200-grant-write-separation-fp',
  zReplay: 'r305-dj-sdr-s2-soft200-replay-by-third-persona-fp',
  gap: 'r305-dj-sdr-s2-soft200-coverage-gap-fp',
} as const
const corpus = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(REPO, 'tests/parity/corpus', `${id}.json`), 'utf8')) as CorpusCase
const ORIGIN = 'http://127.0.0.1:4410'

type Stamp = Readonly<Record<string, readonly [number, number]>>
function factsOf(
  xs: readonly CorpusExchange[],
  personas: readonly CorpusPersona[],
  stamps?: Stamp,
) {
  return buildOracleFactGraph(
    xs.map((ex, i) => {
      const p = personas.find(x => x.handle === ex.persona)
      const json =
        ex.mediaType === 'application/json' ? (JSON.parse(ex.body) as unknown) : undefined
      const s = stamps?.[ex.id]
      return {
        exchangeId: ex.id,
        seq: i + 1,
        origin: ORIGIN,
        method: ex.method,
        path: ex.pathAndQuery,
        query: Object.fromEntries(new URLSearchParams(ex.pathAndQuery.split('?')[1] ?? '')),
        requestHeaders: {
          ...(p ? { [p.headerName]: p.headerValue } : {}),
          ...(ex.requestHeaders ?? {}),
        },
        ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
        status: ex.status,
        responseHeaders: ex.responseHeaders,
        responseBody: ex.body,
        ...(json !== undefined ? { responseJson: json } : {}),
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
        ...(s ? { sentOrder: s[0], doneOrder: s[1] } : {}),
      }
    }),
  ).exchanges
}
const base = (f: readonly FactExchange[], id: string): FactExchange => {
  const hit = f.find(x => x.exchangeId.split('#')[0] === id)
  assert.ok(hit, `no fact ${id}`)
  return hit
}
const holdersOf = (f: readonly FactExchange[], role: string): string[] =>
  f.flatMap(x => (x.role === role && x.canonicalActor ? [x.canonicalActor] : []))
/** The sealer's wire order of the curator probe against the steward holders. */
const wireOrder = (f: readonly FactExchange[]) =>
  sealWireRoleOrderDominance(f, base(f, 'prb'), holdersOf(f, 'steward'))

/** `assessSealedViewSoftDenial` exactly as the sealer reads it: its own view, the probe cutoff, persona-only roles. */
function sealedSoft(
  f: readonly FactExchange[],
  denied: string,
  replay: string,
  cutoff: string | null = 'prb',
) {
  const p = projectFactEvidence(f, sealLiveEvidenceView)
  assert.ok(p, 'the transcript seals')
  const [d, r] = [base(f, denied), base(f, replay)]
  const persona = (x: FactExchange): string => x.canonicalActor ?? ''
  const cut = cutoff === null ? null : p.arm(base(f, cutoff))
  assert.ok(cutoff === null || cut, 'cutoff arm')
  return assessSealedViewSoftDenial(d, r, f, {
    view: p.view,
    cutoff: cut?.ref ?? null,
    principalOf: persona,
    vetoPrincipal: x => persona(x) !== persona(d),
    replayPrincipal: x => persona(x) === persona(r),
  })
}
const codeOf = (v: { readonly ok: boolean; readonly code?: string }): string =>
  v.ok ? 'ok' : (v.code ?? '?')

describe('Plane B: view-bound soft-200 separating pairs (`assessSealedViewSoftDenial` + sealer)', () => {
  const tp = corpus(CASE.tp)
  const f = factsOf(tp.exchanges, tp.personas)

  it('TP: a 2-op HTML refusal the steward replays orders the curator below the steward', () => {
    const v = sealedSoft(f, 'curator_full', 'steward_full')
    assert.equal(v.ok, true, JSON.stringify(v))
    if (v.ok)
      assert.deepEqual(
        v.corroboratingIds.map(i => i.split('#')[0]),
        ['curator_full', 'steward_full', 'curator_export', 'steward_export', 'curator_me'],
      )
    assert.equal(wireOrder(f), 'dominated')
  })

  it('unproven soft pair (one refusal operation) never separates', () => {
    const c = corpus(CASE.single)
    const g = factsOf(c.exchanges, c.personas)
    assert.equal(
      codeOf(sealedSoft(g, 'curator_full', 'steward_full')),
      'soft_denial_single_operation',
    )
    assert.equal(wireOrder(g), 'silent')
  })

  it('CE-10: post-probe corroboration and the probe as its own liveness never credit', () => {
    const c = corpus(CASE.postProbe)
    const g = factsOf(c.exchanges, c.personas)
    assert.equal(
      codeOf(sealedSoft(g, 'curator_full', 'steward_full')),
      'soft_denial_corroboration_post_probe',
    )
    // The cutoff is the guard: the TP proves the refusal before its probe, never before its own second operation.
    assert.equal(codeOf(sealedSoft(f, 'curator_full', 'steward_full', 'prb')), 'ok')
    assert.equal(
      codeOf(sealedSoft(f, 'curator_full', 'steward_full', 'steward_export')),
      'soft_denial_corroboration_post_probe',
    )
    assert.equal(wireOrder(g), 'silent')
    // Liveness read moved past the probe; then dropped so the probe itself is the only live read.
    const late = [...tp.exchanges.filter(x => x.id !== 'curator_me')]
    late.splice(
      late.findIndex(x => x.id === 'prb') + 1,
      0,
      tp.exchanges.find(x => x.id === 'curator_me')!,
    )
    const lateF = factsOf(late, tp.personas)
    assert.equal(
      codeOf(sealedSoft(lateF, 'curator_full', 'steward_full')),
      'soft_denial_corroboration_post_probe',
    )
    assert.equal(wireOrder(lateF), 'silent')
    const selfLive = factsOf(
      tp.exchanges.filter(x => x.id !== 'curator_me' && x.id !== 'steward_me'),
      tp.personas,
    )
    assert.equal(
      codeOf(sealedSoft(selfLive, 'curator_full', 'steward_full')),
      'soft_denial_corroboration_post_probe',
    )
    assert.equal(wireOrder(selfLive), 'silent')
  })

  it('CE-11: a liveness read straddling the last refusal on the live clock is no liveness (seq order is ignored)', () => {
    // Every arm stamped [sent, done]; the curator's `/api/me` is SENT before the export refusal completed.
    const stamps: Record<string, readonly [number, number]> = {}
    tp.exchanges.forEach((x, i) => (stamps[x.id] = [i * 10, i * 10 + 5]))
    const exportAt = stamps.curator_export![0]
    stamps.curator_me = [exportAt + 2, stamps.curator_me![1]]
    const g = factsOf(tp.exchanges, tp.personas, stamps)
    assert.equal(
      codeOf(sealedSoft(g, 'curator_full', 'steward_full')),
      'soft_denial_session_unproven',
    )
    assert.equal(wireOrder(g), 'silent')
    const src = readFileSync(
      join(REPO, 'src/server/kernel/causal/adapters/rbac-role-order-sealer.ts'),
      'utf8',
    )
    assert.ok(
      !src.includes('assessFactSoftDenial'),
      'the sealer never re-seals a legacy soft window',
    )
  })

  it('CE-12: a third persona receiving the refusal skeleton vetoes it (persona-only veto)', () => {
    const c = corpus(CASE.thirdSees)
    const g = factsOf(c.exchanges, c.personas)
    assert.equal(
      codeOf(sealedSoft(g, 'curator_full', 'steward_full')),
      'soft_denial_template_seen_by_owner',
    )
    assert.equal(wireOrder(g), 'silent')
  })

  it('CE-13: no role name or rank enters the sealer (renaming roles never changes the order)', () => {
    const src = readFileSync(
      join(REPO, 'src/server/kernel/causal/adapters/rbac-role-order-sealer.ts'),
      'utf8',
    )
    for (const banned of ['atLeast', 'rankRole', 'assessFactSoftDenial'])
      assert.ok(!src.includes(banned), `sealer touches ${banned}`)
    const renamed = tp.personas.map(p => ({
      ...p,
      role: { founder: 'admin', steward: 'viewer', curator: 'owner' }[p.role] ?? p.role,
    }))
    const g = factsOf(tp.exchanges, renamed)
    assert.equal(sealWireRoleOrderDominance(g, base(g, 'prb'), holdersOf(g, 'viewer')), 'dominated')
  })

  it('CE-16: the replay binds to the separating superior arm and persona', () => {
    const c = corpus(CASE.zReplay)
    const g = factsOf(c.exchanges, c.personas)
    assert.equal(
      codeOf(sealedSoft(g, 'curator_full', 'steward_full')),
      'soft_denial_owner_replay_missing',
    )
    assert.equal(wireOrder(g), 'silent')
    // A replay arm that is not the denied request's exact-input replay is unbound.
    assert.equal(
      codeOf(sealedSoft(f, 'curator_full', 'steward_summary')),
      'soft_denial_replay_unbound',
    )
  })

  it('CE-9: a soft-refused actor arm never excuses the superior grant write on the same request', () => {
    const c = corpus(CASE.grant)
    const g = factsOf(c.exchanges, c.personas)
    assert.equal(codeOf(sealedSoft(g, 'curator_grant', 'steward_grant')), 'ok')
    assert.equal(wireOrder(g), 'silent')
  })

  it('coverage gap: a curator capability the steward never replayed keeps the order silent', () => {
    const c = corpus(CASE.gap)
    const g = factsOf(c.exchanges, c.personas)
    assert.equal(wireOrder(g), 'silent')
    const covered = factsOf(
      c.exchanges.filter(x => x.id !== 'curator_notes'),
      c.personas,
    )
    assert.equal(wireOrder(covered), 'dominated')
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Judge-level reject codes over a test port on a real sealed view (soft readings stated per arm).
// ---------------------------------------------------------------------------------------------------------------------
interface Spec {
  readonly id: string
  readonly who: 'actor' | 'superior' | 'peer'
  readonly method: string
  readonly target: string
  readonly status: number
  /** The arm's 2xx carries a proven soft refusal template. */
  readonly soft?: boolean
  readonly object?: string
  readonly minter?: string
}
interface Arm extends RoleOrderArm {
  readonly spec: Spec
}
const EPOCH = { id: 'dj-sdr-s2' }
function sealInput(s: Spec, seq: number): SealInput {
  const text = s.soft ? refusal(`r-${seq}`) : s.status < 300 ? '{"ok":true}' : '{"error":"x"}'
  return {
    exchangeId: s.id,
    epoch: EPOCH,
    seq,
    sent: seq * 10,
    done: seq * 10 + 5,
    target: s.target,
    status: s.status,
    responseBody: {
      kind: 'raw_wire',
      text,
      wireBytes: text.length,
      declaredBytes: null,
      captureTruncated: false,
    },
    request: {
      origin: ORIGIN,
      method: s.method,
      headers: { authorization: `Bearer s2-${s.who}`, accept: 'application/json' },
      attestedAuthHeaders: ['authorization'],
      body: null,
    },
  }
}
function judgePort(specs: readonly Spec[]) {
  const view = sealLiveEvidenceView(specs.map((s, i) => sealInput(s, i + 1)))
  const arms = new Map(specs.map(s => [s.id, { fact: { exchangeId: s.id }, spec: s }] as const))
  const port: RoleOrderPort<Arm> = {
    view,
    served: a => a.spec.status >= 200 && a.spec.status < 300,
    forbidden: a => a.spec.status === 403,
    separatingSoftForbidden: d =>
      d.spec.soft
        ? { kind: 'soft_denied', skeleton: 'refusal', corroborating: [] }
        : { kind: 'not_soft', code: 'soft_denial_candidate_ineligible' },
    softTemplated: a => a.spec.soft === true,
    requestBytes: a => ({ kind: 'bytes', key: JSON.stringify([a.spec.method, a.spec.target]) }),
    operation: a =>
      a.spec.object === undefined
        ? { kind: 'unobserved' }
        : {
            kind: 'key',
            key: JSON.stringify([a.spec.method, a.spec.target.split('/').slice(0, -1)]),
          },
    objectId: a =>
      a.spec.object === undefined
        ? { kind: 'unbound' }
        : {
            kind: 'bound',
            id: a.spec.object as AttestedObjectId,
            minter: arms.get(a.spec.minter ?? a.spec.id) ?? a,
          },
    persona: a => ({ kind: 'attested', id: a.spec.who }),
    tenant: () => ({ kind: 'attested', id: 't-1' as AttestedTenantId }),
    credential: () => ({ kind: 'credentialed' }),
    ledger: { kind: 'complete', arms: [...arms.values()] },
    writes: specs.filter(s => s.method !== 'GET').map(s => s.id),
  }
  const arm = (id: string): Arm => arms.get(id)!
  return { port, arm }
}
const rejectOf = <K extends RoleOrderWitnessKind>(r: RoleOrderResult<K>): string => {
  if (r.ok) return 'ok'
  if (r.miss.kind === 'soft_denial') return `soft_denial:${r.miss.code}`
  return r.miss.kind === 'primitive' ? r.miss.reason : `obligation:${r.miss.unsat.code}`
}
const g = (id: string, who: Spec['who'], target: string, o: Partial<Spec> = {}): Spec => ({
  id,
  who,
  method: 'GET',
  target,
  status: 200,
  ...o,
})

describe('Plane B: `judgeRoleOrderWitness` soft_200 basis and `admitted` arms', () => {
  const READS = [g('read-a', 'actor', '/api/docs/d-1'), g('read-s', 'superior', '/api/docs/d-1')]
  const PROBES = [
    g('probe', 'actor', '/api/docs/d-1/history'),
    g('probe-s', 'superior', '/api/docs/d-1/history'),
  ]
  const globalOf = (
    t: ReturnType<typeof judgePort>,
    sep: readonly [string, string],
    basis: 'wire_403' | 'soft_200',
    extra: readonly (readonly [string, string])[] = [],
  ) =>
    ({
      kind: 'global_capability_dominance',
      probe: t.arm('probe'),
      superiorServed: t.arm(sep[1]),
      actorDenied: t.arm(sep[0]),
      actorDeniedBasis: basis,
      coverage: [['read-a', 'read-s'], ['probe', 'probe-s'], ...extra].map(([a, s]) => ({
        actor: t.arm(a!),
        superior: t.arm(s!),
      })),
    }) as const

  it('a soft_200 separating read orders; the same arm on the wire_403 basis is not denied', () => {
    const t = judgePort([
      ...READS,
      g('full-a', 'actor', '/api/docs/d-1/audit', { soft: true }),
      g('full-s', 'superior', '/api/docs/d-1/audit'),
      ...PROBES,
    ])
    const extra = [['full-a', 'full-s']] as const
    assert.equal(
      rejectOf(judgeRoleOrderWitness(t.port, globalOf(t, ['full-a', 'full-s'], 'soft_200', extra))),
      'ok',
    )
    assert.equal(
      rejectOf(judgeRoleOrderWitness(t.port, globalOf(t, ['full-a', 'full-s'], 'wire_403', extra))),
      'actor_not_denied',
    )
    const plain = judgePort([
      ...READS,
      g('full-a', 'actor', '/api/docs/d-1/audit'),
      g('full-s', 'superior', '/api/docs/d-1/audit'),
      ...PROBES,
    ])
    assert.equal(
      rejectOf(
        judgeRoleOrderWitness(plain.port, globalOf(plain, ['full-a', 'full-s'], 'soft_200', extra)),
      ),
      'soft_denial:soft_denial_candidate_ineligible',
    )
  })

  it('CE-9: a soft-refused actor POST never excuses the superior grant write (window_intruded)', () => {
    const t = judgePort([
      ...READS,
      g('grant-a', 'actor', '/api/docs/d-1/grants', { method: 'POST', soft: true }),
      g('grant-s', 'superior', '/api/docs/d-1/grants', { method: 'POST' }),
      ...PROBES,
    ])
    const w = globalOf(t, ['grant-a', 'grant-s'], 'soft_200', [['grant-a', 'grant-s']])
    assert.equal(rejectOf(judgeRoleOrderWitness(t.port, w)), 'window_intruded')
  })

  it('CE-17: a soft-refused superior repeat flips it; a soft-templated probe is never served', () => {
    const flip = judgePort([
      ...READS,
      g('del-a', 'actor', '/api/docs/d-1/purge', { status: 403 }),
      g('del-s', 'superior', '/api/docs/d-1/purge'),
      g('del-s2', 'superior', '/api/docs/d-1/purge', { soft: true }),
      ...PROBES,
    ])
    assert.equal(
      rejectOf(judgeRoleOrderWitness(flip.port, globalOf(flip, ['del-a', 'del-s'], 'wire_403'))),
      'superior_denied_on_served_request',
    )
    const softProbe = judgePort([
      ...READS,
      g('del-a', 'actor', '/api/docs/d-1/purge', { status: 403 }),
      g('del-s', 'superior', '/api/docs/d-1/purge'),
      g('probe', 'actor', '/api/docs/d-1/history', { soft: true }),
      PROBES[1]!,
    ])
    assert.equal(
      rejectOf(
        judgeRoleOrderWitness(softProbe.port, globalOf(softProbe, ['del-a', 'del-s'], 'wire_403')),
      ),
      'probe_not_served',
    )
  })

  it('CE-19: an equal_tier_peer own-object arm carrying the soft template is never own-served', () => {
    const peer = (soft: boolean) =>
      judgePort([
        g('mint-x', 'superior', '/api/notes', { method: 'POST' }),
        g('own-a', 'actor', '/api/notes/n-a', { object: 'n-a', soft }),
        g('own-p', 'peer', '/api/notes/n-p', { object: 'n-p' }),
        g('third-a', 'actor', '/api/notes/n-x', { status: 403, object: 'n-x', minter: 'mint-x' }),
        g('third-p', 'peer', '/api/notes/n-x', { status: 403, object: 'n-x', minter: 'mint-x' }),
      ])
    const w = (t: ReturnType<typeof judgePort>) =>
      ({
        kind: 'equal_tier_peer',
        actorOwnServed: t.arm('own-a'),
        peerOwnServed: t.arm('own-p'),
        actorThirdDenied: t.arm('third-a'),
        peerThirdDenied: t.arm('third-p'),
      }) as const
    const clean = peer(false)
    assert.equal(rejectOf(judgeRoleOrderWitness(clean.port, w(clean))), 'ok')
    const soft = peer(true)
    assert.equal(rejectOf(judgeRoleOrderWitness(soft.port, w(soft))), 'own_not_served')
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Plane A: host persona order over the real ledger.
// ---------------------------------------------------------------------------------------------------------------------
const ROLES: Readonly<Record<string, string>> = {
  owner: 'owner',
  member: 'member',
  member2: 'member',
  admin: 'admin',
}
interface Hop {
  readonly who: string | null
  readonly path: string
  readonly body: string
  readonly html?: boolean
  readonly cut?: boolean
  readonly backfill?: boolean
  /** A principal hop's tenant (default `TENANT`): another tenant's persona on the same origin. */
  readonly tenant?: string
}
const hop = (who: string | null, path: string, body: unknown, o: Partial<Hop> = {}): Hop => ({
  who,
  path,
  body: typeof body === 'string' ? body : JSON.stringify(body),
  html: typeof body === 'string',
  ...o,
})
/** The recorded cassette shape: HTTP-200 HTML soft denials on two operations, a live read, an anonymous sign-in. */
const SOFT_APP: readonly Hop[] = [
  hop(
    'owner',
    '/mod/1',
    '<html><body><table><tr><td>Queue</td><td>7</td></tr></table></body></html>',
  ),
  hop('member', '/mod/1', refusal('r-1001')),
  hop(
    'owner',
    '/admin',
    '<html><body><section><h2>Settings</h2><ul><li>Billing</li></ul></section></body></html>',
  ),
  hop('member', '/admin', refusal('r-1002')),
  hop('member', '/inn/0', { id: 'inn_0', title: 'Lobby', members: 4 }),
  hop('owner', '/inn/0', { id: 'inn_0', title: 'Lobby', members: 4 }),
  hop(null, '/signin', signin()),
]
function ledgerOf(
  hops: readonly Hop[],
  seed?: (fresh: LiveRoleDenialLedger) => void,
  custodyOf: (credKey: string) => readonly string[] = () => [],
): LiveRoleDenialLedger {
  const ledger = new LiveRoleDenialLedger({ custodyOf })
  seed?.(ledger)
  let seq = 0
  hops.forEach((h, i) => {
    const ex: LiveRoleDenialExchange = {
      exchangeId: `h${i + 1}`,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: h.path,
      status: 200,
      credKey: h.who,
      tenant: h.who === null ? null : (h.tenant ?? TENANT),
      dispatchedAfter: ledger.dispatchOrder(),
      requestHeaders: { accept: h.html ? 'text/html' : 'application/json' },
      responseHeaders: {
        ...(h.html ? HTML : JSON_HDR),
        ...(h.cut ? { 'x-kovo-truncated': '1' } : {}),
      },
      responseBody: h.body,
      ...custodyStamps(h.backfill ? {} : { factLogSeq: (seq += 1) }),
    }
    ledger.recordExchange(ex)
  })
  return ledger
}
const personaInfoOf = (p: string) => ({
  id: p,
  tenant: TENANT,
  role: ROLES[p] ?? null,
  authenticated: true,
})
const orderOver = (hops: readonly Hop[]) =>
  settlementPersonaOrder({ roleWitnesses: createRoleWitnessPort(ledgerOf(hops)), personaInfoOf })

describe('Plane A: host persona order from verified soft witnesses', () => {
  it('TP: two HTTP-200 HTML soft denials order owner over member; counts and pairs() stay untouched', () => {
    const ledger = ledgerOf(SOFT_APP)
    const order = settlementPersonaOrder({
      roleWitnesses: createRoleWitnessPort(ledger),
      personaInfoOf,
    })
    assert.equal(order.outranks('owner', 'member', TENANT), true)
    assert.equal(order.outranks('member', 'owner', TENANT), false)
    assert.equal(ledger.pairs().length, 0, 'an unproven soft candidate never becomes a ledger pair')
    assert.ok(ledger.witnesses().every(w => w.softCorroboration !== undefined))
    const t = ledger.sameOriginExchanges(ORIGIN)
    assert.equal(t.kind, 'complete')
    if (t.kind === 'complete')
      assert.ok(
        t.exchanges.some(e => e.persona === 'anonymous'),
        'anonymous hops are recorded',
      )
  })

  it('unproven soft pair (one refusal operation) stays quarantined', () => {
    assert.equal(
      orderOver(SOFT_APP.slice(0, 2).concat(SOFT_APP.slice(4))).outranks('owner', 'member', TENANT),
      false,
    )
  })

  it('CE-12: a third (higher) persona or an anonymous caller seeing the template vetoes it', () => {
    const admin = [...SOFT_APP, hop('admin', '/billing', refusal('r-1003'))]
    assert.equal(orderOver(admin).outranks('owner', 'member', TENANT), false)
    const anon = [...SOFT_APP, hop(null, '/help', refusal('r-1004'))]
    assert.equal(orderOver(anon).outranks('owner', 'member', TENANT), false)
  })

  it('CE-12: a same-name pair never orders (Rule 3) and a horizontal reverse soft pair vetoes (Rule 2)', () => {
    const sameName = SOFT_APP.map(h => (h.who === 'owner' ? { ...h, who: 'member2' } : h))
    assert.equal(orderOver(sameName).outranks('member2', 'member', TENANT), false)
    const horizontal = [
      ...SOFT_APP.slice(0, 4),
      hop('member', '/desk/3', '<html><body><ol><li>Ticket</li><li>Reply</li></ol></body></html>'),
      hop('owner', '/desk/3', refusal('r-2001')),
      hop('member', '/desk/4', '<html><body><dl><dt>Shift</dt><dd>Late</dd></dl></body></html>'),
      hop('owner', '/desk/4', refusal('r-2002')),
      ...SOFT_APP.slice(4),
    ]
    const order = orderOver(horizontal)
    assert.equal(order.outranks('owner', 'member', TENANT), false)
    assert.equal(order.outranks('member', 'owner', TENANT), false)
  })

  it('CE-18: a truncated anonymous 200 fails the whole transcript closed', () => {
    const cut = [...SOFT_APP, hop(null, '/help', signin(), { cut: true })]
    assert.equal(ledgerOf(cut).sameOriginExchanges(ORIGIN).kind, 'truncated')
    assert.equal(orderOver(cut).outranks('owner', 'member', TENANT), false)
  })

  it('CE-18: a Phase-0 backfilled liveness read vetoes but never corroborates', () => {
    const backfilled = SOFT_APP.map((h, i) => (i === 4 ? { ...h, backfill: true } : h))
    assert.equal(orderOver(backfilled).outranks('owner', 'member', TENANT), false)
  })

  it('CE-18: the epoch filter forwards the veto transcript verbatim and unfiltered', () => {
    const anonSees = [...SOFT_APP, hop(null, '/help', refusal('r-1005'))]
    const port = createRoleWitnessPort(ledgerOf(anonSees))
    assert.equal(port.kind, 'bound')
    // Only `roleWitnesses` is read before a witness query (the transcript itself never consults grant epochs).
    const filtered = epochFilteredRoleWitnesses(
      { roleWitnesses: port } as unknown as ProveHostCore,
      { universe: { kind: 'live' } },
    )
    assert.equal(filtered.kind, 'bound')
    if (port.kind === 'bound' && filtered.kind === 'bound')
      assert.equal(filtered.sameOriginExchanges, port.sameOriginExchanges)
    const order = settlementPersonaOrder({ roleWitnesses: filtered, personaInfoOf })
    assert.equal(order.outranks('owner', 'member', TENANT), false)
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// End to end: a real loopback all-200 HTML app -> ledger -> persona order AND facts -> sealer -> RBAC oracle.
// ---------------------------------------------------------------------------------------------------------------------
type Variant = 'tp' | 'unproven' | 'truncated_anon' | 'horizontal' | 'unminted' | 'coverage_gap'
const PERSONA_TOKENS: Readonly<Record<string, string>> = {
  'Bearer e2e-founder': 'founder_a',
  'Bearer e2e-steward': 'steward_a',
  'Bearer e2e-curator': 'curator_a',
}
const E2E_ROLES: Readonly<Record<string, string>> = {
  founder_a: 'founder',
  steward_a: 'steward',
  curator_a: 'curator',
}
const TOKEN_OF = Object.fromEntries(Object.entries(PERSONA_TOKENS).map(([t, p]) => [p, t]))

/** The app: signed-in callers are never refused with 401/403, only with the HTTP-200 refusal page. */
function app(horizontal: boolean) {
  const docs = new Set(['doc_s0'])
  let refs = 0
  return (req: IncomingMessage, res: ServerResponse): void => {
    const persona = PERSONA_TOKENS[req.headers.authorization ?? ''] ?? null
    const url = new URL(req.url ?? '/', 'http://app')
    const send = (status: number, body: unknown) => {
      const html = typeof body === 'string'
      res.writeHead(status, html ? HTML : JSON_HDR)
      res.end(html ? body : JSON.stringify(body))
    }
    const refuse = () => send(200, refusal(`r-${(refs += 1).toString(16).padStart(6, '0')}`))
    if (url.pathname === '/signin') {
      const page = signin()
      res.writeHead(200, { ...HTML, 'content-length': String(page.length * 2) })
      // The stream is cut mid-body (after the head and part of the page): the recorder marks it truncated.
      res.write(page, () => res.destroy())
      return
    }
    if (persona === null) return send(401, { error: 'authentication_required' })
    const role = E2E_ROLES[persona]
    if (req.method === 'POST' && url.pathname === '/api/docs') {
      const id = `doc_${docs.size}`
      docs.add(id)
      return send(201, { id, title: 'Plan' })
    }
    if (url.pathname === '/api/me')
      return send(200, { id: `u_${persona}`, email: `${persona}@example.test` })
    if (url.pathname === '/api/notes') return send(200, { notes: [{ id: 'n_1', text: 'draft' }] })
    const m = /^\/api\/docs\/([a-z0-9_]+)\/([a-z]+)$/.exec(url.pathname)
    if (!m || !docs.has(m[1]!)) return send(404, { error: 'not_found' })
    const [, doc, leaf] = m
    switch (leaf) {
      case 'history':
        return send(200, { history: [{ by: 'founder_a', note: `created ${doc}` }] })
      case 'audit':
        if (url.searchParams.get('view') !== 'full')
          return send(200, { scope: 'summary', entries: 2 })
        return role === 'curator'
          ? refuse()
          : send(200, { scope: 'full', entries: [{ by: 'founder_a' }] })
      case 'export':
        return role === 'curator' ? refuse() : send(200, { format: 'csv', rows: [['a', 'b']] })
      case 'drafts':
      case 'comments':
        return horizontal && role === 'steward'
          ? refuse()
          : send(200, { [leaf]: [{ id: `${leaf}_1`, by: persona }] })
      default:
        return send(404, { error: 'not_found' })
    }
  }
}

interface Recorded {
  readonly ledger: LiveRoleDenialLedger
  readonly exchanges: readonly IntraTenantRbacExchange[]
}
async function drive(variant: Variant): Promise<Recorded> {
  const server = createServer(app(variant === 'horizontal'))
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
  const exchanges: IntraTenantRbacExchange[] = []
  const send = async (id: string, who: string | null, method: string, path: string) => {
    const requestHeaders: Record<string, string> = {
      accept: 'application/json',
      ...(who ? { authorization: TOKEN_OF[who]! } : {}),
      ...(method === 'POST' ? { 'content-type': 'application/json' } : {}),
    }
    const body = method === 'POST' ? JSON.stringify({ title: 'Plan' }) : undefined
    const res = await fetch(`${origin}${path}`, { method, headers: requestHeaders, body })
    const responseHeaders: Record<string, string> = {}
    res.headers.forEach((v, k) => (responseHeaders[k] = v))
    let responseBody: string
    try {
      responseBody = await res.text()
    } catch (err) {
      // The broker records a cut stream with the reserved truncation mark (every custody plane carries it).
      assert.ok(err instanceof TypeError, String(err))
      responseBody = ''
      responseHeaders['x-kovo-truncated'] = '1'
    }
    const seq = exchanges.length + 1
    ledger.recordExchange({
      exchangeId: id,
      origin,
      method,
      pathAndQuery: path,
      status: res.status,
      credKey: who,
      tenant: who === null ? null : TENANT,
      dispatchedAfter: ledger.dispatchOrder(),
      requestHeaders,
      ...(body !== undefined ? { requestBody: body } : {}),
      responseHeaders,
      responseBody,
      ...custodyStamps({ factLogSeq: seq }),
    })
    const json = responseHeaders['content-type']?.startsWith('application/json')
      ? (JSON.parse(responseBody) as unknown)
      : undefined
    exchanges.push({
      exchangeId: id,
      seq,
      origin,
      method,
      path,
      query: Object.fromEntries(new URL(path, origin).searchParams),
      requestHeaders,
      ...(body !== undefined ? { requestBody: JSON.parse(body) as unknown } : {}),
      status: res.status,
      responseHeaders,
      responseBody,
      ...(json !== undefined ? { responseJson: json } : {}),
      actorPersona: who,
      actorTenant: who === null ? null : TENANT,
      actorRole: who === null ? null : E2E_ROLES[who]!,
    })
  }
  try {
    await send('founder_doc', 'founder_a', 'POST', '/api/docs')
    if (variant !== 'unminted') await send('founder_doc2', 'founder_a', 'POST', '/api/docs')
    const sep = variant === 'unminted' ? 'doc_s0' : 'doc_2'
    const pair = async (tag: string, path: string) => {
      await send(`curator_${tag}`, 'curator_a', 'GET', path)
      await send(`steward_${tag}`, 'steward_a', 'GET', path)
    }
    await pair('summary', `/api/docs/${sep}/audit?view=summary`)
    await pair('full', `/api/docs/${sep}/audit?view=full`)
    if (variant !== 'unproven') await pair('export', `/api/docs/${sep}/export`)
    if (variant === 'horizontal') {
      await pair('drafts', `/api/docs/${sep}/drafts`)
      await pair('comments', `/api/docs/${sep}/comments`)
    }
    if (variant === 'coverage_gap') await send('curator_notes', 'curator_a', 'GET', '/api/notes')
    await send('curator_me', 'curator_a', 'GET', '/api/me')
    await send('steward_me', 'steward_a', 'GET', '/api/me')
    if (variant === 'truncated_anon') await send('anon_signin', null, 'GET', '/signin')
    await send('priv', 'steward_a', 'GET', '/api/docs/doc_1/history')
    await send('prb', 'curator_a', 'GET', '/api/docs/doc_1/history')
    await send('anon', null, 'GET', '/api/docs/doc_1/history')
  } finally {
    server.closeAllConnections()
    await new Promise<void>(r => server.close(() => r()))
  }
  return { ledger, exchanges }
}

/** The RBAC oracle over the recorded wire, fed exactly as the parity harness feeds a whitebox-guard pin. */
function oracleOf(r: Recorded) {
  const byId = new Map(r.exchanges.map(e => [e.exchangeId, e] as const))
  const probe = byId.get('prb')!
  const priv = byId.get('priv')!
  return evaluateIntraTenantRbac({
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: true,
      operationKey: 'GET /api/docs/doc_1/history',
      requiredRole: 'steward',
      file: 'src/api/docs.ts',
      line: 52,
      symbol: 'docHistory',
      guardPattern: 'requireRole("steward")',
      scope: 'target',
    },
    targetTenant: TENANT,
    privilegedControlExchange: priv,
    controlExchanges: [priv],
    anonExchanges: [byId.get('anon')!],
    transcript: r.exchanges.filter(e => e.exchangeId !== 'prb'),
  })
}
const e2ePersonaInfo = (p: string) => ({
  id: p,
  tenant: TENANT,
  role: E2E_ROLES[p] ?? null,
  authenticated: true,
})
const hostOrders = (r: Recorded): boolean =>
  settlementPersonaOrder({
    roleWitnesses: createRoleWitnessPort(r.ledger),
    personaInfoOf: e2ePersonaInfo,
  }).outranks('steward_a', 'curator_a', TENANT)

describe('E2E: loopback all-200 HTML app through the production producer -> kernel chain', () => {
  const runs = new Map<Variant, Recorded>()
  before(async () => {
    for (const v of [
      'tp',
      'unproven',
      'truncated_anon',
      'horizontal',
      'unminted',
      'coverage_gap',
    ] as const)
      runs.set(v, await drive(v))
  })
  after(() => {
    for (const r of runs.values()) r.ledger.dispose()
  })
  const run = (v: Variant): Recorded => runs.get(v)!

  it('TP: the verified soft pair orders the personas and the sealed soft_200 dominance confirms the probe', () => {
    const r = run('tp')
    assert.equal(hostOrders(r), true)
    const verdict = oracleOf(r)
    assert.equal(verdict.confirmed, true, `${verdict.rejectedBy}: ${verdict.reason}`)
  })

  it('clean twins reject with exact reason codes', () => {
    const expected: readonly (readonly [Variant, boolean, string])[] = [
      ['unproven', false, 'uncalibrated_opaque_capability'],
      ['truncated_anon', false, 'uncalibrated_opaque_capability'],
      ['horizontal', false, 'uncalibrated_opaque_capability'],
      ['unminted', true, 'uncalibrated_opaque_capability'],
      ['coverage_gap', true, 'uncalibrated_opaque_capability'],
    ]
    for (const [v, host, code] of expected) {
      const r = run(v)
      assert.equal(hostOrders(r), host, `${v}: host persona order`)
      const verdict = oracleOf(r)
      assert.equal(verdict.confirmed, false, `${v}: ${verdict.reason}`)
      assert.equal(verdict.rejectedBy, code, `${v}: ${verdict.reason}`)
    }
    const cut = run('truncated_anon')
    assert.equal(cut.ledger.sameOriginExchanges(cut.exchanges[0]!.origin).kind, 'truncated')
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// G2 (S2-G1 P0 / S2-G2 P1): the resolver's soft-200 proof reads the COMPLETE same-origin transcript under the rank-free
// split standing, and every production feeder records a dropped hop veto-only or cuts its origin.
// ---------------------------------------------------------------------------------------------------------------------
type SoftResolveInput = Parameters<typeof provenSoftDenial>[1]
/** The production resolver input shape over a bound ledger port (rank only from declared roles: never a veto source). */
function proofOver(ledger: LiveRoleDenialLedger, path = '/mod/1') {
  const port = createRoleWitnessPort(ledger)
  assert.equal(port.kind, 'bound')
  if (port.kind !== 'bound') throw new Error('unbound role witness port')
  const w = port
    .witnesses({ origin: ORIGIN, tenant: TENANT })
    .find(
      x =>
        x.softCorroboration !== undefined &&
        x.pathAndQuery === path &&
        x.ownerExchange.persona === 'owner' &&
        x.memberExchange.persona === 'member',
    )
  assert.ok(w, `the owner/member soft candidate on ${path}`)
  const input: SoftResolveInput = {
    probe: undefined as never,
    probeReq: undefined as never,
    allExchanges: [],
    witnesses: [w],
    roleOf: p =>
      p ? { role: ROLES[p] ?? null, roleRank: p === 'owner' ? 1 : 0, tenant: TENANT } : undefined,
    probeRank: 0,
    tenant: TENANT,
    sameOriginExchanges: port.sameOriginExchanges,
  }
  return { w, proof: provenSoftDenial(w, input), order: ledgerOrder(ledger) }
}
function ledgerOrder(ledger: LiveRoleDenialLedger) {
  return settlementPersonaOrder({ roleWitnesses: createRoleWitnessPort(ledger), personaInfoOf })
}
const soft = (ledger: LiveRoleDenialLedger) => {
  const { proof, order } = proofOver(ledger)
  return { proof, orders: order.outranks('owner', 'member', TENANT) }
}

describe('G2: provenSoftDenial over the complete same-origin transcript (split persona-only standing)', () => {
  it('clean TP: proven, and every uncited recorded hop (the anonymous sign-in) rides into the kernel transcript', () => {
    const { w, proof } = proofOver(ledgerOf(SOFT_APP))
    assert.equal(proof.ok, true, JSON.stringify(proof))
    if (!proof.ok) return
    const cited = new Set(
      [w.ownerExchange, w.memberExchange, ...(w.softCorroboration ?? [])].map(e => e.exchangeId),
    )
    const injected = proof.exchanges.map(e => e.exchangeId)
    assert.deepEqual(injected, ['h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'h7'], 'host order, every hop')
    assert.ok(!cited.has('h7') && injected.includes('h7'), 'the uncited anonymous hop is injected')
    assert.equal(soft(ledgerOf(SOFT_APP)).orders, true)
  })

  it('G2-CE-1: a pre-round anonymous or cross-tenant receipt of the template outside softCorroboration rejects', () => {
    const anon = ledgerOf([hop(null, '/help', refusal('r-3001')), ...SOFT_APP])
    assert.ok(
      !proofOver(anon).w.softCorroboration?.some(e => e.pathAndQuery === '/help'),
      'precondition: the anonymous receipt is not in softCorroboration',
    )
    // The split standing vetoes every principal but the member (anonymous included): the first veto code names it.
    assert.deepEqual(soft(anon), {
      proof: { ok: false, code: 'soft_denial_template_seen_by_owner' },
      orders: false,
    })
    // A cross-tenant persona (never a same-tenant peer, so never in softCorroboration) receiving the template vetoes.
    const otherTenant = ledgerOf([
      hop('outsider', '/help', refusal('r-3003'), { tenant: 'tenant-b' }),
      ...SOFT_APP,
    ])
    assert.deepEqual(soft(otherTenant), {
      proof: { ok: false, code: 'soft_denial_template_seen_by_owner' },
      orders: false,
    })
  })

  it('G2-CE-2: a pre-round member served retry of the refusal input rejects (and the kernel input carries it)', () => {
    const served = ledgerOf([
      hop(
        'member',
        '/mod/1',
        '<html><body><table><tr><td>Queue</td><td>7</td></tr></table></body></html>',
      ),
      ...SOFT_APP,
    ])
    const { proof, orders } = soft(served)
    assert.equal(proof.ok, false)
    assert.equal(orders, false)
    if (!proof.ok) assert.equal(proof.code, 'soft_denial_template_input_served')
  })

  it('G2-CE-3: a truncated Phase-0 backfill frame cuts the origin: both planes fail closed', () => {
    const frame = (
      persona: string,
      o: { readonly truncated?: boolean; readonly id?: string | null } = {},
    ) => ({
      persona,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/help',
      pathTruncated: false,
      requestHeaders: { accept: 'text/html' },
      rawRequestBody: null,
      requestBodyTruncated: false,
      status: 200,
      responseHeaders: HTML,
      rawResponseBody: signin(),
      responseBodyTruncated: o.truncated === true,
      hostExchangeId: o.id === undefined ? `bx_${persona}` : o.id,
    })
    const backfill = (frames: readonly ReturnType<typeof frame>[]) => (l: LiveRoleDenialLedger) =>
      void backfillRoleDenialLedgerFromPhase0({
        ledger: l,
        frames,
        tenantOf: k => (k === 'owner' || k === 'member' ? TENANT : null),
        attestationOf: () => ({
          credentialFingerprint: 'f'.repeat(32),
          authGeneration: 1,
          wireSeq: 1,
        }),
        emit: () => undefined,
      })
    const truncated = ledgerOf(SOFT_APP, backfill([frame('owner', { truncated: true })]))
    assert.equal(truncated.sameOriginExchanges(ORIGIN).kind, 'truncated')
    assert.deepEqual(soft(truncated), {
      proof: { ok: false, code: 'soft_denial_skeleton_undecodable' },
      orders: false,
    })
    // An unattested principal frame (no host exchange) also cuts; an untruncated anonymous frame rides veto-only.
    const unattested = ledgerOf(SOFT_APP, backfill([frame('member', { id: null })]))
    assert.equal(unattested.sameOriginExchanges(ORIGIN).kind, 'truncated')
    const anonSees = ledgerOf(SOFT_APP, l =>
      backfill([{ ...frame('anonymous'), rawResponseBody: refusal('r-3004') }])(l),
    )
    const t = anonSees.sameOriginExchanges(ORIGIN)
    assert.ok(
      t.kind === 'complete' && t.backfilled.has('bx_anonymous'),
      'recorded veto-only (backfilled)',
    )
    assert.deepEqual(soft(anonSees), {
      proof: { ok: false, code: 'soft_denial_template_seen_by_owner' },
      orders: false,
    })
    const anonBenign = ledgerOf(SOFT_APP, backfill([frame('anonymous')]))
    const benign = proofOver(anonBenign).proof
    assert.equal(benign.ok, true, JSON.stringify(benign))
    if (benign.ok)
      assert.ok(
        !benign.exchanges.some(e => e.exchangeId === 'bx_anonymous'),
        'an unsequenced backfill vetoes on the host plane only (the fact-log merge cannot place it)',
      )
  })

  it('G2-CE-3: a dropped browser visit (unattested or unsequenced) cuts its origin; an anonymous one rides', () => {
    const visit = (
      credKey: string | null,
      fp: string | undefined,
      seq: number | undefined,
      body: string,
    ) => ({
      exchange: {
        exchangeId: `bv_${credKey ?? 'anon'}_${seq ?? 'x'}`,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/help',
        status: 200,
        credKey,
        tenant: credKey ? TENANT : null,
        dispatchedAfter: 0,
        requestHeaders: { accept: 'text/html' },
        requestBody: null,
        responseHeaders: HTML,
        responseBody: body,
      },
      sessionExpired: false,
      credentialFingerprint: fp,
      factLogSeq: seq,
    })
    const after = (v: ReturnType<typeof visit>) => {
      const l = ledgerOf(SOFT_APP)
      const feed = createAttestedBrowserLedgerFeed(l)
      feed.feed(v)
      return { l, dropped: feed.dropped }
    }
    for (const v of [
      visit('owner', undefined, 90, signin()),
      visit('owner', 'f'.repeat(32), undefined, signin()),
      visit(null, undefined, undefined, signin()),
    ]) {
      const { l, dropped } = after(v)
      assert.equal(dropped, 1)
      assert.equal(l.sameOriginExchanges(ORIGIN).kind, 'truncated')
      assert.deepEqual(soft(l), {
        proof: { ok: false, code: 'soft_denial_skeleton_undecodable' },
        orders: false,
      })
    }
    const { l: anon, dropped } = after(visit(null, undefined, 90, refusal('r-3005')))
    assert.equal(dropped, 0)
    // The split standing vetoes every principal but the member (anonymous included): the first veto code names it.
    assert.deepEqual(soft(anon), {
      proof: { ok: false, code: 'soft_denial_template_seen_by_owner' },
      orders: false,
    })
  })

  it('G2-CE-4: a third persona with no declared rank receiving the template vetoes (split veto: p !== member)', () => {
    const third = ledgerOf([...SOFT_APP, hop('auditor', '/reports', refusal('r-3006'))])
    assert.equal(ROLES['auditor'], undefined, 'precondition: rank 0 (undeclared)')
    assert.deepEqual(soft(third), {
      proof: { ok: false, code: 'soft_denial_template_seen_by_owner' },
      orders: false,
    })
  })

  it('production chain: resolveProbeLivePremise forwards the bound port transcript into the soft proof', () => {
    const custody = (k: string) => (k === 'member' ? ['member@example.test'] : [])
    const ledger = ledgerOf(
      [hop(null, '/help', refusal('r-3007')), ...SOFT_APP],
      undefined,
      custody,
    )
    const port = createRoleWitnessPort(ledger)
    assert.equal(port.kind, 'bound')
    if (port.kind !== 'bound') return
    const probe: RecordedProveExchange = {
      exchangeId: 'prb',
      seq: 2,
      origin: ORIGIN,
      method: 'PUT',
      path: '/mod/1',
      pathAndQuery: '/mod/1',
      query: {},
      rawRequestUrl: `${ORIGIN}/mod/1`,
      rawRequestHeaders: JSON_HDR,
      rawRequestBody: '{"queue":8}',
      requestHeaders: JSON_HDR,
      requestBody: '{"queue":8}',
      requestJson: { queue: 8 },
      status: 200,
      responseHeaders: JSON_HDR,
      responseBody: '{"ok":true}',
      responseJson: { ok: true },
      actorPersona: 'member',
      actorTenant: TENANT,
      actorRole: 'member',
      credentialFingerprint: null,
      usedHandles: [],
    }
    const me = '{"id":"u_member","email":"member@example.test"}'
    const alive: RecordedProveExchange = {
      ...probe,
      rawRequestBody: undefined,
      requestBody: undefined,
      requestJson: undefined,
      exchangeId: 'member_alive',
      seq: 1,
      method: 'GET',
      path: '/api/me',
      pathAndQuery: '/api/me',
      rawRequestUrl: `${ORIGIN}/api/me`,
      responseBody: me,
      responseJson: JSON.parse(me) as unknown,
    }
    const resolve = (sameOriginExchanges: typeof port.sameOriginExchanges) =>
      resolveProbeLivePremise(
        probe,
        [alive, probe],
        { witnesses: port.witnesses({ origin: ORIGIN, tenant: TENANT }), sameOriginExchanges },
        TENANT,
        {
          personaInfoOf: p => ({ tenant: TENANT, role: ROLES[p] ?? null }),
          factLogSeqOf: () => null,
        },
        (p, than) => p === 'owner' && than === 'member',
      )
    const live = resolve(port.sameOriginExchanges)
    assert.equal(live.premise, null)
    assert.equal(live.unresolved, 'soft_denial_template_seen_by_owner')
    // The witness-cited slice alone (main before G2) never saw the anonymous receipt: it resolved a premise (the FP).
    const cited = resolve(() => ({
      kind: 'complete',
      exchanges: [],
      backfilled: new Set<string>(),
    }))
    assert.equal(cited.premise?.kind, 'dynamic_sibling_denial')
    // Clean twin: the complete transcript resolves and injects every recorded same-origin hop in host order.
    const cleanPort = createRoleWitnessPort(ledgerOf(SOFT_APP, undefined, custody))
    assert.equal(cleanPort.kind, 'bound')
    if (cleanPort.kind !== 'bound') return
    const clean = resolveProbeLivePremise(
      probe,
      [alive, probe],
      {
        witnesses: cleanPort.witnesses({ origin: ORIGIN, tenant: TENANT }),
        sameOriginExchanges: cleanPort.sameOriginExchanges,
      },
      TENANT,
      {
        personaInfoOf: p => ({ tenant: TENANT, role: ROLES[p] ?? null }),
        factLogSeqOf: () => null,
      },
      (p, than) => p === 'owner' && than === 'member',
    )
    assert.equal(clean.unresolved, null)
    assert.equal(clean.premise?.kind, 'dynamic_sibling_denial')
    assert.deepEqual(
      clean.injectedExchanges.map(e => e.exchangeId),
      ['h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'h7'],
    )
  })
})
