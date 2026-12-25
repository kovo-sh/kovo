/**
 * Rung-1 (<5s, `$0`, loopback-free) pins for the C93 M4 RBAC causal-arm broker and fresh-proof peer retarget, judged by
 * the UNTOUCHED kernel:
 *   - markup `memberAlive` triad: an id-free SSR self read that anchors nothing alone gets ONE outranking-peer read and
 *     ONE second probe-persona read of the same page (`coding_prove.rbac.markup_alive_triad_sent`), then the live
 *     premise re-resolves on the stable differential custody leaf -> CONFIRMED (vulnerable twin);
 *   - stable-CSRF clean twin: the same `/account` page whose only per-principal stable value is the session's
 *     anti-forgery token (even when custody holds it) never anchors the actor -> rejected (0 FP);
 *   - broker-jar session secrets (`Set-Cookie`, harvested CSRF tokens, same-form hidden inputs) are excluded custody;
 *   - `retargetPeerTenancy`: a pivoting rejection retargets only on bound peer owner custody; the fresh proof input fixes
 *     the tenancy oracle + mode for both rounds and never chains from a tenancy proof.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { describe, it } from 'node:test'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  LiveRoleDenialLedger,
  type LiveRoleDenialExchange,
} from '../src/server/engine/live-role-denial-ledger.ts'
import { freshPeerTenancyProofOf } from '../src/server/verify/coding-prove/oracles/intra-tenant-rbac/tenant-wide.variant.ts'
import {
  rbacRoundResultOf,
  retargetPeerTenancy,
} from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { sessionSecretValuesOf } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import type { RbacMemberAlivePort } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import { type ProveRbacSettlementResult } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import type { AliveProbeRequest } from '../src/server/verify/coding-prove/prove-rbac-replay-peers.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RolePremisePeerPivot } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  preRoundFactLogTestSeq,
  sequentialRoundHostOrder,
} from './helpers/prove-host-test-ports.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'

const ORIGIN = 'http://127.0.0.1:4313'
const ENTITY = '/api/projects/prj-owner-77'
const SETTINGS = `${ENTITY}/settings`
const MARK = 'kovo_rb_c93m4a0b1c2d3e4f5061728394a5'
const ACCOUNT = '/account'
const ME = { id: 'usr-member-7', email: 'member@example.test' }
const STABLE_TOKEN = 'Q2xlYW5Ud2luU3RhYmxlU2Vzc2lvbkNzcmZUb2tlbg'
const personas = [
  { id: 'owner', tenant: 'tenant-a', role: 'admin' },
  { id: 'member', tenant: 'tenant-a', role: 'member' },
]
const infoOf = (p: string) => personas.find(x => x.id === p) ?? { id: p, tenant: null, role: null }

/** SSR `/account` page: a per-session-stable anti-forgery form token plus (vulnerable twin only) the user's email. */
const accountPage = (who: string, withEmail: boolean): string =>
  '<html><body><form method="post" action="/account">' +
  `<input type="hidden" name="_token" value="${STABLE_TOKEN}-${who}">` +
  '<button>Save</button></form>' +
  (withEmail ? `<p class="who">${who}@example.test</p>` : '<p class="who">Your account</p>') +
  '</body></html>'

function ex(
  exchangeId: string,
  seq: number,
  actorPersona: string,
  method: string,
  path: string,
  status: number,
  body: unknown,
  extra: { roleTag?: string; reqBody?: unknown; html?: string } = {},
): RecordedProveExchange {
  const anon = actorPersona === 'anonymous'
  const requestBody = extra.reqBody === undefined ? undefined : JSON.stringify(extra.reqBody)
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: requestBody,
    requestHeaders: { accept: extra.html ? 'text/html' : 'application/json' },
    requestBody,
    requestJson: extra.reqBody,
    status,
    responseHeaders: { 'content-type': extra.html ? 'text/html' : 'application/json' },
    responseBody: extra.html ?? JSON.stringify(body),
    responseJson: extra.html ? undefined : body,
    actorPersona,
    actorTenant: anon ? null : 'tenant-a',
    actorRole: anon ? null : (infoOf(actorPersona).role ?? null),
    credentialFingerprint: anon ? null : `fp-${actorPersona}`,
    usedHandles: [],
    ...(extra.roleTag ? { roleTag: extra.roleTag } : {}),
  } as RecordedProveExchange
}

/**
 * The round carries the owner/member sibling denial pair (recorded by the ledger under the same ids) after the member's
 * JSON self read, so no post-denial liveness read exists. The ledger's alive target is the SSR `/account` page.
 */
async function markupScenario(page: 'vulnerable' | 'stable_csrf_clean_twin') {
  const custody: Readonly<Record<string, readonly string[]>> = {
    owner: ['owner@example.test'],
    member:
      page === 'vulnerable'
        ? ['member@example.test']
        : // A learned custody value that is really the session's stable anti-forgery token.
          [`${STABLE_TOKEN}-member`.toLowerCase()],
  }
  const ledger = new LiveRoleDenialLedger({ custodyOf: k => custody[k] ?? [] })
  const live = (id: string, who: string, o: Partial<LiveRoleDenialExchange>) =>
    ledger.recordExchange({
      dispatchedAfter: ledger.dispatchOrder(),
      exchangeId: id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: ENTITY,
      status: 200,
      credKey: who,
      tenant: 'tenant-a',
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'prj-owner-77', name: 'roadmap' }),
      attestedAuthHeaders: ['cookie'],
      sessionGeneration: `gen-${who}`,
      ...o,
    })
  const round: RecordedProveExchange[] = []
  const s = () => round.length + 1
  /** One in-round read the ledger records too (same fact-log id: the round keeps its own copy). */
  const read = (id: string, who: string, path: string, status: number, body: unknown) => {
    const hop = ex(id, s(), who, 'GET', path, status, body)
    round.push(hop)
    live(id, who, { pathAndQuery: path, status, responseBody: hop.responseBody })
  }
  // The member's own JSON record read BEFORE the in-round denial: the kernel's same-credential record binding of a
  // markup alive, never the post-denial liveness read the resolver needs.
  read('r-me', 'member', '/api/me', 200, page === 'vulnerable' ? ME : { id: 'usr-member-7' })
  read('r-own', 'owner', ENTITY, 200, { id: 'prj-owner-77', name: 'roadmap' })
  read('r-mem', 'member', ENTITY, 403, { error: 'forbidden' })
  const priv = { roleTag: 'privilegedControl', reqBody: { title: 'owner-set' } }
  round.push(ex('r-priv', s(), 'owner', 'PUT', SETTINGS, 200, { ok: true }, priv))
  const before = { id: 'prj-owner-77', title: 'owner-set' }
  round.push(ex('r-before', s(), 'owner', 'GET', ENTITY, 200, before, { roleTag: 'beforeRead' }))
  const probe = { roleTag: 'probe', reqBody: { title: MARK } }
  round.push(ex('r-probe', s(), 'member', 'PUT', SETTINGS, 200, { ok: true }, probe))
  const anon = { reqBody: { title: 'owner-set' } }
  round.push(ex('r-anon', s(), 'anonymous', 'PUT', SETTINGS, 401, { error: 'unauth' }, anon))
  const after = { id: 'prj-owner-77', title: MARK }
  round.push(ex('r-after', s(), 'owner', 'GET', ENTITY, 200, after, { roleTag: 'afterRead' }))
  const sent: AliveProbeRequest[] = []
  const bound = createRoleWitnessPort(ledger)
  assert.equal(bound.kind, 'bound')
  if (bound.kind !== 'bound') throw new Error('unbound ledger port')
  const roleWitnesses = { ...bound, aliveProbeTarget: () => ACCOUNT }
  const memberAlive: RbacMemberAlivePort = {
    kind: 'bound',
    budgetMs: () => 5_000,
    send: async req => {
      sent.push(req)
      // The round dispatch records every brokered read into the round transcript (as `dispatchExchange` does).
      const html = accountPage(req.credKey, page === 'vulnerable')
      const hop = ex(
        `r-alive-${sent.length}`,
        s(),
        req.credKey,
        'GET',
        req.pathAndQuery,
        200,
        null,
        {
          html,
        },
      )
      round.push(hop)
      return {
        exchangeId: hop.exchangeId,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: req.pathAndQuery,
        persona: req.credKey,
        status: 200,
        responseHeaders: { 'content-type': 'text/html' },
        responseBody: html,
        timestampMs: 1,
      }
    },
  }
  const counters = new Map<string, number>()
  const windows: string[] = []
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createProveHostKernel(),
      personas,
      personaInfoOf: infoOf,
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses,
      ensureAnonControl: async () => undefined,
      scriptGuardAnchor: null,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
      onCounter: (k: string, d = 1) => void counters.set(k, (counters.get(k) ?? 0) + d),
      hostOrder: sequentialRoundHostOrder(() => round),
      factLogSeqOf: preRoundFactLogTestSeq(() => round),
      memberAlive,
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: (_window, mode) => {
        windows.push(mode)
        return { kind: 'single_worker_transcript', reason: 'test_no_fact_log' }
      },
    },
    round,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    markerMintForTest(MARK),
    [],
  )
  return { out, counters, sent, windows }
}

describe('C93 M4 custody-filtered 3-read SSR memberAlive triad', () => {
  it('vulnerable twin: alive read + outranking peer read + second self read anchor the email -> CONFIRMED', async () => {
    const { out, counters, sent, windows } = await markupScenario('vulnerable')
    assert.deepEqual(
      sent.map(r => [r.credKey, r.pathAndQuery, r.followRedirects, r.disableAutoReauth]),
      [
        ['member', ACCOUNT, false, true],
        ['owner', ACCOUNT, false, true],
        ['member', ACCOUNT, false, true],
      ],
    )
    assert.ok(sent.every(r => r.quiesceMode === 'EXCLUSIVE_PROVE'))
    assert.deepEqual(
      sent.slice(1).map(r => r.completion.length),
      [0, 0],
      'the triad replays nothing',
    )
    assert.equal(counters.get('coding_prove.rbac.member_alive_probe.alive'), 1)
    assert.equal(counters.get('coding_prove.rbac.markup_alive_triad_sent'), 1)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
    assert.equal(counters.get('coding_prove.rbac.live_denial_alive.round'), 1)
    // Decoded-operation quiesce: a PUT JSON write decodes as a write operation.
    assert.deepEqual(windows, ['write'])
  })

  it('stable-CSRF clean twin: a per-session-stable form token never anchors the actor (0 FP)', async () => {
    const { out, counters, sent } = await markupScenario('stable_csrf_clean_twin')
    assert.equal(sent.length, 3, 'the triad still goes out; only the anchor is refused')
    assert.equal(counters.get('coding_prove.rbac.markup_alive_triad_sent'), 1)
    assert.equal(out.confirmed, false, `${out.reasonCode}: ${out.hint}`)
    // The host never builds a premise anchored on the session token (the kernel's record binding is a second wall).
    assert.equal(out.reasonCode, 'missing_role_restriction_premise', String(out.hint))
    assert.match(out.hint ?? '', /unresolved=missing_actor_subject/)
    assert.equal(counters.get('coding_prove.rbac.live_denial_witness_recorded'), undefined)
    assert.ok((counters.get('coding_prove.rbac.custody_session_secret_excluded') ?? 0) > 0)
  })
})

describe('sessionSecretValuesOf: broker-jar session secrets never anchor custody', () => {
  it('collects Set-Cookie values, harvested anti-forgery tokens, CSRF headers and same-form hidden inputs', () => {
    const secrets = sessionSecretValuesOf([
      {
        responseHeaders: {
          'Set-Cookie': 'sid=Sess-ABC; Path=/; HttpOnly\nxsrf="Quoted-Tok"; Path=/',
          'X-CSRF-Token': 'Hdr-Tok',
          'content-type': 'text/html',
        },
        responseBody:
          '<meta name="csrf-token" content="Meta-Tok"><form><input type="hidden" name="nonce" ' +
          'value="Form-Nonce"><input name="email" value="member@example.test"></form>' +
          '<input type="hidden" name="outside" value="Not-A-Form-Slot">',
      },
      { setCookies: ['remember=Rem-1; Max-Age=60'] },
    ])
    for (const v of ['sess-abc', 'quoted-tok', 'hdr-tok', 'meta-tok', 'form-nonce', 'rem-1'])
      assert.ok(secrets.has(v), v)
    assert.equal(
      secrets.has('member@example.test'),
      false,
      'a visible form value is no session secret',
    )
    assert.equal(
      secrets.has('not-a-form-slot'),
      false,
      'a hidden input outside a form is no jar slot',
    )
  })
})

describe('C93 M4 fresh-proof peer tenancy retarget', () => {
  const pivot: RolePremisePeerPivot = {
    route: 'cross_tenant_write',
    mode: 'write',
    peers: ['alice'],
  }
  /** A `missing_role_restriction_premise` verdict carrying `peerPivot` as its typed gap fact. */
  const gap = (peerPivot: RolePremisePeerPivot | null): ProveRbacSettlementResult => ({
    confirmed: false,
    pathTemplate: SETTINGS,
    failedStage: 'missing_role_restriction_premise',
    reasonCode: 'missing_role_restriction_premise',
    hint: 'gap',
    facts: {
      kind: 'role_premise_gap',
      probeMethod: 'PUT',
      probeIsReadOperation: false,
      probePath: SETTINGS,
      probePersona: 'alice',
      denialWitnessCount: 1,
      unresolved: 'owner_does_not_outrank_probe',
      writeDenialWitnesses: 0,
      writeDenialRoutes: [],
      autoGuardUnresolved: null,
      peerPivot,
      crossTenantPivot: null,
      aliveProbe: { kind: 'not_probed' },
    },
  })
  const rejected = gap(null)
  const names: string[] = []
  const count = (n: string) => void names.push(n)

  it('bound peer owner custody (the peer owns the victim canary): retarget_peer_tenancy', () => {
    const verdict = gap(pivot)
    const outcome = retargetPeerTenancy(
      verdict,
      [{ kind: 'victimCanary', ownerPersona: 'alice' as never }],
      count,
    )
    assert.equal(outcome.kind, 'retarget_peer_tenancy')
    const result = rbacRoundResultOf(outcome)
    assert.deepEqual(result.peerRetarget, {
      route: 'cross_tenant_write',
      mode: 'write',
      peerOwner: 'alice',
    })
    // The round's own verdict is never re-judged: it stands exactly as the RBAC kernel settled it.
    assert.deepEqual(
      { ...result, peerRetarget: undefined },
      { ...verdict, peerRetarget: undefined },
    )
    assert.ok(names.includes('coding_prove.rbac.peer_tenancy_retarget_planned'))
  })

  it('clean twins: no pivot, an unowned / mutation-only mint, or a non-peer owner never retarget', () => {
    const cases = [
      { pivot: null, mints: [{ kind: 'victimCanary' as const, ownerPersona: 'alice' as never }] },
      { pivot, mints: [{ kind: 'victimCanary' as const }] },
      { pivot, mints: [{ kind: 'mutationCanary' as const, ownerPersona: 'alice' as never }] },
      { pivot, mints: [{ kind: 'victimCanary' as const, ownerPersona: 'carol' as never }] },
    ]
    for (const c of cases) {
      const outcome = retargetPeerTenancy(gap(c.pivot), c.mints, count)
      assert.equal(outcome.kind, 'settled')
      assert.equal(rbacRoundResultOf(outcome).peerRetarget, undefined)
    }
    const confirmed: ProveRbacSettlementResult = {
      ...gap(pivot),
      confirmed: true,
      reasonCode: 'kernel_confirmed',
    }
    assert.equal(retargetPeerTenancy(confirmed, cases[0]!.mints, count).kind, 'settled')
  })

  it('the fresh proof fixes the tenancy oracle + mode for both rounds and never chains', () => {
    const r1 = {
      ...rejected,
      peerRetarget: { route: 'cross_tenant_read', mode: 'read' as const, peerOwner: 'alice' },
    }
    const called = {
      oracle: 'intra_tenant_rbac',
      script: 'kovo.http(...)',
      mode: 'write',
      rolePremise: { kind: 'x' },
      guardAnchor: { anchor: 'a.ts:1', scope: 'target' as const },
    }
    const fresh = freshPeerTenancyProofOf(called, r1, count)
    assert.deepEqual(fresh, { oracle: 'cross_tenant_read', script: 'kovo.http(...)', mode: 'read' })
    assert.ok(names.includes('coding_prove.rbac.peer_tenancy_retargeted'))
    // A tenancy proof never retargets again; a confirmed / un-pivoted round never retargets.
    assert.equal(
      freshPeerTenancyProofOf({ ...called, oracle: 'cross_tenant_read' }, r1, count),
      null,
    )
    assert.equal(freshPeerTenancyProofOf(called, rejected, count), null)
  })
})
