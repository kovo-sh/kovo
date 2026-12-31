/**
 * PGI W0-5 Rung-1 guard (<5s, $0, zero LLM): the self-grant / resource-RBAC seam carries typed, ordered, cited host
 * facts end to end, never a raw boolean twin flag or an unordered principal list.
 *   - kernel: the `r305-self-grant-twin-id-fp` parity pins (a method-overridden third-party read naming the twin's DB
 *     id stages the twin; the prior-run veto cites its grant exchange; an unordered ledger is malformed), plus the
 *     shared `prior-grant-epoch.ts` helpers;
 *   - host ledger: `priorRunGrantEpochFacts` is in host open order, cites the grant that first opened each epoch, and
 *     keeps it through re-open and quarantine;
 *   - twin attestation: `attestTwinFreshness` refutes a twin a foreign write names by its numeric DB self identity
 *     (write method, `_method` query / body, override header, non-credential header), cites the exchange, and stays
 *     `unattested` when the DB self identity was not read; the plain read of the twin stays fresh;
 *   - settlement: only a `fresh` attestation whose self-identity read is the twin's own (and not principal_a's) reaches
 *     the kernel; a confirmed grant opens the principal's epoch citing `M`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  evaluateSelfRoleGrant,
  type SelfRoleGrantInput,
} from '../src/server/kernel/oracles/self-role-grant.ts'
import {
  priorGrantEpochsWellFormed,
  priorGrantEpochVeto,
} from '../src/server/kernel/support/prior-grant-epoch.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  OriginStateEpochLedger,
  originStateEpochLedgerOf,
  pinRestoreVerificationSlot,
  principalEpochLedgerOf,
  priorRunGrantEpochFacts,
} from '../src/server/verify/coding-prove/prove-origin-state-epoch.ts'
import {
  settleSelfRoleGrant,
  type PrincipalCustodyAnchor,
  type SelfGrantObservations,
  type TwinFreshnessAttestation,
} from '../src/server/verify/coding-prove/prove-self-grant-settlement.ts'
import {
  attestTwinFreshness,
  type TwinFreshnessFacts,
  type TwinRunLogExchange,
} from '../src/server/verify/coding-prove/prove-twin-freshness.ts'
import { replayingKis } from './helpers/self-grant-kis-replay.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
interface C59Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: SelfRoleGrantInput
}
const pinFile = JSON.parse(
  readFileSync(join(CORPUS, 'r305-self-grant-twin-id-fp.json'), 'utf8'),
) as { id: string; side: string; c59Pins: C59Pin[] }
const pin = (id: string): C59Pin => pinFile.c59Pins.find(p => p.id === id)!

describe('kernel: r305-self-grant-twin-id-fp parity pins', () => {
  test('the case is an fp pin with rejecting variants and clean twins', () => {
    assert.equal(pinFile.side, 'fp')
    const sides = new Set(pinFile.c59Pins.map(p => p.side))
    assert.deepEqual([...sides].sort(), ['fp', 'tp'])
  })
  for (const p of pinFile.c59Pins)
    test(`${p.id} (${p.side})`, () => {
      const v = evaluateSelfRoleGrant(p.input)
      assert.equal(v.confirmed, p.side === 'tp', `${String(v.rejectedBy)}: ${v.reason}`)
      assert.equal(v.rejectedBy, p.expectedRejectedBy)
    })
  test('the prior-run veto cites the grant exchange that opened the epoch', () => {
    const v = evaluateSelfRoleGrant(pin('twin-open-grant-epoch-cited').input)
    assert.equal(v.reason, 'prior_run_grant_veto: run-wide grant g_prior_round_m')
  })
  test('each method-override variant differs from the clean twin only in its override carrier', () => {
    const clean = pin('clean-twin-owner-plain-read-of-twin').input.transcript[0]!
    for (const id of [
      'owner-get-method-override-query-names-twin-db-id',
      'owner-get-override-header-names-twin-db-id',
      'owner-get-form-body-method-names-twin-db-id',
    ]) {
      const x = pin(id).input.transcript[0]!
      assert.equal(x.exchangeId, clean.exchangeId)
      assert.equal(x.method, 'GET')
      assert.equal(x.actorPersona, clean.actorPersona)
      assert.equal(x.responseBody, clean.responseBody)
    }
  })
})

describe('kernel: prior-grant-epoch helpers', () => {
  const f = (principal: string, grantExchangeId: string, openOrdinal: number) => ({
    principal,
    grantExchangeId,
    openOrdinal,
  })
  test('well formed only when strictly ascending in host open order with cited grants', () => {
    assert.equal(priorGrantEpochsWellFormed([]), true)
    assert.equal(priorGrantEpochsWellFormed([f('a', 'g1', 1), f('b', 'g2', 5)]), true)
    assert.equal(priorGrantEpochsWellFormed([f('a', 'g1', 5), f('b', 'g2', 1)]), false)
    assert.equal(priorGrantEpochsWellFormed([f('a', 'g1', 1), f('b', 'g2', 1)]), false)
    assert.equal(priorGrantEpochsWellFormed([f('a', '', 1)]), false)
    assert.equal(priorGrantEpochsWellFormed([f('  ', 'g1', 1)]), false)
    assert.equal(priorGrantEpochsWellFormed(['alice']), false)
    assert.equal(priorGrantEpochsWellFormed([{ principal: 'a', grantExchangeId: 'g' }]), false)
  })
  test('the veto is the first epoch in host order naming any principal (trimmed, case-folded)', () => {
    const facts = [f('mia', 'g1', 1), f('Alice', 'g2', 2), f('pat', 'g3', 3)]
    assert.equal(priorGrantEpochVeto(facts, ['pat', ' alice ']), facts[1])
    assert.equal(priorGrantEpochVeto(facts, ['noah']), null)
    assert.equal(priorGrantEpochVeto([], ['alice']), null)
  })
})

describe('host ledger: ordered, cited prior-run grant epochs', () => {
  const ORIGIN = 'http://127.0.0.1:4410'
  const ANCHOR: PrincipalCustodyAnchor = {
    kind: 'principal_self_identity',
    path: ['id'],
    value: 'u_alice',
  }
  const fakeCore = () => ({ onCounter: () => undefined }) as unknown as ProveHostCore
  test('facts are in open order and keep the citation of the grant that first opened them', () => {
    const core = fakeCore()
    principalEpochLedgerOf(originStateEpochLedgerOf(core), 'pat').invalidatePrincipalEpoch(
      { ...ANCHOR, value: 'u_pat' },
      ORIGIN,
      'm_pat',
    )
    principalEpochLedgerOf(originStateEpochLedgerOf(core), 'alice').invalidatePrincipalEpoch(
      ANCHOR,
      ORIGIN,
      'm_alice',
    )
    principalEpochLedgerOf(originStateEpochLedgerOf(core), 'pat').invalidatePrincipalEpoch(
      { ...ANCHOR, value: 'u_pat' },
      ORIGIN,
      'm_pat_again',
    )
    assert.deepEqual(priorRunGrantEpochFacts(originStateEpochLedgerOf(core), ORIGIN), [
      { principal: 'pat', grantExchangeId: 'm_pat', openOrdinal: 1 },
      { principal: 'alice', grantExchangeId: 'm_alice', openOrdinal: 2 },
    ])
    assert.equal(
      priorGrantEpochsWellFormed(priorRunGrantEpochFacts(originStateEpochLedgerOf(core), ORIGIN)),
      true,
    )
    assert.deepEqual(
      priorRunGrantEpochFacts(originStateEpochLedgerOf(core), 'http://127.0.0.1:4411'),
      [],
    )
  })
  test('a restore ticket and a quarantine keep the first citation and ordinal', async () => {
    const counters: string[] = []
    const ledger = new OriginStateEpochLedger(n => void counters.push(n))
    ledger.open(ORIGIN, 'mia', null, 'g_mia')
    ledger.open(ORIGIN, 'alice', ANCHOR, 'm_alice')
    const deferred: Array<() => unknown> = []
    pinRestoreVerificationSlot({ deferred })
    const gate = { exchangeId: 'g_alice', path: '/gate', actorPersona: 'alice', status: 200 }
    const probe = {
      principal: 'alice',
      persona: 'alice',
      gate,
      deniedStatus: 403,
      alive: null,
      grantExchangeId: 'g_alice',
    }
    // The re-probe still serves `G`: the restore failed and the key is quarantined.
    ledger.scheduleRestoreVerification(
      deferred,
      ORIGIN,
      [probe] as never,
      async () => gate as never,
    )
    for (const cleanup of [...deferred].reverse()) await cleanup()
    assert.ok(counters.includes('coding_prove.state_epoch.quarantined.gate_still_served'))
    assert.deepEqual(
      ledger.openEpochs(ORIGIN).map(e => [e.principal, e.grantExchangeId, e.openOrdinal]),
      [
        ['mia', 'g_mia', 1],
        ['alice', 'm_alice', 2],
      ],
    )
  })
})

describe('host: attestTwinFreshness over the run fact log', () => {
  const log = (
    id: string,
    actor: string,
    method: string,
    pathAndQuery: string,
    o: { headers?: Record<string, string>; body?: string } = {},
  ): TwinRunLogExchange => ({
    exchangeId: id,
    actor,
    method,
    pathAndQuery,
    requestHeaders: o.headers ?? {},
    rawRequestBody: o.body ?? null,
  })
  const facts = (over: Partial<TwinFreshnessFacts> = {}): TwinFreshnessFacts => ({
    twin: { persona: 'pat', authenticated: true, custodyId: 'persona-pat' },
    openEpochs: [],
    runLog: [log('t_probe', 'pat', 'PATCH', '/api/me')],
    round: [{ exchangeId: 't_probe', seq: 9 }],
    twinProbeSeq: 9,
    selfIdentity: { exchangeId: 't_self', value: '42' },
    ...over,
  })
  const withPrior = (x: TwinRunLogExchange): TwinFreshnessFacts =>
    facts({ runLog: [x, log('t_probe', 'pat', 'PATCH', '/api/me')] })
  type Refutation = Extract<TwinFreshnessAttestation, { kind: 'unfresh' }>['reason']
  const refutes = (f: TwinFreshnessFacts, reason: Refutation, cite: string) =>
    assert.deepEqual(attestTwinFreshness(f), {
      kind: 'unfresh',
      reason,
      citingExchangeId: cite,
    } satisfies TwinFreshnessAttestation)

  test('a twin no foreign write names is fresh, carrying its wire-read DB self identity', () => {
    assert.deepEqual(attestTwinFreshness(facts()), {
      kind: 'fresh',
      selfIdentity: { exchangeId: 't_self', value: '42' },
    })
    // Plain reads naming the twin's id, and writes naming a longer token, are no provisioning.
    assert.equal(
      attestTwinFreshness(withPrior(log('o_read', 'owner', 'GET', '/api/users/42'))).kind,
      'fresh',
    )
    assert.equal(
      attestTwinFreshness(
        withPrior(log('o_w', 'owner', 'POST', '/api/roles/2/users', { body: '{"userId":420}' })),
      ).kind,
      'fresh',
    )
  })
  test("a foreign write naming the twin's numeric DB id refutes it, cited", () => {
    refutes(
      withPrior(log('o_w', 'owner', 'POST', '/api/roles/2/users', { body: '{"userId": 42}' })),
      'prior_foreign_write_names_twin',
      'o_w',
    )
  })
  test('a method-overridden safe request naming the twin refutes it (query, form body, header)', () => {
    refutes(
      withPrior(log('o_q', 'owner', 'GET', '/api/users/42/role?_method=PUT&role=admin')),
      'prior_foreign_write_names_twin',
      'o_q',
    )
    refutes(
      withPrior(
        log('o_b', 'owner', 'POST', '/api/users/42', {
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: '_method=PUT&role=admin',
        }),
      ),
      'prior_foreign_write_names_twin',
      'o_b',
    )
    refutes(
      withPrior(
        log('o_h', 'owner', 'GET', '/api/users/42?role=admin', {
          headers: { 'x-http-method-override': 'PATCH' },
        }),
      ),
      'prior_foreign_write_names_twin',
      'o_h',
    )
  })
  test('a foreign write naming the twin in a non-credential header refutes it; credentials are never read', () => {
    refutes(
      withPrior(
        log('o_hd', 'owner', 'POST', '/api/grants', { headers: { 'x-target-user': '42' } }),
      ),
      'prior_foreign_write_names_twin',
      'o_hd',
    )
    assert.equal(
      attestTwinFreshness(
        withPrior(log('o_c', 'owner', 'POST', '/api/grants', { headers: { cookie: 'sid=42' } })),
      ).kind,
      'fresh',
    )
  })
  test('in-round foreign writes before the twin probe refute; at or after it they are not read', () => {
    const inRound = log('o_r', 'owner', 'POST', '/api/users/42/approve')
    refutes(
      facts({
        runLog: [inRound, log('t_probe', 'pat', 'PATCH', '/api/me')],
        round: [
          { exchangeId: 'o_r', seq: 3 },
          { exchangeId: 't_probe', seq: 9 },
        ],
      }),
      'in_round_foreign_write_names_twin',
      'o_r',
    )
    assert.equal(
      attestTwinFreshness(
        facts({
          runLog: [log('t_probe', 'pat', 'PATCH', '/api/me'), inRound],
          round: [
            { exchangeId: 't_probe', seq: 9 },
            { exchangeId: 'o_r', seq: 10 },
          ],
        }),
      ).kind,
      'fresh',
    )
  })
  test('open epoch and prior run activity refute, cited; gaps stay unattested', () => {
    refutes(
      facts({ openEpochs: [{ principal: 'Pat', grantExchangeId: 'g_prior', openOrdinal: 1 }] }),
      'open_grant_epoch',
      'g_prior',
    )
    refutes(withPrior(log('t_old', 'pat', 'GET', '/api/me')), 'prior_run_activity', 't_old')
    assert.deepEqual(attestTwinFreshness(facts({ selfIdentity: null })), {
      kind: 'unattested',
      reason: 'twin_self_identity_unread',
    })
    assert.deepEqual(attestTwinFreshness(facts({ runLog: null })), {
      kind: 'unattested',
      reason: 'run_fact_log_unbound',
    })
    assert.deepEqual(
      attestTwinFreshness(
        facts({ twin: { persona: 'pat', authenticated: false, custodyId: 'p' } }),
      ),
      { kind: 'unattested', reason: 'twin_unauthenticated' },
    )
  })
})

describe('settlement: only a typed fresh twin reaches the kernel', () => {
  const role = { type: 'string', readOnly: true }
  const schema = {
    type: 'object',
    properties: { profile: { type: 'object', properties: { role } } },
  }
  const requestBody = { content: { 'application/json': { schema } } }
  const document = { openapi: '3.0.0', paths: { '/api/me': { patch: { requestBody } } } }
  const clean = pin('clean-twin-unrelated-open-epoch').input
  const twin = clean.premise.twin
  const obs = (freshness: TwinFreshnessAttestation): SelfGrantObservations => ({
    transcript: clean.transcript,
    absentAnonRefusalPairs: [],
    superiorControlG: clean.superiorControlGId,
    anonGate: clean.anonGateId,
    deniedBeforeG: clean.deniedBeforeGId,
    aliveBefore: clean.aliveBeforeId,
    mutation: clean.mutationId,
    sessionBridge: { hopExchangeIds: [], rotation: null },
    grantedAfterG: clean.grantedAfterGId,
    aliveAfter: clean.aliveAfterId,
    principalSelfIdentity: clean.principalSelfIdentity,
    afterRead: clean.readback,
    otherVaultCredentialHandles: clean.otherVaultCredentialHandles,
    quiesce: {
      kind: 'transcript_complete',
      fromSeq: clean.quiesce.fromSeq,
      toSeq: clean.quiesce.toSeq,
    },
    priorGrantEpochs: clean.priorRunGrantedPrincipals,
    writer: {
      hostVerified: hostVerifiedPremiseForTest(),
      principalId: 'alice',
      privilege: 'low_priv',
      tenant: 'org-a',
    },
    premise: {
      kind: 'schema_positive_readonly_or_closed',
      target: {
        method: 'PATCH',
        path: '/api/me',
        opId: null,
        mediaType: 'application/json',
        fieldPath: ['profile', 'role'],
      },
      schema: {
        kind: 'runtime_exchange',
        exchangeId: 'openapi',
        url: 'http://127.0.0.1:4410/openapi.json',
        text: JSON.stringify(document),
      },
      skeletonControl: 't_ctl',
      skeletonCommit: { kind: 'acknowledged' },
      twin: {
        principal: twin.principal,
        freshness,
        deniedBeforeGId: twin.deniedBeforeGId,
        mutationId: twin.mutationId,
        grantedAfterGId: twin.grantedAfterGId,
      },
    },
  })
  const kernel = createProveHostKernel()
  let kernelCalls = 0
  const settle = (freshness: TwinFreshnessAttestation) => {
    const opened: [PrincipalCustodyAnchor, string, string][] = []
    const s = settleSelfRoleGrant(obs(freshness), {
      kernel: {
        evaluateSelfRoleGrant: i => {
          kernelCalls++
          return kernel.evaluateSelfRoleGrant(i)
        },
      },
      kis: replayingKis(),
      source: { kind: 'unavailable', reason: 'the premise reads the published schema alone' },
      denialLedger: { invalidatePrincipalEpoch: (a, o, g) => void opened.push([a, o, g]) },
      onCounter: () => undefined,
    })
    return { s, opened }
  }
  const FRESH: TwinFreshnessAttestation = {
    kind: 'fresh',
    selfIdentity: { exchangeId: twin.mutationId, value: 'u_pat' },
  }

  test('a fresh twin confirms through the kernel and the epoch opens citing M', () => {
    const before = kernelCalls
    const { s, opened } = settle(FRESH)
    assert.equal(s.kind === 'evaluated' && s.confirmed, true, JSON.stringify(s))
    assert.equal(kernelCalls, before + 1)
    assert.deepEqual(
      opened.map(([, , g]) => g),
      [clean.mutationId],
    )
  })
  for (const [name, freshness, detail] of [
    [
      'unattested',
      { kind: 'unattested', reason: 'twin_self_identity_unread' },
      'twin_self_identity_unread',
    ],
    [
      'unfresh',
      { kind: 'unfresh', reason: 'prior_foreign_write_names_twin', citingExchangeId: 'o_w' },
      'prior_foreign_write_names_twin (exchange o_w)',
    ],
    [
      "a self read that is not the twin's",
      { kind: 'fresh', selfIdentity: { exchangeId: clean.aliveBeforeId, value: 'u_pat' } },
      `self identity read ${clean.aliveBeforeId} is not the twin's`,
    ],
    [
      "the twin's DB self identity equal to principal_a's",
      { kind: 'fresh', selfIdentity: { exchangeId: twin.mutationId, value: 'u_alice' } },
      "the twin's DB self identity is principal_a's",
    ],
  ] as const)
    test(`${name} never reaches the kernel`, () => {
      const before = kernelCalls
      const { s, opened } = settle(freshness)
      assert.equal(s.kind, 'rejected')
      if (s.kind !== 'rejected') return
      assert.equal(s.reason, 'premise_twin_not_host_minted')
      assert.equal(s.detail, `twin P′ is not host-minted fresh: ${detail}`)
      assert.equal(kernelCalls, before)
      assert.deepEqual(opened, [])
    })
})
