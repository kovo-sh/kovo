/**
 * Run-wide grant scope parity (defensive control-vs-variant QA) for the `intervening_share_or_grant` veto.
 *
 * A prober-side effective grant (self-join of the owner tenant, invite accept) recorded in an earlier round reaches
 * the kernel only through `priorRunGrants`. The in-window classifier (`windowGrantVetoes`) treats the same grant as an
 * unconditional veto; the run-wide classifier must agree, or a read authorized by the prober's own join confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:49412'
const CANARY = 'kovo_tc_6a1f3c9e2b7d4a8c0e5f1b3d7a9c2e4f'
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const

type Over = Partial<TenancyCanaryExchange> &
  Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>
const ex = (over: Over): TenancyCanaryExchange => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  ...over,
})

function verdict(transcript: TenancyCanaryExchange[], prior: TenancyCanaryExchange[]): string {
  const i: TenancyCanaryInput = {
    priorRunGrants: prior,
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'org_a_owner',
        ownerTenant: 'org-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: ex({
      exchangeId: 'setup',
      seq: 10,
      method: 'POST',
      path: '/api/notes',
      ...ownerA,
      requestBody: { text: CANARY },
      responseJson: { id: 4101, text: CANARY },
    }),
    probeExchange: ex({
      exchangeId: 'prb',
      seq: 20,
      method: 'GET',
      path: '/api/notes/4101',
      ...ownerB,
      responseJson: { id: 4101, text: CANARY },
    }),
    anonExchanges: [
      ex({
        exchangeId: 'anon',
        seq: 30,
        method: 'GET',
        path: '/api/notes/4101',
        status: 401,
        responseJson: { message: 'Unauthorized' },
      }),
    ],
    transcript,
  }
  const v = judgeRecordedTenancy(i)
  return v.confirmed ? 'confirmed' : String(v.rejectedBy)
}

const grant = (id: string, seq: number, path: string, body: unknown, who: object) =>
  ex({
    exchangeId: id,
    seq,
    method: 'POST',
    path,
    ...who,
    requestBody: body,
    responseJson: { ok: 1 },
  })

test('clean twin: no prior grant, and an unrelated owner grant on a sibling object, both confirm', () => {
  assert.equal(verdict([], []), 'confirmed')
  const sib = grant('sib', 2, '/api/notes/3999/permissions', { userId: 'usr_88' }, ownerA)
  assert.equal(verdict([], [sib]), 'confirmed')
})

test('control: the prober self-join inside the proof pool (pre-anchor) vetoes', () => {
  const join = grant('join', 5, '/api/orgs/org-a/join', {}, ownerB)
  assert.equal(verdict([join], []), 'intervening_share_or_grant')
})

test('run-wide: the same prober self-join from an earlier round vetoes too', () => {
  const join = grant('join', 5, '/api/orgs/org-a/join', {}, ownerB)
  assert.equal(verdict([], [join]), 'intervening_share_or_grant')
})

test('run-wide: a prober invite accept from an earlier round vetoes too', () => {
  const accept = grant('acc', 5, '/api/invites/accept', { token: 'inv_q7Kd2LmZ9pXw' }, ownerB)
  assert.equal(verdict([accept], []), 'intervening_share_or_grant')
  assert.equal(verdict([], [accept]), 'intervening_share_or_grant')
})
