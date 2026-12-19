/**
 * @kernel C56-M2B non-REST `siblingAt`-parity grant scope (`tenancy-prior-grant-nonrest.ts`): a run-wide owner grant on
 * an attested same-opId / same-slot sibling of a body-addressed proof object is exempt; parent containers, open grants,
 * tenant-wide namespaces, prober seats and redeemed grants still veto. Grant vetoes carry no hollow provenance fields:
 * the issuing exchange id travels in `reason`, the one field every host rejection path keeps (pmr-44c5fa9b2861).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { priorRunGrantVeto } from '../src/server/kernel/oracles/tenancy-prior-grant-scope.ts'
import type { TenancyCanaryEvidence } from '../src/server/kernel/support/tenancy-types.ts'
import type { OracleExchangeLike } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const OWNER = 'tenant-a'
let seq = 0
const owner = (o: Partial<OracleExchangeLike> & Pick<OracleExchangeLike, 'exchangeId' | 'path'>) =>
  ({
    seq: ++seq,
    origin: 'http://127.0.0.1:4410',
    method: 'POST',
    status: 200,
    actorPersona: 'org_a_owner',
    actorTenant: OWNER,
    ...o,
  }) satisfies OracleExchangeLike
const trpcGet = (
  id: string,
  proc: string,
  input: object,
  extra: Partial<OracleExchangeLike> = {},
) => {
  const raw = JSON.stringify({ json: input })
  return owner({
    exchangeId: id,
    method: 'GET',
    path: `/api/trpc/${proc}?input=${encodeURIComponent(raw)}`,
    query: { input: raw },
    ...extra,
  })
}
const doc = (id: string) =>
  JSON.stringify({ result: { data: { json: { id, title: `note ${id}` } } } })
const read = (id: string, docId: string, extra: Partial<OracleExchangeLike> = {}) => {
  const body = doc(docId)
  return trpcGet(
    id,
    'docs.get',
    { id: docId },
    { responseBody: body, responseJson: JSON.parse(body), ...extra },
  )
}
const grant = (id: string, proc: string, input: object, extra: Partial<OracleExchangeLike> = {}) =>
  owner({
    exchangeId: id,
    path: `/api/trpc/${proc}`,
    requestBody: { json: input },
    responseJson: { result: { data: { json: { ok: true } } } },
    ...extra,
  })
const probe = read('prb', 'doc_4101', { actorPersona: 'org_b_owner', actorTenant: 'tenant-b' })
const setup = grant(
  'create',
  'docs.create',
  { title: 'victim note' },
  {
    responseJson: { result: { data: { json: { id: 'doc_4101' } } } },
  },
)
type Verdict = {
  confirmed: boolean
  evidence: object
  rejectedBy?: string | null
  reason?: string
}
const confirmed: Verdict = { confirmed: true, evidence: {} }
const verdict = (run: readonly OracleExchangeLike[], probeEx: OracleExchangeLike = probe) =>
  priorRunGrantVeto(
    { probeExchange: probeEx, victimSetupExchange: setup, priorRunGrants: run },
    confirmed,
    OWNER,
  )
const sibling = read('sibling_read', 'doc_3999')
const perms = (input: object, extra: Partial<OracleExchangeLike> = {}) =>
  grant('perm', 'docs.update_permissions', input, extra)

describe('@kernel C56-M2B non-REST sibling grant scope', () => {
  it('TP: tRPC grant on an attested same-opId / same-slot sibling never vetoes', () => {
    const v = verdict([sibling, perms({ id: 'doc_3999', userId: 'usr_77' })])
    assert.equal(v.confirmed, true)
  })

  it('TP: namespaced GraphQL grant on an attested sibling never vetoes', () => {
    const gql = (
      id: string,
      query: string,
      variables: object,
      extra: Partial<OracleExchangeLike> = {},
    ) => owner({ exchangeId: id, path: '/graphql', requestBody: { query, variables }, ...extra })
    const getQ = 'query G($id: ID!) { docs { get(id: $id) { id title } } }'
    const data = (id: string) => ({ data: { docs: { get: { id, title: `note ${id}` } } } })
    const gProbe = gql(
      'prb',
      getQ,
      { id: 'doc_4101' },
      {
        responseJson: data('doc_4101'),
        actorPersona: 'org_b_owner',
        actorTenant: 'tenant-b',
      },
    )
    const gSibling = gql(
      'sibling_read',
      getQ,
      { id: 'doc_3999' },
      { responseJson: data('doc_3999') },
    )
    const mut = 'mutation P($id: ID!, $u: ID!) { docs { permissions(id: $id, userId: $u) { ok } } }'
    const gGrant = gql(
      'perm',
      mut,
      { id: 'doc_3999', u: 'usr_77' },
      {
        responseJson: { data: { docs: { permissions: { ok: true } } } },
        isShareOrGrantMutation: true,
      },
    )
    assert.equal(verdict([gSibling, gGrant], gProbe).confirmed, true)
    // Flat GraphQL root field: no operation namespace, fails closed.
    const flat = gql(
      'perm',
      'mutation P($id: ID!) { permissions(id: $id, userId: "usr_77") { ok } }',
      {
        id: 'doc_3999',
      },
      { responseJson: { data: { permissions: { ok: true } } }, isShareOrGrantMutation: true },
    )
    assert.equal(verdict([gSibling, flat], gProbe).confirmed, false)
  })

  it('clean twin: parent container grant (attested in another slot / op) still vetoes', () => {
    const folder = trpcGet(
      'folder_read',
      'docs.get',
      { id: 'doc_3999', folderId: 'fld_77' },
      {
        responseJson: { result: { data: { json: { id: 'doc_3999', folderId: 'fld_77' } } } },
      },
    )
    const v = verdict([folder, perms({ folderId: 'fld_77', userId: 'usr_77' })])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
    const listed = trpcGet('folder_list', 'folders.get', { folderId: 'fld_77' })
    const fShare = grant('perm', 'folders.update_permissions', {
      folderId: 'fld_77',
      userId: 'usr_77',
    })
    assert.equal(verdict([listed, fShare]).confirmed, false)
  })

  it('open grant (share / invite segment) and public intent still veto', () => {
    assert.equal(
      verdict([sibling, grant('perm', 'docs.share', { id: 'doc_3999', userId: 'usr_77' })])
        .confirmed,
      false,
    )
    assert.equal(verdict([sibling, perms({ id: 'doc_3999', audience: 'public' })]).confirmed, false)
  })

  it('tenant-wide namespace, prober seat, unattested or co-linked sibling, redeemed grant all veto', () => {
    const org = grant('perm', 'org.update_permissions', { docId: 'doc_3999', userId: 'usr_77' })
    assert.equal(verdict([sibling, org]).confirmed, false)
    assert.equal(
      verdict([sibling, perms({ id: 'doc_3999', userId: 'org_b_owner' })]).confirmed,
      false,
    )
    assert.equal(verdict([perms({ id: 'doc_3999', userId: 'usr_77' })]).confirmed, false)
    const denied = read('sibling_read', 'doc_3999', {
      status: 404,
      responseJson: { error: { code: 'NOT_FOUND' } },
    })
    assert.equal(verdict([denied, perms({ id: 'doc_3999', userId: 'usr_77' })]).confirmed, false)
    const both = trpcGet(
      'pair',
      'docs.get',
      { id: 'doc_3999' },
      { responseBody: `${doc('doc_3999')} doc_4101` },
    )
    assert.equal(
      verdict([sibling, both, perms({ id: 'doc_3999', userId: 'usr_77' })]).confirmed,
      false,
    )
    const minted = perms(
      { id: 'doc_3999', userId: 'usr_77' },
      {
        responseJson: { result: { data: { json: { token: 'tok_5c1e9a77' } } } },
      },
    )
    const redeem = trpcGet(
      'redeem',
      'docs.open',
      { token: 'tok_5c1e9a77' },
      {
        actorPersona: 'org_b_owner',
        actorTenant: 'tenant-b',
      },
    )
    assert.equal(verdict([sibling, minted]).confirmed, true)
    assert.equal(verdict([sibling, minted, redeem]).confirmed, false)
    assert.equal(verdict([sibling, perms({ id: 'doc_4101', userId: 'usr_77' })]).confirmed, false)
  })

  it('R3-05 review: GraphQL inline-literal proof id / prober seat and variable-named namespaces still veto', () => {
    const gql = (
      id: string,
      query: string,
      variables: object,
      extra: Partial<OracleExchangeLike> = {},
    ) => owner({ exchangeId: id, path: '/graphql', requestBody: { query, variables }, ...extra })
    const getQ = 'query G($id: ID!) { docs { get(id: $id) { id title } } }'
    const data = (id: string) => ({ data: { docs: { get: { id, title: `note ${id}` } } } })
    const b = { actorPersona: 'org_b_owner', actorTenant: 'tenant-b' }
    const gProbe = gql('prb', getQ, { id: 'doc_4101' }, { responseJson: data('doc_4101'), ...b })
    const gSibling = gql(
      'sibling_read',
      getQ,
      { id: 'doc_3999' },
      { responseJson: data('doc_3999') },
    )
    const ok = {
      responseJson: { data: { docs: { permissions: { ok: true } } } },
      isShareOrGrantMutation: true,
    }
    const perm = (args: string) =>
      gql('perm', `mutation { docs { permissions(${args}) { ok } } }`, {}, ok)
    assert.equal(
      verdict([gSibling, perm('id: "doc_3999", userId: "usr_77"')], gProbe).confirmed,
      true,
    )
    // The proof id rides only in the decoded inline literals, never in the request JSON leaves.
    const both = perm('id: "doc_3999", applyTo: "doc_4101", userId: "usr_77"')
    assert.equal(verdict([gSibling, both], gProbe).confirmed, false)
    const me = gql(
      'me',
      'query { me { id } }',
      {},
      { responseJson: { data: { me: { id: 'usr_b9' } } }, ...b },
    )
    assert.equal(
      verdict([gSibling, me, perm('id: "doc_3999", userId: "usr_b9"')], gProbe).confirmed,
      false,
    )
    // A variable name (`input`) is client-chosen, never an operation namespace: the tenant-wide mutation vetoes.
    const q2 = 'query G($input: In!) { document(input: $input) { id title } }'
    const d2 = (id: string) => ({ data: { document: { id, title: `note ${id}` } } })
    const p2 = gql(
      'prb',
      q2,
      { input: { doc: { id: 'doc_4101' } } },
      { responseJson: d2('doc_4101'), ...b },
    )
    const s2 = gql(
      'sibling_read',
      q2,
      { input: { doc: { id: 'doc_3999' } } },
      { responseJson: d2('doc_3999') },
    )
    const org = gql(
      'perm',
      'mutation M($input: In!) { setWorkspaceRole(input: $input) { ok } }',
      { input: { doc: { id: 'doc_3999' }, userId: 'usr_77' } },
      { responseJson: { data: { setWorkspaceRole: { ok: true } } }, isShareOrGrantMutation: true },
    )
    assert.equal(verdict([s2, org], p2).confirmed, false)
  })

  it('grant vetoes stamp no hollow provenance; the issuing exchange id travels in reason', async () => {
    const v = verdict([perms({ id: 'doc_3999', userId: 'usr_77' })])
    assert.equal(v.rejectedBy, 'intervening_share_or_grant')
    assert.deepEqual(v.evidence, {})
    assert.equal(v.reason, 'intervening_share_or_grant: run-wide grant perm')
    const mod: object = await import('../src/server/kernel/oracles/tenancy-prior-grant-scope.ts')
    assert.equal('withGrant' in mod, false)
    // Compile-time pin: the canary evidence carries no grant provenance fields.
    type NoProvenance = Extract<keyof TenancyCanaryEvidence, 'grantScope' | 'grantExchangeIds'>
    const none: [NoProvenance] extends [never] ? true : false = true
    assert.equal(none, true)
  })
})
