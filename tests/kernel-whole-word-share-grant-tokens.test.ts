/**
 * FIX-C10V7-WHOLE-WORD-SHARE-TOKENS: share / grant key stems are read token-wise.
 *  - a token that starts with `remember` (Devise `user[remember_me]`, `rememberMe`) no longer embeds a `member` grant,
 *    so a login hop in the window is not an `intervening_share_or_grant` veto;
 *  - every other `member` / share / grant key still vetoes fail closed, including separator-free compounds
 *    (`teammembers`) and `remember`-prefixed compounds that still carry a membership (`remember_members`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { shareStemText } from '../src/server/kernel/fact-graph/predicates.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
  isShareOrGrantFact,
  objectHasPublicShareIntent,
} from '../src/server/kernel/support/share-grant-visibility.ts'

const JSON_CT = 'application/json'
const FORM_CT = 'application/x-www-form-urlencoded'
function fact(path: string, body: string, ct: string): FactExchange {
  return buildOracleFactGraph([
    {
      exchangeId: 'hop',
      seq: 1,
      origin: 'http://127.0.0.1:3000',
      method: 'POST',
      path,
      requestHeaders: { 'content-type': ct, authorization: 'Bearer ww-owner' },
      requestBody: body,
      status: 200,
      responseHeaders: { 'content-type': JSON_CT },
      responseBody: '{"ok":true}',
      responseJson: { ok: true },
      actorPersona: 'owner_b',
      actorTenant: 'tenant-b',
      actorRole: 'owner',
    },
  ]).exchanges[0]!
}
const grant = (f: FactExchange): boolean => isShareOrGrantFact(f) || isEffectiveGrant(f)

test('share-stem view masks only the member inside a token-head remember', () => {
  for (const k of [
    'user[remember_me]',
    'rememberMe',
    'REMEMBER_ME',
    'userRememberMe',
    'rememberme',
  ])
    assert.equal(shareStemText(k).includes('member'), false, k)
  for (const k of [
    'members',
    'member_ids',
    'teammembers',
    'remember_members',
    'rememberedMembers',
    'are_members',
    'userremember',
    'Mutation.addMember',
  ])
    assert.equal(shareStemText(k).includes('member'), true, k)
  // Superset of the old separator-stripped scan: stems spanning separators / acronym plurals still surface.
  assert.equal(shareStemText('ACLs'), 'acls')
  assert.equal(shareStemText('sha_remember'), 'share|')
})

test('Devise remember-me login keys are not share / grant intent', () => {
  for (const j of [{ user: { remember_me: '1' } }, { rememberMe: true }, { REMEMBER_ME: 'on' }])
    assert.equal(objectHasPublicShareIntent(j), false, JSON.stringify(j))
  const login = { user: { email: 'alice@example.test', remember_me: '1' } }
  assert.equal(grant(fact('/users/sign_in', JSON.stringify(login), JSON_CT)), false)
  assert.equal(
    grant(fact('/login', '{"email":"a@example.test","rememberMe":true}', JSON_CT)),
    false,
  )
  assert.equal(
    grant(fact('/users/sign_in', 'user[email]=a%40x.test&user[remember_me]=1', FORM_CT)),
    false,
  )
})

test('real member / share / grant keys still veto fail closed', () => {
  for (const j of [
    { user: { remember_me: '1', members: ['member_a'] } },
    { member_ids: ['u_7'] },
    { share_with: 'member_a' },
    { collaborator_id: 'u_7' },
    { invite_email: 'member_a@example.test' },
    { teammembers: ['member_a'] },
    { user: { remember_me: '1', remember_members: ['member_a'] } },
  ]) {
    assert.equal(objectHasPublicShareIntent(j), true, JSON.stringify(j))
    assert.equal(grant(fact('/api/workspaces/ws_1/settings', JSON.stringify(j), JSON_CT)), true)
  }
  assert.equal(
    grant(fact('/api/teams/t_1', 'user[remember_me]=1&user[members][]=member_a', FORM_CT)),
    true,
  )
})

test('R3-05 review: non-REST GraphQL opIds preserve camelCase/separated reMember while allowing rememberMe', () => {
  const gql = (field: string) =>
    fact(
      '/graphql',
      JSON.stringify({
        query: `mutation { ${field}(doc: "doc_1", acct: "member_a") { ok } }`,
        variables: { user: { remember_me: '1' } },
      }),
      JSON_CT,
    )
  assert.equal(grant(gql('rememberMe')), false)
  for (const field of ['reMember', 'REMember', 're_member', 'rememberMembers', 'addTeamMember']) {
    assert.equal(grant(gql(field)), true, field)
  }
})
