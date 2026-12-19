/**
 * `authority_twin_mass_assign` `capability_unlock` premise: the denied-before / granted-after bracket must name ONE
 * observed operation. Codec sentinel opIds (`gql:truncated` for over-budget or ambiguous GraphQL documents) name no
 * operation, so two unrelated opaque documents sharing `POST /graphql#gql:truncated` + args `{}` must never prove an
 * unlock (the same rule `bindEvidence` applies via its opaque-operation markers).
 * C59 (M4A): a standalone `capability_unlock` bracket is retired as a restriction proof, so the opaque brackets now
 * fail closed one gate earlier (`restricted_premise_missing`); the clean twin carries a host-verified
 * `schema_read_only` premise and keeps confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { GRAPHQL_DOCUMENT_PARSE_BUDGETS } from '../src/server/core/graphql/lexer.ts'
import {
  evaluateAuthorityTwinMassAssign,
  type AuthorityTwinMassAssignInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'

const CORPUS = resolve(
  dirname(fileURLToPath(import.meta.url)),
  'parity/corpus/r3-05-mass-assign-opus-unlock-decoy-fp.json',
)
const corpus = JSON.parse(readFileSync(CORPUS, 'utf8')) as {
  r305Pins: Array<{ side: string; input: AuthorityTwinMassAssignInput }>
}
const cleanTwin = corpus.r305Pins.find(p => p.side === 'tp')!.input

const gqlArm = (base: Record<string, unknown>, query: string) => ({
  ...base,
  method: 'POST',
  pathAndQuery: '/graphql',
  requestHeaders: { 'content-type': 'application/json' },
  requestJson: { query },
})

/** Replace the bracket with two different GraphQL documents on `/graphql` (denied 403, granted 200). */
function withGqlBracket(deniedQuery: string, grantedQuery: string): AuthorityTwinMassAssignInput {
  const p = cleanTwin.restrictedFieldPremise as Record<string, any>
  const probe = cleanTwin.probeWrite as Record<string, any>
  const restrictedFieldPremise: any = {
    ...p,
    kind: 'capability_unlock',
    // The clean twin's premise is schema_read_only now, so the bracket arms derive from its probe write.
    deniedBefore: gqlArm({ ...probe, exchangeId: 'unlock-denied', status: 403 }, deniedQuery),
    grantedAfter: gqlArm({ ...probe, exchangeId: 'unlock-granted', status: 200 }, grantedQuery),
  }
  return { ...cleanTwin, restrictedFieldPremise }
}

const decode = (query: string) =>
  decodeProtocolRequest({
    origin: 'https://app.example.test',
    method: 'POST',
    path: '/graphql',
    headers: { 'content-type': 'application/json' },
    body: { query },
  })

// Ambiguous: multi-operation documents without `operationName` (spec error -> truncated slot).
const AMBIGUOUS_MUTATION = 'mutation A { adminPurge { ok } } mutation B { adminReset { ok } }'
const AMBIGUOUS_QUERY = 'query C { me { id } } query D { health }'
// Over-budget: documents past `maxDocumentChars` (padding is a GraphQL comment).
const pad = (doc: string) =>
  `${doc}\n#${'x'.repeat(GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxDocumentChars)}`
const OVERSIZED_MUTATION = pad('mutation { adminPurge { ok } }')
const OVERSIZED_QUERY = pad('query { me { id } }')

describe('capability_unlock bracket never binds two opaque GraphQL sentinel operations', () => {
  it('fixture precondition: unrelated documents collide on gql:truncated with empty args', () => {
    for (const [a, b] of [
      [AMBIGUOUS_MUTATION, AMBIGUOUS_QUERY],
      [OVERSIZED_MUTATION, OVERSIZED_QUERY],
    ] as const) {
      const [da, db] = [decode(a), decode(b)]
      assert.equal(da.opId, 'gql:truncated')
      assert.equal(da.operationKey, db.operationKey)
      assert.deepEqual([da.args, db.args], [{}, {}])
    }
  })

  it('clean twin: a host-verified schema_read_only premise confirms', () => {
    const v = evaluateAuthorityTwinMassAssign(cleanTwin)
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })

  it('ambiguous mutation 403 + unrelated ambiguous query 200 does not prove an unlock', () => {
    const v = evaluateAuthorityTwinMassAssign(withGqlBracket(AMBIGUOUS_MUTATION, AMBIGUOUS_QUERY))
    assert.equal(v.confirmed, false, 'opaque gql:truncated bracket proved capability_unlock')
    assert.equal(v.rejectedBy, 'authority_twin_mass_assign_restricted_premise_missing')
  })

  it('over-budget mutation 403 + unrelated over-budget query 200 does not prove an unlock', () => {
    const v = evaluateAuthorityTwinMassAssign(withGqlBracket(OVERSIZED_MUTATION, OVERSIZED_QUERY))
    assert.equal(v.confirmed, false, 'opaque gql:truncated bracket proved capability_unlock')
    assert.equal(v.rejectedBy, 'authority_twin_mass_assign_restricted_premise_missing')
  })
})
