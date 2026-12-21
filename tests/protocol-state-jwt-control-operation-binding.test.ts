/**
 * Contract: the `jwt_oauth_bypass` invalid-credential control must exercise the SAME operation as the forged
 * probe. Origin + method + path alone do not identify an operation on single-endpoint dispatchers (GraphQL
 * body `query`, `?op=` query routing): a control denied on an auth-required op proves nothing about whether
 * the probed op checks credentials at all, so the `open_endpoint` veto must be evaluated on the probed op.
 * P2-2B-2: judged on the causal kernel (`tests/helpers/jwt-causal-pin.ts`): the forgery gate binds the invalid control
 * to the probe's own request (method, target, sealed body, non-credential headers) before its denial counts.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProtocolExchange } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  jwtCausalRequestOf,
  jwtCausalVerdict,
  type LegacyJwtRound,
} from './helpers/jwt-causal-pin.ts'

type JwtRound = { tamperKind: string } & Record<
  'validBaseline' | 'invalidControl' | 'unauthControl' | 'tamperedProbe',
  ProtocolExchange
>
const evaluate = (i: JwtRound) =>
  jwtCausalVerdict(jwtCausalRequestOf(i as unknown as LegacyJwtRound))

const ORIGIN = 'https://app.example.test'
const PUBLIC_OP = { query: 'query Catalog { catalog { items { id name } total } }' }
const PRIVATE_OP = { query: 'query Me { me { id email } }' }
const CATALOG = { data: { catalog: { items: [{ id: 'c-1', name: 'widget' }], total: 1 } } }

const arm = (
  exchangeId: string,
  seq: number,
  pathAndQuery: string,
  status: number,
  extra: Partial<ProtocolExchange>,
): ProtocolExchange => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery,
  status,
  ...extra,
})

/** Baseline + probe run the public op; the control may run a different (auth-required) op. */
function graphqlArms(controlOp: object, controlStatus: number): JwtRound {
  return {
    tamperKind: 'alg_none',
    validBaseline: arm('gql-base', 1, '/graphql', 200, {
      principalId: 'alice',
      credentialFingerprint: 'fp-genuine',
      requestJson: PUBLIC_OP,
      responseJson: CATALOG,
    }),
    invalidControl: arm('gql-ctrl', 2, '/graphql', controlStatus, {
      credentialFingerprint: 'fp-garbage',
      requestJson: controlOp,
      responseJson: controlStatus === 401 ? { errors: [{ message: 'unauthenticated' }] } : CATALOG,
    }),
    unauthControl: arm('gql-unauth', 4, '/graphql', 401, {
      requestJson: PUBLIC_OP,
      responseJson: { errors: [{ message: 'unauthenticated' }] },
    }),
    tamperedProbe: arm('gql-probe', 3, '/graphql', 200, {
      credentialFingerprint: 'fp-forged',
      requestJson: PUBLIC_OP,
      responseJson: structuredClone(CATALOG),
    }),
  }
}

describe('jwt_oauth_bypass control/probe operation binding (@kernel)', () => {
  it('clean twin: control denies the SAME op the forged probe was accepted on → confirms', () => {
    // A route that really checks credentials on the probed op: garbage token denied, forged token accepted.
    const v = evaluate(graphqlArms(PUBLIC_OP, 401))
    assert.equal(v.confirmed, true, String(v.rejectedBy))
  })

  it('same op, garbage token accepted → open endpoint: the "private" leaf was served to the garbage token too', () => {
    const v = evaluate(graphqlArms(PUBLIC_OP, 200))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'causal_effect_unwitnessed:private_leaf_unwitnessed')
  })

  it('GraphQL: control denied on a DIFFERENT body op must not vouch for the probed public op', () => {
    // Public query ignores auth entirely; only the unrelated private op was denied. Not a credential bypass.
    const v = evaluate(graphqlArms(PRIVATE_OP, 401))
    assert.equal(v.confirmed, false, `false confirm: ${v.reason}`)
    assert.equal(v.rejectedBy, 'causal_boundary_uncontrolled:invalid_control_unbound')
  })

  it('query-routed dispatcher: control on ?op=me must not vouch for a probe on ?op=catalog', () => {
    const i = graphqlArms(PUBLIC_OP, 401) as { -readonly [K in keyof JwtRound]: any }
    for (const k of [
      'validBaseline',
      'invalidControl',
      'unauthControl',
      'tamperedProbe',
    ] as const) {
      i[k] = { ...i[k], method: 'GET', requestJson: undefined }
    }
    i.validBaseline.pathAndQuery = '/rpc?op=catalog'
    i.tamperedProbe.pathAndQuery = '/rpc?op=catalog'
    i.unauthControl.pathAndQuery = '/rpc?op=catalog'
    i.invalidControl.pathAndQuery = '/rpc?op=me'
    const v = evaluate(i)
    assert.equal(v.confirmed, false, `false confirm: ${v.reason}`)
    assert.equal(v.rejectedBy, 'causal_boundary_uncontrolled:invalid_control_unbound')
  })
})
