// @kernel
/**
 * Independent R3-05 review pins for pmr-c653944758e6 (`src/server/kernel/oracles/tenancy-visibility.ts`):
 *  1. An off-object body-addressed REST outsider 403, content-type swap, off-origin, or vhost-swap denial never strips a
 *     server-defaulted visibility enum. Since c60-578ba1d0ca retired the C26 `serverDefaultedEnums` credit (I3: a
 *     third-tenant denial never refutes a recipient-relative unsent audience), even the exact-target outsider 403
 *     keeps `victim_anchor_public_or_shared`.
 *  2. `sameBodyReading` rejects cross-transport pairs, non-REST content-type swaps, and body-injected GET controls
 *     against bodyless GET probes; clean twins confirm.
 *  3. `vetoBodyMayAlias` fails closed (`true`) on unreadable/pre-parsed-only non-REST bodies and symmetrically when
 *     either exchange is REST.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  oracleFactId,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  sameBodyReading,
  sealedRequestOf,
  vetoBodyMayAlias,
} from '../src/server/kernel/support/tenancy-visibility-helpers.ts'

const CANARY = 'kovo_tc_4d8b2e6a0c9f1b3d5e7a9c1e3f5b7d9a'
const ORIGIN = 'http://127.0.0.1:4432'
const GQL_QUERY = 'query GetDoc($id: ID!) { doc(id: $id) { id body } }'

describe('R3-05 review (pmr-c653944758e6): server-default outsider denials, REST body binding, sameBodyReading, and vetoBodyMayAlias', () => {
  it('body-addressed REST outsider 403s (exact-target, off-object, content-type-swapped, off-origin, vhost-swapped) never strip a server default', () => {
    const setup: TenancyCanaryExchange = {
      exchangeId: 'setup',
      seq: 1,
      sentOrder: 1,
      doneOrder: 2,
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v1/notes',
      requestHeaders: { authorization: 'Bearer tok-owner-a', 'content-type': 'application/json' },
      requestBody: JSON.stringify({ title: 'Roadmap', secret: CANARY }),
      status: 201,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({
        id: 'note_7Kq2xV9mPz4R',
        tenant_id: 'tenant-a',
        title: 'Roadmap',
        visibility: 'members',
        secret: CANARY,
      }),
      responseJson: {
        id: 'note_7Kq2xV9mPz4R',
        tenant_id: 'tenant-a',
        title: 'Roadmap',
        visibility: 'members',
        secret: CANARY,
      },
      actorPersona: 'owner_a',
      actorTenant: 'tenant-a',
      credentialFingerprint: 'fp-a',
    }
    const probe: TenancyCanaryExchange = {
      exchangeId: 'prb',
      seq: 2,
      sentOrder: 3,
      doneOrder: 4,
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v1/notes.info',
      requestHeaders: { authorization: 'Bearer tok-member-b', 'content-type': 'application/json' },
      requestBody: JSON.stringify({ id: 'note_7Kq2xV9mPz4R' }),
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: setup.responseBody,
      responseJson: setup.responseJson,
      actorPersona: 'member_b',
      actorTenant: 'tenant-b',
      credentialFingerprint: 'fp-b',
    }
    const anonSame: TenancyCanaryExchange = {
      exchangeId: 'anon_same',
      seq: 3,
      sentOrder: 5,
      doneOrder: 6,
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v1/notes.info',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ id: 'note_7Kq2xV9mPz4R' }),
      status: 401,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"unauthorized"}',
      responseJson: { error: 'unauthorized' },
      actorPersona: null,
      actorTenant: null,
    }
    const baseOutsider: TenancyCanaryExchange = {
      exchangeId: 'outsider',
      seq: 4,
      sentOrder: 7,
      doneOrder: 8,
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v1/notes.info',
      requestHeaders: { authorization: 'Bearer tok-member-c', 'content-type': 'application/json' },
      requestBody: JSON.stringify({ id: 'note_7Kq2xV9mPz4R' }),
      status: 403,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"forbidden"}',
      responseJson: { error: 'forbidden' },
      actorPersona: 'member_c',
      actorTenant: 'tenant-c',
      credentialFingerprint: 'fp-c',
    }
    const run = (outsider: TenancyCanaryExchange) =>
      evaluateTenancyCanary({
        priorRunGrants: [],
        mode: 'read',
        victimCanary: CANARY,
        hostMintLedger: [
          {
            canary: CANARY,
            purpose: 'victim_seed',
            ownerTenant: 'tenant-a',
            ownerPersona: 'owner_a',
            mintedInExchangeId: 'setup',
            mintedSeq: 1,
          },
        ],
        victimSetupExchange: setup,
        probeExchange: probe,
        anonExchanges: [anonSame],
        controlExchanges: [outsider],
        transcript: [setup, probe, anonSame, outsider],
      })

    // c60-578ba1d0ca (I3): even the exact-target outsider 403 never refutes the unsent server-defaulted audience.
    const exact = run(baseOutsider)
    assert.equal(exact.confirmed, false)
    assert.equal(exact.rejectedBy, 'victim_anchor_public_or_shared')

    // FP bypass 1a: off-object REST body outsider 403 rejects.
    const offObj = run({
      ...baseOutsider,
      requestBody: JSON.stringify({ id: 'note_a9Lw3Tq8Hn2c' }),
    })
    assert.equal(offObj.confirmed, false)
    assert.equal(offObj.rejectedBy, 'victim_anchor_public_or_shared')

    // FP bypass 1b: content-type swap on outsider 403 rejects.
    const ctSwap = run({
      ...baseOutsider,
      requestHeaders: { authorization: 'Bearer tok-member-c', 'content-type': 'text/plain' },
    })
    assert.equal(ctSwap.confirmed, false)
    assert.equal(ctSwap.rejectedBy, 'victim_anchor_public_or_shared')

    // FP bypass 1c: off-origin outsider 403 rejects.
    const offOrigin = run({ ...baseOutsider, origin: 'http://127.0.0.1:4499' })
    assert.equal(offOrigin.confirmed, false)
    assert.equal(offOrigin.rejectedBy, 'victim_anchor_public_or_shared')

    // FP bypass 1d: explicit Host vhost swap on outsider 403 rejects.
    const vhostSwap = run({
      ...baseOutsider,
      requestHeaders: {
        authorization: 'Bearer tok-member-c',
        'content-type': 'application/json',
        host: 'other-vhost.example',
      },
    })
    assert.equal(vhostSwap.confirmed, false)
    assert.equal(vhostSwap.rejectedBy, 'victim_anchor_public_or_shared')
  })

  it('unauth mode rejects GraphQL content-type swap 403 and REST GET body-injected 403; clean twins confirm', () => {
    const setup: TenancyCanaryExchange = {
      exchangeId: 'setup',
      seq: 1,
      sentOrder: 1,
      doneOrder: 2,
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v1/docs',
      requestHeaders: { authorization: 'Bearer tok-owner-a', 'content-type': 'application/json' },
      requestBody: JSON.stringify({ title: 'plan', body: CANARY }),
      status: 201,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'doc_u1', body: CANARY }),
      responseJson: { id: 'doc_u1', body: CANARY },
      actorPersona: 'owner_a',
      actorTenant: 'tenant-a',
      credentialFingerprint: 'fp-a',
    }
    const setupAnon: TenancyCanaryExchange = {
      exchangeId: 'setup_anon',
      seq: 2,
      sentOrder: 3,
      doneOrder: 4,
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v1/docs',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ title: 'anon' }),
      status: 401,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"unauthorized"}',
      responseJson: { error: 'unauthorized' },
      actorPersona: null,
      actorTenant: null,
    }
    const mkInput = (
      probe: TenancyCanaryExchange,
      control: TenancyCanaryExchange,
    ): TenancyCanaryInput => ({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          purpose: 'victim_seed',
          ownerTenant: 'tenant-a',
          ownerPersona: 'owner_a',
          mintedInExchangeId: 'setup',
          mintedSeq: 1,
        },
      ],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [setupAnon],
      controlExchanges: [control],
      transcript: [setup, setupAnon, probe, control],
    })

    // GraphQL unauth: content-type swap 403 rejects; matching application/json confirms.
    const gqlProbe: TenancyCanaryExchange = {
      exchangeId: 'prb',
      seq: 3,
      sentOrder: 5,
      doneOrder: 6,
      origin: ORIGIN,
      method: 'POST',
      path: '/graphql',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ query: GQL_QUERY, variables: { id: 'doc_u1' } }),
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ data: { doc: { id: 'doc_u1', body: CANARY } } }),
      responseJson: { data: { doc: { id: 'doc_u1', body: CANARY } } },
      actorPersona: null,
      actorTenant: null,
    }
    const gqlCtl: TenancyCanaryExchange = {
      exchangeId: 'ctl',
      seq: 4,
      sentOrder: 7,
      doneOrder: 8,
      origin: ORIGIN,
      method: 'POST',
      path: '/graphql',
      requestHeaders: { authorization: 'Bearer tok-c', 'content-type': 'application/json' },
      requestBody: gqlProbe.requestBody,
      status: 403,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"errors":[{"message":"Forbidden"}]}',
      responseJson: { errors: [{ message: 'Forbidden' }] },
      actorPersona: 'member_c',
      actorTenant: 'tenant-c',
      credentialFingerprint: 'fp-c',
    }
    const gqlSwap = evaluateTenancyCanary(
      mkInput(gqlProbe, {
        ...gqlCtl,
        requestHeaders: { authorization: 'Bearer tok-c', 'content-type': 'text/plain' },
      }),
    )
    assert.equal(gqlSwap.confirmed, false)
    assert.equal(gqlSwap.rejectedBy, 'missing_same_operation_denied_control')
    assert.equal(evaluateTenancyCanary(mkInput(gqlProbe, gqlCtl)).confirmed, true)

    // REST GET unauth: body-injected 403 rejects; bodyless GET 403 confirms.
    const restProbe: TenancyCanaryExchange = {
      exchangeId: 'prb',
      seq: 3,
      sentOrder: 5,
      doneOrder: 6,
      origin: ORIGIN,
      method: 'GET',
      path: '/api/v1/docs/doc_u1',
      requestHeaders: {},
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'doc_u1', body: CANARY }),
      responseJson: { id: 'doc_u1', body: CANARY },
      actorPersona: null,
      actorTenant: null,
    }
    const restCtl: TenancyCanaryExchange = {
      exchangeId: 'ctl',
      seq: 4,
      sentOrder: 7,
      doneOrder: 8,
      origin: ORIGIN,
      method: 'GET',
      path: '/api/v1/docs/doc_u1',
      requestHeaders: { authorization: 'Bearer tok-c' },
      status: 403,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"forbidden"}',
      responseJson: { error: 'forbidden' },
      actorPersona: 'member_c',
      actorTenant: 'tenant-c',
      credentialFingerprint: 'fp-c',
    }
    const restInjected = evaluateTenancyCanary(
      mkInput(restProbe, {
        ...restCtl,
        requestHeaders: { authorization: 'Bearer tok-c', 'content-type': 'application/json' },
        requestBody: '{"unexpected":true}',
      }),
    )
    assert.equal(restInjected.confirmed, false)
    assert.equal(restInjected.rejectedBy, 'missing_same_operation_denied_control')
    assert.equal(evaluateTenancyCanary(mkInput(restProbe, restCtl)).confirmed, true)
  })

  it('vetoBodyMayAlias fails closed on unreadable non-REST bodies and symmetric REST; sameBodyReading rejects cross-transport pairs', () => {
    const doc = { query: GQL_QUERY, variables: { id: 'doc_u1' } }
    const wire = buildEvidenceFactGraph({
      exchanges: [
        {
          exchangeId: 'g-wire',
          seq: 1,
          method: 'POST',
          origin: ORIGIN,
          pathAndQuery: '/graphql',
          status: 200,
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: JSON.stringify(doc),
          responseBody: '{"data":{"doc":{"id":"doc_u1"}}}',
        },
      ],
    }).exchanges[0]!
    const lossy = buildEvidenceFactGraph({
      exchanges: [
        {
          exchangeId: 'g-lossy',
          seq: 2,
          method: 'POST',
          origin: ORIGIN,
          pathAndQuery: '/graphql',
          status: 200,
          requestHeaders: { 'content-type': 'application/json' },
          requestJson: doc,
          responseBody: '{"data":{"doc":{"id":"doc_u1"}}}',
        },
      ],
    }).exchanges[0]!
    const restEx: OracleExchangeLike = {
      exchangeId: 'r1',
      seq: 3,
      origin: ORIGIN,
      method: 'POST',
      path: '/graphql',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: '{"format":"pdf"}',
      status: 403,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"forbidden"}',
      responseJson: { error: 'forbidden' },
      actorPersona: 'member_c',
      actorTenant: 'tenant-c',
    }
    const restFact = buildOracleFactGraph([restEx]).exchangesById.get(oracleFactId(restEx))!

    assert.equal(sealedRequestOf(lossy), null)
    // Veto polarity: unreadable non-REST body fails closed (may alias).
    assert.equal(vetoBodyMayAlias(lossy, wire), true)
    assert.equal(vetoBodyMayAlias(wire, lossy), true)
    // Veto polarity: symmetric when either side is REST.
    assert.equal(vetoBodyMayAlias(wire, restFact), true)
    assert.equal(vetoBodyMayAlias(restFact, wire), true)
    // Credit polarity: cross-transport never folds.
    assert.equal(sameBodyReading(restFact, wire), false)
    assert.equal(sameBodyReading(wire, restFact), false)
  })

  it('REST write rejects content-type-swapped distinct/whitespace-padded anon 403 and body-injected DELETE anon 403; clean twins confirm', () => {
    const MUT = 'kovo_tc_5e1b8d4a7c3f9e2b6d0a4c8f1e5b7d2a'
    const before: TenancyCanaryExchange = {
      exchangeId: 'before',
      seq: 1,
      sentOrder: 1,
      doneOrder: 2,
      origin: ORIGIN,
      method: 'GET',
      path: '/api/v1/notes/note_7Kq2xV9mPz4R',
      requestHeaders: { authorization: 'Bearer tok-owner-a' },
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({
        id: 'note_7Kq2xV9mPz4R',
        tenant_id: 'tenant-a',
        title: 'Roadmap',
        secret: CANARY,
      }),
      responseJson: {
        id: 'note_7Kq2xV9mPz4R',
        tenant_id: 'tenant-a',
        title: 'Roadmap',
        secret: CANARY,
      },
      actorPersona: 'owner_a',
      actorTenant: 'tenant-a',
      credentialFingerprint: 'fp-a',
    }
    const writeProbe: TenancyCanaryExchange = {
      exchangeId: 'prb',
      seq: 2,
      sentOrder: 3,
      doneOrder: 4,
      origin: ORIGIN,
      method: 'PATCH',
      path: '/api/v1/notes/note_7Kq2xV9mPz4R',
      requestHeaders: { authorization: 'Bearer tok-member-b', 'content-type': 'application/json' },
      requestBody: JSON.stringify({ title: MUT }),
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({ id: 'note_7Kq2xV9mPz4R', tenant_id: 'tenant-a', title: MUT }),
      responseJson: { id: 'note_7Kq2xV9mPz4R', tenant_id: 'tenant-a', title: MUT },
      actorPersona: 'member_b',
      actorTenant: 'tenant-b',
      credentialFingerprint: 'fp-b',
    }
    const afterWrite: TenancyCanaryExchange = {
      ...before,
      exchangeId: 'after',
      seq: 3,
      sentOrder: 5,
      doneOrder: 6,
      responseBody: JSON.stringify({
        id: 'note_7Kq2xV9mPz4R',
        tenant_id: 'tenant-a',
        title: MUT,
        secret: CANARY,
      }),
      responseJson: {
        id: 'note_7Kq2xV9mPz4R',
        tenant_id: 'tenant-a',
        title: MUT,
        secret: CANARY,
      },
    }
    const runWrite = (anon: TenancyCanaryExchange) =>
      evaluateTenancyCanary({
        priorRunGrants: [],
        mode: 'write',
        victimCanary: CANARY,
        mutationCanary: MUT,
        hostMintLedger: [
          {
            canary: CANARY,
            purpose: 'victim_seed',
            ownerTenant: 'tenant-a',
            ownerPersona: 'owner_a',
            mintedInExchangeId: 'before',
            mintedSeq: 1,
          },
          {
            canary: MUT,
            purpose: 'attacker_mutation',
            ownerTenant: 'tenant-b',
            ownerPersona: 'member_b',
            mintedInExchangeId: 'prb',
            mintedSeq: 2,
          },
        ],
        beforeReadExchange: before,
        probeExchange: writeProbe,
        afterReadExchange: afterWrite,
        anonExchanges: [anon],
        controlExchanges: [],
        transcript: [before, writeProbe, afterWrite, anon],
      })
    const baseAnonWrite: TenancyCanaryExchange = {
      exchangeId: 'anon_w',
      seq: 4,
      sentOrder: 7,
      doneOrder: 8,
      origin: ORIGIN,
      method: 'PATCH',
      path: '/api/v1/notes/note_7Kq2xV9mPz4R',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ title: 'other' }),
      status: 403,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"forbidden"}',
      responseJson: { error: 'forbidden' },
      actorPersona: null,
      actorTenant: null,
    }
    // Clean twin: distinct unambiguous JSON body under matching content-type confirms.
    assert.equal(runWrite(baseAnonWrite).confirmed, true)
    // FP bypass: content-type swap with distinct body rejects.
    const ctSwapDistinct = runWrite({
      ...baseAnonWrite,
      requestHeaders: { 'content-type': 'text/plain' },
    })
    assert.equal(ctSwapDistinct.confirmed, false)
    assert.equal(ctSwapDistinct.rejectedBy, 'missing_same_operation_denied_control')
    // FP bypass: content-type swap with whitespace-padded identical body rejects.
    const ctSwapPadded = runWrite({
      ...baseAnonWrite,
      requestHeaders: { 'content-type': 'text/plain' },
      requestBody: `${JSON.stringify({ title: MUT })} `,
    })
    assert.equal(ctSwapPadded.confirmed, false)
    assert.equal(ctSwapPadded.rejectedBy, 'missing_same_operation_denied_control')
    // FP bypass: truncated JSON body under application/json rejects.
    const truncatedAnon = runWrite({
      ...baseAnonWrite,
      requestBody: '{"title":"other"',
    })
    assert.equal(truncatedAnon.confirmed, false)
    assert.equal(truncatedAnon.rejectedBy, 'missing_same_operation_denied_control')

    // Body-injected DELETE anon control against bodyless DELETE probe rejects; bodyless clean twin confirms.
    const delProbe: TenancyCanaryExchange = {
      exchangeId: 'prb_del',
      seq: 3,
      sentOrder: 5,
      doneOrder: 6,
      origin: ORIGIN,
      method: 'DELETE',
      path: '/api/v1/notes/note_7Kq2xV9mPz4R',
      requestHeaders: { authorization: 'Bearer tok-member-b' },
      status: 204,
      responseHeaders: {},
      responseBody: '',
      actorPersona: 'member_b',
      actorTenant: 'tenant-b',
      credentialFingerprint: 'fp-b',
    }
    const afterDel: TenancyCanaryExchange = {
      ...before,
      exchangeId: 'after_del',
      seq: 4,
      sentOrder: 7,
      doneOrder: 8,
      status: 404,
      responseBody: '{"error":"not_found"}',
      responseJson: { error: 'not_found' },
    }
    const baseAnonDel: TenancyCanaryExchange = {
      exchangeId: 'anon_del',
      seq: 2,
      sentOrder: 3,
      doneOrder: 4,
      origin: ORIGIN,
      method: 'DELETE',
      path: '/api/v1/notes/note_7Kq2xV9mPz4R',
      requestHeaders: {},
      status: 403,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"forbidden"}',
      responseJson: { error: 'forbidden' },
      actorPersona: null,
      actorTenant: null,
    }
    const runDel = (anon: TenancyCanaryExchange) =>
      evaluateTenancyCanary({
        priorRunGrants: [],
        mode: 'delete',
        victimCanary: CANARY,
        hostMintLedger: [
          {
            canary: CANARY,
            purpose: 'victim_seed',
            ownerTenant: 'tenant-a',
            ownerPersona: 'owner_a',
            mintedInExchangeId: 'before',
            mintedSeq: 1,
          },
        ],
        beforeReadExchange: before,
        probeExchange: delProbe,
        afterReadExchange: afterDel,
        anonExchanges: [anon],
        controlExchanges: [],
        transcript: [before, anon, delProbe, afterDel],
      })
    assert.equal(runDel(baseAnonDel).confirmed, true)
    const injectedDel = runDel({
      ...baseAnonDel,
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: '{"unexpected":true}',
    })
    assert.equal(injectedDel.confirmed, false)
    assert.equal(injectedDel.rejectedBy, 'missing_same_operation_denied_control')
    const ctInjectedBodylessDel = runDel({
      ...baseAnonDel,
      requestHeaders: { 'content-type': 'application/xml' },
    })
    assert.equal(ctInjectedBodylessDel.confirmed, false)
    assert.equal(ctInjectedBodylessDel.rejectedBy, 'missing_same_operation_denied_control')
  })

  it('method-overridden and bodyless content-type-swapped outsider 403s never strip a server default; truncated GraphQL veto fails closed', () => {
    const setup: TenancyCanaryExchange = {
      exchangeId: 'setup',
      seq: 1,
      sentOrder: 1,
      doneOrder: 2,
      origin: ORIGIN,
      method: 'POST',
      path: '/api/v1/notes',
      requestHeaders: { authorization: 'Bearer tok-owner-a', 'content-type': 'application/json' },
      requestBody: JSON.stringify({ title: 'Roadmap', secret: CANARY }),
      status: 201,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify({
        id: 'note_7Kq2xV9mPz4R',
        tenant_id: 'tenant-a',
        title: 'Roadmap',
        visibility: 'members',
        secret: CANARY,
      }),
      responseJson: {
        id: 'note_7Kq2xV9mPz4R',
        tenant_id: 'tenant-a',
        title: 'Roadmap',
        visibility: 'members',
        secret: CANARY,
      },
      actorPersona: 'owner_a',
      actorTenant: 'tenant-a',
      credentialFingerprint: 'fp-a',
    }
    const probe: TenancyCanaryExchange = {
      exchangeId: 'prb',
      seq: 2,
      sentOrder: 3,
      doneOrder: 4,
      origin: ORIGIN,
      method: 'GET',
      path: '/api/v1/notes/note_7Kq2xV9mPz4R',
      requestHeaders: { authorization: 'Bearer tok-member-b' },
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: setup.responseBody,
      responseJson: setup.responseJson,
      actorPersona: 'member_b',
      actorTenant: 'tenant-b',
      credentialFingerprint: 'fp-b',
    }
    const anon: TenancyCanaryExchange = {
      exchangeId: 'anon',
      seq: 3,
      sentOrder: 5,
      doneOrder: 6,
      origin: ORIGIN,
      method: 'GET',
      path: '/api/v1/notes/note_7Kq2xV9mPz4R',
      requestHeaders: {},
      status: 401,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"unauthorized"}',
      responseJson: { error: 'unauthorized' },
      actorPersona: null,
      actorTenant: null,
    }
    const baseOutsider: TenancyCanaryExchange = {
      exchangeId: 'outsider',
      seq: 4,
      sentOrder: 7,
      doneOrder: 8,
      origin: ORIGIN,
      method: 'GET',
      path: '/api/v1/notes/note_7Kq2xV9mPz4R',
      requestHeaders: { authorization: 'Bearer tok-member-c' },
      status: 403,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"error":"forbidden"}',
      responseJson: { error: 'forbidden' },
      actorPersona: 'member_c',
      actorTenant: 'tenant-c',
      credentialFingerprint: 'fp-c',
    }
    const run = (outsider: TenancyCanaryExchange) =>
      evaluateTenancyCanary({
        priorRunGrants: [],
        mode: 'read',
        victimCanary: CANARY,
        hostMintLedger: [
          {
            canary: CANARY,
            purpose: 'victim_seed',
            ownerTenant: 'tenant-a',
            ownerPersona: 'owner_a',
            mintedInExchangeId: 'setup',
            mintedSeq: 1,
          },
        ],
        victimSetupExchange: setup,
        probeExchange: probe,
        anonExchanges: [anon],
        controlExchanges: [outsider],
        transcript: [setup, probe, anon, outsider],
      })
    // c60-578ba1d0ca (I3): the exact-target outsider 403 keeps the server-default veto too.
    const exact = run(baseOutsider)
    assert.equal(exact.confirmed, false)
    assert.equal(exact.rejectedBy, 'victim_anchor_public_or_shared')
    const methodOverride = run({
      ...baseOutsider,
      requestHeaders: {
        authorization: 'Bearer tok-member-c',
        'x-http-method-override': 'DELETE',
      },
    })
    assert.equal(methodOverride.confirmed, false)
    assert.equal(methodOverride.rejectedBy, 'victim_anchor_public_or_shared')
    const bodylessCtSwap = run({
      ...baseOutsider,
      requestHeaders: {
        authorization: 'Bearer tok-member-c',
        'content-type': 'application/xml',
      },
    })
    assert.equal(bodylessCtSwap.confirmed, false)
    assert.equal(bodylessCtSwap.rejectedBy, 'victim_anchor_public_or_shared')

    // Veto polarity: truncated JSON non-REST wire body fails closed (may alias).
    const gProbe = buildEvidenceFactGraph({
      exchanges: [
        {
          exchangeId: 'gp',
          seq: 1,
          method: 'POST',
          origin: ORIGIN,
          pathAndQuery: '/graphql',
          status: 200,
          requestHeaders: { 'content-type': 'application/json' },
          requestBody: JSON.stringify({ query: GQL_QUERY, variables: { id: 'doc_u1' } }),
          responseBody: '{"data":{"doc":{"id":"doc_u1"}}}',
        },
      ],
    }).exchanges[0]!
    const gTrunc = buildEvidenceFactGraph({
      exchanges: [
        {
          exchangeId: 'gt',
          seq: 2,
          method: 'POST',
          origin: ORIGIN,
          pathAndQuery: '/graphql',
          status: 200,
          requestHeaders: { 'content-type': 'application/json' },
          requestBody:
            '{"query":"query GetDoc($id: ID!) { doc(id: $id) { id body } }","variables":{"id":"doc_u1"',
          responseBody: '{"data":{"doc":{"id":"doc_u1"}}}',
        },
      ],
    }).exchanges[0]!
    assert.equal(vetoBodyMayAlias(gTrunc, gProbe), true)
    assert.equal(vetoBodyMayAlias(gProbe, gTrunc), true)
  })
})
