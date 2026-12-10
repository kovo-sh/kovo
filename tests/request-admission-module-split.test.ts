/**
 * `request-admission.ts` is a backward-compatible facade over cohesive sub-modules (types, headers, scope,
 * mutation, engine stages). These checks pin the facade's public value surface, prove the re-exports are the
 * very same bindings the sub-modules own, and exercise the two facade-pinned seams (strict JSON validation
 * injected into the mutation classifier; destructive-content screening injected through the engine core host).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import * as facade from '../src/server/boundary/transport/request-admission.ts'
import type {
  AdmissionBudgetContext,
  AdmissionDecision,
  AdmissionExplicitDenylist,
  AdmissionGrant,
  AdmissionHookResult,
  AdmissionOutcome,
  AdmissionRateLimitContext,
  AdmissionReasonCode,
  AdmissionRequest,
  AdmissionRequestKind,
  AdmissionScopeHopValidator,
  AdmissionTier,
  BatchAdmissionDecision,
  BrokerAuthMutation,
  GrantApprovalContext,
  GrantApprovalDegradation,
  JsonRpcInspection,
  RequestAdmissionEngineOptions,
  RequestMutationClassification,
  RequestMutationKind,
  SyntheticAuthMutation,
  ValidateCallerHeadersOptions,
} from '../src/server/boundary/transport/request-admission.ts'
import * as stages from '../src/server/boundary/transport/request-admission-admit-stages.ts'
import * as engineBase from '../src/server/boundary/transport/request-admission-engine-base.ts'
import * as headers from '../src/server/boundary/transport/request-admission-headers.ts'
import * as mutation from '../src/server/boundary/transport/request-admission-mutation.ts'
import * as scope from '../src/server/boundary/transport/request-admission-scope.ts'

/** Compile-time pin: every public type stays importable from the facade (erased at runtime). */
export type RequestAdmissionFacadeTypes = [
  AdmissionBudgetContext,
  AdmissionDecision,
  AdmissionExplicitDenylist,
  AdmissionGrant,
  AdmissionHookResult,
  AdmissionOutcome,
  AdmissionRateLimitContext,
  AdmissionReasonCode,
  AdmissionRequest,
  AdmissionRequestKind,
  AdmissionScopeHopValidator,
  AdmissionTier,
  BatchAdmissionDecision,
  BrokerAuthMutation,
  GrantApprovalContext,
  GrantApprovalDegradation,
  JsonRpcInspection,
  RequestAdmissionEngineOptions,
  RequestMutationClassification,
  RequestMutationKind,
  SyntheticAuthMutation,
  ValidateCallerHeadersOptions,
]

const FACADE_VALUE_EXPORTS = [
  'FORBIDDEN_CALLER_HEADERS',
  'MAX_ADMISSION_PATH_LENGTH',
  'RequestAdmissionEngine',
  'SYNTHETIC_INVALID_API_KEY_PREFIX',
  'SYNTHETIC_INVALID_BEARER_PREFIX',
  'SYNTHETIC_INVALID_BEARER_SENTINEL',
  'admissionTierToCapabilityTier',
  'capabilityTierToAdmissionTier',
  'classifyRequestMutation',
  'defaultRequestAdmissionEngine',
  'extractBearerTokenDigest',
  'hasDestructiveContent',
  'inspectJsonRpcPayload',
  'isDurableRouteLeaseEligible',
  'isLocalLabEnabled',
  'isOriginInGrantScope',
  'isPortAllowed',
  'isSafeAdmissionUrl',
  'isSelfMintedBearer',
  'isSyntheticAuthMutation',
  'isSyntheticInvalidBearerHeader',
  'isValidHttpToken',
  'isValidWebsocketSubprotocol',
  'matchesSandboxWriteAllowlist',
  'operatorApprovedPorts',
  'resolveGrantApprovalContext',
  'resolveSyntheticApiKeyHeaderName',
  'validateCallerHeaders',
]

const APP_ORIGIN = 'https://app.example.com'

function grant(overrides: Partial<AdmissionGrant> = {}): AdmissionGrant {
  return { tier: 3, canRead: origin => origin === APP_ORIGIN, ...overrides }
}

function rpc(method: string): string {
  return JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: {} })
}

describe('request-admission facade split', () => {
  test('facade exposes exactly the pre-split value exports', () => {
    assert.deepEqual(Object.keys(facade).sort(), [...FACADE_VALUE_EXPORTS].sort())
  })

  test('facade re-exports are the sub-module bindings themselves', () => {
    const owners: Array<[Record<string, unknown>, readonly string[]]> = [
      [
        headers,
        [
          'FORBIDDEN_CALLER_HEADERS',
          'SYNTHETIC_INVALID_API_KEY_PREFIX',
          'SYNTHETIC_INVALID_BEARER_PREFIX',
          'SYNTHETIC_INVALID_BEARER_SENTINEL',
          'extractBearerTokenDigest',
          'isSelfMintedBearer',
          'isSyntheticAuthMutation',
          'isSyntheticInvalidBearerHeader',
          'isValidHttpToken',
          'isValidWebsocketSubprotocol',
          'resolveSyntheticApiKeyHeaderName',
          'validateCallerHeaders',
        ],
      ],
      [
        scope,
        [
          'admissionTierToCapabilityTier',
          'capabilityTierToAdmissionTier',
          'isDurableRouteLeaseEligible',
          'isLocalLabEnabled',
          'isOriginInGrantScope',
          'isPortAllowed',
          'isSafeAdmissionUrl',
          'matchesSandboxWriteAllowlist',
          'operatorApprovedPorts',
          'resolveGrantApprovalContext',
        ],
      ],
    ]
    const facadeRecord = facade as unknown as Record<string, unknown>
    for (const [owner, names] of owners) {
      for (const name of names) {
        assert.ok(owner[name] !== undefined, `${name} is owned by its sub-module`)
        assert.equal(facadeRecord[name], owner[name], `${name} is re-exported by identity`)
      }
    }
  })

  test('engine is one concrete class: no inheritance chain, options + host are its only state', () => {
    const engine = new facade.RequestAdmissionEngine({ env: {} })
    assert.equal(Object.getPrototypeOf(facade.RequestAdmissionEngine.prototype), Object.prototype)
    assert.ok(facade.defaultRequestAdmissionEngine instanceof facade.RequestAdmissionEngine)
    for (const method of ['admit', 'admitOrigin', 'admitScopeHop', 'admitBatch']) {
      assert.ok(Object.hasOwn(facade.RequestAdmissionEngine.prototype, method), method)
    }
    assert.deepEqual(Object.keys(engine), ['core'])
  })

  test('effective scope policy applies the live environment mode in one place', () => {
    const scopePolicy = { mode: 'staging_isolated' as const, targetOrigins: [APP_ORIGIN] }
    const meta = facade.resolveGrantApprovalContext(grant({ scopePolicy }))
    assert.equal(engineBase.effectiveScopePolicyFor(grant(), meta), undefined)
    assert.equal(engineBase.effectiveScopePolicyFor(grant({ scopePolicy }), meta), scopePolicy)
    const live = engineBase.effectiveScopePolicyFor(grant({ scopePolicy }), {
      ...meta,
      liveEnvironmentMode: 'ephemeral_lab',
    })
    assert.deepEqual(live, { ...scopePolicy, mode: 'ephemeral_lab' })
    assert.equal(scopePolicy.mode, 'staging_isolated', 'grant policy is never mutated')
  })

  test('scope hops and the request contract share one exhaustive scope denial code mapping', () => {
    const map = stages.scopeDenialReasonCode
    assert.equal(map('invalid_path'), 'malformed_path')
    assert.equal(map('out_of_scope'), 'out_of_scope')
    assert.equal(map('invalid_scope_manifest'), 'out_of_scope')
    for (const code of [
      'auth_origin_active_probe',
      'asset_origin_active_probe',
      'staging_denylist',
    ] as const) {
      assert.equal(map(code), code)
    }
    assert.equal(map('readonly_environment'), 'readonly_environment')
    assert.equal(map('staging_untagged_mutation'), 'staging_untagged_mutation')
    const policy = { mode: 'staging_isolated' as const, targetOrigins: [APP_ORIGIN] }
    const hop = new facade.RequestAdmissionEngine({ env: {} }).admitScopeHop(
      new URL('https://elsewhere.example.com/app.js'),
      grant({ scopePolicy: policy, canRead: () => true }),
      { redirectHop: true },
    )
    assert.equal(hop.allowed, false)
    assert.equal(hop.matchedRule, 'scope_policy:out_of_scope')
    assert.equal(hop.reasonCode, 'out_of_scope')
  })

  test('batch admission carries no unread targets digest', () => {
    const batch = new facade.RequestAdmissionEngine({ env: {} }).admitBatch(
      [
        { origin: APP_ORIGIN, method: 'GET', pathAndQuery: '/a' },
        { origin: APP_ORIGIN, method: 'GET', pathAndQuery: '/b' },
      ],
      grant(),
    )
    assert.equal(batch.allowed, true, batch.reason)
    assert.equal(batch.decisions.length, 2)
    assert.equal(Object.hasOwn(batch, 'targetsHash'), false)
  })

  test('mutation classifier stays bound to the facade strict JSON validator (fails closed)', () => {
    assert.equal(facade.inspectJsonRpcPayload(rpc('users.getProfile')).hasMutationMethod, true)
    assert.equal(
      facade.inspectJsonRpcPayload(rpc('users.deleteAccount')).hasDestructiveMethod,
      true,
    )
    const duplicateKeys = '{"jsonrpc":"2.0","id":1,"method":"users.get","method":"users.list"}'
    const dup = facade.inspectJsonRpcPayload(duplicateKeys)
    assert.equal(dup.malformed, true)
    assert.equal(dup.hasMutationMethod, true)

    const classified = facade.classifyRequestMutation({
      method: 'POST',
      pathAndQuery: '/rpc',
      body: rpc('users.deleteAccount'),
      headers: { 'content-type': 'application/json' },
    })
    const viaHost = mutation.classifyRequestMutationWith(
      { validateStrictJsonValue: () => true, inspectJsonRpcPayload: facade.inspectJsonRpcPayload },
      {
        method: 'POST',
        pathAndQuery: '/rpc',
        body: rpc('users.deleteAccount'),
        headers: { 'content-type': 'application/json' },
      },
    )
    assert.deepEqual(viaHost, classified)

    // The injected validator is authoritative: a host that rejects everything marks JSON-RPC malformed.
    let consulted = 0
    const rejecting = mutation.inspectJsonRpcPayloadWith(
      {
        validateStrictJsonValue: () => {
          consulted += 1
          return false
        },
        inspectJsonRpcPayload: facade.inspectJsonRpcPayload,
      },
      rpc('users.getProfile'),
    )
    assert.equal(consulted, 1)
    assert.equal(rejecting.malformed, true)
    assert.equal(rejecting.hasMutationMethod, true)
  })

  test('scope-hop admission screens redirect hops through the core host destructive-content primitive', () => {
    const url = new URL(`${APP_ORIGIN}/account/settings`)
    const stock = new facade.RequestAdmissionEngine({ env: {} }).admitScopeHop(url, grant(), {
      redirectHop: true,
    })
    assert.equal(stock.allowed, true, stock.reason)

    const screened: string[] = []
    const core = {
      options: { env: {} },
      host: {
        hasDestructiveContent: (text: string) => {
          screened.push(text)
          return true
        },
        MAX_ADMISSION_PATH_LENGTH: facade.MAX_ADMISSION_PATH_LENGTH,
      },
    }
    const denied = engineBase.admitScopeHop(core, url, grant(), { redirectHop: true })
    assert.equal(denied.allowed, false)
    assert.equal(denied.reasonCode, 'destructive_payload')
    assert.deepEqual(screened, ['/account/settings'])
  })

  test('authorization header guidance text is unchanged after line unpacking', () => {
    const base =
      'Header "Authorization" cannot be set directly; reference an approved persona handle instead, ' +
      'or for an in-run minted/leaked token use kovo_verify with ctx.seal_capability(...) + ' +
      '{ capability: { handle, target: "bearer" } } (omit as/persona).'
    const plain = facade.validateCallerHeaders(
      { Authorization: 'Bearer opaque' },
      { allowSelfMintedBearer: false },
    )
    assert.equal(plain.ok, false)
    assert.equal(!plain.ok && plain.reason, base)

    const withProbe = facade.validateCallerHeaders(
      { Authorization: 'Bearer opaque' },
      { allowSelfMintedBearer: true, allowSyntheticInvalidProbe: true },
    )
    assert.equal(
      !withProbe.ok && withProbe.reason,
      `${base} For an anon header-presence-only guard differential, the ONLY allowed synthetic value is exactly ` +
        `"Authorization: Bearer ${facade.SYNTHETIC_INVALID_BEARER_SENTINEL}".`,
    )

    const cookie = facade.validateCallerHeaders({ Cookie: 'sid=1' })
    assert.equal(
      !cookie.ok && cookie.reason,
      'Header "Cookie" cannot be set directly; reference an approved persona handle instead.',
    )
  })
})
