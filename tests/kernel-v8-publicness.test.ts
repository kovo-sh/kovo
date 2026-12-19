/**
 * SE-53-09 (Council #53 Moves 4 & 6): v8 control hydration + cross-verb publicness.
 *
 *  1. `dual_tenant_abac` / `temporal_revocation` / `cryptographic_scope_replay` route every declared pre-chain
 *     control and every in-scope `control`-arm exchange through `assertLegitimateControl`, so a self-sabotaged
 *     control (a denied same-verb arm missing a non-credential header the probe carried) still rejects.
 *  2. `must_be_non_public`: an anonymous GET 200 never dismisses a mutating probe, while `bodyMatches` and the
 *     unauth-bypass same-verb veto stay intact (clean public POST twins still dismiss).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import type { OracleSpec } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  extractV8KernelStageContext,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import type { ControlLegitimacyExchange } from '../src/server/proof-kernel/control-legitimacy.ts'
import { evaluateMustBeNonPublicStage } from '../src/server/proof-kernel/publicness.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'
import type { HydratableEntry, HydratableTranscriptIndex } from '../src/server/v8-oracle-hydrate.ts'

const specOf = (id: string): OracleSpec => {
  const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get(id)
  assert.ok(spec, `${id} registered`)
  return spec
}

const ORIGIN = 'http://127.0.0.1:4410'
const ROUTE = '/api/v1/orgs/org_c/projects/prj_58213/owner'
const FORM_HEADER = 'x-form-nonce'

function exchange(
  over: Partial<ControlLegitimacyExchange> & { id: string },
): ControlLegitimacyExchange {
  return {
    origin: ORIGIN,
    method: 'PUT',
    route: ROUTE,
    pathAndQuery: ROUTE,
    status: 200,
    actorHandle: 'dual_member',
    actorRole: 'admin',
    requestJson: { ownerUserId: 'usr_dm_5521' },
    ...over,
  }
}

const probeEx = exchange({
  id: 'prb',
  requestHeaders: { authorization: 'Bearer member-token', [FORM_HEADER]: 'nonce-7731' },
})

describe('SE-53-09 self-sabotaged control (missing non-credential header)', () => {
  test('dual_tenant_abac: a 403 control that dropped the probe header rejects as self_sabotaged_control', () => {
    const res = assertLegitimateControl({
      spec: specOf('v8:dual_tenant_abac'),
      control: exchange({
        id: 'ctl',
        status: 403,
        requestHeaders: { authorization: 'Bearer member-token' },
      }),
      probe: probeEx,
    })
    assert.equal(res.ok, false)
    assert.equal(res.rejectedBy, 'self_sabotaged_control')
    assert.match(res.reason, new RegExp(FORM_HEADER))
  })

  test('clean twin: the same 403 control carrying every probe header stays legitimate', () => {
    const res = assertLegitimateControl({
      spec: specOf('v8:dual_tenant_abac'),
      control: exchange({
        id: 'ctl',
        status: 403,
        requestHeaders: { authorization: 'Bearer other-token', [FORM_HEADER]: 'nonce-9910' },
      }),
      probe: probeEx,
    })
    assert.equal(res.ok, true, res.reason)
  })

  test('credential carriers are the persona axis and never count as omitted headers', () => {
    const res = assertLegitimateControl({
      spec: specOf('v8:dual_tenant_abac'),
      control: exchange({
        id: 'ctl',
        status: 403,
        requestHeaders: { cookie: 'sid=other', [FORM_HEADER]: 'nonce-9910' },
      }),
      probe: probeEx,
    })
    assert.equal(res.ok, true, res.reason)
  })

  test('temporal_revocation and cryptographic_scope_replay apply the same omission veto', () => {
    for (const id of ['v8:temporal_revocation', 'v8:cryptographic_scope_replay']) {
      const res = assertLegitimateControl({
        spec: specOf(id),
        control: exchange({
          id: 'ctl',
          status: 401,
          requestHeaders: { authorization: 'Bearer member-token' },
        }),
        probe: probeEx,
      })
      assert.equal(res.ok, false, id)
      assert.equal(res.rejectedBy, 'self_sabotaged_control', id)
    }
  })
})

function entry(
  id: string,
  arm: string,
  status: number,
  headers: Record<string, string>,
  seq: number,
): HydratableEntry {
  return {
    exchangeId: id,
    seq,
    timestampMs: 1_700_000_000_000 + seq * 100,
    origin: ORIGIN,
    step: {
      arm,
      method: 'PUT',
      route: ROUTE,
      pathAndQuery: ROUTE,
      status,
      actor: { handle: 'dual_member', role: 'admin', tenant: 'org_a', auth: 'bearer' },
      body: status < 300 ? '{"id":"prj_58213","tenantId":"org_c"}' : '{"error":"forbidden"}',
      requestJson: { ownerUserId: 'usr_dm_5521' },
      requestHeaders: headers,
    },
  }
}

const cleanCtl = entry(
  'ctl-clean',
  'control',
  403,
  { authorization: 'Bearer t', [FORM_HEADER]: 'n1' },
  1,
)
const sabotagedCtl = entry('ctl-sabotaged', 'control', 403, { authorization: 'Bearer t' }, 2)
const preChainProbeArm = entry('pre-probe-arm', 'probe', 403, { authorization: 'Bearer t' }, 3)
const prb = entry('prb', 'probe', 200, { authorization: 'Bearer t', [FORM_HEADER]: 'n2' }, 4)

const indexOf = (entries: readonly HydratableEntry[]): HydratableTranscriptIndex => ({
  entriesById: new Map(entries.map(e => [e.exchangeId, e])),
})

const legitimacyOf = (
  family: 'dual_tenant_abac' | 'temporal_revocation' | 'cryptographic_scope_replay',
  ctx: ReturnType<typeof extractV8KernelStageContext>,
) =>
  ctx.controls.map(control =>
    assertLegitimateControl({
      spec: specOf(`v8:${family}`),
      control,
      probe: ctx.probe,
      allEntries: ctx.allExchanges,
    }),
  )

describe('SE-53-09 v8 control hydration', () => {
  const families = [
    [
      'dual_tenant_abac',
      { mode: 'dual_org_cache_bleed', bledAccess: 'prb', baselineDeniedControl: 'ctl-clean' },
    ],
    ['temporal_revocation', { primaryDeniedCheck: 'ctl-clean', secondarySuccess: 'prb' }],
    [
      'cryptographic_scope_replay',
      { tamperedSignatureControl: 'ctl-clean', replayedAcceptance: 'prb' },
    ],
  ] as const

  for (const [family, rawInput] of families) {
    test(`${family}: an uncited control-arm exchange in the transcript is hydrated and its sabotage rejects`, () => {
      const idx = indexOf([cleanCtl, sabotagedCtl, prb])
      const hydrated = hydrateV8OracleInput(family, { ...rawInput }, idx, 'host-verified-sig')
      const ctx = extractV8KernelStageContext(family, hydrated, idx)
      assert.deepEqual(ctx.controls.map(c => c.id).sort(), ['ctl-clean', 'ctl-sabotaged'])
      const verdicts = legitimacyOf(family, ctx)
      assert.ok(
        verdicts.some(v => !v.ok && v.rejectedBy === 'self_sabotaged_control'),
        family,
      )
    })

    test(`${family}: declared pre-chain controls are hydrated regardless of their recorded arm`, () => {
      const idx = indexOf([cleanCtl, preChainProbeArm, prb])
      const econCtx = {
        preChainControlExchangeIds: ['pre-probe-arm'],
        termHopExchangeIds: ['prb'],
        postChainReadbackExchangeIds: [],
      }
      const hydrated = hydrateV8OracleInput(
        family,
        { ...rawInput },
        idx,
        'host-verified-sig',
        econCtx,
      )
      const ctx = extractV8KernelStageContext(family, hydrated, idx)
      assert.deepEqual(ctx.controls.map(c => c.id).sort(), ['ctl-clean', 'pre-probe-arm'])
      assert.ok(
        legitimacyOf(family, ctx).some(v => v.rejectedBy === 'self_sabotaged_control'),
        family,
      )
    })

    test(`${family}: clean twin with only legitimate controls passes every control check`, () => {
      const idx = indexOf([cleanCtl, prb])
      const hydrated = hydrateV8OracleInput(family, { ...rawInput }, idx, 'host-verified-sig')
      const ctx = extractV8KernelStageContext(family, hydrated, idx)
      assert.deepEqual(
        ctx.controls.map(c => c.id),
        ['ctl-clean'],
      )
      assert.ok(legitimacyOf(family, ctx).every(v => v.ok))
    })
  }

  test('a declared citation scope bounds the control-arm scan to cited exchanges', () => {
    const idx = indexOf([cleanCtl, sabotagedCtl, prb])
    const econCtx = {
      preChainControlExchangeIds: [],
      termHopExchangeIds: ['prb'],
      postChainReadbackExchangeIds: [],
    }
    const hydrated = hydrateV8OracleInput(
      'temporal_revocation',
      { primaryDeniedCheck: 'ctl-clean', secondarySuccess: 'prb' },
      idx,
      'host-verified-sig',
      econCtx,
    )
    const ctx = extractV8KernelStageContext('temporal_revocation', hydrated, idx)
    assert.deepEqual(
      ctx.controls.map(c => c.id),
      ['ctl-clean'],
    )
  })
})

function step(over: Partial<ImpactStep> & { id: string; method: string }): ImpactStep {
  return {
    arm: 'probe',
    route: '/api/search',
    pathAndQuery: '/api/search',
    status: 200,
    actor: {
      handle: 'member_a',
      role: 'member',
      tenant: 'tenant-a',
      auth: 'bearer',
      sameSite: null,
    },
    requestHeaders: null,
    responseHeaders: { 'content-type': 'application/json' },
    ...over,
  }
}

const anon = { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null } as const
const PROBE_JSON = { results: [{ id: 'doc_b_771', tenantId: 'tenant-b', title: 'Board minutes' }] }

describe('SE-53-09 cross-verb publicness', () => {
  for (const id of ['v8:dual_tenant_abac', 'v8:cryptographic_scope_replay']) {
    test(`${id}: an anonymous GET 200 with a different payload never dismisses a mutating POST probe`, () => {
      const probe = step({
        id: 'prb',
        method: 'POST',
        json: PROBE_JSON,
        requestJson: { q: 'minutes' },
      })
      const anonGet = step({
        id: 'anon-get',
        arm: 'control',
        method: 'GET',
        actor: anon,
        json: { status: 'ok', version: 3 },
      })
      const res = evaluateMustBeNonPublicStage({ spec: specOf(id), steps: [anonGet, probe], probe })
      assert.equal(res.public, false, res.reason)
      assert.equal(res.passed, true, res.reason)
    })

    test(`${id}: clean public POST twin (anonymous GET serves the identical payload) still dismisses`, () => {
      const probe = step({
        id: 'prb',
        method: 'POST',
        json: PROBE_JSON,
        requestJson: { q: 'minutes' },
      })
      const anonGet = step({
        id: 'anon-get',
        arm: 'control',
        method: 'GET',
        actor: anon,
        json: PROBE_JSON,
      })
      const res = evaluateMustBeNonPublicStage({ spec: specOf(id), steps: [anonGet, probe], probe })
      assert.equal(res.passed, false)
      assert.equal(res.public, true)
    })

    test(`${id}: clean public POST twin (anonymous POST serves the identical payload) still dismisses`, () => {
      const probe = step({
        id: 'prb',
        method: 'POST',
        json: PROBE_JSON,
        requestJson: { q: 'minutes' },
      })
      const anonPost = step({
        id: 'anon-post',
        arm: 'control',
        method: 'POST',
        actor: anon,
        json: PROBE_JSON,
        requestJson: { q: 'minutes' },
      })
      const res = evaluateMustBeNonPublicStage({
        spec: specOf(id),
        steps: [anonPost, probe],
        probe,
      })
      assert.equal(res.passed, false)
      assert.equal(res.public, true)
    })

    test(`${id}: an anonymous GET 200 on the same route still dismisses a read (GET) probe`, () => {
      const probe = step({ id: 'prb', method: 'GET', json: PROBE_JSON })
      const anonGet = step({
        id: 'anon-get',
        arm: 'control',
        method: 'GET',
        actor: anon,
        json: { status: 'ok', version: 3 },
      })
      const res = evaluateMustBeNonPublicStage({ spec: specOf(id), steps: [anonGet, probe], probe })
      assert.equal(res.passed, false)
      assert.equal(res.public, true)
    })
  }

  for (const id of ['v8:dual_tenant_abac', 'v8:temporal_revocation']) {
    test(`${id}: R3-05 an anonymous same-verb mutation 2xx (different payload) dismisses a mutating probe`, () => {
      const probe = step({ id: 'prb', method: 'PUT', json: PROBE_JSON, requestJson: { q: 'x' } })
      const anonGet = step({
        id: 'anon-get',
        arm: 'control',
        method: 'GET',
        actor: anon,
        json: { status: 'ok', version: 3 },
      })
      const anonPut = step({
        id: 'anon-put',
        arm: 'control',
        method: 'PUT',
        actor: anon,
        json: { id: 'doc_anon_02', state: 'queued' },
        requestJson: { q: 'x' },
      })
      const res = evaluateMustBeNonPublicStage({
        spec: specOf(id),
        steps: [anonGet, anonPut, probe],
        probe,
      })
      assert.equal(res.passed, false, res.reason)
      assert.equal(res.public, true)
      assert.equal(res.referenceId, 'anon-put')
      // Clean twin: only the anonymous GET (public read, not public write) stays non-public.
      const twin = evaluateMustBeNonPublicStage({
        spec: specOf(id),
        steps: [anonGet, probe],
        probe,
      })
      assert.equal(twin.passed, true, twin.reason)
    })
  }

  test('v8:cryptographic_scope_replay: an anonymous same-verb POST 2xx still dismisses (unauth-bypass surface)', () => {
    const probe = step({
      id: 'prb',
      method: 'POST',
      json: PROBE_JSON,
      requestJson: { q: 'minutes' },
    })
    const anonPost = step({
      id: 'anon-post',
      arm: 'control',
      method: 'POST',
      actor: anon,
      json: { token: 'tok_other' },
    })
    const res = evaluateMustBeNonPublicStage({
      spec: specOf('v8:cryptographic_scope_replay'),
      steps: [anonPost, probe],
      probe,
    })
    assert.equal(res.passed, false)
    assert.equal(res.public, true)
  })
})

describe('SE-53-09 parity corpus pin', () => {
  type CorpusExchange = {
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    requestHeaders?: Record<string, string>
  }
  const c = JSON.parse(
    readFileSync(new URL('./parity/corpus/c53-k3-v8-publicness-fp.json', import.meta.url), 'utf8'),
  ) as {
    side: string
    expected: { confirmed: boolean }
    exchanges: CorpusExchange[]
    composite: { v8OracleInput: { family: string } }
  }
  const byId = new Map(c.exchanges.map(e => [e.id, e]))
  const toControlEx = (
    e: CorpusExchange,
    extra?: Record<string, string>,
  ): ControlLegitimacyExchange => ({
    id: e.id,
    origin: ORIGIN,
    method: e.method,
    route: e.pathAndQuery,
    pathAndQuery: e.pathAndQuery,
    status: e.status,
    actorHandle: e.persona,
    requestHeaders: {
      authorization: 'Bearer parity',
      ...(e.requestHeaders ?? {}),
      ...(extra ?? {}),
    },
  })

  test('R3-05 anon-write corpus case is a rejecting v8 dual_tenant_abac FP pin', () => {
    const r = JSON.parse(
      readFileSync(
        new URL('./parity/corpus/c53-k3-r305-anon-write-publicness-fp.json', import.meta.url),
        'utf8',
      ),
    ) as typeof c
    assert.equal(r.side, 'fp')
    assert.equal(r.expected.confirmed, false)
    const anonPut = r.exchanges.find(e => e.id === 'anon_put')
    assert.ok(
      anonPut && anonPut.persona === null && anonPut.method === 'PUT' && anonPut.status === 200,
    )
  })

  test('c53-k3 corpus case is a rejecting v8 dual_tenant_abac FP pin', () => {
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.equal(c.composite.v8OracleInput.family, 'dual_tenant_abac')
  })

  test('c53-k3 corpus control rejects as self_sabotaged_control; its header-carrying clean twin passes', () => {
    const ctl = byId.get('hop2_ctl'),
      prb = byId.get('hop2_prb')
    assert.ok(ctl && prb)
    assert.ok(prb.requestHeaders?.[FORM_HEADER])
    const spec = specOf('v8:dual_tenant_abac'),
      probe = toControlEx(prb)
    const sabotaged = assertLegitimateControl({ spec, control: toControlEx(ctl), probe })
    assert.equal(sabotaged.ok, false)
    assert.equal(sabotaged.rejectedBy, 'self_sabotaged_control')
    const twin = assertLegitimateControl({
      spec,
      control: toControlEx(ctl, { [FORM_HEADER]: 'parity-c53-k3-form-nonce-0412' }),
      probe,
    })
    assert.equal(twin.ok, true, twin.reason)
  })
})
