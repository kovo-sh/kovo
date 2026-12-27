/**
 * FCJ S3 (<1s, `$0`, pure): the slot-gap `hint:` lines `oracles/intra-tenant-rbac/resource-scoped-rbac.variant.ts` (`resource_scoped_rbac`
 * probe) and `projector/builders/field-scope-rls.ts` (`baseline` / `probe` arms, victim canary, the six membership arms)
 * render teach `kovo.prove` / `kovo.diff` of `user.fetch`: zero legacy `role:'<slot>'` tags and zero
 * `kovo.matrix`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { settleResourceScopedRound } from '../src/server/verify/coding-prove/oracles/intra-tenant-rbac/resource-scoped-rbac.variant.ts'
import { openJudgeBuffer } from '../src/server/verify/coding-prove/projector/judge-buffer.ts'
import { settlePrepared } from './helpers/settle-prepared-arm.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'

const ORIGIN = 'http://127.0.0.1:9'
const LEGACY = /role\s*:\s*'(probe|baseline|victimSetup)'|kovo\.matrix/

const core = {
  runId: 'run-s3-hints',
  evidence: { kind: 'unbound', reason: 'fact_log_unbound' },
  personaMap: new Map([
    ['tenant_a_mgr', { id: 'tenant_a_mgr', authenticated: true, tenant: 't1', role: 'manager' }],
    [
      'tenant_a_viewer',
      { id: 'tenant_a_viewer', authenticated: true, tenant: 't1', role: 'viewer' },
    ],
  ]),
  attestedCredentials: new Map(),
  kernel: {},
} as unknown as ProveHostCore

const ex = (seq: number, persona: string, roleTag?: string): RecordedProveExchange =>
  ({
    exchangeId: `ex-${seq}`,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/docs/7',
    pathAndQuery: '/api/docs/7',
    query: {},
    rawRequestUrl: `${ORIGIN}/api/docs/7`,
    rawRequestHeaders: {},
    requestHeaders: {},
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":7}',
    responseJson: { id: 7 },
    actorPersona: persona,
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: `fp-${persona}`,
    usedHandles: [],
    ...(roleTag === undefined ? {} : { roleTag }),
  }) as unknown as RecordedProveExchange

const roundOf = (exchanges: RecordedProveExchange[], args: Record<string, unknown> = {}) =>
  ({
    ...newRoundExecLedgers(),
    round: 1,
    explore: false,
    mints: new Map(),
    canaries: [],
    exchanges,
    deferred: [],
    oobMints: [],
    seq: 100,
    notes: new Map(),
    bindings: newProveRoundBindings(args),
  }) as unknown as RoundState

function assertPureV2Hint(hint: string | undefined): void {
  assert.ok(hint, 'a slot gap carries a hint')
  assert.doesNotMatch(hint, LEGACY, hint)
  assert.match(hint, /kovo\.(?:prove\(\{ |probe\(\(\) => )/, hint)
  assert.doesNotThrow(() => new Function(`return async () => { ${codeOf(hint)} }`), hint)
}

/** The hint's code statement(s) after its `: ` lead-in (the one place it names an SDK call), in the order it gives. */
const codeOf = (hint: string): string =>
  hint.slice(hint.search(/: (?:await )?kovo\./) + 2).replaceAll(', then await ', '; await ')

describe('S3 settlement hints teach pure SDK v2', () => {
  it('resource_scoped_rbac: an untagged probe hints the kovo.probe block', async () => {
    const round = roundOf([ex(1, 'tenant_a_viewer')])
    const input = { oracle: 'intra_tenant_rbac', mode: 'resource_scoped_rbac', script: '' }
    const out = await settleResourceScopedRound(openJudgeBuffer(core), core, round, input)
    assert.ok(out)
    assert.equal(out.confirmed, false)
    assert.match(
      String(out.hint),
      /await kovo\.control\(fn\), then await kovo\.probe\(\(\) => user\.fetch\(url, init\)\)/,
    )
    assertPureV2Hint(out.hint)
  })

  it('field_scope_rls: a missing baseline / probe names the baseline arm then the kovo.prove probe', async () => {
    const out = await settlePrepared(core, roundOf([ex(1, 'tenant_a_mgr', 'baseline')]), {
      oracle: 'field_scope_rls',
      script: '',
    })
    assert.equal(out.reasonCode, 'missing_witness_role')
    assert.match(String(out.hint), /\/kovo-sdk\/oracles\/field_scope_rls\.md/)
    assert.match(String(out.hint), /await kovo\.prove\(\{ probe: \(\) => low\.fetch\(/)
    assertPureV2Hint(out.hint)
  })

  it('field_scope_rls: a missing victim mint plants it from the owner kovo.prove setup', async () => {
    const arms = [ex(1, 'tenant_a_mgr', 'baseline'), ex(2, 'tenant_a_viewer', 'probe')]
    const out = await settlePrepared(core, roundOf(arms, { objectId: '7', fieldPath: 'notes' }), {
      oracle: 'field_scope_rls',
      script: '',
    })
    assert.equal(out.reasonCode, 'missing_victim_canary')
    assert.match(String(out.hint), /kovo\.prove\(\{ setup: \(\) => owner\.fetch\(/)
    assert.match(String(out.hint), /kovo\.mint\('victimCanary'\)/)
    assertPureV2Hint(out.hint)
  })

  it('field_scope_rls membership: missing arms name the six ordered outsider reads and the oracle doc', async () => {
    const out = await settlePrepared(core, roundOf([ex(1, 'tenant_a_viewer', 'b0')]), {
      oracle: 'field_scope_rls',
      mode: 'membership',
      script: '',
    })
    assert.equal(out.reasonCode, 'missing_witness_role')
    const hint = String(out.hint)
    assert.doesNotMatch(hint, /role\s*:/, hint)
    assert.match(hint, /b0 > t1 \(c1\) > f1 \(d1\) > f2 \(d2\) > t2 \(c2\) > b1/, hint)
    assert.match(hint, /\/kovo-sdk\/oracles\/field_scope_rls\.md/, hint)
  })
})
