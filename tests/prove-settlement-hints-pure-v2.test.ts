/**
 * FCJ S3 (<1s, `$0`, pure): the slot-gap `hint:` lines `oracles/intra-tenant-rbac.settle.ts` (`resource_scoped_rbac`
 * probe) and `prove-field-scope-settlement.ts` (`baseline` / `probe` arms, victim canary, the six membership arms)
 * render teach pure SDK v2 `kovo.diff` / `kovo.bind` of `user.fetch`: zero legacy `role:'<slot>'` tags and zero
 * `kovo.matrix`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { settleAuthzRound } from '../src/server/verify/coding-prove/oracles/intra-tenant-rbac.settle.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { settleFieldScopeRls } from '../src/server/verify/coding-prove/prove-field-scope-settlement.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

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
  assert.match(hint, /kovo\.diff\(\{ /, hint)
  assert.doesNotThrow(() => new Function(`return async () => { ${codeOf(hint)} }`), hint)
}

/** The hint's code statement(s) after its `: ` lead-in (the one place it names an SDK call). */
const codeOf = (hint: string): string => hint.slice(hint.indexOf(': kovo.') + 2)

describe('S3 settlement hints teach pure SDK v2', () => {
  it('resource_scoped_rbac: an untagged probe hints the kovo.diff probe arm', async () => {
    const out = await settleAuthzRound(core, roundOf([ex(1, 'tenant_a_viewer')]), {
      oracle: 'intra_tenant_rbac',
      mode: 'resource_scoped_rbac',
      script: '',
    })
    assert.equal(out.confirmed, false)
    assert.match(
      String(out.hint),
      /kovo\.diff\(\{ control, probe: \(\) => user\.fetch\(url, init\) \}\)/,
    )
    assertPureV2Hint(out.hint)
  })

  it('field_scope_rls: a missing baseline / probe binds baseline then the kovo.diff probe arm', async () => {
    const out = await settleFieldScopeRls(core, roundOf([ex(1, 'tenant_a_mgr', 'baseline')]), {
      oracle: 'field_scope_rls',
      script: '',
    })
    assert.equal(out.reasonCode, 'missing_witness_role')
    assert.match(
      String(out.hint),
      /kovo\.bind\(\{ baseline: await priv\.fetch\(url\) \}\); kovo\.diff\(/,
    )
    assertPureV2Hint(out.hint)
  })

  it('field_scope_rls: a missing victim mint plants it from the owner kovo.diff setup', async () => {
    const arms = [ex(1, 'tenant_a_mgr', 'baseline'), ex(2, 'tenant_a_viewer', 'probe')]
    const out = await settleFieldScopeRls(
      core,
      roundOf(arms, { objectId: '7', fieldPath: 'notes' }),
      { oracle: 'field_scope_rls', script: '' },
    )
    assert.equal(out.reasonCode, 'missing_victim_canary')
    assert.match(String(out.hint), /kovo\.diff\(\{ setup: \(\) => owner\.fetch\(/)
    assert.match(String(out.hint), /kovo\.mint\.canary\(\{ kind: 'owner' \}\)/)
    assertPureV2Hint(out.hint)
  })

  it('field_scope_rls membership: missing arms bind the six outsider reads with one kovo.bind', async () => {
    const out = await settleFieldScopeRls(core, roundOf([ex(1, 'tenant_a_viewer', 'b0')]), {
      oracle: 'field_scope_rls',
      mode: 'membership',
      script: '',
    })
    assert.equal(out.reasonCode, 'missing_witness_role')
    const hint = String(out.hint)
    assert.doesNotMatch(hint, /role\s*:/, hint)
    assert.match(hint, /kovo\.bind\(\{ b0, t1, f1, f2, t2, b1 \}\)$/, hint)
    const code = hint.slice(hint.indexOf('bind them: ') + 'bind them: '.length)
    assert.doesNotThrow(() => new Function(`return async () => { ${code} }`), hint)
  })
})
