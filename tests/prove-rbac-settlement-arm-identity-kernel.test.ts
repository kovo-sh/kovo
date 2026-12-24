/**
 * pmr-567d6df9229f (rung 1, < 2s, $0): the RBAC kernel reads the sealed broker arm identity its live `toKernel` view
 * projects, never the pre-W1 legacy marker (two legacy arms bind on header planes alone: fail open). Real loopback: a
 * production broker against one 127.0.0.1 listener, each hop recorded through the live egress fact producer into a
 * real `HostFactLog`, read through `factLogArmIdentity` (the RBAC settlement's `armIdentityOf` dep), then handed to
 * the RBAC kernel's own custody graph (`buildOracleFactGraph`) and to `evaluateIntraTenantRbac` itself.
 * Defensive QA verification only.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import type { HostArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
import { factActorWitnessOf } from '../src/server/engine/live-egress-witness-fields.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { factLogArmIdentity } from '../src/server/verify/coding-prove/prove-fact-exchange-views.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TOKENS = {
  member_a: 'Bearer tok-rbac-arm-a-4be19c',
  member_b: 'Bearer tok-rbac-arm-b-0d7a62',
}
type Who = keyof typeof TOKENS
const RUN = 'run-rbac-arm-identity-kernel'
const PATH = '/api/settings/1'

/** Records one live broker hop per persona into a real fact log; returns the RBAC `armIdentityOf` dep's readings. */
async function sealedArms(
  t: TestContext,
): Promise<{ origin: string; arm: (w: Who) => Readonly<HostArmIdentity> }> {
  const listener = await listenDisposable(t, (_req: IncomingMessage, res: ServerResponse) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"ok":true}')
  })
  const origin = listener.origin
  const persona = (handle: Who): ResolvedPersona => ({
    id: `persona-${handle}`,
    handle,
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'Authorization',
    loginConfig: null,
    secret: TOKENS[handle],
    canaryMarkers: [],
    tenantRef: 'tenant-a',
  })
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map([
      ['member_a', persona('member_a')],
      ['member_b', persona('member_b')],
    ]),
    secrets: [
      { value: TOKENS.member_a, placeholder: '[redacted:member_a]' },
      { value: TOKENS.member_b, placeholder: '[redacted:member_b]' },
    ],
  }
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const log = new HostFactLog()
  const who: readonly Who[] = ['member_a', 'member_b']
  for (const w of who) {
    const res: BrokerExchangeResult = await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        ...{ origin, method: 'GET', pathAndQuery: PATH, runId: RUN },
        headers: { accept: 'application/json' },
        persona: w,
      },
      grant,
      new AbortController().signal,
    )
    log.recordExchange({
      exchangeId: `ex-${w}`,
      origin,
      method: 'GET',
      pathAndQuery: PATH,
      status: res.status,
      requestHeaders: { accept: 'application/json' },
      ...factActorWitnessOf(w, grant.personas?.get(w), true, res),
    })
  }
  const core = testProveHostCore({
    evidence: { kind: 'recorded', factLog: log, recordedIds: new Set(who.map(w => `ex-${w}`)) },
  })
  return { origin, arm: w => factLogArmIdentity(core, `ex-${w}`) }
}

/** One RBAC kernel exchange as the settlement's `toKernel` hands it over (sealed arm identity spread on). */
const rbacArm = (
  origin: string,
  seq: number,
  armIdentity: Readonly<HostArmIdentity> | undefined,
): IntraTenantRbacExchange & { readonly armIdentity?: Readonly<HostArmIdentity> } => ({
  exchangeId: 'ex-member_a',
  seq,
  origin,
  method: 'GET',
  path: PATH,
  requestHeaders: { accept: 'application/json' },
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"ok":true}',
  actorPersona: 'member_a',
  actorTenant: 'tenant-a',
  actorRole: 'member',
  ...(armIdentity !== undefined ? { armIdentity } : {}),
})

test('the RBAC kernel custody graph seals the live arm identity, never the legacy marker', async t => {
  const { origin, arm } = await sealedArms(t)
  const a = arm('member_a')
  assert.equal(a.kind, 'attested', JSON.stringify(a))
  const live = rbacArm(origin, 1, a)
  const fact = buildOracleFactGraph([live]).exchangesById.get(oracleFactId(live))!
  // The fact the RBAC arm relation (`factPlanes`) reads is the sealed broker identity, verbatim.
  assert.deepEqual(fact.armIdentity, a)
  assert.notEqual(fact.armIdentity?.kind, 'legacy_pre_w1')
  // An identity-less record format (no field at all) is still its explicit pre-W1 record.
  const preW1 = rbacArm(origin, 1, undefined)
  const legacy = buildOracleFactGraph([preW1]).exchangesById.get(oracleFactId(preW1))!
  assert.deepEqual(legacy.armIdentity, { kind: 'legacy_pre_w1' })
})

test('fail closed: the RBAC kernel never dedups one hop recorded under two arm identities', async t => {
  const { origin, arm } = await sealedArms(t)
  const [a, b] = [arm('member_a'), arm('member_b')]
  assert.notDeepEqual(a, b)
  const probe = rbacArm(origin, 1, a)
  // Clean twin: an exact repeat of the probe (one identity) dedups and clears transcript custody.
  const same = evaluateIntraTenantRbac({
    probeExchange: probe,
    transcript: [rbacArm(origin, 1, a)],
  })
  assert.notEqual(same.rejectedBy, 'transcript_integrity_failed', same.reason)
  // A repeat of `exchangeId#seq` sealed under another persona's arm is a conflicting repeat: integrity fails closed.
  const conflict = evaluateIntraTenantRbac({
    probeExchange: probe,
    transcript: [rbacArm(origin, 1, b)],
  })
  assert.equal(conflict.confirmed, false)
  assert.equal(conflict.rejectedBy, 'transcript_integrity_failed', conflict.reason)
})
