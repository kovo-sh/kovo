/**
 * Runs one registry mode's worked example on the real `CodingProveHost` against an in-memory app: the host mints, sends
 * its own arms, seals the round, settles it through the generated projector arm and the untouched kernel. Only the outer
 * edge is fake: `send` calls the app directly (no socket) and stamps the custody a broker stamps on a persona's hop.
 */
import { createHash, randomBytes } from 'node:crypto'
import { labForkIds } from '../../src/server/core/ids/lab-ids.ts'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../../src/server/core/http/auth-custody-facts.ts'
import type {
  ProofScriptInput,
  ProofScriptOutcome,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { bindProberIdentityPort } from '../../src/server/verify/fact-log-prober-identity.ts'
import type { LabForkPort } from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import type { PersonaPairing } from '../../src/server/verify/coding-prove/oracle-spec-persona-preamble.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import type { AppFactory, ExampleApp } from './advertised-example-app.ts'
import { boundForkUniverse, independentForks, pooledFork, testForkSql } from './fork-db-ports.ts'
import { forkableAtS0 } from './forkable-at-s0.ts'
import {
  attestedPersonas,
  bearerArmIdentityStamp,
  boundRoleWitnessTestPort,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
  testProvePersona,
} from './prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const EGRESS_IP = '93.184.216.200'
const hash = (text: string): string => createHash('sha256').update(text).digest('hex')

/** The run roster each pairing is advertised for. */
const ROSTER = {
  cross_tenant: [testProvePersona('alice', 't1'), testProvePersona('bob', 't2')],
  same_tenant: [
    testProvePersona('admin', 't1', 'admin'),
    ...['member', 'peer', 'spare'].map(id => testProvePersona(id, 't1')),
  ],
  same_tenant_principals: [testProvePersona('alice', 't1'), testProvePersona('bob', 't1')],
  distinct_principals: [testProvePersona('alice', 't1'), testProvePersona('bob', 't1')],
  any: ['alice', 'bob', 'carol'].map(id => testProvePersona(id, 't1')),
} satisfies Record<PersonaPairing, CodingProveHostOptions['personas']>

export interface ExampleRun {
  readonly personas: PersonaPairing
  readonly app: AppFactory
  readonly vuln: boolean
  /** How a persona's credential rides the wire. */
  readonly credential: 'bearer' | 'cookie'
  /** `lab_forks`: every race twin runs on its own fresh app instance. */
  readonly universe: 'live' | 'lab_forks'
  /** `stepped` stamps a tie one millisecond later; `wall` waits it out (a round read against file times). */
  readonly hopClock: 'stepped' | 'wall'
  /** The sign-in routes the host itself used before the run. */
  readonly loginPaths: readonly string[]
}

export interface ExampleOutcome {
  readonly out: ProofScriptOutcome
  /** Sender of every hop, in completion order (`null`: anonymous). */
  readonly senders: readonly (string | null)[]
  /** `coding_prove.route_settlement.dispatched.*`: the generated arms that settled the call's rounds. */
  readonly arms: readonly string[]
}

const DISPATCHED = 'coding_prove.route_settlement.dispatched.'

export async function runAdvertisedExample(
  run: ExampleRun,
  input: ProofScriptInput,
): Promise<ExampleOutcome> {
  const personas = ROSTER[run.personas]
  const senders: (string | null)[] = []
  const arms: string[] = []
  const live = run.app(run.vuln)
  const forks = new Map<string, ExampleApp>()
  const armIdentityOf = bearerArmIdentityStamp()
  const factLog = new HostFactLog({
    authCustodyFacts: freezeObservedAuthCustodyFacts({
      verifiedLoginTargets: run.loginPaths.map(path => ({ origin: ORIGIN, method: 'POST', path })),
      idpOrigins: [],
      attestedPrincipalValues: personas.map(p => attestPrincipalValue(`u_${p.id}`)),
      authLifecycleNamespaces: [],
      publicRoutes: [],
    }),
  })
  bindProberIdentityPort(factLog, new Map(personas.map(p => [p.id, [`u_${p.id}`]])))
  // No two hop stamps share a host millisecond: the kernel orders a round's windows by them.
  let lastMs = 0
  const stamp = async (): Promise<number> => {
    if (run.hopClock === 'wall')
      while (Date.now() <= lastMs) await new Promise<void>(r => setImmediate(r))
    return (lastMs = Math.max(Date.now(), lastMs + 1))
  }
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (actor, req) => {
    const url = new URL(req.url)
    const persona = personas.find(p => p.id === actor) ?? null
    const tokenOf = (id: string): string => hash(`token:${id}`).slice(0, 24)
    const token = tokenOf(actor)
    const carrier = run.credential === 'cookie' ? 'cookie' : 'authorization'
    const value = run.credential === 'cookie' ? `sid=${token}` : `Bearer ${token}`
    const requestHeaders: Record<string, string> = {
      ...req.headers,
      ...(persona === null ? {} : { [carrier]: value }),
    }
    const app = req.forkDial === undefined ? live : forks.get(req.forkDial.forkId)
    if (app === undefined) throw new Error('a hop dialed a disposed fork')
    const body = typeof req.body === 'string' ? req.body : null
    const startedAt = await stamp()
    const [status, reply, extra = {}] = await app({
      actor: persona === null ? null : actor,
      method: req.method,
      path: url.pathname,
      query: Object.fromEntries(url.searchParams),
      headers: Object.fromEntries(
        Object.entries(requestHeaders).map(([k, v]) => [k.toLowerCase(), v]),
      ),
      body: body ?? '',
    })
    const responseBody = typeof reply === 'string' ? reply : JSON.stringify(reply)
    const responseHeaders = { 'content-type': 'application/json', ...extra }
    const exchangeId = `advertised:x${++seq}`
    senders.push(persona === null ? null : actor)
    const atom = hash(`atom:${actor}`)
    const name = run.credential === 'cookie' ? 'sid' : 'authorization'
    // As the broker seals it: whether no persona's vault credential rode the hop, on any carrier.
    const sent = JSON.stringify([url.href, requestHeaders, body])
    const wireAuthCustody = {
      wireCredentialAtoms:
        persona === null
          ? []
          : [{ carrier: run.credential === 'cookie' ? 'cookie' : 'header', name, valueHmac: atom }],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding:
        persona === null
          ? { kind: 'unbound' }
          : { kind: 'persona', personaHandle: actor, atomHmacs: [atom] },
      vaultSecretAbsent: !personas.some(p => sent.includes(tokenOf(p.id))),
    } as unknown as NonNullable<Parameters<HostFactLog['recordExchange']>[0]['wireAuthCustody']>
    factLog.recordExchange({
      ...{ exchangeId, method: req.method, url: url.href, origin: url.origin, status },
      pathAndQuery: `${url.pathname}${url.search}`,
      ...{ requestHeaders, rawRequestBody: body, responseHeaders, rawResponseBody: responseBody },
      egressIp: EGRESS_IP,
      actor: persona === null ? null : actor,
      actorTenant: persona?.tenant ?? null,
      ...{ timestampMs: startedAt, startedAt, endedAt: await stamp() },
      wireAuthCustody,
      armIdentity: armIdentityOf({ persona, authorization: requestHeaders['authorization'] }),
    })
    return {
      status,
      headers: { ...responseHeaders, 'x-kovo-exchange-id': exchangeId },
      body: responseBody,
      egressIp: EGRESS_IP,
      ...(persona === null ? {} : fakeBrokerPersonaAttestation(actor)),
      wireRequest: { hostAddedHeaders: persona === null ? [] : [carrier], csrf: 'not_bound' },
    }
  }
  let port = 5100
  const forkPort: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      const containerName = `kovo-lab-fork-${forkId}`
      forks.set(forkId, run.app(run.vuln))
      const sql = testForkSql({
        engine: 'sqlite',
        container: containerName,
        file: `/data/${forkId}.db`,
      })
      const origin = `http://127.0.0.1:${++port}`
      const fsSentinel = { kind: 'not_armed' } as const
      const fork = pooledFork(
        {
          forkId: labForkIds.of(forkId),
          backend: 'sqlite_s0',
          origin,
          containerName,
          fsSentinel,
          sql,
        },
        async () => void forks.delete(forkId),
      )
      return { kind: 'forked', fork }
    }),
  }
  const recording = bindRecordedEvidence(factLog, send)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    ...(run.universe === 'lab_forks' ? { forkUniverse: boundForkUniverse(forkPort) } : {}),
    // The live denial that ranks `admin` above `member` in their tenant.
    getRoleDenialWitnesses: boundRoleWitnessTestPort((() => [
      {
        ...{ tenant: 't1', origin: ORIGIN, method: 'GET', pathAndQuery: '/fixture-a/settings' },
        ownerExchange: { persona: 'admin' },
        memberExchange: { persona: 'member', status: 403 },
      },
    ]) as unknown as Parameters<typeof boundRoleWitnessTestPort>[0]),
    runId: 'run-advertised-example',
    targetOrigin: ORIGIN,
    personas: attestedPersonas(personas),
    send: recording.send,
    onCounter: name => {
      if (name.startsWith(DISPATCHED)) arms.push(name.slice(DISPATCHED.length))
    },
  })
  return { out: await host.runProofScript(input), senders, arms }
}
