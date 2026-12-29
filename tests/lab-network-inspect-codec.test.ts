/**
 * `network inspect --format '{{json .Containers}}'` wire codec (hermetic, < 1s, no Docker): Docker PascalCase
 * (`Name`, `IPv4Address`, `IPv6Address`) and Podman 5.8+ / 6.x lowercase (`name`, `interfaces.<if>.subnets[].ipnet`)
 * member maps decode to the same members, so the fork-peer attestation and the egress-sink peer attribution answer the
 * same on both engines, and an unlabelled live sibling stays refused on both.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { attestPgForkPeers } from '../src/server/runtime/lab/lab-fork-pg-peers.ts'
import { parseNetworkInspectContainers } from '../src/server/runtime/lab/lab-network-inspect.ts'
import { createLabNetworkPeerAttestor } from '../src/server/runtime/lab/lab-proxy-egress-sink.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const RUN_ID = 'run-codec-a'
const NETWORK = 'app-a_default'
const NETWORK_ID = 'f'.repeat(64)
const signal = () => AbortSignal.timeout(5_000)

interface Host {
  readonly id: string
  readonly name: string
  readonly ip: string
  readonly aliases: readonly string[]
  readonly labels: Record<string, string>
}

const PRIMARY: Host = {
  id: 'a'.repeat(64),
  name: 'app-a-web-1',
  ip: '10.89.0.2',
  aliases: ['web'],
  labels: {},
}
const RELAY: Host = {
  id: 'b'.repeat(64),
  name: 'kovo-lab-proxy-codec',
  ip: '10.89.0.3',
  aliases: ['kovo-egress'],
  labels: { 'dev.kovo.lab': '1', 'dev.kovo.run': RUN_ID, 'dev.kovo.role': 'proxy' },
}
/** {@link RELAY} as an attestation bridges it. */
const RELAY_PEER = {
  ...{ container: RELAY.id, name: RELAY.name, aliases: ['kovo-egress'] },
  attestedBy: 'run_egress_sink',
}
const SIBLING: Host = {
  id: 'c'.repeat(64),
  name: 'app-a-worker-1',
  ip: '10.89.0.4',
  aliases: ['worker'],
  labels: {},
}
const HOSTS = [PRIMARY, RELAY, SIBLING]

type Engine = 'docker' | 'podman'

/** The member map each engine prints for `network inspect --format '{{json .Containers}}'`. */
function containersJson(engine: Engine, hosts: readonly Host[]): string {
  const member = (h: Host): Record<string, unknown> =>
    engine === 'docker'
      ? { Name: h.name, IPv4Address: `${h.ip}/24`, IPv6Address: '' }
      : {
          name: h.name,
          interfaces: {
            eth0: {
              subnets: [{ ipnet: `${h.ip}/24`, gateway: '10.89.0.1' }],
              mac_address: '0a:58:0a:59:00:02',
            },
          },
        }
  return JSON.stringify(Object.fromEntries(hosts.map(h => [h.id, member(h)])))
}

/** The `inspect --format '{{json .}}'` document (Docker prefixes the name with `/`; Podman keys by name + id). */
function inspectDoc(engine: Engine, h: Host): Record<string, unknown> {
  return {
    Id: h.id,
    Name: engine === 'docker' ? `/${h.name}` : h.name,
    Config: { Labels: h.labels },
    NetworkSettings: {
      Networks: {
        [NETWORK]: {
          NetworkID: NETWORK_ID,
          Aliases: [...h.aliases],
          DNSNames: [h.name, ...h.aliases],
        },
      },
    },
  }
}

const FREEZABLE = {
  ...{ name: SIBLING.name, containerId: SIBLING.id, service: null },
  netnsOwner: { kind: 'own' },
}

/** Wire-boundary engine CLI (the `docker` / `podman` argv the host would exec). */
function engineCli(engine: Engine, members: string) {
  return async (argv: readonly string[]): Promise<string> => {
    const target = argv.at(-1) ?? ''
    if (argv[0] === 'network' && argv[1] === 'inspect' && [NETWORK, NETWORK_ID].includes(target))
      return `${members}\n`
    if (argv[0] === 'ps') return HOSTS.map(h => `${h.id}\n`).join('')
    const host = HOSTS.find(h => h.id === target)
    if (argv[0] === 'inspect' && host && argv[4] === '{{json .}}')
      return JSON.stringify(inspectDoc(engine, host))
    if (argv[0] === 'inspect' && host && argv[4] === '{{json .Config.Labels}}')
      return JSON.stringify(host.labels)
    // Several containers without `--format`: one array, as both engines print it.
    if (argv[0] === 'inspect' && argv[1] === '--type' && argv[2] === 'container') {
      const hosts = argv.slice(3).map(id => HOSTS.find(h => h.id === id))
      if (hosts.every(h => h !== undefined))
        return JSON.stringify(hosts.map(h => inspectDoc(engine, h)))
    }
    throw new Error(`unexpected argv ${argv.join(' ')}`)
  }
}

describe('parseNetworkInspectContainers', () => {
  it('decodes Docker PascalCase and Podman lowercase members identically', () => {
    for (const engine of ['docker', 'podman'] as const) {
      assert.deepEqual(parseNetworkInspectContainers(containersJson(engine, HOSTS)), {
        kind: 'parsed',
        members: HOSTS.map(h => ({ id: h.id, name: h.name, ips: [h.ip] })),
      })
    }
    const dual = JSON.stringify({
      [PRIMARY.id]: {
        name: PRIMARY.name,
        interfaces: {
          eth0: { subnets: [{ ipnet: '10.89.0.2/24' }, { ipnet: 'fd00::2/64' }] },
          eth1: { subnets: [{ ipnet: '10.90.0.2/24' }] },
        },
      },
    })
    assert.deepEqual(parseNetworkInspectContainers(dual), {
      kind: 'parsed',
      members: [{ id: PRIMARY.id, name: PRIMARY.name, ips: ['10.89.0.2', 'fd00::2', '10.90.0.2'] }],
    })
  })

  it('reads a Go nil map as no members and fails closed on every other shape', () => {
    assert.deepEqual(parseNetworkInspectContainers('null\n'), { kind: 'parsed', members: [] })
    for (const stdout of [
      '',
      'not json',
      '[]',
      JSON.stringify({ x: { Name: 'a', name: 'b' } }),
      JSON.stringify({ x: { IPv4Address: 7 } }),
      JSON.stringify({ x: { interfaces: [] } }),
      JSON.stringify({ x: { interfaces: { eth0: { subnets: [{ gateway: '10.0.0.1' }] } } } }),
    ])
      assert.equal(parseNetworkInspectContainers(stdout).kind, 'malformed', stdout)
  })
})

describe('lab sensors over both engines', () => {
  for (const engine of ['docker', 'podman'] as const) {
    it(`${engine}: fork peers bridge only the run relay; the unlabelled sibling is for S_0 to hold`, async () => {
      const exec = {
        run: engineCli(engine, containersJson(engine, HOSTS)),
        readSession: HERMETIC_READS,
      }
      for (const networkName of [NETWORK, NETWORK_ID]) {
        const attested = await attestPgForkPeers(exec, {
          runId: RUN_ID,
          networkName,
          primary: { name: PRIMARY.name, id: PRIMARY.id },
          servers: [],
          siblings: new Set<string>(),
          externalBridgePeerIds: new Set<string>(),
          mountCache: new LabForkMountCache(),
          signal: signal(),
        })
        assert.deepEqual(attested, {
          bridgeable: [RELAY_PEER],
          freezable: [FREEZABLE],
          unreachable: [],
          unattested: [],
        })
      }
    })

    it(`${engine}: a member map without names is backfilled from each container's own inspect`, async () => {
      const nameless = JSON.stringify(Object.fromEntries(HOSTS.map(h => [h.id, {}])))
      const attested = await attestPgForkPeers(
        { run: engineCli(engine, nameless), readSession: HERMETIC_READS },
        {
          runId: RUN_ID,
          networkName: NETWORK,
          primary: { name: PRIMARY.name, id: PRIMARY.id },
          servers: [],
          siblings: new Set<string>(),
          externalBridgePeerIds: new Set<string>(),
          mountCache: new LabForkMountCache(),
          signal: signal(),
        },
      )
      assert.deepEqual(attested, {
        bridgeable: [RELAY_PEER],
        freezable: [FREEZABLE],
        unreachable: [],
        unattested: [],
      })
    })

    it(`${engine}: egress sink attributes the run's own peer and rejects the unlabelled sibling`, async () => {
      const docker = engineCli(engine, containersJson(engine, HOSTS))
      const attestor = createLabNetworkPeerAttestor(docker, {
        runId: RUN_ID,
        networks: { kind: 'fixed', networks: [NETWORK] },
      })
      const attest = (peerIp: string) => attestor.attest(peerIp)
      assert.deepEqual(await attest(RELAY.ip), {
        kind: 'attested',
        containerId: RELAY.id,
        containerName: RELAY.name,
      })
      const sibling = await attest(SIBLING.ip)
      assert.equal(sibling.kind === 'rejected' && sibling.reason, 'peer_foreign_run')
      const stranger = await attest('10.89.0.99')
      assert.equal(stranger.kind === 'rejected' && stranger.reason, 'peer_unattributed')
    })
  }

  it('fails closed on a malformed member map (fork peers throw, egress sink rejects)', async () => {
    const docker = engineCli('podman', JSON.stringify({ [RELAY.id]: { interfaces: 'eth0' } }))
    await assert.rejects(
      attestPgForkPeers(
        { run: docker, readSession: HERMETIC_READS },
        {
          runId: RUN_ID,
          networkName: NETWORK,
          primary: { name: PRIMARY.name, id: PRIMARY.id },
          servers: [],
          siblings: new Set<string>(),
          externalBridgePeerIds: new Set<string>(),
          mountCache: new LabForkMountCache(),
          signal: signal(),
        },
      ),
      /interfaces is not an object/,
    )
    const rejected = await createLabNetworkPeerAttestor(docker, {
      runId: RUN_ID,
      networks: { kind: 'fixed', networks: [NETWORK] },
    }).attest(RELAY.ip)
    assert.equal(rejected.kind === 'rejected' && rejected.reason, 'attestation_failed')
  })
})
