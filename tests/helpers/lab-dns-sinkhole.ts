/**
 * A real `kovo-net-sinkhole` host stream behind a fake docker CLI (the one outer process edge), for tests that resolve
 * names the way a lab container does: `resolve` speaks the sidecar's 9-byte preamble plus one length-framed DNS query.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { NetSinkholeWitness } from '../../src/server/runtime/lab/lab-net-sinkhole-sidecar.ts'
import { startLabNetSinkhole } from '../../src/server/runtime/lab/lab-net-sinkhole-sidecar.ts'
import { ROOTFUL_DOCKER_PLAN } from './relay-portability-plans.ts'

const PEER_IP = '10.220.4.2'
const u16 = (n: number): Buffer => Buffer.from([n >> 8, n & 0xff])

export function dnsQueryMessage(name: string): Buffer {
  const labels = name.split('.').flatMap(l => [Buffer.from([l.length]), Buffer.from(l, 'latin1')])
  const header = Buffer.concat([u16(0x4242), u16(0x0100), u16(1), Buffer.alloc(6)])
  return Buffer.concat([header, ...labels, Buffer.from([0]), u16(1), u16(1)])
}

export interface TestLabSinkhole {
  readonly resolve: (name: string) => Promise<void>
  readonly witnesses: readonly NetSinkholeWitness[]
  readonly events: readonly string[]
  close(): Promise<void>
}

/** `labelRunId`: the run the peer container's host-stamped labels name (another run's makes it unattested). */
export async function startTestLabSinkhole(input: {
  readonly runId: string
  readonly labelRunId: string
  readonly containerId: string
}): Promise<TestLabSinkhole> {
  const sensorDir = mkdtempSync(join(tmpdir(), 'kdb-'))
  const witnesses: NetSinkholeWitness[] = []
  const events: string[] = []
  const docker = async (args: readonly string[]): Promise<string> => {
    if (args[0] === 'network')
      return JSON.stringify({
        [input.containerId]: { Name: 'app-1', IPv4Address: `${PEER_IP}/28`, IPv6Address: '' },
      })
    if (args[0] === 'inspect')
      return JSON.stringify({ 'dev.kovo.lab': '1', 'dev.kovo.run': input.labelRunId })
    return ''
  }
  const sinkhole = await startLabNetSinkhole(docker, {
    portability: ROOTFUL_DOCKER_PLAN,
    runId: input.runId,
    networkName: 'kovo-lab-test',
    subnet: '10.220.4.0/28',
    sensorDir,
    image: 'node:24-bookworm-slim',
    user: '1000:1000',
    ownerLabels: { 'dev.kovo.owner-pid': '1' },
    signal: undefined,
    onContainerNamed: () => undefined,
    emit: (kind, _message, detail) => {
      events.push(kind)
      if (kind === 'lab.net_sinkhole.witness')
        witnesses.push(detail as unknown as NetSinkholeWitness)
    },
  })
  const resolve = (name: string): Promise<void> =>
    new Promise((done, reject) => {
      const socket = connect(join(sensorDir, 'sink.sock'))
      const query = dnsQueryMessage(name)
      const peer = Buffer.from(PEER_IP.split('.').map(Number))
      socket.once('connect', () =>
        socket.write(
          Buffer.concat([Buffer.from([1]), peer, u16(40_000), u16(53), u16(query.length), query]),
        ),
      )
      socket.once('data', () => socket.end())
      socket.once('close', () => done())
      socket.once('error', reject)
    })
  const close = async (): Promise<void> => {
    await sinkhole.close()
    rmSync(sensorDir, { recursive: true, force: true })
  }
  return { resolve, witnesses, events, close }
}
