/** Which dials the live egress judge takes for the run's target, by the seal and by where the hop really lands. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { classifyHostLiteral } from '../src/server/boundary/egress/gateway-address.ts'
import {
  LiveEgressJudges,
  brokerDialOf,
} from '../src/server/boundary/transport/live-egress-judge.ts'
import type { EgressDialTarget } from '../src/server/core/ports/egress-judge.ts'
import { liveHopRefusalMessage } from '../src/server/protocol/live-hop-concern.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'

const PUBLIC = '203.0.113.7'

const pinned = (origin: string, address: string): EgressDialTarget => {
  const url = new URL(origin)
  const port = Number(url.port || (url.protocol === 'https:' ? 443 : 80))
  return { kind: 'pinned', origin, address, port }
}

test('a loopback dial the seal does not name is judged; an unrelated public one is scope policy only', async () => {
  // Every path names a shared account here: only the dial decides.
  const judges = new LiveEgressJudges({
    sharedPrincipalAddressedBy: () => ({ kind: 'addressed', handle: 'bob' }),
  })
  judges.bindRun('run-1', {
    ...{ authority: 'run_session', approvedOrigins: ['http://127.0.0.1:3000', 'https://app.test'] },
    ...{ sharedPersonas: new Set(['bob']), forkability: forkableAtS0 },
  })
  const verdict = async (method: string, dial: EgressDialTarget) => {
    const origin = dial.kind === 'fork' ? 'http://127.0.0.1:3000' : dial.origin
    const url = new URL('/users/bob', origin)
    const hop = { kind: 'http_request', plane: 'script_http', method, url, dial } as const
    return (await judges.judgeOf('run-1', 'r1').judge(hop, AbortSignal.timeout(5_000))).kind
  }
  const live: EgressDialTarget[] = [
    pinned('http://127.0.0.1:3000', '127.0.0.1'),
    pinned('http://127.0.0.1:4000', '127.0.0.1'),
    pinned('http://localhost:4000', '127.0.0.1'),
    pinned('http://[::1]:4000', '::1'),
    pinned('http://api.lab:4000', '127.0.0.1'),
    pinned('http://api.localhost:4000', PUBLIC),
    { kind: 'logical_unpinned', origin: 'http://app.localhost:3000', port: 3000 },
    { kind: 'logical_unpinned', origin: 'http://127.0.0.1:4000', port: 4000 },
    pinned('https://app.test', PUBLIC),
  ]
  for (const dial of live) {
    assert.equal(await verdict('PATCH', dial), 'refuse', JSON.stringify(dial))
    assert.equal(await verdict('GET', dial), 'admit', JSON.stringify(dial))
  }
  assert.equal(await verdict('PATCH', pinned('https://cdn.example', PUBLIC)), 'admit')
  // The host's own cross-site page answers on loopback, on the target's port or any other: it is no target.
  for (const port of [3000, 4000])
    assert.equal(
      await verdict(
        'PATCH',
        pinned(`http://kovo-xs-0123456789abcdef.invalid:${port}`, '127.0.0.1'),
      ),
      'admit',
    )
  assert.equal(await verdict('PATCH', { kind: 'fork', forkId: 'f1' }), 'admit')
})

test('two services of a lab on one port are two targets, in a copy and on the live lab', async () => {
  const [web, api] = ['web', 'api'].map(name => `http://${name}.shop-0123abcd.localhost:3000`)
  const forkDial = {
    ...{ forkId: `kovo-copy-${'ab'.repeat(16)}`, s0Epoch: null, templateId: null },
    ...{ canonicalOrigin: web!, loopbackOrigin: 'http://127.0.0.1:4001' },
  }
  const address = { address: '172.30.0.9', family: 4 } as const
  const kindOf = (raw: string) => brokerDialOf({ url: new URL(raw), address, forkDial }).kind
  assert.equal(kindOf(`${web}/users/bob`), 'fork')
  assert.equal(kindOf(`${api}/users/bob`), 'pinned')
  // A container of its own, so no rule for public hosts takes it either.
  assert.equal(classifyHostLiteral(new URL(api!).hostname), 'private')
  // Two names of this computer stay one.
  const local = { ...forkDial, canonicalOrigin: 'http://localhost:3000' }
  const other = new URL('http://app.localhost:3000/')
  assert.equal(brokerDialOf({ url: other, address, forkDial: local }).kind, 'fork_escape')

  const judges = new LiveEgressJudges({
    sharedPrincipalAddressedBy: () => ({ kind: 'addressed', handle: 'bob' }),
  })
  judges.bindRun('run-1', {
    ...{ authority: 'run_session', approvedOrigins: [web!] },
    ...{ sharedPersonas: new Set(['bob']), forkability: forkableAtS0 },
  })
  const write = async (origin: string) => {
    const [url, dial] = [new URL('/users/bob', origin), pinned(origin, address.address)]
    const hop = { kind: 'http_request', plane: 'script_http', method: 'PATCH', url, dial } as const
    return (await judges.judgeOf('run-1', 'r1').judge(hop, AbortSignal.timeout(5_000))).kind
  }
  assert.deepEqual([await write(web!), await write(api!)], ['refuse', 'admit'])
})

test('the broker judge refuses with the one live-hop concern every live-target guard reads, and its copy', async () => {
  const judges = new LiveEgressJudges({
    sharedPrincipalAddressedBy: () => ({ kind: 'addressed', handle: 'bob' }),
  })
  judges.bindRun('run-1', {
    ...{ authority: 'run_session', approvedOrigins: ['http://127.0.0.1:3000'] },
    ...{ sharedPersonas: new Set(['bob']), forkability: forkableAtS0 },
  })
  const dial = pinned('http://127.0.0.1:3000', '127.0.0.1')
  const url = new URL('/users/bob', 'http://127.0.0.1:3000')
  const judge = judges.judgeOf('run-1', 'r1')
  const signal = AbortSignal.timeout(5_000)
  const write = await judge.judge(
    { kind: 'http_request', plane: 'script_http', method: 'PATCH', url, dial },
    signal,
  )
  assert.equal(write.kind, 'refuse')
  assert.equal(write.kind === 'refuse' && write.code, 'live_principal_write')
  assert.equal(
    write.kind === 'refuse' && write.message,
    liveHopRefusalMessage('live_principal_write', 'script_http'),
  )
  const frame = await judge.judge(
    {
      ...{
        kind: 'ws_c2s_frame',
        plane: 'script_ws',
        upgradeUrl: new URL('ws://127.0.0.1:3000/ws'),
      },
      ...{ negotiatedSubprotocol: null, dial, opcode: 'binary', payload: Buffer.from([1]) },
    },
    signal,
  )
  assert.equal(frame.kind === 'refuse' && frame.code, 'ws_frame_shared_principal')
  assert.equal(
    frame.kind === 'refuse' && frame.message,
    liveHopRefusalMessage('ws_frame_shared_principal', 'script_ws'),
  )
})
