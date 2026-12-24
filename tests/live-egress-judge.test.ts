/** Which dials the live egress judge takes for the run's target, by the seal and by where the hop really lands. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { LiveEgressJudges } from '../src/server/boundary/transport/live-egress-judge.ts'
import type { EgressDialTarget } from '../src/server/core/ports/egress-judge.ts'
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
