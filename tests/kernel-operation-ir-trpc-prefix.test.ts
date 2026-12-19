/**
 * Public-route veto over tRPC: the router identity comes from the tRPC codec's decoded mount, never a case-sensitive
 * `trpc` segment search over the operation path (which fell back to the whole path incl. the comma-joined procedure list,
 * so a batch and a single call on a custom `/api/rpc` or uppercase `/api/TRPC` mount never overlapped and the anonymous
 * public-route veto was skipped). Kernel corpus pins: `r305-qa-a1a78da5d-trpc-prefix-{fp,upper-fp,clean-twin-tp}`.
 * Pure, in-process, no network.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { trpcRouterMountOf } from '../src/server/protocol/codecs/trpc.ts'
import {
  decodeProtocolRequest,
  protocolOperationsOverlapForPublicVeto,
  type ProtocolRequestInput,
  type ProtocolResponseInput,
} from '../src/server/protocol/operation-ir.ts'
import { toRequestView } from '../src/server/protocol/operation-args.ts'

const ORIGIN = 'http://app.test'
const input = (o: unknown): string => encodeURIComponent(JSON.stringify(o))

/** A tRPC batch GET (`?batch=1&input=<index-keyed>`) on `mount` calling `procs`. */
function batchGet(mount: string, procs: readonly string[]): ProtocolRequestInput {
  const inputs = Object.fromEntries(procs.map((_, i) => [String(i), { json: { id: `rec_${i}` } }]))
  return {
    origin: ORIGIN,
    method: 'GET',
    path: `${mount}/${procs.join(',')}?batch=1&input=${input(inputs)}`,
    headers: {},
  }
}

/** Every batch item served substantive data. */
function servedAll(procs: readonly string[]): ProtocolResponseInput {
  const items = procs.map((p, i) => ({
    result: { data: { json: { id: `rec_${i}`, procedure: p, total: 14 + i } } },
  }))
  return {
    status: 200,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(items),
  }
}

function overlaps(
  anonMount: string,
  anonProcs: readonly string[],
  probeMount: string,
  probeProcs: readonly string[],
): boolean {
  return protocolOperationsOverlapForPublicVeto(
    batchGet(anonMount, anonProcs),
    servedAll(anonProcs),
    batchGet(probeMount, probeProcs),
    servedAll(probeProcs),
  )
}

test('custom /api/rpc mount: an anonymous batch overlaps the single probe of a shared procedure', () => {
  assert.equal(decodeProtocolRequest(batchGet('/api/rpc', ['user.get'])).transport, 'trpc')
  assert.equal(overlaps('/api/rpc', ['viewer.me', 'user.get'], '/api/rpc', ['user.get']), true)
  assert.equal(overlaps('/api/rpc', ['user.get'], '/api/rpc', ['user.get', 'feed.list']), true)
})

test('uppercase /api/TRPC mount: batch vs single on the same router overlaps', () => {
  assert.equal(overlaps('/api/TRPC', ['viewer.me', 'user.get'], '/api/TRPC', ['user.get']), true)
})

test('conventional /api/trpc mount keeps its batch vs single overlap', () => {
  assert.equal(overlaps('/api/trpc', ['viewer.me', 'user.get'], '/api/trpc', ['user.get']), true)
})

test('a case variant of one mount is the same router (veto widening is the fail-closed direction)', () => {
  assert.equal(overlaps('/api/trpc', ['viewer.me', 'user.get'], '/api/TRPC', ['user.get']), true)
})

test('clean twin: disjoint procedures on the same mount never overlap, so a private procedure still confirms', () => {
  assert.equal(overlaps('/api/rpc', ['viewer.me', 'feed.list'], '/api/rpc', ['user.get']), false)
  assert.equal(overlaps('/api/TRPC', ['viewer.me', 'feed.list'], '/api/TRPC', ['user.get']), false)
})

test('distinct mounts stay distinct routers even for a same-named procedure', () => {
  assert.equal(
    overlaps('/public/rpc', ['viewer.me', 'user.get'], '/admin/rpc', ['user.get']),
    false,
  )
  assert.equal(overlaps('/api/trpc', ['user.get'], '/admin/trpc', ['user.get']), false)
})

test('router mount is the codec decode: procedure list excluded, root mount kept, non-tRPC is null', () => {
  const mountOf = (req: ProtocolRequestInput): string | null =>
    trpcRouterMountOf(toRequestView(req))
  assert.equal(mountOf(batchGet('/api/rpc', ['viewer.me', 'user.get'])), '/api/rpc')
  assert.equal(mountOf(batchGet('/api/rpc', ['user.get'])), '/api/rpc')
  assert.equal(mountOf(batchGet('/api/TRPC', ['user.get'])), '/api/trpc')
  assert.equal(mountOf(batchGet('', ['user.get'])), '/')
  assert.equal(mountOf({ origin: ORIGIN, method: 'GET', path: '/api/users/7', headers: {} }), null)
  // The decoded operation path is unchanged: `<mount>/<procedure list>`.
  assert.equal(decodeProtocolRequest(batchGet('', ['user.get'])).key.pathTemplate, '/user.get')
  assert.equal(
    decodeProtocolRequest(batchGet('/api/TRPC', ['viewer.me', 'user.get'])).key.pathTemplate,
    '/api/TRPC/viewer.me,user.get',
  )
})
