/**
 * R305-ITR-MARKER-ONE-BINDING (`@kernel`; P0 520c8b8285, post-merge P0s c57faa8f3b / 309ed8c1a1): the probe-bound
 * landing and the host-bound readbackField share ONE target-record binding. On either path the marker binds only where
 * it overwrote a direct member of the sole record naming the probe target, so a same-named field in a sibling summary,
 * a pending / queued slot or a feed entry never binds, whichever path carried the marker.
 *
 * Replays the `oneBindingPins` of `r305-itr-marker-one-binding-host-sibling-slot-fp` through the oracle, then pins the
 * binding seam directly with the same shapes on both paths.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { type IntraTenantRbacInput } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { bindProbeReadbackMarker } from '../src/server/kernel/support/rbac-probe-marker.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
const CASE_ID = 'r305-itr-marker-one-binding-host-sibling-slot-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly oneBindingPins: Pin[]
}

describe('intra_tenant_rbac one target-record binding: corpus oneBindingPins replay', () => {
  test('the case is a rejecting FP with FP pins and confirming clean twins on both paths', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    const tps = corpus.oneBindingPins.filter(p => p.side === 'tp')
    assert.ok(tps.some(p => p.input.readbackField) && tps.some(p => !p.input.readbackField))
    assert.ok(corpus.oneBindingPins.filter(p => p.side === 'fp').length >= 4)
  })
  for (const p of corpus.oneBindingPins) {
    test(`${p.side.toUpperCase()}: ${p.id}`, () => {
      const v = evaluateIntraTenantRbac(p.input)
      assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
      if (p.expectedRejectedBy)
        assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    })
  }
})

const MARK = 'kovo_rb_0nebind1ng0a1b2c3d4e5f60718293a4'
const CTRL = 'kovo_rb_0nebindctrl0a1b2c3d4e5f6071829'
const TARGET = '/api/orgs/org-a/members/mem_a1'
const req = { role: MARK }
type Path = 'host' | 'probe'
/** The binding on `path`: host-bound names the field; probe-bound carries only the control's canary and the body. */
const bind = (path: Path, before: unknown, after: unknown, probePath = TARGET) =>
  bindProbeReadbackMarker(
    path === 'probe' ? { text: JSON.stringify(req), json: req } : null,
    { responseJson: after },
    { responseJson: before },
    path === 'host'
      ? { probeExchange: { path: probePath }, readbackMarker: MARK, readbackField: 'role' }
      : { probeExchange: { path: probePath }, readbackMarker: CTRL },
    () => false,
  )
const PATHS: readonly Path[] = ['host', 'probe']
const members = (role: string) => [
  { id: 'mem_a1', role },
  { id: 'mem_a2', role: 'member' },
]

describe('rbac-probe-marker: one binding for both paths', () => {
  for (const path of PATHS) {
    test(`${path}: the target record's own field overwritten in place binds`, () => {
      const b = bind(path, { members: members('member') }, { members: members(MARK) })
      assert.deepEqual(b, { marker: MARK, field: 'role' })
    })

    test(`${path} FP pin (520c8b8285): a sibling slot naming the target never binds`, () => {
      const slot = (role: string) => ({
        members: members('member'),
        pending: { id: 'mem_a1', role },
      })
      assert.equal(bind(path, slot('none'), slot(MARK)), null)
      // An anonymous sibling summary (no naming slot of its own) is no record of the target either.
      const anon = (role: string) => ({ members: members('member'), lastRejected: { role } })
      assert.equal(bind(path, anon('none'), anon(MARK)), null)
      // A sibling slot naming the target beside the target's own landing is a second naming slot: fail closed.
      const both = (role: string) => ({
        members: members(role),
        pending: { id: 'mem_a1', role: 'none' },
      })
      assert.equal(bind(path, both('member'), both(MARK)), null)
    })

    test(`${path} FP pin (c57faa8f3b): a positional queued / pending entry never binds`, () => {
      const q = (role: string) => ({ role, status: 'queued' })
      for (const pending of [[q('viewer')], [q('viewer'), q('editor')]]) {
        const before = { id: 'mem_a1', pending }
        const after = { id: 'mem_a1', pending: [q(MARK), ...pending.slice(1)] }
        assert.equal(bind(path, before, after), null, `${pending.length} entries`)
      }
      const keyed = (role: string) => ({
        id: 'mem_a1',
        pending: [
          { id: 'e1', role },
          { id: 'e0', role: 'editor' },
        ],
      })
      assert.equal(bind(path, keyed('viewer'), keyed(MARK)), null)
    })

    test(`${path} FP pin (309ed8c1a1): a shadow under a record whose own field the after-read hides never binds`, () => {
      assert.equal(
        bind(
          path,
          { id: 'mem_a1', role: 'member', pending: { role: 'none' } },
          { id: 'mem_a1', pending: { role: MARK } },
        ),
        null,
      )
      assert.equal(
        bind(
          path,
          {
            members: [
              { id: 'mem_a1', role: 'member', pending: { role: 'none' } },
              { id: 'mem_a2' },
            ],
          },
          { members: [{ id: 'mem_a1', pending: { role: MARK } }, { id: 'mem_a2' }] },
        ),
        null,
      )
    })

    test(`${path} fail closed: a probe path naming no target binds nothing`, () => {
      const before = { members: members('member') },
        after = { members: members(MARK) }
      assert.equal(bind(path, before, after, '/'), null)
      assert.equal(bind(path, before, after, '/api/orgs/org-a/members/mem%5Fa1'), null)
    })
  }

  test("the record's own href descriptors never inflate its naming slots; a sibling summary still does", () => {
    const links = {
      self: { href: `${TARGET}`, method: 'GET' },
      update: { href: TARGET, method: 'PUT' },
    }
    const rec = (role: string) => ({
      items: [
        { id: 'mem_a1', role, _links: links },
        { id: 'mem_a2', role: 'x' },
      ],
    })
    for (const path of PATHS) {
      assert.deepEqual(bind(path, rec('member'), rec(MARK)), { marker: MARK, field: 'role' }, path)
      const sib = (role: string) => ({ ...rec(role), last: { href: TARGET } })
      assert.equal(bind(path, sib('member'), sib(MARK)), null, path)
    }
  })

  test('a committed scalar-string list at the key binds; record lists above the key stay strict', () => {
    const perms = (p: readonly string[], peer = 'x') => ({
      items: [
        { name: 'mem_a1', permissions: p },
        { name: 'mem_a2', permissions: [peer] },
      ],
    })
    // Probe-bound: the body submitted the marker under `role`, never `permissions`, so nothing binds.
    assert.equal(bind('probe', perms(['a', 'b', 'c']), perms(['a', MARK])), null)
    const host = (before: unknown, after: unknown) =>
      bindProbeReadbackMarker(
        null,
        { responseJson: after },
        { responseJson: before },
        { probeExchange: { path: TARGET }, readbackMarker: MARK, readbackField: 'permissions' },
        () => false,
      )
    const kept = { marker: MARK, field: 'permissions' }
    assert.deepEqual(host(perms(['a', 'b', 'c']), perms(['a', MARK])), kept)
    // A sibling record changed too: the list above the key no longer addresses the same slot.
    assert.equal(host(perms(['a', 'b', 'c']), perms(['a', MARK], 'y')), null)
    // An empty list holds no committed value (like a null placeholder).
    assert.equal(host(perms([]), perms([MARK])), null)
    // Probe-bound (squidapp-case-004 shape): the body submitted the marker inside the `permissions` list.
    const body = { permissions: ['a', MARK] }
    const probe = bindProbeReadbackMarker(
      { text: JSON.stringify(body), json: body },
      { responseJson: perms(['a', MARK]) },
      { responseJson: perms(['a', 'b', 'c']) },
      { probeExchange: { path: TARGET }, readbackMarker: CTRL },
      () => false,
    )
    assert.deepEqual(probe, kept)
  })
})
