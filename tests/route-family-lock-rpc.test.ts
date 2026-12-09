import assert from 'node:assert/strict'
import { test } from 'node:test'
import { setImmediate } from 'node:timers/promises'
import {
  RouteFamilyRwLock,
  routeFamilyKeyOf,
} from '../src/server/verify/coding-prove/route-family-lock.ts'

const origin = 'https://example.test'
const actionA = `40${'a'.repeat(40)}`
const actionB = `40${'b'.repeat(40)}`

test(
  'distinct RPC writes can all hold their leases at the same time',
  { timeout: 1_000 },
  async () => {
    const lock = new RouteFamilyRwLock()
    const targets = [
      '/graphql#gql:m1',
      '/graphql#gql:m2',
      '/graphql#gql:m3',
      '/graphql#gql:m4',
      '/api/trpc/project.update',
      '/api/trpc/org.delete',
      `/environments/e1/surveys#next-action:${actionA}`,
      `/environments/e1/surveys#next-action:${actionB}`,
    ]
    const active = new Set<string>()
    const finish = Promise.withResolvers<void>()
    const writes = targets.map(async target => {
      const release = await lock.acquire(routeFamilyKeyOf(origin, target), 'write')
      try {
        active.add(target)
        await finish.promise
      } finally {
        active.delete(target)
        release()
      }
    })

    try {
      await setImmediate()
      assert.deepEqual(new Set(active), new Set(targets))
    } finally {
      finish.resolve()
      await Promise.all(writes)
    }
  },
)

test(
  'queued writes on the same GraphQL mutation acquire exclusively in FIFO order',
  { timeout: 1_000 },
  async () => {
    const lock = new RouteFamilyRwLock()
    const key = routeFamilyKeyOf(origin, '/graphql#gql:m1')
    const releaseActive = await lock.acquire(key, 'write')
    const granted: string[] = []
    const first = lock
      .acquire(routeFamilyKeyOf(origin, 'POST /graphql#gql:m1'), 'write')
      .then(release => {
        granted.push('first')
        return release
      })
    const second = lock.acquire(key, 'write').then(release => {
      granted.push('second')
      return release
    })

    try {
      await setImmediate()
      assert.deepEqual([...granted], [])

      releaseActive()
      await setImmediate()
      assert.deepEqual([...granted], ['first'])

      const releaseFirst = await first
      releaseFirst()
      await setImmediate()
      assert.deepEqual([...granted], ['first', 'second'])
    } finally {
      releaseActive()
      const releaseFirst = await first
      releaseFirst()
      const releaseSecond = await second
      releaseSecond()
    }
  },
)

test('equivalent RPC target spellings resolve to the same operation lease', () => {
  assert.equal(
    routeFamilyKeyOf(origin, 'POST /api/trpc/project.update?batch=1'),
    routeFamilyKeyOf(origin, '/api/trpc#trpc:batch:project.update'),
  )
  assert.equal(
    routeFamilyKeyOf(origin, '/api/trpc/abcdef0123456789'),
    routeFamilyKeyOf(origin, '/api/trpc#trpc:abcdef0123456789'),
  )
  assert.equal(
    routeFamilyKeyOf(origin, `POST /page#next-action:${actionA.toUpperCase()}`),
    routeFamilyKeyOf(origin, `/other-page#next-action:${actionA}`),
  )
  assert.notEqual(
    routeFamilyKeyOf(origin, '/graphql#gql:m1'),
    routeFamilyKeyOf('https://other.example.test', '/graphql#gql:m1'),
  )
})

test('REST keeps its normalized two-segment family key', () => {
  const expected = `${origin}|/api/v1`
  assert.equal(routeFamilyKeyOf(origin, '/api/v1/surveys/123'), expected)
  assert.equal(
    routeFamilyKeyOf(origin.toUpperCase(), '/api//v1/surveys/456?format=json#details'),
    expected,
  )
  assert.equal(routeFamilyKeyOf(origin, 'PATCH /api/v1/surveys/456'), expected)
})

test('a decoded request and its --target-path spelling share one operation lease', () => {
  const gqlBody = JSON.stringify({ query: 'mutation m1 { deleteUser(id: 1) { id } }' })
  const json = { 'content-type': 'application/json' }
  const gqlHop = { method: 'POST', path: '/graphql', headers: json, body: gqlBody }
  assert.equal(
    routeFamilyKeyOf(origin, gqlHop),
    routeFamilyKeyOf(origin, 'POST /graphql#gql:mutation:deleteUser'),
  )
  // Distinct GraphQL operations on the same endpoint never collapse onto one `/graphql` pathname lease.
  const other = JSON.stringify({ query: 'mutation m2 { renameUser(id: 1) { id } }' })
  assert.notEqual(
    routeFamilyKeyOf(origin, gqlHop),
    routeFamilyKeyOf(origin, { ...gqlHop, body: other }),
  )
  const actionHop = {
    method: 'POST',
    path: '/page',
    headers: { 'next-action': actionA.toUpperCase(), 'content-type': 'text/plain' },
    body: '[]',
  }
  assert.equal(
    routeFamilyKeyOf(origin, actionHop),
    routeFamilyKeyOf(origin, `/other-page#next-action:${actionA}`),
  )
  assert.equal(
    routeFamilyKeyOf(origin, { method: 'DELETE', path: '/api/v1/surveys/9?x=1' }),
    routeFamilyKeyOf(origin, 'PATCH /api/v1/surveys/456'),
  )
})
