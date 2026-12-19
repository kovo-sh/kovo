/**
 * Rung-1 (<1s, `$0`) guard for the choreography primitives' realm-value custody (`kovo.seed`): a
 * script callback's result crosses every host await sealed in its `realmCallValue` box, so host promise resolution
 * never reads a realm `then` (a getter, a Proxy trap, a thenable) outside the round watchdog. The value is unboxed
 * only into the frozen result record handed back to the script.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  recordScopedExchange,
  type ChoreographyDeps,
  type ScriptCallback,
} from '../src/server/verify/coding-prove/prove-bracket.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { kovoSeedApi } from '../src/server/verify/coding-prove/prove-role-builder.ts'
import {
  realmCallValue,
  unboxRealmValue,
} from '../src/server/verify/coding-prove/vm-rejection-scope.ts'

interface Harness {
  readonly deps: ChoreographyDeps
  /** A realm-like result whose `then` getter counts reads made after its callback settled (host-side reads). */
  readonly sealed: (label: string) => object
  readonly hostThenReads: () => number
  readonly sent: unknown[][]
}

function harness(): Harness {
  const settled = new WeakSet<object>()
  let hostReads = 0
  let mints = 0
  const plaintexts = new Map<string, string>()
  const sent: unknown[][] = []
  const record = (args: unknown[]): RecordedProveExchange => {
    const [persona, req] = args as [string, { method?: string; url?: string; body?: string }]
    const wire = JSON.stringify(args)
    const usedHandles = [...plaintexts.keys()].filter(h => wire.includes(h))
    const url = req?.url ?? '/'
    const isRead = (req?.method ?? 'GET') === 'GET'
    const echo = isRead ? [...plaintexts.values()].join(' ') : ''
    const ex = {
      path: url,
      pathAndQuery: url,
      status: isRead ? 200 : 201,
      requestHeaders: {},
      requestBody: req?.body,
      responseBody: echo,
      actorPersona: persona,
      usedHandles,
    } as unknown as RecordedProveExchange
    return ex
  }
  const http = async (...args: unknown[]) => {
    sent.push(args)
    recordScopedExchange(record(args))
    return Object.freeze({ status: 200 })
  }
  const deps: ChoreographyDeps = {
    gate: op => op(),
    // The round's `callScript` shape: arguments unboxed into the callback, the result sealed in a box.
    callScript: async (fn: ScriptCallback, args: readonly unknown[]) => {
      const value = await fn(...args.map(unboxRealmValue))
      if (value !== null && typeof value === 'object') settled.add(value)
      return realmCallValue({ ok: true, value })
    },
    mintCanary: () => {
      const handle = `h-mint-${++mints}`
      plaintexts.set(handle, `plain-${mints}`)
      return handle
    },
    http,
    onCounter: undefined,
  }
  const sealed = (label: string): object => {
    const o: Record<string, unknown> = { label }
    Object.defineProperty(o, 'then', {
      get() {
        if (settled.has(o)) hostReads += 1
        return undefined
      },
    })
    return o
  }
  return { deps, sealed, hostThenReads: () => hostReads, sent }
}

describe('choreography primitives keep callback results boxed across host awaits', () => {
  it('kovo.seed keeps create / url results boxed; a boxed url object fails closed', async () => {
    const h = harness()
    const plaintextOf = (handle: string) => `plain-${handle.slice('h-mint-'.length)}`
    const seedDeps = {
      ...h.deps,
      plaintextOf,
      dispatchPersona: (p: string) => p,
      roundExchanges: () => [],
      recordBirth: () => {},
    }
    const created = h.sealed('created')
    const res = await kovoSeedApi(seedDeps)('owner', {
      create: async (canary: string) => {
        await h.deps.http('owner', { method: 'POST', url: '/notes', body: canary })
        return created
      },
      url: (c: unknown) => {
        assert.equal(c, created)
        return '/notes/abc'
      },
    })
    assert.equal(h.hostThenReads(), 0)
    assert.equal(res.create, created)
    assert.equal(res.url, '/notes/abc')
    await assert.rejects(
      kovoSeedApi(seedDeps)('owner', {
        create: async (canary: string) => {
          await h.deps.http('owner', { method: 'POST', url: '/notes', body: canary })
          return h.sealed('created-again')
        },
        url: () => h.sealed('not-a-path'),
      }),
      /origin-relative/,
    )
    assert.equal(h.hostThenReads(), 0)
  })
})
