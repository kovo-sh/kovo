/**
 * Rung-1 (<1s, `$0`) guard for the phase engine's realm-value custody (`runDiffArms`, under every phase block): a script callback's
 * result crosses every host await sealed in its `realmCallValue` box, so host promise resolution never reads a realm
 * `then` (a getter, a Proxy trap, a thenable) outside the round watchdog. The value is unboxed only into the frozen
 * result record handed back to the script.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { KovoDiffDeps } from '../src/server/verify/coding-prove/prove-diff.ts'
import {
  recordScopedExchange,
  type ScriptCallback,
} from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  realmCallValue,
  unboxRealmValue,
} from '../src/server/verify/coding-prove/vm-rejection-scope.ts'
import { runTestArms } from './helpers/diff-arms.ts'

function harness() {
  const settled = new WeakSet<object>()
  let hostReads = 0
  let seq = 0
  const http = async (persona: string, method: string, url: string) => {
    seq += 1
    recordScopedExchange({
      exchangeId: `ex-${seq}`,
      seq,
      method,
      path: url,
      pathAndQuery: url,
      status: 200,
      actorPersona: persona,
      usedHandles: [],
    } as unknown as RecordedProveExchange)
  }
  const deps: KovoDiffDeps = {
    gate: op => op(),
    // The round's `callScript` shape: arguments unboxed into the callback, the result sealed in a box.
    callScript: async (fn: ScriptCallback, args: readonly unknown[]) => {
      const value = await fn(...args.map(unboxRealmValue))
      if (value !== null && typeof value === 'object') settled.add(value)
      return realmCallValue({ ok: true, value })
    },
    onCounter: undefined,
    bind: () => {},
    view: recorded => Object.freeze({ id: recorded.exchangeId }),
    isOwnerCanary: () => false,
    isSinkHandle: () => false,
    isBlindExecHandle: () => false,
    readsFsSentinel: () => false,
    onStagedSentinelRead: () => {},
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    record: () => {},
    crossSite: { kind: 'none' },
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
  return { deps, http, sealed, hostThenReads: () => hostReads }
}

describe('a differential keeps callback results boxed across host awaits', () => {
  it('the setup value reaches every arm and the result record unread by the host', async () => {
    const h = harness()
    const created = h.sealed('created')
    const seen: unknown[] = []
    const res = await runTestArms(h.deps, {
      setup: async () => {
        await h.http('owner', 'POST', '/notes')
        return created
      },
      control: async (s: unknown) => {
        seen.push(s)
        await h.http('owner', 'GET', '/notes/1')
        return h.sealed('control-result')
      },
      probe: async (s: unknown) => {
        seen.push(s)
        await h.http('outsider', 'GET', '/notes/1')
        return h.sealed('probe-result')
      },
    })
    assert.equal(h.hostThenReads(), 0)
    assert.deepEqual(seen, [created, created])
    assert.equal(res.setup, created)
    assert.deepEqual(res.probe, { id: 'ex-3' })
  })
})
