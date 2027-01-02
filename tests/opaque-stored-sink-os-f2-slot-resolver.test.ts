/**
 * Rung-1 (<5s, `$0`, no network) pins of a probe that uploads and then publishes: of one jar's several writes, the only
 * one that carried a host-minted sink handle is the probe's request. No such write, two of them, a second jar or any
 * phase but the probe is still refused before a slot is bound. The same flow over the real prove host, broker and kernel
 * is in `browser-exec-sandbox-wiring.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { browserExecArmReceiptOf } from '../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import {
  resolveCausalSlot,
  type CausalSlotExchange,
} from '../src/server/verify/coding-prove/prove-causal-slot-resolver.ts'
import {
  bindDiffPageResponse,
  runDiffArms,
  type KovoDiffDeps,
} from '../src/server/verify/coding-prove/prove-diff.ts'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import type { ProveSlotMap } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import { newRoundPhaseLedger } from '../src/server/verify/coding-prove/prove-phase-ledger.ts'
import { NO_READBACKS } from '../src/server/verify/coding-prove/prove-phase-runner.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const NONCE = '__KOVO_MINT_0a__'
const OTHER = '__KOVO_MINT_0b__'

const sent = (
  actorPersona: string,
  method: string,
  path: string,
  carriesSinkHandle?: boolean,
): CausalSlotExchange =>
  ({
    ...{ origin: 'http://app.test', method, path, query: {}, requestHeaders: {} },
    ...{ requestBody: undefined, requestJson: undefined, actorPersona },
    ...(carriesSinkHandle === undefined ? {} : { carriesSinkHandle }),
  }) as unknown as CausalSlotExchange

const refusalOf = (arm: readonly CausalSlotExchange[]) => {
  const r = resolveCausalSlot(arm)
  return r.kind === 'refused' ? r.refusal : r
}

describe('resolveCausalSlot: the one write that carried a sink handle', () => {
  it('resolves an upload that carried the handle, whatever write or read surrounds it', () => {
    const upload = sent('writer', 'POST', '/files', true)
    const publish = sent('writer', 'PUT', '/files/1', false)
    const read = sent('writer', 'GET', '/files/1', true)
    for (const arm of [
      [upload, publish],
      [publish, upload],
      [upload, publish, read],
    ]) {
      const r = resolveCausalSlot(arm)
      assert.equal(r.kind === 'resolved' ? r.exchange : r, upload)
    }
  })

  it('refuses two writes when none or both carried a handle', () => {
    for (const carries of [undefined, false, true])
      assert.deepEqual(
        refusalOf([
          sent('writer', 'POST', '/files', carries),
          sent('writer', 'PUT', '/files/1', carries),
        ]),
        { kind: 'ambiguous_writes', sent: 2, writes: 2 },
      )
  })

  it('never takes a read that carried the handle for a tiebreak', () => {
    assert.deepEqual(
      refusalOf([
        sent('writer', 'POST', '/files'),
        sent('writer', 'PUT', '/files/1'),
        sent('writer', 'GET', '/files/1', true),
      ]),
      { kind: 'ambiguous_writes', sent: 3, writes: 2 },
    )
  })

  it('refuses two jars even when one write carried the handle', () => {
    assert.deepEqual(
      refusalOf([sent('writer', 'POST', '/files', true), sent('editor', 'PUT', '/files/1')]),
      { kind: 'mixed_jar_lineage', jars: ['writer', 'editor'] },
    )
  })
})

/** A differential round whose sink mints are {@link NONCE} and {@link OTHER}. */
function diffRound() {
  const bound: ProveSlotMap[] = []
  let seq = 0
  const send = async (method: string, path: string, usedHandles: readonly string[] = []) => {
    const ex = {
      ...sent('writer', method, path),
      ...{ exchangeId: `ex${++seq}`, seq, status: 200, usedHandles },
    } as unknown as RecordedProveExchange
    recordScopedExchange(ex)
    bindDiffPageResponse(ex, ex.exchangeId)
    return ex
  }
  const deps: KovoDiffDeps = {
    gate: op => op(),
    callScript: async (fn, args) => fn(...args),
    onCounter: undefined,
    bind: slots => void bound.push(slots),
    view: recorded => recorded.exchangeId,
    isOwnerCanary: () => false,
    isSinkHandle: handle => handle === NONCE || handle === OTHER,
    isBlindExecHandle: () => false,
    readsFsSentinel: () => false,
    onStagedSentinelRead: () => {},
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    record: () => {},
    crossSite: { kind: 'none' },
  }
  const state = { browserExecNonces: [{ handle: NONCE }] }
  const browserReceipt = browserExecArmReceiptOf(
    state as unknown as Parameters<typeof browserExecArmReceiptOf>[0],
  )
  const run = (
    probe: () => Promise<unknown>,
    control: () => Promise<unknown> = () => send('GET', '/files/0'),
  ) =>
    runDiffArms(deps, newRoundPhaseLedger(), {
      ...{ setup: null, control, probe },
      ...{ readbacks: NO_READBACKS, browserReceipt },
    })
  return { run, send, bound }
}

describe('kovo.probe: an upload that carries the sink handle, then its publish step', () => {
  for (const returns of ['nothing', 'the upload'] as const)
    it(`binds the upload when the probe returns ${returns}`, async () => {
      const r = diffRound()
      const out = await r.run(async () => {
        const upload = await r.send('POST', '/files', [NONCE])
        await r.send('PUT', '/files/1')
        return returns === 'the upload' ? upload : undefined
      })
      assert.equal(out.probe, 'ex2')
      assert.deepEqual(
        r.bound.map(b => [b.single, b.controls]),
        [[{ probe: 'ex2' }, ['ex1']]],
      )
    })

  const refused = async (r: ReturnType<typeof diffRound>, run: Promise<unknown>, why: RegExp) => {
    await assert.rejects(run, (e: unknown) => {
      assert.ok(e instanceof ProveSandboxApiMisuseError)
      assert.match(e.message, why)
      return true
    })
    assert.deepEqual(r.bound, [], 'a refused arm binds no slot')
  }

  for (const [label, first, second] of [
    ['no write', [], []],
    ['a handle that is no sink mint', ['__KOVO_MINT_0c__'], []],
    ['both writes', [NONCE], [OTHER]],
  ] as const)
    it(`refuses two writes: the sink handle is on ${label}`, async () => {
      const r = diffRound()
      const probe = async () => {
        await r.send('POST', '/files', first)
        await r.send('PUT', '/files/1', second)
      }
      await refused(r, r.run(probe), /probe sent 2 requests \(2 state-changing\)/)
    })

  it('refuses a probe that returns the publish step instead of the upload', async () => {
    const r = diffRound()
    const probe = async () => {
      await r.send('POST', '/files', [NONCE])
      return r.send('PUT', '/files/1')
    }
    await refused(r, r.run(probe), /not the request it returned/)
  })

  it('refuses a publish step sent before the upload: the host controls were armed on it', async () => {
    const r = diffRound()
    const probe = async () => {
      await r.send('PUT', '/files/1')
      await r.send('POST', '/files', [NONCE])
    }
    await refused(r, r.run(probe), /preparation request before its attributed request/)
  })

  it('refuses two writes in a control, whatever they carried', async () => {
    const r = diffRound()
    const control = async () => {
      await r.send('POST', '/files', [OTHER])
      await r.send('PUT', '/files/1')
    }
    await refused(
      r,
      r.run(() => r.send('POST', '/files', [NONCE]), control),
      /control sent 2 requests \(2 state-changing\)/,
    )
  })
})
