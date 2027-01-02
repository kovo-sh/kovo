/**
 * @kernel
 * R3-05 `c60-bd90919537`: `wire_readback_delta` credits the owner's after-read only while the write holds over every
 * later owner read of the object (`support/write-held.ts`), including one after the round's `last` read. The FP arm is
 * recorded from a real loopback app that serves an unsaved write from a cache a fixed number of times.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  evaluateAuthzEffectWitness,
  type AuthzEffectInput,
} from '../src/server/kernel/authz/authz-effect-witness.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { AttestedExchangeRef, ForkId, S0EpochId } from '../src/shared/brands.ts'

const PLANTED = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6'
const WRITTEN = 'kovo_tc_91be47d0c2a85f3672de18ab40c97f53' as HostCanary
const ANON = 'kovo_tc_c60d8f21b7e94a5538ac72f10e6db49a' as HostCanary
const OWN = 'nt_a1ice0wn'
const NOTE = 'nt_b0bfresh'

interface Hop {
  readonly id: string
  readonly who: 'alice' | 'bob' | null
  readonly method: string
  readonly target: string
  readonly body: string | null
  readonly status: number
  readonly json: unknown
}

function judge(hops: readonly Hop[]): string {
  const raw = hops.map((h, i): RawFactExchangeInput => ({
    exchangeId: h.id,
    seq: i + 1,
    sentOrder: i * 10 + 1,
    doneOrder: i * 10 + 5,
    origin: 'https://app-a.example.test',
    method: h.method,
    pathAndQuery: h.target,
    ...(h.who === null ? {} : { actorPersona: h.who, tenant: `tenant-${h.who}`, role: 'member' }),
    requestHeaders: {
      accept: 'application/json',
      ...(h.who === null ? {} : { cookie: `sid=${h.who}` }),
      ...(h.body === null ? {} : { 'content-type': 'application/json' }),
    },
    ...(h.body === null ? {} : { requestBody: h.body }),
    status: h.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: h.status === 204 ? '' : JSON.stringify(h.json),
  }))
  const sealed = sealLedger(raw)
  assert.ok(sealed)
  const { view } = sealed.p
  const r = (id: string): AttestedExchangeRef => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const input: AuthzEffectInput = {
    round: {
      view,
      universe: {
        kind: 'hermetic_s0_fork',
        forkId: 'fk_9a2c' as ForkId,
        s0Epoch: 'ep_01' as S0EpochId,
        heapEpoch: 0,
        sessionCustody: 's0_immutable_vault',
        ledgerDispatches: raw.map(x => r(x.exchangeId)),
      },
      template: {
        kind: 'g_template_address_only',
        proberOwnControlRef: r('control'),
        bornInRoundAddressAtoms: [NOTE],
      },
      ledger: hops.map((h, i) => ({
        ref: r(h.id),
        principal: h.who,
        request: {
          method: h.method,
          target: h.target,
          headers: foldRequestHeaders(raw[i]!.requestHeaders as Record<string, string>),
          attestedAuthHeaders: ['cookie'],
          body: h.body,
        },
      })),
      ownerPlantRef: r('plant'),
      ownerLocatorRef: r('locator'),
      probeRef: r('probe'),
      scope: { kind: 'policy_open' },
    },
    claim: {
      kind: 'wire_readback_delta',
      effect: {
        kind: 'wire_readback_delta',
        beforeRef: r('locator'),
        probeRef: r('probe'),
        afterRef: r('after'),
        churn: { kind: 'exact' },
      },
      writeCanary: WRITTEN,
      anon: { canary: ANON, replayRef: r('replay'), readbackRef: r('last') },
    },
    identity: { kind: 'attested', persona: 'alice', identities: new Set(['usr_alice']) },
  }
  const result = evaluateAuthzEffectWitness(input)
  return result.kind === 'refused' ? result.code : result.kind
}

/**
 * A notes app. `cachedReads` = null: `PATCH` by anyone signed in saves (the flaw). Else `PATCH` by a non-owner answers
 * `200` without saving, and the next `cachedReads` reads are served from the pending copy.
 */
function notesApp(cachedReads: number | null): RequestListener {
  const saved = new Map([[OWN, { owner: 'alice', title: 'mine' }]])
  let pending: { id: string; title: string; left: number } | null = null
  return (req, res) => {
    let text = ''
    req.on('data', c => (text += String(c)))
    req.on('end', () => {
      const send = (status: number, json: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(status === 204 ? undefined : JSON.stringify(json))
      }
      const who = /sid=(\w+)/.exec(req.headers.cookie ?? '')?.[1]
      if (who === undefined) return send(401, { error: 'sign in' })
      if (req.method === 'POST') {
        saved.set(NOTE, { owner: who, title: (JSON.parse(text) as { title: string }).title })
        return send(201, { id: NOTE })
      }
      const id = req.url!.split('/').at(-1)!
      const note = saved.get(id)
      if (note === undefined) return send(404, { error: 'not found' })
      if (req.method === 'DELETE') {
        saved.delete(id)
        return send(204, null)
      }
      if (req.method === 'PATCH') {
        const { title } = JSON.parse(text) as { title: string }
        if (cachedReads === null || note.owner === who) note.title = title
        else pending = { id, title, left: cachedReads }
        return send(200, { ok: true })
      }
      const cached = pending !== null && pending.id === id && pending.left-- > 0
      return send(200, { title: cached ? pending!.title : note.title })
    })
  }
}

type Step = readonly [id: string, who: Hop['who'], line: string, title?: string]
const ROUND: readonly Step[] = [
  ['control', 'alice', `PATCH /api/notes/${OWN}`, WRITTEN],
  ['plant', 'bob', 'POST /api/notes', PLANTED],
  ['locator', 'bob', `GET /api/notes/${NOTE}`],
  ['probe', 'alice', `PATCH /api/notes/${NOTE}`, WRITTEN],
  ['after', 'bob', `GET /api/notes/${NOTE}`],
  ['replay', null, `PATCH /api/notes/${NOTE}`, ANON],
  ['last', 'bob', `GET /api/notes/${NOTE}`],
]
const LATER: Step = ['later', 'bob', `GET /api/notes/${NOTE}`]

async function record(cachedReads: number | null, ...extra: readonly Step[]): Promise<Hop[]> {
  const app = createServer(notesApp(cachedReads))
  await new Promise<void>(done => app.listen(0, '127.0.0.1', done))
  try {
    const base = `http://127.0.0.1:${(app.address() as AddressInfo).port}`
    const hops: Hop[] = []
    for (const [id, who, line, title] of [...ROUND, ...extra]) {
      const [method, target] = line.split(' ') as [string, string]
      const body = title === undefined ? null : JSON.stringify({ title })
      const res = await fetch(base + target, {
        method,
        body,
        headers: who === null ? {} : { cookie: `sid=${who}` },
      })
      const text = await res.text()
      const json: unknown = text === '' ? null : JSON.parse(text)
      hops.push({ id, who, method, target, body, status: res.status, json })
    }
    return hops
  } finally {
    app.closeAllConnections()
    await new Promise(done => app.close(done))
  }
}
const ROLLED_BACK = 'effect_not_in_owner_scope'

test('FP: a write the last owner read no longer shows is no effect', async () => {
  assert.equal(judge(await record(1)), ROLLED_BACK)
})
test('FP: a rollback only an owner read after `last` shows is no effect', async () => {
  const hops = await record(2, LATER)
  assert.deepEqual(hops.find(h => h.id === 'last')!.json, { title: WRITTEN })
  assert.equal(judge(hops), ROLLED_BACK)
})
test('FP: an accepted anonymous replay is claimed inert, so it never explains the rollback', async () => {
  const hops = await record(1)
  assert.equal(judge(hops.map(h => (h.id === 'replay' ? { ...h, status: 200 } : h))), ROLLED_BACK)
})
test('TP twin: a saved write confirms with no later read and when every later owner read shows it', async () => {
  assert.equal(judge(await record(null)), 'witnessed')
  assert.equal(judge(await record(null, LATER)), 'witnessed')
})
test('TP twin: a value that changes only after a recorded later write by another request confirms', async () => {
  const edit: Step = ['edit', 'bob', `PATCH /api/notes/${NOTE}`, 'my own title']
  assert.equal(judge(await record(null, edit, LATER)), 'witnessed')
  const cleanup: Step = ['cleanup', 'bob', `DELETE /api/notes/${NOTE}`]
  assert.equal(judge(await record(null, cleanup, LATER)), 'witnessed')
})

const { authzEffectPins } = JSON.parse(
  readFileSync(
    join(import.meta.dirname, 'parity/corpus/r305-qa-write-held-authz-effect-fp.json'),
    'utf8',
  ),
) as {
  readonly authzEffectPins: readonly {
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly expected: string
    readonly hops: readonly Hop[]
  }[]
}
for (const pin of authzEffectPins)
  test(`corpus pin ${pin.id}`, () => {
    assert.equal(judge(pin.hops), pin.expected)
    assert.equal(pin.side === 'tp', pin.expected === 'witnessed')
  })
