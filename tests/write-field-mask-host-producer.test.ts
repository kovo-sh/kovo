/**
 * CRP Track D2 host producer over the production in-process seam, a real 127.0.0.1 app and the untouched kernel (no
 * internal mocks): the item listing refuses the member (`403`), the item read serves both roles but hides `payoutAccount`
 * from the member, and the item `PATCH` never checks which fields a member may write.
 *   - vulnerable: the member's write of the hidden field confirms on a host-assembled `write_field_mask` premise;
 *   - clean twins: a field the member reads, an enforced write, a silently ignored field, a write-only field, a summary
 *     projection and the member's own record never confirm.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import type { IntraTenantRbacExchange } from '../src/server/kernel/index.ts'
import {
  resolveWriteFieldMaskPremise,
  type WriteFieldMaskInput,
} from '../src/server/verify/inline/live-write-field-mask.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

interface Item {
  id: string
  title: string
  assignee: string
  comment: string
  payoutAccount: string
}
interface App {
  /** The member's view of an item. */
  readonly memberView: (i: Item) => Record<string, unknown>
  /** What a member `PATCH` does. */
  readonly memberWrite: 'unchecked' | 'refused' | 'ignores_hidden'
  readonly assignee: string
}
const withoutPayout = ({ payoutAccount: _hidden, ...rest }: Item) => rest
/** The member reads `payoutAccount` only as a constant `****` (no slice of its value), beside an `editable` role flag. */
const redacted = (i: Item) => ({
  ...withoutPayout(i),
  editable: false,
  payoutAccount: '****',
})
const VULNERABLE: App = {
  memberView: withoutPayout,
  memberWrite: 'unchecked',
  assignee: 'someone-else@example.test',
}

const basic = (email: string): string => `Basic ${Buffer.from(`${email}:pw`).toString('base64')}`
const USERS = new Map([
  [basic('boss@example.test'), { id: 'usr-boss-1', email: 'boss@example.test', role: 'manager' }],
  [basic('member@example.test'), { id: 'usr-mem-2', email: 'member@example.test', role: 'member' }],
])

let host: SeamScanSharedHost
let origin = ''
let app = VULNERABLE
const items = new Map<string, Item>()
/** `<role> <METHOD> <path> <status>` in arrival order. */
const seen: string[] = []
const ITEM = '/api/items/itm-4107'

const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += String(c)))
  req.on('end', () => {
    const who = USERS.get(req.headers.authorization ?? '')
    const reply = (): readonly [number, unknown] => {
      if (!who) return [401, { error: 'unauthenticated' }]
      const member = who.role === 'member'
      if (req.url === '/api/me') return [200, { id: who.id, email: who.email }]
      if (req.url === '/api/items')
        return member ? [403, { error: 'forbidden' }] : [200, { items: [...items.values()] }]
      const item = items.get((req.url ?? '').split('/')[3] ?? '')
      if (item === undefined) return [404, { error: 'not_found' }]
      if (req.method === 'PATCH') {
        if (member && app.memberWrite === 'refused') return [403, { error: 'forbidden' }]
        const { payoutAccount, ...open } = JSON.parse(raw) as Partial<Item>
        Object.assign(item, open)
        if (payoutAccount !== undefined && !(member && app.memberWrite === 'ignores_hidden'))
          item.payoutAccount = payoutAccount
      }
      return [200, member ? app.memberView(item) : item]
    }
    const [status, body] = reply()
    seen.push(`${who?.role ?? 'anon'} ${req.method} ${req.url} ${status}`)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  })
})
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

interface Script {
  readonly field?: string
  /** Statements between the listing denial and the privileged control. */
  readonly prelude?: string
  /** The script's own readback target. */
  readonly readback?: string
  /** `false`: the probe is bound only after it was sent, so the host brokers nothing before it. */
  readonly liveProbe?: boolean
  /** `false`: the script never reads the listing, so it records no role denial itself. */
  readonly listing?: boolean
  /** The probe's written value, a JS expression over the round's marker `mark` (default: exactly `mark`). */
  readonly value?: string
  /** `true`: the round mints a second (control) `mutationCanary` first and the privileged control writes it. */
  readonly controlMint?: boolean
}
const LISTING = `for (const p of ['boss', 'member']) await kovo.http(p, { method: 'GET', url: '/api/items' });`
const script = (o: Script = {}): string => {
  const field = o.field ?? 'payoutAccount'
  const back = o.readback ?? '/api/items'
  return `
  ${o.listing === false ? '' : LISTING}
  await kovo.http('member', { method: 'GET', url: '/api/me' });
  const url = '${ITEM}';
  ${o.controlMint === true ? "const ctl = kovo.mint('mutationCanary');" : ''}
  kovo.bind({ privilegedControl: await kovo.http('boss', { method: 'PATCH', url, json: { ${field}: ${o.controlMint === true ? 'ctl' : "'boss-set'"} } }) });
  ${o.prelude ?? ''}
  kovo.bind({ beforeRead: await kovo.http('boss', { method: 'GET', url: '${back}' }) });
  const mark = kovo.mint('mutationCanary');
  const write = () => kovo.http('member', { method: 'PATCH', url, json: { ${field}: ${o.value ?? 'mark'} } });
  ${o.liveProbe === false ? 'kovo.bind({ probe: await write() });' : 'await kovo.diff({ probe: write });'}
  kovo.bind({ afterRead: await kovo.http('boss', { method: 'GET', url: '${back}' }) });
`
}

async function prove(over: Partial<App> = {}, o: Script = {}) {
  app = { ...VULNERABLE, ...over }
  items.clear()
  for (const id of ['itm-4107', 'itm-9'])
    items.set(id, {
      id,
      title: `title ${id}`,
      assignee: app.assignee,
      comment: 'first',
      payoutAccount: 'acct-original',
    })
  seen.length = 0
  const persona = (email: string, role: string) => ({
    headers: { authorization: basic(email) },
    tenant: 'tenant-a',
    role,
  })
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target: origin,
      personas: {
        boss: persona('boss@example.test', 'manager'),
        member: persona('member@example.test', 'member'),
      },
    },
  )
  try {
    const result = await rt.kernel.runProofScript({
      oracle: 'intra_tenant_rbac',
      script: script(o),
    })
    return { result, wire: [...seen], counters: rt.counters() }
  } finally {
    await rt.dispose()
  }
}
const PREMISE = 'coding_prove.rbac.write_field_mask'
const PROBE = `member PATCH ${ITEM} 200`
const dump = (x: unknown): string => JSON.stringify(x, null, 1)

describe('vulnerable: a member writes a field hidden from its own read', () => {
  test('the host brokers the exact-item reads before the probe, the readback after it, and confirms', async () => {
    const out = await prove()
    const { result, wire, counters } = out
    assert.equal(result.confirmed, true, dump(out))
    assert.ok((counters[`${PREMISE}.bound`] ?? 0) >= 2, dump(counters))
    const probes = wire.flatMap((w, i) => (w === PROBE ? [i] : []))
    assert.ok(probes.length >= 2, wire.join(' | '))
    for (const i of probes) {
      assert.deepEqual(wire.slice(i - 2, i), [`manager GET ${ITEM} 200`, `member GET ${ITEM} 200`])
      assert.ok(wire.slice(i + 1).includes(`manager GET ${ITEM} 200`))
    }
    // The dead parent-collection pair is not brokered: only the script's own listing reads are on the wire.
    assert.equal(wire.filter(w => w === 'member GET /api/items 403').length, probes.length)
  })

  test('no denial in the script: the host records one before the first probe only, and confirms', async () => {
    const out = await prove({}, { listing: false, readback: ITEM })
    assert.equal(out.result.confirmed, true, dump(out))
    const denials = out.wire.flatMap((w, i) => (w === 'member GET /api/items 403' ? [i] : []))
    assert.equal(denials.length, 1, out.wire.join(' | '))
    assert.ok(denials[0]! < out.wire.indexOf(PROBE))
    assert.ok(out.wire.filter(w => w === PROBE).length >= 2)
  })

  test('a redacted string beside role metadata: the host reads the member view after the probe, and confirms', async () => {
    const out = await prove({ memberView: redacted })
    assert.equal(out.result.confirmed, true, dump(out))
    assert.ok(
      (out.counters['coding_prove.rbac.field_mask_readback.actor_after.brokered'] ?? 0) >= 1,
      dump(out.counters),
    )
    const probe = out.wire.lastIndexOf(PROBE)
    assert.ok(out.wire.slice(probe + 1).includes(`member GET ${ITEM} 200`), out.wire.join(' | '))
  })

  for (const prefix of ['P-', 'probe-'])
    test(`a "${prefix}" + marker write persists verbatim for the manager behind a redaction, and confirms`, async () => {
      const out = await prove({ memberView: redacted }, { value: `'${prefix}' + mark` })
      assert.equal(out.result.confirmed, true, dump(out))
      assert.ok((out.counters[`${PREMISE}.bound`] ?? 0) >= 1, dump(out.counters))
      const item = items.get('itm-4107')!
      assert.ok(item.payoutAccount.startsWith(prefix), item.payoutAccount)
    })

  test('a round minting a control and a probe marker arms the mask on the probe marker, and confirms', async () => {
    const out = await prove({}, { controlMint: true })
    assert.equal(out.result.confirmed, true, dump(out))
    assert.ok((out.counters['coding_prove.rbac.field_mask_pre_probe.armed'] ?? 0) >= 1, dump(out))
    assert.ok((out.counters[`${PREMISE}.bound`] ?? 0) >= 1, dump(out.counters))
  })

  test('a round that already recorded every arm settles with no extra read', async () => {
    const out = await prove(
      {},
      {
        liveProbe: false,
        readback: ITEM,
        prelude: `await kovo.http('member', { method: 'GET', url });`,
      },
    )
    assert.equal(out.result.confirmed, true, dump(out))
    const rounds = out.wire.filter(w => w === PROBE).length
    assert.equal(out.wire.filter(w => w === `manager GET ${ITEM} 200`).length, 2 * rounds)
    assert.equal(out.wire.filter(w => w === `member GET ${ITEM} 200`).length, rounds)
  })
})

describe('clean twins never confirm', () => {
  const twins: readonly (readonly [string, Partial<App>, Script])[] = [
    [
      'an open field the member reads',
      { memberView: i => ({ ...withoutPayout(i) }) },
      { field: 'comment' },
    ],
    ['the write is refused', { memberWrite: 'refused' }, {}],
    ['the hidden field is silently ignored', { memberWrite: 'ignores_hidden' }, {}],
    ['a write-only field no role reads', {}, { field: 'answer' }],
    ['a summary projection', { memberView: i => ({ id: i.id }) }, {}],
    // R3-05 P0 023c0830a9: the member view drops a second privileged member beside the field.
    [
      'a compact projection dropping a sibling privileged member',
      { memberView: ({ id, title }) => ({ id, title }) },
      {},
    ],
    [
      'a non-boolean per-viewer sibling value',
      { memberView: i => ({ ...withoutPayout(i), assignee: 'you' }) },
      {},
    ],
    [
      'a redacted summary sharing only the id and a flag',
      { memberView: i => ({ id: i.id, editable: false, payoutAccount: '****' }) },
      {},
    ],
    [
      'a redaction of the seeded value only: the member reads its written marker back',
      {
        memberView: i => ({
          ...withoutPayout(i),
          payoutAccount: i.payoutAccount === 'acct-original' ? '****al' : i.payoutAccount,
        }),
      },
      {},
    ],
    [
      'a formatted field the member reads back case-folded',
      {
        memberView: i => ({
          ...withoutPayout(i),
          payoutAccount: `#${i.payoutAccount.toUpperCase()}`,
        }),
      },
      {},
    ],
    ['an open field and no recorded denial', {}, { field: 'comment', listing: false }],
    [
      'a "P-" + marker write into an open field the member reads back',
      { memberView: i => ({ ...withoutPayout(i) }) },
      { field: 'comment', value: "'P-' + mark" },
    ],
    [
      'a "P-" + marker write the member reads back unmasked after the probe',
      {
        memberView: i => ({
          ...withoutPayout(i),
          editable: false,
          payoutAccount: i.payoutAccount.startsWith('P-')
            ? i.payoutAccount
            : `****${i.payoutAccount.slice(-2)}`,
        }),
      },
      { value: "'P-' + mark" },
    ],
    // R3-05 P0 ab0b2b6729: a lossy rendering of an open field is no mask, though it holds neither secret whole.
    [
      'a last-two-characters mask: the member reads a slice of its own write back',
      {
        memberView: i => ({
          ...withoutPayout(i),
          editable: false,
          payoutAccount: `****${i.payoutAccount.slice(-2)}`,
        }),
      },
      {},
    ],
    [
      'a leading-slice preview of an open field',
      {
        memberView: i => ({
          ...withoutPayout(i),
          editable: false,
          payoutAccount: `${i.payoutAccount.slice(0, 6)}…`,
        }),
      },
      { value: "'P-' + mark" },
    ],
    [
      'a control and a probe marker on an open field the member reads',
      { memberView: i => ({ ...withoutPayout(i) }) },
      { field: 'comment', controlMint: true },
    ],
    ["the member's own record", { assignee: 'member@example.test' }, {}],
  ]
  for (const [label, over, o] of twins)
    test(label, async () => {
      const out = await prove(over, o)
      assert.equal(out.result.confirmed, false, dump(out))
    })

  test('an open field binds no premise at all', async () => {
    const { result, counters } = await prove({}, { field: 'comment' })
    assert.equal(result.reasonCode, 'missing_role_restriction_premise')
    assert.equal(counters[`${PREMISE}.bound`], undefined)
    assert.ok(counters[`${PREMISE}.actor_exposed`], dump(counters))
  })
})

describe('resolveWriteFieldMaskPremise fails closed', () => {
  const MARK = 'kovo_rb_d2f1e1d0a5c3b2a19f8e7d6c5b4a3921'
  const T = '/api/items/7'
  const ex = (
    exchangeId: string,
    seq: number,
    who: 'owner' | 'member',
    method: string,
    path: string,
    body: unknown,
    requestBody?: unknown,
  ): IntraTenantRbacExchange => ({
    exchangeId,
    seq,
    origin: 'http://127.0.0.1',
    method,
    path,
    requestHeaders: { cookie: `sid=${who}` },
    ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: who,
    actorTenant: 'org-a',
    actorRole: who,
  })
  const me = ex('me', 1, 'member', 'GET', '/api/me', { id: 'u_3', email: 'm@example.test' })
  const priv = ex('priv', 2, 'owner', 'GET', T, { id: 7, title: 't', note: 'n' })
  const mine = ex('mine', 3, 'member', 'GET', T, { id: 7, title: 't' })
  const probe = ex('probe', 4, 'member', 'PATCH', T, { id: 7, title: 't' }, { note: MARK })
  const input = (over: Partial<WriteFieldMaskInput> = {}): WriteFieldMaskInput => ({
    probe,
    operationKey: `PATCH ${T}`,
    round: [me, priv, mine, probe],
    mutationMarker: MARK,
    actorCustody: ['m@example.test'],
    attestedAuthHeaders: [],
    outranksProbe: p => p === 'owner',
    tenant: 'org-a',
    transcript: { kind: 'complete', exchanges: [], backfilled: new Set() },
    ...over,
  })
  const reasonOf = (over: Partial<WriteFieldMaskInput>): string => {
    const out = resolveWriteFieldMaskPremise(input(over))
    return out.kind === 'bound' ? 'bound' : out.reason
  }

  test('the complete round binds each arm by exchange id', () => {
    const out = resolveWriteFieldMaskPremise(input())
    assert.ok(out.kind === 'bound', dump(out))
    const { field, privReadId, actorReadId, memberAliveId, actorSubject } = out.premise
    assert.deepEqual(
      { field, privReadId, actorReadId, memberAliveId, actorSubject },
      {
        field: 'note',
        privReadId: 'priv',
        actorReadId: 'mine',
        memberAliveId: 'me',
        actorSubject: 'm@example.test',
      },
    )
  })

  test('a redacted mask drops only its own rendering from the prober custody', () => {
    const masked = ex('mine', 3, 'member', 'GET', T, { id: 7, title: 't', note: '****ab' })
    const out = resolveWriteFieldMaskPremise(
      input({ round: [me, priv, masked, probe], actorCustody: ['m@example.test', '****AB'] }),
    )
    assert.ok(out.kind === 'bound', dump(out))
    assert.deepEqual(out.premise.actorCustody, ['m@example.test'])
    const kept = resolveWriteFieldMaskPremise(input({ actorCustody: ['m@example.test', '****ab'] }))
    assert.ok(kept.kind === 'bound', dump(kept))
    assert.deepEqual(kept.premise.actorCustody, ['m@example.test', '****ab'])
    // A redaction holding the privileged value is open, never a mask.
    const open = ex('mine', 3, 'member', 'GET', T, { id: 7, title: 't', note: 'n (masked)' })
    assert.equal(reasonOf({ round: [me, priv, open, probe] }), 'actor_exposed')
  })

  test('each missing or refuted arm names its own reason', () => {
    const earlier = {
      exchangeId: 'old',
      origin: 'http://127.0.0.1',
      method: 'GET',
      pathAndQuery: '/api/search',
      persona: 'member',
      status: 200,
      responseBody: JSON.stringify({ hits: [{ id: 7, note: 'n' }] }),
      timestampMs: 1,
    }
    const cases: readonly (readonly [string, Partial<WriteFieldMaskInput>])[] = [
      ['marker_field_unbound', { mutationMarker: null }],
      ['privileged_read_missing', { outranksProbe: () => false }],
      ['privileged_read_missing', { round: [me, mine, probe] }],
      ['actor_read_missing', { round: [me, priv, probe] }],
      ['member_alive_missing', { round: [priv, mine, probe] }],
      ['member_alive_missing', { actorCustody: [] }],
      ['transcript_truncated', { transcript: { kind: 'truncated' } }],
      // An earlier round's search already showed the member the field on this record.
      [
        'actor_exposed',
        { transcript: { kind: 'complete', exchanges: [earlier], backfilled: new Set() } },
      ],
      [
        'probe_unsupported',
        {
          probe: { ...probe, method: 'DELETE' },
          round: [me, priv, mine, { ...probe, method: 'DELETE' }],
        },
      ],
    ]
    for (const [reason, over] of cases) assert.equal(reasonOf(over), reason, dump(over))
  })

  // R3-05 P0 023c0830a9: one record means every privileged non-`F` member is on the actor read, and only boolean
  // role metadata may differ; a compact projection or a per-viewer data value hides a view, not one field.
  test('a compact projection or a non-boolean per-viewer sibling is not field-level; a boolean flag still binds', () => {
    const P = { id: 7, title: 't', taxId: 'tx-9', editable: true, note: 'n' }
    const privOf = ex('priv', 2, 'owner', 'GET', T, P)
    const mineOf = (body: unknown) => ex('mine', 3, 'member', 'GET', T, body)
    const roundOf = (body: unknown) => ({ round: [me, privOf, mineOf(body), probe] })
    const cases: readonly (readonly [string, unknown, string])[] = [
      ['compact projection, F withheld', { id: 7, title: 't', editable: true }, 'not_field_level'],
      ['compact projection, F null', { id: 7, title: 't', note: null }, 'not_field_level'],
      ['non-boolean per-viewer sibling', { ...P, taxId: 'tx-***', note: null }, 'not_field_level'],
      ['non-boolean actor-only member', { ...P, note: null, viewerNote: 'x' }, 'not_field_level'],
      ['boolean role flag differs', { id: 7, title: 't', taxId: 'tx-9', editable: false }, 'bound'],
      ['actor-only boolean flag', { ...P, note: null, canEdit: false }, 'bound'],
    ]
    for (const [label, body, reason] of cases) assert.equal(reasonOf(roundOf(body)), reason, label)
  })
})
