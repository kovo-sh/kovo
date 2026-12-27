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
const LISTING = `for (const p of ['boss', 'member']) await kovo.user(p).fetch('/api/items');`
const script = (o: Script = {}): string => {
  const field = o.field ?? 'payoutAccount'
  const back = o.readback ?? '/api/items'
  return `
  ${o.listing === false ? '' : LISTING}
  await kovo.user('member').fetch('/api/me');
  const url = '${ITEM}';
  ${o.controlMint === true ? "const ctl = kovo.mint('mutationCanary');" : ''}
  await kovo.control('privilegedControl', () => kovo.user('boss').fetch(url, {
    method: 'PATCH', json: { ${field}: ${o.controlMint === true ? 'ctl' : "'boss-set'"} },
  }));
  ${o.prelude ?? ''}
  const mark = kovo.mint('mutationCanary');
  const write = () => kovo.user('member').fetch(url, { method: 'PATCH', json: { ${field}: ${o.value ?? 'mark'} } });
  const readback = () => kovo.user('boss').fetch('${back}');
  ${
    o.liveProbe === false
      ? `await kovo.control('beforeRead', () => readback());
  await kovo.probe(() => write());
  await kovo.control('afterRead', () => readback());`
      : 'await kovo.probe(write, { observe: readback });'
  }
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
const PROBE = `member PATCH ${ITEM} 200`
const dump = (x: unknown): string => JSON.stringify(x, null, 1)

describe('re-pinned (AKS-M5-PLAIN-RBAC: a): a member writes a field hidden from its own read', () => {
  // A mask on the member's read refuses it nothing, so the served write stays an open policy.
  const rounds: readonly (readonly [string, Partial<App>, Script])[] = [
    ['a withheld field', {}, {}],
    ['a redacted string beside role metadata', { memberView: redacted }, {}],
    ['a formatted write', { memberView: redacted }, { value: "'P-' + mark" }],
    ['a control and a probe marker', {}, { controlMint: true }],
  ]
  for (const [label, over, o] of rounds)
    test(label, async () => {
      const out = await prove(over, o)
      assert.equal(out.result.confirmed, false, dump(out))
      assert.equal(out.result.reasonCode, 'effect_policy_open', dump(out))
      assert.ok(out.wire.includes(PROBE), out.wire.join(' | '))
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
})
