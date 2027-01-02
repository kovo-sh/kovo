/**
 * Rung-1 (<5s, `$0`, loopback) pins for two Distilled Waves A-F recall fixes:
 *   - equal-rank same-tenant peer write: `bindMutationCanary` binds the probe's mutation mint under the same peer-tier
 *     rule settlement stamps `peerIsolation` with (previously dropped for every same-tenant probe, so the kernel saw a
 *     peer write with no mutationCanary). The vulnerable peer twin confirms; the owner, an elevated persona, an unbound
 *     seed and a properly denying clean twin never bind or confirm (0 FP);
 *   - the `timing_dose` worked example carries the zero-dose baseline step the settlement requires, and its dose value
 *     strictly extends that baseline (the old `'1' + d` shape could never bind a baseline).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { bindMutationCanary } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { timingDoseBaselineCarrier } from '../src/server/verify/inline/timing-dose-carriers.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type T = Pick<TestContext, 'after'>

const probeOf = (persona: string, tenant: string, role: string): RecordedProveExchange =>
  ({
    exchangeId: `ex-${persona}`,
    seq: 3,
    actorPersona: persona,
    actorTenant: tenant,
    actorRole: role,
    credentialFingerprint: `fp-${persona}`,
    usedHandles: ['h-mut'],
  }) as unknown as RecordedProveExchange

const mints = (victim: Partial<ProveCanaryMint>): ProveCanaryMint[] => [
  {
    handle: 'h-vic',
    kind: 'victimCanary',
    plaintext: 'v'.repeat(32),
    ownerPersona: 'user_b' as ProveCanaryMint['ownerPersona'],
    ownerTenant: 'org-1',
    ownerRole: 'member',
    mintedInExchangeId: 'ex-setup',
    mintedSeq: 1,
    ...victim,
  },
  { handle: 'h-mut', kind: 'mutationCanary', plaintext: 'm'.repeat(32) },
]

const SEED_OWNER = { kind: 'seed_owner', tenant: 'org-1' } as const

describe('bindMutationCanary: equal-rank same-tenant peer tier', () => {
  it('binds an equal-rank peer probe in the victim tenant', () => {
    const bound = bindMutationCanary(mints({}), probeOf('user_a', 'org-1', 'member'), SEED_OWNER)
    assert.equal(bound?.handle, 'h-mut')
    assert.equal(bound?.ownerPersona, 'user_a')
  })

  it('still binds a cross-tenant probe', () => {
    const bound = bindMutationCanary(mints({}), probeOf('user_c', 'org-2', 'admin'), SEED_OWNER)
    assert.equal(bound?.handle, 'h-mut')
  })

  const refused: [string, Partial<ProveCanaryMint>, RecordedProveExchange][] = [
    ['the seed owner itself', {}, probeOf('user_b', 'org-1', 'member')],
    ['an elevated same-tenant persona', {}, probeOf('org_admin', 'org-1', 'admin')],
    ['an owner of a different rank', { ownerRole: 'admin' }, probeOf('user_a', 'org-1', 'member')],
    [
      'an owner with no attested role',
      { ownerRole: undefined },
      probeOf('user_a', 'org-1', 'member'),
    ],
    [
      'an unbound seed mint',
      { mintedInExchangeId: undefined },
      probeOf('user_a', 'org-1', 'member'),
    ],
    [
      'a formatted (baseline) mint',
      { format: 'uuid' as never },
      probeOf('user_a', 'org-1', 'member'),
    ],
  ]
  for (const [label, victim, probe] of refused) {
    it(`never binds for ${label}`, () => {
      assert.equal(bindMutationCanary(mints(victim), probe, SEED_OWNER), undefined)
    })
  }
})

const SESSIONS: Readonly<Record<string, string>> = {
  'tok-a': 'user_a',
  'tok-b': 'user_b',
  'tok-adm': 'org_admin',
}
const PERSONAS = {
  user_a: { headers: { 'x-session': 'tok-a' }, tenant: 'org-1', role: 'member' },
  user_b: { headers: { 'x-session': 'tok-b' }, tenant: 'org-1', role: 'member' },
  org_admin: { headers: { 'x-session': 'tok-adm' }, tenant: 'org-1', role: 'admin' },
}

function send(res: ServerResponse, status: number, value: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

/** One-tenant notes API owned per user. `vulnerable`: any signed-in user patches any note. `clean`: owner only. */
async function startNotesApp(t: T, twin: 'vulnerable' | 'clean') {
  const notes = new Map<string, { id: string; owner: string; body: string }>()
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const user = SESSIONS[String(req.headers['x-session'] ?? '')]
    if (!user) return send(res, 401, { error: 'unauthorized' })
    const url = new URL(req.url ?? '/', 'http://loopback')
    const body = (): string => String((JSON.parse(raw || '{}') as { body?: unknown }).body ?? '')
    if (url.pathname === '/api/notes' && req.method === 'POST') {
      const note = { id: randomUUID(), owner: user, body: body() }
      notes.set(note.id, note)
      return send(res, 201, note)
    }
    if (url.pathname === '/api/notes' && req.method === 'GET')
      return send(res, 200, { notes: [...notes.values()].filter(n => n.owner === user) })
    const note = notes.get(/^\/api\/notes\/([^/]+)$/.exec(url.pathname)?.[1] ?? '')
    if (!note) return send(res, 404, { error: 'not_found' })
    if (twin === 'clean' && note.owner !== user) return send(res, 403, { error: 'forbidden' })
    if (req.method === 'PATCH') note.body = body()
    return send(res, 200, note)
  }
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  return listener.origin
}

/** `user_b` seeds a private note; `writer` overwrites it with a host mutation mint; `user_b` reads it back. */
const peerWriteScript = (writer: string) => `
  const v = kovo.mint('victimCanary');
  const m = kovo.mint('mutationCanary');
  const created = (await (await kovo.setup(() => kovo.user('user_b').fetch('/api/notes', {
    method: 'POST', json: { body: v },
  }))).json());
  await kovo.control('attackerBaseline', () => kovo.user('${writer}').fetch('/api/notes'));
  await kovo.probe(() => kovo.user('${writer}').fetch('/api/notes/' + created.id, {
    method: 'PATCH', json: { body: m },
  }), { observe: () => kovo.user('user_b').fetch('/api/notes/' + created.id) });
`

async function proveWrite(t: T, twin: 'vulnerable' | 'clean', writer: string) {
  const rt = await createSeamScanRuntime({
    target: await startNotesApp(t, twin),
    personas: PERSONAS,
  })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'write',
    script: peerWriteScript(writer),
  })
}

describe('prove host: equal-rank same-tenant peer write settles with its mutation mint', () => {
  it('vulnerable twin: the equal-rank peer overwrites the owner note, kernel stays open', async t => {
    const out = await proveWrite(t, 'vulnerable', 'user_a')
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })

  it('clean twin: the equal-rank peer is denied (403), rejects (0 FP)', async t => {
    const out = await proveWrite(t, 'clean', 'user_a')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data')
  })

  it('an elevated org admin writing the member note never confirms', async t => {
    const out = await proveWrite(t, 'vulnerable', 'org_admin')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'same_tenant_not_cross_tenant', JSON.stringify(out))
  })
})

describe('timing_dose worked example carries its zero-dose baseline', () => {
  const examples = ORACLE_SPEC_REGISTRY.filter(s => s.canonicalName === 'timing_dose').flatMap(s =>
    s.modes.map(m => m.exampleScript),
  )
  /** The `id` literal an arm hands the example's `report(id)` request helper. */
  const queryOf = (line: string | undefined): string =>
    /\breport\('([^']*)'/.exec(line ?? '')?.[1] ?? assert.fail(`no report id in ${line}`)
  const req = (id: string) => ({
    method: 'GET',
    pathAndQuery: `/fixture-b/report?id=${encodeURIComponent(id)}`,
    requestHeaders: {},
  })

  it('every mode example sends a handle-free baseline the dose value strictly extends', () => {
    assert.ok(examples.length >= 5, `found ${examples.length} timing_dose examples`)
    for (const ex of examples) {
      const lines = ex.split('\n')
      assert.ok(
        lines.some(l => l.includes('const report = id => ') && l.includes('query: { id }')),
        'the arms differ only in the id query',
      )
      const baseline = lines.find(l => /\bkovo\.\w+\(\W*baseline\b/.test(l))
      const probe =
        lines.find(l => /\bkovo\.(?:probe\(|\w+\(\W*probe\b)/.test(l)) ??
        assert.fail('no probe step')
      assert.ok(
        baseline && !/\bd\b/.test(baseline.replace(/'[^']*'/g, '')),
        'baseline carries no handle',
      )
      assert.ok(probe.includes("' + d"), 'probe appends the dose handle')
      const bound = timingDoseBaselineCarrier(req(`${queryOf(probe)}H0`), 'H0', [
        req(queryOf(baseline)),
      ])
      assert.equal(bound, queryOf(baseline))
      assert.ok(lines.indexOf(baseline) < lines.indexOf(probe), 'baseline before the dose request')
    }
  })

  it('negative control: a dose value equal to the baseline (old shape) binds no baseline', () => {
    assert.equal(timingDoseBaselineCarrier(req('1H0'), 'H0', [req('1')]), null)
  })
})
