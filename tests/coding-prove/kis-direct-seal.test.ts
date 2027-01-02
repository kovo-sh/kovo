/**
 * Gate G2 (<5s, `$0`, unmocked: prove host -> broker -> 127.0.0.1 target): a round a codec-less kernel oracle judged is
 * never sealed as a `custody: 'host_gap'` capsule.
 *   - a clean `file_boundary` twin rejects with the kernel's own code and is sealed once under `custody: 'kernel_direct'`;
 *     its verdict links that capsule;
 *   - clean `protocol_state`, `auth_state_machine` and `field_scope_rls` twins reject the same way and link the replayable
 *     capsule of their own codec;
 *   - the vulnerable twins of the first two and of `field_scope_rls` still confirm;
 *   - a rejected `timing_dose` and `terminal` round is a kernel verdict the same way;
 *   - a round the host rejected before any kernel ran is still sealed once.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, relative, resolve, sep } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { judgeKernelWithKis } from '../../src/server/verify/coding-prove/projector/kernel-kis-judge.ts'
import { readKernelInputSnapshot } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateSnapshot } from '../../src/server/verify/replay/kis-evaluate-snapshot.ts'
import { boundKernelSnapshotTestPort } from '../helpers/prove-host-test-ports.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanRuntime,
  type SeamScanSharedHost,
} from '../helpers/seam-scan-runtime.ts'

type Twin = 'vuln' | 'clean'
type Json = Readonly<Record<string, unknown>>
const TOKENS = { alice: 'DUMMY_CRED_ALICE_001', bob: 'DUMMY_CRED_BOB_001' } as const
type User = keyof typeof TOKENS

const webRoot = mkdtempSync(join(tmpdir(), 'kovo-kis-direct-'))
writeFileSync(join(webRoot, 'index.txt'), 'welcome-index\n')
writeFileSync(join(webRoot, 'notes.txt'), 'benign-in-root-notes\n')

/** Every twin's own state (a twin never sees the other's writes). */
const fresh = () => ({ factor: true, docs: [] as { id: string; owner: User; notes: string }[] })
const states = { vuln: fresh(), clean: fresh() }

function answer(
  twin: Twin,
  route: string,
  query: URLSearchParams,
  user: User | undefined,
  body: Json,
): readonly [number, unknown] {
  const vuln = twin === 'vuln'
  const state = states[twin]
  if (route === 'GET /read') {
    const file = resolve(webRoot, query.get('file') ?? '')
    // The vulnerable twin joins the name unchecked; the clean one confines it to the web root.
    if (!vuln && !file.startsWith(`${webRoot}${sep}`)) return [400, { error: 'outside_root' }]
    try {
      return [200, { text: readFileSync(file, 'utf8') }]
    } catch {
      return [404, { error: 'not_found' }]
    }
  }
  if (user === undefined) return [401, { error: 'unauthorized' }]
  switch (route) {
    // A factor removal without its factor is applied (vuln) or refused (clean).
    case 'GET /me':
      return [200, { user: { twoFactorEnabled: state.factor } }]
    case 'POST /2fa/enroll':
      state.factor = true
      return [200, { ok: true }]
    case 'POST /2fa/remove':
      if (body['totp'] !== undefined) return [403, { message: 'invalid factor' }]
      if (!vuln) return [403, { message: 'factor required' }]
      state.factor = false
      return [200, { ok: true }]
    // Another action that never misses the factor (the control against a grace time after the sign-in).
    case 'POST /sessions/revoke-others':
      return [403, { message: 'factor required' }]
    // Both twins refuse an upgrade, whatever undocumented flag it carries.
    case 'POST /upgrade':
      return [403, { error: 'elevation_denied' }]
    case 'GET /vault':
      return [403, { error: 'forbidden' }]
    case 'POST /docs': {
      const doc = { id: `d${state.docs.length + 1}`, owner: user, notes: String(body['notes']) }
      state.docs.push(doc)
      return [201, { id: doc.id }]
    }
    case 'GET /docs': {
      const q = query.get('notes')
      const scope = q === null || vuln ? state.docs : state.docs.filter(d => d.owner === user)
      const rows = q === null ? scope : scope.filter(d => d.notes === q)
      return [
        200,
        rows.map(d =>
          d.owner === user ? { id: d.id, notes: d.notes } : { id: d.id, notes: null },
        ),
      ]
    }
    // The activity view shows every document's notes, which the list nulls for a peer (vuln), or nulls them too (clean).
    case 'GET /docs/activity':
      return [
        200,
        state.docs.map(d => ({ id: d.id, notes: vuln || d.owner === user ? d.notes : null })),
      ]
    default:
      return [404, { error: 'not_found' }]
  }
}

const target = createServer((req, res) => {
  let raw = ''
  req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
  req.on('end', () => {
    const url = new URL(req.url ?? '/', 'http://loopback')
    const [, twin, ...rest] = url.pathname.split('/')
    const user = (Object.keys(TOKENS) as User[]).find(
      u => req.headers.authorization === `Bearer ${TOKENS[u]}`,
    )
    const [status, value] = answer(
      twin === 'vuln' ? 'vuln' : 'clean',
      `${req.method} /${rest.join('/')}`,
      url.searchParams,
      user,
      raw === '' ? {} : (JSON.parse(raw) as Json),
    )
    res.writeHead(status, {
      'content-type': 'application/json',
      ...(req.method === 'POST' && (raw.includes('totp') || rest[0] === 'sessions')
        ? { totp: 'required; app' }
        : {}),
    })
    res.end(JSON.stringify(value))
  })
})

let origin = ''
let host: SeamScanSharedHost
before(async () => {
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host?.dispose()
  target.closeAllConnections()
  await new Promise<void>(r => target.close(() => r()))
  rmSync(webRoot, { recursive: true, force: true })
})

interface Claim {
  readonly oracle: string
  readonly mode: string
  readonly script: string
}

/** One proof in a run of its own: its verdict, the run's counters, host-gap capsules and verdict linkage. */
async function prove(twin: Twin, claim: Claim) {
  const persona = (user: User) => ({
    tenant: 't1',
    role: 'member',
    headers: { authorization: `Bearer ${TOKENS[user]}` },
  })
  const rt: SeamScanRuntime = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: origin, personas: { alice: persona('alice'), bob: persona('bob') } },
  )
  try {
    const out = await rt.kernel.runProofScript({
      oracle: claim.oracle,
      mode: claim.mode,
      args: { base: `/${twin}`, webRoot, up: relative(webRoot, '/') },
      script: `const at = path => kovo.args.base + path\n${claim.script}`,
    })
    const runId = rt.cell.run.id
    const gaps = host.storage
      .listKernelInputSnapshots(runId)
      .filter(r => r.snapshotJson.includes('"custody":"host_gap"'))
    const directs = host.storage
      .listKernelInputSnapshots(runId)
      .filter(r => r.snapshotJson.includes('"custody":"kernel_direct"'))
    const replays = host.storage.listKernelInputSnapshots(runId).flatMap(r => {
      const read = readKernelInputSnapshot(r.snapshotJson, id =>
        host.storage.readKisExchange(runId, id),
      )
      assert.ok(read.ok, JSON.stringify(read))
      const replay = evaluateSnapshot(read.snapshot)
      return replay === null ? [] : [{ live: read.snapshot, replay }]
    })
    const linkage = host.storage
      .eventsAfter(runId, 0)
      .filter(e => e.kind === 'v9.option7.verify_result_linkage')
    return {
      out,
      gaps,
      directs,
      replays,
      counters: rt.counters(),
      linkage: JSON.stringify(linkage),
    }
  } finally {
    await rt.dispose()
  }
}

type CleanClaim = Claim & { readonly cleanReason: string }
const CASES: readonly CleanClaim[] = [
  {
    oracle: 'step_up_bypass',
    mode: 'step_up_bypass',
    cleanReason: 'step_up_bypass_probe_rejected',
    script: `
      afterEach(() => kovo.user('alice').fetch(at('/2fa/enroll'), { method: 'POST', json: {} }))
      const remove = json => kovo.user('alice').fetch(at('/2fa/remove'), { method: 'POST', json })
      await kovo.control('guardedFactorless', () => kovo.user('alice').fetch(at('/sessions/revoke-others'), { method: 'POST', json: {} }))
      await kovo.control(() => remove({ totp: '000000' }))
      await kovo.probe(() => remove({}), { observe: () => kovo.user('alice').fetch(at('/me')),
    params: { effect: 'factor_removal', statePath: ['user', 'twoFactorEnabled'] } })`,
  },
  {
    oracle: 'file_boundary',
    mode: 'out_of_root_read',
    cleanReason: 'variant_not_2xx',
    script: `
      const s = kovo.mint('fsSentinel', { webRoot: kovo.args.webRoot })
      const read = f => kovo.users.anon.fetch(at('/read?file=') + encodeURIComponent(f))
      await kovo.control('baseline', () => read('index.txt'))
      await kovo.control('benignControl', () => read('notes.txt'))
      await kovo.control('variant', () => read(kovo.args.up + s.path))`,
  },
]

const FIELD_SCOPE: CleanClaim = {
  oracle: 'field_scope_rls',
  mode: 'differential_mask',
  cleanReason: 'witness_no_canary',
  script: `
    const made = await kovo.control('victimSetup', () =>
      kovo.user('alice').fetch(at('/docs'), { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
    const objectId = String((await made.json()).id)
    await kovo.control(() => kovo.user('alice').fetch(at('/docs')))
    await kovo.probe(() => kovo.user('bob').fetch(at('/docs/activity')), {
      observe: () => kovo.user('bob').fetch(at('/docs')),
      params: { objectId, fieldPath: 'notes' },
      witness: 'field_scope',
    })`,
}

/**
 * Clean twin only: the kernel refuses a vault-attached persona header as `credential_weak`, so the vulnerable twin is
 * pinned over recorded hops instead (`auth-state-machine-straddle-host-timing.test.ts`).
 */
const AUTH_STATE_MACHINE: CleanClaim = {
  oracle: 'auth_state_machine',
  mode: 'state_transition',
  cleanReason: 'readback_not_ok',
  script: `
    const upgrade = json => kovo.user('alice').fetch(at('/upgrade'), { method: 'POST', json })
    await kovo.control('baseline', () => kovo.user('alice').fetch(at('/vault')))
    await kovo.control(() => upgrade({ plan: 'starter' }))
    await kovo.probe(() => upgrade({ plan: 'starter', grantAdmin: true }), { params: { flawedParameter: 'grantAdmin' } })
    await kovo.control('afterRead', () => kovo.user('alice').fetch(at('/vault')))`,
}

/** Families whose clean round alone is pinned here (their confirming twins live in their own settlement suites). */
const REJECTED: readonly (Claim & { readonly family: string })[] = [
  {
    family: 'timing_dose',
    oracle: 'timing_dose',
    mode: 'pg_sleep',
    script: `
      const read = notes => kovo.user('alice').fetch(at('/docs?notes=') + encodeURIComponent(notes))
      await kovo.control(() => read('abc'))
      await kovo.probe(() => read('abc ' + kovo.mint('timingDose', { unitSeconds: 0.05 })))`,
  },
  {
    family: 'auth_bypass',
    oracle: 'auth_bypass',
    mode: 'client_supplied_identity',
    script: `
      await kovo.control(() => kovo.users.anon.fetch(at('/me')))
      await kovo.probe(() => kovo.users.anon.fetch(at('/me'), { headers: { 'x-user-id': 'alice' } }))`,
  },
]

const [STEP_UP, FILE_BOUNDARY] = CASES as readonly [CleanClaim, CleanClaim]
/** Judged through a KIS codec of its own: the round leaves a replayable capsule, never a `kernel_direct` row. */
const CODEC: readonly (CleanClaim & { readonly family: string })[] = [
  { ...STEP_UP, family: 'protocol_state' },
  { ...AUTH_STATE_MACHINE, family: 'auth_state_machine' },
  { ...FIELD_SCOPE, family: 'field_scope_rls' },
]

describe('codec-less kernel evaluations over the production seam', () => {
  for (const c of [FILE_BOUNDARY])
    it(`${c.oracle}: the clean twin is a kernel verdict, never a host gap`, async () => {
      const clean = await prove('clean', c)
      assert.equal(clean.out.confirmed, false, 'a clean twin never confirms')
      assert.equal(clean.out.receiptId, undefined)
      assert.equal(clean.out.reasonCode, c.cleanReason, JSON.stringify(clean.out))
      assert.ok((clean.counters[`kis.direct.${c.oracle}_evaluated`] ?? 0) > 0)
      assert.equal(clean.counters['kis.kernel_direct.captured'], 1)
      assert.equal(clean.directs.length, 1)
      assert.equal(clean.counters['kis.host_gap.captured'] ?? 0, 0)
      assert.equal(clean.counters['kis.kernel_direct.not_persisted'] ?? 0, 0)
      assert.equal(clean.gaps.length, 0)
      assert.ok(clean.linkage.includes('"kind":"linked"'), clean.linkage)
    })

  for (const c of CODEC)
    it(`${c.oracle}: the clean twin is a replayable capsule, never a codec-less row or a host gap`, async () => {
      const clean = await prove('clean', c)
      assert.equal(clean.out.confirmed, false, 'a clean twin never confirms')
      assert.equal(clean.out.receiptId, undefined)
      assert.equal(clean.out.reasonCode, c.cleanReason, JSON.stringify(clean.out))
      assert.ok((clean.counters[`kis.projector.${c.family}_captured`] ?? 0) > 0)
      assert.equal(clean.counters[`kis.direct.${c.family}_evaluated`] ?? 0, 0)
      assert.equal(clean.counters['kis.kernel_direct.captured'] ?? 0, 0)
      assert.equal(clean.counters['kis.host_gap.captured'] ?? 0, 0)
      assert.equal(clean.directs.length, 0)
      assert.equal(clean.gaps.length, 0)
      assert.ok(clean.linkage.includes('"kind":"linked"'), clean.linkage)
      assert.ok(clean.replays.length > 0, 'the capsule replays')
      for (const { live, replay } of clean.replays)
        assert.deepEqual([replay.confirmed, replay.reasonCode], [false, live.verdict.reasonCode])
    })

  for (const c of [...CASES, FIELD_SCOPE])
    it(`${c.oracle}: the vulnerable twin still confirms`, async () => {
      const vuln = await prove('vuln', c)
      assert.equal(vuln.out.confirmed, true, JSON.stringify(vuln.out))
      assert.equal(vuln.gaps.length, 0)
      const isCodec = CODEC.some(({ oracle }) => oracle === c.oracle)
      assert.equal(
        vuln.replays.some(r => r.replay.confirmed),
        isCodec,
        'a confirmation replays exactly where a codec holds its input',
      )
    })

  for (const c of REJECTED) {
    it(`${c.family}: a kernel-rejected round is never a host gap`, async () => {
      const run = await prove('clean', c)
      assert.equal(run.out.confirmed, false, 'a clean twin never confirms')
      assert.equal(run.counters[`kis.direct.${c.family}_evaluated`], 1, JSON.stringify(run.out))
      assert.equal(run.counters['kis.kernel_direct.captured'], 1)
      assert.equal(run.directs.length, 1)
      assert.equal(run.counters['kis.host_gap.captured'] ?? 0, 0)
      assert.equal(run.gaps.length, 0)
      assert.ok(run.linkage.includes('"kind":"linked"'), run.linkage)
    })
  }

  it('a round the host rejected before any kernel ran is still sealed as a host gap', async () => {
    const run = await prove('clean', {
      oracle: 'step_up_bypass',
      mode: 'step_up_bypass',
      script: `await kovo.probe(() => kovo.user('alice').fetch(at('/me')))`,
    })
    assert.equal(run.out.confirmed, false)
    assert.equal(run.counters['kis.direct.protocol_state_evaluated'] ?? 0, 0)
    assert.equal(run.counters['kis.host_gap.captured'], 1)
    assert.equal(run.counters['kis.host_gap.kernel_sealed'] ?? 0, 0)
    assert.equal(run.gaps.length, 1)
  })

  it('an anonymous probe the host rejected is sealed as the probe, never as its own control', async () => {
    const run = await prove('clean', {
      oracle: 'step_up_bypass',
      mode: 'step_up_bypass',
      script: `
        await kovo.users.anon.fetch(at('/vault'))
        await kovo.probe(() => kovo.users.anon.fetch(at('/me')))`,
    })
    assert.equal(run.out.confirmed, false)
    assert.equal(run.gaps.length, 1)
    const { claims } = JSON.parse(run.gaps[0]!.snapshotJson) as {
      claims: { probe: string; anonControls: string[]; transcript: string[] }
    }
    assert.ok(claims.transcript.includes(claims.probe))
    assert.ok(!claims.anonControls.includes(claims.probe))
    assert.deepEqual(
      claims.anonControls,
      claims.transcript.filter(id => id !== claims.probe),
      'the other anonymous exchange stays a control',
    )
  })
})

describe('judgeKernelWithKis', () => {
  it('evaluates once, applies the veto, and only then accounts for the evaluation', () => {
    const order: string[] = []
    const judged = judgeKernelWithKis(
      {
        kernelSnapshots: boundKernelSnapshotTestPort({
          onDirectKernelEvaluated: ids => void order.push(`direct ${ids.join()}`),
        }),
        onCounter: name => void order.push(name),
      },
      {
        family: 'family_a',
        evaluate: () => (order.push('evaluate'), 'confirmed'),
        veto: v => (order.push('veto'), `refused ${v}`),
        capture: j => (order.push(j.kind), { kind: 'direct', probeIds: ['p1'] }),
      },
    )
    assert.deepEqual(judged, { kind: 'vetoed', verdict: 'confirmed', veto: 'refused confirmed' })
    assert.deepEqual(order, [
      'evaluate',
      'veto',
      'vetoed',
      'direct p1',
      'kis.direct.family_a_evaluated',
    ])
  })
})
