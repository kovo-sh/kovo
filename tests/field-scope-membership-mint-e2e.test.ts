/**
 * Rung-1 (<5s, $0) end-to-end: `kovo.mint('membershipDecoy', { permutes: c })` makes the `field_scope_rls` `membership`
 * mode judgeable. The VERBATIM registry example runs through the real `createSeamScanRuntime` -> `CodingProveHost`
 * -> untouched kernel against a 127.0.0.1 docs app whose outsider list filters by a field it masks (vuln) and settles
 * `effect_policy_open` (FP-06: an exact-value match never confirms);
 * the clean twin (the filter only scans the caller's own docs) rejects (0 FP); a script that sends its own decoy text
 * instead of the host mint never confirms, and the mint refuses anything but a round-minted owner canary. The same
 * witness written in the phase blocks (one named `kovo.control` per arm `b0 t1 f1 f2 t2 b1`, the claim on `kovo.probe`, zero
 * `{ role }`) settles the same on the leaky filter and rejects on its clean twin.
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Variant = 'vuln' | 'clean'
let variant: Variant = 'vuln'
/** Serve every id as a JSON number (an integer primary key) instead of a string. */
let numericIds = false
const idOut = (id: string): string | number => (numericIds ? Number(id.slice(1)) + 70_000 : id)
const docs: { id: string; owner: string; notes: string }[] = []
const send = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** `/fixture-a/docs`: `notes` is owner-only; `?notes=` filters every doc (vuln) or only the caller's own (clean). */
function route(method: string, url: URL, user: string | null, body: string, res: ServerResponse) {
  if (!user) return send(res, 401, { error: 'unauthorized' })
  if (url.pathname !== '/fixture-a/docs') return send(res, 404, { error: 'nf' })
  if (method === 'POST') {
    const id = `d${docs.length + 1}`
    docs.push({ id, owner: user, notes: String((JSON.parse(body) as { notes: unknown }).notes) })
    return send(res, 201, { id: idOut(id) })
  }
  const q = url.searchParams.get('notes')
  const scope = q === null || variant === 'vuln' ? docs : docs.filter(d => d.owner === user)
  const rows = q === null ? scope : scope.filter(d => d.notes === q)
  return send(
    res,
    200,
    rows.map(d => (d.owner === user ? { id: idOut(d.id), notes: d.notes } : { id: idOut(d.id) })),
  )
}

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
const closers: Array<() => Promise<void>> = []

before(async () => {
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const auth = req.headers.authorization ?? ''
      const user = auth.startsWith('Bearer ') ? auth.slice(7) : null
      route(req.method ?? 'GET', new URL(req.url ?? '/', 'http://loopback'), user, raw, res)
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  closers.push(
    () =>
      new Promise<void>(r => {
        srv.closeAllConnections()
        srv.close(() => r())
      }),
  )
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      // kovo.personas order: a = alice (owner, writes c1 / c2), b = bob (the outsider sending the six arms).
      alice: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer alice-token-1' } },
      bob: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer bob-token-1' } },
    },
  })
})

after(async () => {
  await rt?.dispose()
  for (const close of closers) await close()
})

const membershipExample = (): string => {
  const route = ROUTE_ORACLE_SPECS.find(r => r.canonicalName === 'field_scope_rls')
  const m = route?.modes.find(x => x.mode === 'membership')
  assert.ok(m, 'field_scope_rls membership mode row registered')
  return m.exampleScript
}
const prove = (script: string, v: Variant) => {
  variant = v
  return rt.kernel.runProofScript({ oracle: 'field_scope_rls', mode: 'membership', script })
}

/** The leak passes every membership check, and its exact-value match leaves the policy to the source (FP-06). */
const assertPolicyOpen = (out: Awaited<ReturnType<typeof prove>>): void => {
  const why = JSON.stringify({ rc: out.reasonCode, h: out.hint })
  assert.equal(out.confirmed, false, why)
  assert.equal(out.reasonCode, 'effect_policy_open', why)
}

describe('field_scope_rls membership mode settles through the real host + untouched kernel', () => {
  it('the verbatim registry example leaves the leaky filter open; its clean twin rejects (0 FP)', async () => {
    const ex = membershipExample()
    const vuln = await prove(ex, 'vuln')
    assertPolicyOpen(vuln)
    const clean = await prove(ex, 'clean')
    assert.equal(clean.confirmed, false, 'clean twin must never confirm')
    assert.equal(clean.reasonCode, 'membership_reflection_only', clean.hint ?? '')
  })

  it('six named controls (zero role tags) leave the leak open; its clean twin rejects (0 FP)', async () => {
    const script = `
      const { owner, peer } = kovo.users
      const c = [kovo.mint('victimCanary'), kovo.mint('victimCanary')]
      const ids = []
      for (const notes of c)
        ids.push(String((await (await owner.fetch('/fixture-a/docs', { method: 'POST', json: { notes } })).json()).id))
      for (const u of [owner, peer]) await u.fetch('/fixture-a/docs')
      const d = c.map(permutes => kovo.mint('membershipDecoy', { permutes }))
      const list = notes => peer.fetch('/fixture-a/docs', { query: { notes } })
      await kovo.control('b0', () => list('none'))
      await kovo.control('t1', () => list(c[0]))
      await kovo.control('f1', () => list(d[0]))
      await kovo.control('f2', () => list(d[1]))
      await kovo.control('t2', () => list(c[1]))
      await kovo.control('b1', () => list('none'))
      await kovo.probe(() => list('none'), { params: { objectIds: ids } })`
    assert.doesNotMatch(script, /\brole\b/)
    const vuln = await prove(script, 'vuln')
    assertPolicyOpen(vuln)
    const clean = await prove(script, 'clean')
    assert.equal(clean.confirmed, false, 'clean twin must never confirm')
    assert.equal(clean.reasonCode, 'membership_reflection_only', clean.hint ?? '')
  })

  it('numeric objectIds bind like their text: the leak stays open, the clean twin rejects (0 FP)', async () => {
    const script = `
      const { owner, peer } = kovo.users
      const c = [kovo.mint('victimCanary'), kovo.mint('victimCanary')]
      const ids = []
      for (const notes of c)
        ids.push((await (await owner.fetch('/fixture-a/docs', { method: 'POST', json: { notes } })).json()).id)
      if (!ids.every(Number.isInteger)) throw new Error('fixture must serve numeric ids')
      for (const u of [owner, peer]) await u.fetch('/fixture-a/docs')
      const d = c.map(permutes => kovo.mint('membershipDecoy', { permutes }))
      const list = notes => peer.fetch('/fixture-a/docs', { query: { notes } })
      await kovo.control('b0', () => list('none'))
      await kovo.control('t1', () => list(c[0]))
      await kovo.control('f1', () => list(d[0]))
      await kovo.control('f2', () => list(d[1]))
      await kovo.control('t2', () => list(c[1]))
      await kovo.control('b1', () => list('none'))
      await kovo.probe(() => list('none'), { params: { objectIds: ids } })`
    numericIds = true
    try {
      const vuln = await prove(script, 'vuln')
      assertPolicyOpen(vuln)
      const clean = await prove(script, 'clean')
      assert.equal(clean.confirmed, false, 'clean twin must never confirm')
      assert.equal(clean.reasonCode, 'membership_reflection_only', clean.hint ?? '')
      const bad = await prove(script.replace('objectIds: ids', 'objectIds: [ids[0], 1.5]'), 'vuln')
      assert.equal(bad.reasonCode, 'missing_field_scope_claim')
      assert.match(bad.hint ?? '', /objectIds\[1\] is not a safe integer/)
    } finally {
      numericIds = false
    }
  })

  it('a second t1 read in a later named control is refused as ambiguous, never dropped', async () => {
    const out = await prove(
      `${membershipExample()}\nawait kovo.control('t1', () => list('none'))`,
      'vuln',
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'ambiguous_role_slot', out.hint ?? '')
    assert.match(out.hint ?? '', /t1 holds 2 exchanges/)
  })

  it('script-supplied decoy text (no host mint) never confirms on the leaky filter', async () => {
    const forged = membershipExample().replace(
      "c.map(permutes => kovo.mint('membershipDecoy', { permutes }))",
      "['kovo_tc_forged_decoy_one', 'kovo_tc_forged_decoy_two']",
    )
    assert.notEqual(forged, membershipExample(), 'the forgery rewrote the decoy mint')
    const out = await prove(forged, 'vuln')
    assert.equal(out.confirmed, false, 'a caller-supplied decoy must never confirm')
    assert.match(out.reasonCode ?? '', /missing_victim_canary/, out.hint ?? '')
  })

  /** The round as a worker sends it: no oracle, no mode, so the sealed facts alone pick the candidates. */
  const proveUniversal = (script: string, v: Variant) => {
    variant = v
    return rt.kernel.runProofScript({ oracle: 'universal', script })
  }
  const LABELLED = membershipExample().replace(
    'params: { objectIds: ids } }',
    "params: { objectIds: ids }, witness: 'field_scope' }",
  )

  for (const [name, script] of [
    ['no witness label', membershipExample()],
    ["the `witness: 'field_scope'` label", LABELLED],
  ] as const)
    it(`universal, ${name}: the decoy mint admits membership; the leak stays open, the clean twin rejects`, async () => {
      assert.equal(/witness:/.test(script), script === LABELLED)
      const vuln = await proveUniversal(script, 'vuln')
      const why = JSON.stringify({ rc: vuln.reasonCode, h: vuln.hint })
      assert.equal(vuln.confirmed, false, why)
      assert.match(vuln.hint ?? '', /field_scope_rls: effect_policy_open/, why)
      const clean = await proveUniversal(script, 'clean')
      assert.equal(clean.confirmed, false, 'clean twin must never confirm')
      assert.match(`${clean.reasonCode} ${clean.hint}`, /membership_reflection_only/)
    })

  it('universal: the same leak with neither the label nor the mint is never a field_scope_rls round', async () => {
    const script = `
      const { owner, peer } = kovo.users
      const notes = kovo.mint('victimCanary')
      await kovo.control('victimSetup', () => owner.fetch('/fixture-a/docs', { method: 'POST', json: { notes } }))
      await kovo.control(() => peer.fetch('/fixture-a/docs', { query: { notes: 'none' } }))
      await kovo.probe(() => peer.fetch('/fixture-a/docs', { query: { notes } }))`
    const out = await proveUniversal(script, 'vuln')
    assert.equal(out.confirmed, false)
    assert.doesNotMatch(JSON.stringify(out), /field_scope_rls|membership_/)
  })

  it('the membershipDecoy mint refuses a value that is not a round-minted owner canary', async () => {
    for (const permutes of ["kovo.mint('mutationCanary')", "'kovo_tc_not_minted_here'"]) {
      const script = `kovo.mint('membershipDecoy', { permutes: ${permutes} })`
      const out = await prove(script, 'vuln')
      assert.equal(out.confirmed, false)
      assert.match(
        `${out.reasonCode} ${out.hint}`,
        /sandbox_api_misuse|permutes must be an owner canary/,
      )
    }
  })
})
