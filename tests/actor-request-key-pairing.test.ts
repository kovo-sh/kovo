/**
 * `query_differential` repeats are repeats of ONE actor (`actorRequestKeyOf`): a request to the same target by another
 * persona is never cited as the baseline's repeat, and two reads by different personas are never one stored trigger.
 * Real prove host over a `127.0.0.1` app with two declared personas; the untouched kernel judges.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { actorRequestKeyOf } from '../src/server/verify/coding-prove/prove-query-diff-arms.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const personas = {
  alice: { headers: { authorization: 'Bearer tok-alice' }, tenant: 'org-a', role: 'member' },
  bob: { headers: { authorization: 'Bearer tok-bob' }, tenant: 'org-a', role: 'member' },
}

/** `filters`: a value's `a = b` predicate decides the rows; every answer also names its viewer. */
async function prove(t: TestContext, filters: boolean, script: string) {
  let stored = ''
  const rowsFor = (value: string) => {
    const eq = /(\d+)\s*=\s*(\d+)/.exec(value)
    return !filters || !eq || Number(eq[1]) === Number(eq[2]) ? [{ id: 1, label: 'alpha' }] : []
  }
  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const viewer = req.headers.authorization ?? 'nobody'
      if (req.method === 'POST') stored = String((JSON.parse(raw) as { rule: unknown }).rule)
      const value = url.pathname === '/report' ? stored : (url.searchParams.get('id') ?? '')
      const out = req.method === 'POST' ? { ok: true } : { viewer, rows: rowsFor(value) }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(out))
    })
  })
  const rt = await createSeamScanRuntime({ target: origin, personas })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script,
  })
  const count = (name: string) => rt.counters()[`coding_prove.query_diff.${name}`] ?? 0
  return {
    confirmed: out.confirmed,
    brief: JSON.stringify(out).slice(0, 3000),
    hostWindows: count('six_arm_replay'),
    storedWindows: count('stored_randomized_replay'),
  }
}

const recordedBaselines = (repeatActor: string) => `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  const rows = (who, v) => kovo.http(who, { method: 'GET', url: '/rows?id=' + encodeURIComponent(v) });
  kovo.bind({ baseline: await rows('alice', bp.base) });
  await rows('${repeatActor}', bp.base);
  await rows('alice', bp.trueArm);
  await rows('alice', bp.falseArm);
`
const storedTrigger = (secondReader: string) => `
  const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
  const store = v => kovo.http('alice', { method: 'POST', url: '/prefs', json: { rule: v } });
  const read = who => kovo.http(who, { method: 'GET', url: '/report' });
  await store(bp.base);
  kovo.bind({ baseline: await store(bp.base) });
  await store(bp.trueArm);
  await read('alice');
  await store(bp.falseArm);
  await read('${secondReader}');
`

describe('recorded six-arm window: the baseline repeat is the same actor', () => {
  it('vulnerable twin: the same persona repeated the baseline -> the recorded window is used', async t => {
    const r = await prove(t, true, recordedBaselines('alice'))
    assert.equal(r.confirmed, true, r.brief)
    assert.equal(r.hostWindows, 0, r.brief)
  })

  for (const other of ['bob', 'anonymous'])
    it(`vulnerable twin: ${other} sent the repeat -> the host replays its own window and confirms`, async t => {
      const r = await prove(t, true, recordedBaselines(other))
      assert.equal(r.confirmed, true, r.brief)
      assert.ok(r.hostWindows >= 1, r.brief)
    })

  it('clean twin: a target that ignores the predicate never confirms', async t => {
    const r = await prove(t, false, recordedBaselines('bob'))
    assert.equal(r.confirmed, false, r.brief)
  })
})

describe('stored trigger: both recorded reads are the same actor', () => {
  it('vulnerable twin: one persona read after both stores -> the stored window is sent and confirms', async t => {
    const r = await prove(t, true, storedTrigger('alice'))
    assert.equal(r.confirmed, true, r.brief)
    assert.ok(r.storedWindows >= 1, r.brief)
  })

  it('reads by two personas are no single trigger: no stored window is sent', async t => {
    const r = await prove(t, true, storedTrigger('bob'))
    assert.equal(r.confirmed, false, r.brief)
    assert.equal(r.storedWindows, 0, r.brief)
  })
})

describe('actorRequestKeyOf', () => {
  const base = {
    origin: 'https://app.example.test',
    method: 'get',
    pathAndQuery: '/rows?id=1',
    requestBody: undefined,
    actorPersona: 'alice',
    credentialFingerprint: 'fp-1',
  }
  it('separates every request and actor field, and folds only the method case', () => {
    assert.equal(actorRequestKeyOf(base), actorRequestKeyOf({ ...base, method: 'GET' }))
    for (const patch of [
      { origin: 'https://other.example.test' },
      { method: 'POST' },
      { pathAndQuery: '/rows?id=2' },
      { requestBody: '' },
      { actorPersona: 'bob' },
      { credentialFingerprint: 'fp-2' },
      { credentialFingerprint: null },
    ])
      assert.notEqual(actorRequestKeyOf(base), actorRequestKeyOf({ ...base, ...patch }))
  })
})
