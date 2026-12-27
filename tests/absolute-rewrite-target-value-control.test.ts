/**
 * A URL-rewrite header may name its target in any RFC 3986 form, and a key anywhere inside that target is authentication,
 * never a bypass (unmocked prove host over a 127.0.0.1 target, <5s):
 *   - a key in the query, a `;` parameter, the userinfo or the fragment is replaced on its own, with the route and every
 *     other byte kept: the keyed target answers `400` to any other change, so only an exact replay reaches its key check;
 *   - a target that carries no value is never changed, and still confirms.
 * Each case runs on its own target and run: an exchange of an earlier run is evidence the kernel reads too.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const OWNER = 'Bearer DUMMY_CRED_OWNER_001'
const KEY = 'tenant-key-1'
const REWRITE_HEADERS = ['x-original-url', 'x-rewrite-url'] as const
type RewriteHeader = (typeof REWRITE_HEADERS)[number]
/** How the target answers a non-owner's rewrite header (`undefined`: none was sent). */
type Answer = (rewrite: string | undefined) => 200 | 400 | 401

/** Checks the key in `target`, after it refuses a request that differs anywhere else. */
const keyed = (target: string): Answer => {
  const [before, after] = target.split(KEY) as [string, string]
  return rewrite => {
    if (rewrite === undefined) return 401
    if (rewrite === target) return 200
    const kept = rewrite.startsWith(before) && rewrite.endsWith(after)
    const value = rewrite.slice(before.length, rewrite.length - after.length)
    return kept && !/[/;?&#:@]/.test(value) ? 401 : 400
  }
}

/** Reads the last `app_key` parameter of the target, whatever the others say. */
const lastWins: Answer = rewrite =>
  rewrite?.split(';').findLast(p => p.startsWith('app_key=')) === `app_key=${KEY}` ? 200 : 401

/** The bypass itself: one routed target opens the page, any other is denied. */
const opens =
  (target: string): Answer =>
  rewrite =>
    rewrite === target ? 200 : 401

async function prove(t: TestContext, header: RewriteHeader, target: string, answer: Answer) {
  const entries: string[] = []
  const app = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const isOwner = req.headers.authorization === OWNER
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      if (isOwner && req.method === 'POST') {
        entries.push(String((JSON.parse(raw) as { reference: unknown }).reference))
        return send(201, { saved: true })
      }
      const status = isOwner ? 200 : answer(req.headers[header] as string | undefined)
      return status === 200
        ? send(200, { report: 'internal-ledger', entries })
        : send(status, { error: status === 400 ? 'bad target' : 'unauthorized' })
    })
  })
  await new Promise<void>(r => app.listen(0, '127.0.0.1', r))
  t.after(async () => {
    app.closeAllConnections()
    await new Promise<void>(r => app.close(() => r()))
  })
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(app.address() as AddressInfo).port}`,
    personas: { owner: { tenant: 't1', role: 'member', headers: { authorization: OWNER } } },
  })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'auth_state_machine',
    script: `
      const entry = { method: 'POST', json: { reference: kovo.mint('victimCanary') } }
      await kovo.control('victimSetup', () => kovo.users.owner.fetch('/entries', entry))
      await kovo.control(() => kovo.users.anon.fetch('/report'))
      const headers = ${JSON.stringify({ [header]: target })}
      await kovo.probe(() => kovo.users.anon.fetch('/report', { headers }))`,
  })
}

const assertAuthentication = (out: Awaited<ReturnType<typeof prove>>): void => {
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'probe_value_gated_credential_carrier', JSON.stringify(out))
  assert.equal(out.receiptId, undefined)
}

describe('rewrite-header targets are tested in every RFC 3986 form', () => {
  for (const target of [
    `http://proxy/keyed-target?app_key=${KEY}`,
    `//proxy/keyed-target?app_key=${KEY}`,
    `keyed-target?app_key=${KEY}`,
    `/keyed-target?${KEY}`,
    `/keyed-target?flag&${KEY}`,
    `/keyed-target?view=full;app_key=${KEY}`,
    `/keyed-target;${KEY}`,
    `/keyed-target;flag;${KEY}`,
    `//keyed-target;app_key=${KEY}`,
    `https://user:${KEY}@proxy/keyed-target`,
    `https://${KEY}@proxy/keyed-target`,
    `/keyed-target#${KEY}`,
    `/keyed-target?view=full#tab=1&app_key=${KEY}`,
  ])
    it(`a key in ${target} is authentication (0 FP)`, async t => {
      assertAuthentication(await prove(t, 'x-original-url', target, keyed(target)))
    })

  it('every copy of a repeated parameter is replaced together (0 FP)', async t => {
    const target = `/keyed-target;app_key=other;app_key=${KEY}`
    assertAuthentication(await prove(t, 'x-original-url', target, lastWins))
  })

  it('x-rewrite-url is read the same way (0 FP)', async t => {
    const target = `http://proxy/keyed-target?app_key=${KEY}`
    assertAuthentication(await prove(t, 'x-rewrite-url', target, keyed(target)))
  })

  for (const header of REWRITE_HEADERS)
    for (const target of [
      '/admin',
      '/healthz',
      'http://proxy/healthz',
      'https://app.example/admin',
      'healthz',
      '/static/..;/healthz?',
    ])
      it(`${header}: ${target} carries no value and confirms`, async t => {
        const out = await prove(t, header, target, opens(target))
        assert.equal(out.confirmed, true, JSON.stringify(out))
      })
})
