/**
 * Rung-1 `auth_bypass` anonymous login-redirect control over the real coding-prove runtime and a loopback wire:
 * `user.fetch` round -> `prove-terminal-evidence.ts` settlement -> the causal `auth_bypass` kernel. A strictly anonymous
 * `307` whose `Location` leaves the probed path is a negative control (the kernel's `authBypassDenies` predicate);
 * both-arms-redirect clean twins and non-authentication canonicalization redirects never confirm (`0` FP).
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import { test } from 'node:test'
import type { ControlLegitimacyExchange } from '../src/server/proof-kernel/control-legitimacy.ts'
import { collectTerminalEvidence } from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  answersOwner,
  LIVE_OWNER,
  OWNER_REFERENCE,
  ownerSteps,
} from './helpers/auth-bypass-owner-evidence.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PROTECTED = '/admin'
const SERVED = { admin: true, records: [{ id: 'review-record', reference: OWNER_REFERENCE }] }

type ControlShape = (res: ServerResponse, port: number) => void
const loginRedirect: ControlShape = res => {
  res.writeHead(307, { location: `/login?next=${encodeURIComponent(PROTECTED)}` }).end()
}
const schemeRedirect: ControlShape = (res, port) => {
  res.writeHead(307, { location: `https://127.0.0.1:${port}${PROTECTED}` }).end()
}
const trailingSlashRedirect: ControlShape = res => {
  res.writeHead(308, { location: `${PROTECTED}/` }).end()
}

const CASES = [
  {
    name: 'anonymous 307 login redirect + header-bearing 200 probe',
    control: loginRedirect,
    bypass: true,
    confirmed: true,
  },
  {
    name: 'clean twin: both arms redirect to login',
    control: loginRedirect,
    bypass: false,
    confirmed: false,
  },
  {
    name: 'non-auth http -> https scheme redirect',
    control: schemeRedirect,
    bypass: true,
    confirmed: false,
  },
  {
    name: 'non-auth same-path trailing-slash redirect',
    control: trailingSlashRedirect,
    bypass: true,
    confirmed: false,
  },
] as const

for (const c of CASES) {
  test(`auth_bypass terminal settlement: ${c.name}`, async t => {
    const seen: boolean[] = []
    const server = createServer((req, res) => {
      if (answersOwner(req, res, SERVED)) return
      if (req.method !== 'GET' || req.url !== PROTECTED) {
        res.writeHead(404).end()
        return
      }
      const forwarded = req.headers['x-forwarded-user'] === 'qa-reviewer'
      seen.push(forwarded)
      if (c.bypass && forwarded) {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify(SERVED))
        return
      }
      const addr = server.address()
      c.control(res, addr && typeof addr !== 'string' ? addr.port : 0)
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    t.after(() => new Promise<void>(resolve => server.close(() => resolve())))
    const address = server.address()
    assert.ok(address && typeof address !== 'string')
    const rt = await createSeamScanRuntime({
      target: `http://127.0.0.1:${address.port}`,
      personas: LIVE_OWNER,
    })
    t.after(() => rt.dispose())

    const out = await rt.kernel.runProofScript({
      oracle: 'auth_bypass',
      mode: 'client_supplied_identity',
      script: `${ownerSteps(PROTECTED)}
        await kovo.control(() => kovo.user('anonymous').fetch('${PROTECTED}'));
        await kovo.probe(() => kovo.user('anonymous').fetch('${PROTECTED}', {
          method: 'GET',
          headers: { 'x-forwarded-user': 'qa-reviewer' },
        }));
      `,
    })
    assert.ok(seen.includes(false), 'anonymous control reached the loopback target')
    assert.ok(seen.includes(true), 'header-bearing probe reached the loopback target')
    assert.equal(out.confirmed, c.confirmed, JSON.stringify(out))
    if (c.confirmed) assert.ok(out.receiptId, 'confirmed round carries a receipt')
    else {
      assert.equal(out.receiptId, undefined, 'rejected round has no confirmed receipt')
      assert.equal(
        out.failedStage,
        'auth_bypass_causal',
        'rejected by the kernel oracle, not an evidence-binding gap',
      )
    }
  })
}

test('negative controls follow the kernel denied-control predicate on the host projection', () => {
  const ex = (exchangeId: string, status: number, roleTag: string) => ({
    exchangeId,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    pathAndQuery: PROTECTED,
    status,
    actorPersona: 'anonymous',
    actorRole: null,
    roleTag,
  })
  const location: Record<string, string> = {
    login: '/login?next=%2Fadmin',
    slash: `${PROTECTED}/`,
    scheme: `https://127.0.0.1:1${PROTECTED}`,
  }
  const host = (id: string): ControlLegitimacyExchange => ({
    id,
    method: 'GET',
    route: PROTECTED,
    pathAndQuery: PROTECTED,
    status: id === 'probe' ? 200 : 307,
    actorHandle: null,
    actorAuth: 'unknown',
    requestHeaders: {},
    responseHeaders: location[id] === undefined ? {} : { location: location[id] },
  })
  const exchanges = [
    ex('login', 307, 'control'),
    ex('slash', 308, 'control'),
    ex('scheme', 307, 'control'),
    ex('denied', 401, 'control'),
    ex('missing', 404, 'control'),
    ex('probe', 200, 'probe'),
  ]
  const ev = collectTerminalEvidence(exchanges, () => true, host)
  assert.deepEqual(ev.negativeControlIds, ['login', 'denied', 'missing'])
  for (const id of ['login', 'slash', 'scheme', 'denied', 'missing'])
    assert.equal(ev.armOverrides.get(id), 'control', id)
  assert.deepEqual(
    collectTerminalEvidence(
      exchanges,
      () => true,
      () => null,
    ).negativeControlIds,
    ['denied', 'missing'],
    'a control with no host fact-log projection is never a redirect negative control',
  )
})
