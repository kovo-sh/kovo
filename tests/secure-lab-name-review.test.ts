/**
 * A review of a lab's secure address, `http://<service>.<app>-<8 hex digits>.localhost:<port>`, by somebody who did not write
 * it: which names count as one, what a project that is no local lab gets by it, and whether two services of a lab stay two.
 * Counted is what arrived at a server of the test. A test marked `expectFailure` shows a point that does not hold today; it
 * fails by itself once the point holds, and the mark goes then. Where such a name leads: `secure-lab-name-review-this-computer
 * .test.ts`. In a real browser: `tests/ui/secure-lab-name-review-browser.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CredentialTransport } from '../src/server/boundary/auth/credential-transport.ts'
import { forkLoginEgress } from '../src/server/boundary/auth/persona-auth.ts'
import { isTrustworthyCookieOrigin } from '../src/server/boundary/custody/vault-bundle.ts'
import { assertOriginsWithinProjectScope } from '../src/server/boundary/custody/vault-scope-anchors.ts'
import { defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import { evaluateTier3Approval } from '../src/server/boundary/transport/approval-judge.ts'
import { DEFAULT_ORIGIN_POLICY } from '../src/server/core/dedup/origin-policy.ts'
import {
  isLocalLabAutoApprovalOrigin,
  requireCanonicalOrigin,
} from '../src/server/core/ports/floor-and-load.ts'
import { installedLabOf } from '../src/server/core/ports/universe-dial.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import {
  API,
  brokerOf,
  grantFor,
  OTHER,
  receiver,
  sendAs,
  WEB,
} from './helpers/secure-lab-name-review-lab.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PASSWORD = 'password-of-a-lab-account'
const here = async () => ['127.0.0.1']

/** A sign-in with a password at `origin`, as Kovo sends it; the refusal, or `sent`. */
async function signInWith(origin: string, plaintext: 'local_lab' | 'https_only') {
  const transport = new CredentialTransport({
    ...{ fetchImpl: undefined, resolveHost: here, resolveHostInjected: false },
    ...{ egress: defaultEgressBoundary, killSwitch: new GlobalKillSwitch(), timeoutMs: 10_000 },
  })
  try {
    const scope = { allowlist: [origin], plaintext }
    const target = await transport.assertCredentialTarget(`${origin}/login`, scope, 'Login URL')
    const init = { method: 'POST', body: PASSWORD, headers: { authorization: 'Bearer lab-token' } }
    await transport.credentialFetch(`${origin}/login`, init, target)
    return 'sent'
  } catch (err) {
    return String(err)
  }
}

/** Whether any rule takes `origin` for an address of a lab. */
const takenForLab = (origin: string) => {
  const url = URL.parse(origin)
  return {
    approved: isLocalLabAutoApprovalOrigin(origin),
    secureCookies: url !== null && isTrustworthyCookieOrigin(url),
    copied: installedLabOf(origin) !== null,
  }
}
const NOT_A_LAB = { approved: false, secureCookies: false, copied: false }
const A_LAB = { approved: true, secureCookies: true, copied: true }

describe('which names are an address of a lab', () => {
  test('a name of any other form gets no password, no cookie and no approval', async t => {
    const app = await receiver(t)
    const others = [
      // More or fewer parts.
      ...['shop-0123abcd.localhost', 'a.web.shop-0123abcd.localhost', '0123abcd.localhost'],
      ...['web.shop.0123abcd.localhost', 'web.shop-0123abcd', 'web.localhost'],
      // Another end.
      ...['web.shop-0123abcd.localhost.example.com', 'web.shop-0123abcd.localhost.localhost'],
      ...[
        'web.shop-0123abcd.localhosts',
        'web.shop-0123abcd.local',
        'web.shop-0123abcd.xlocalhost',
      ],
      // Other digits.
      ...[
        'web.shop-0123abc.localhost',
        'web.shop-0123abcde.localhost',
        'web.shop-0123abcg.localhost',
      ],
      ...['web.0123abcd.localhost', 'web.-0123abcd.localhost', 'web.shop-0123abcd-.localhost'],
      ...[
        'web.shop0123abcd.localhost',
        'web.shop_0123abcd.localhost',
        'web.shop-0123-abcd.localhost',
      ],
      // A dot at the end, empty parts, and characters no host name of a lab has.
      ...[
        'web.shop-0123abcd.localhost.',
        'web..shop-0123abcd.localhost',
        '.shop-0123abcd.localhost',
      ],
      ...[
        '-web.shop-0123abcd.localhost',
        'web-.shop-0123abcd.localhost',
        'w_b.shop-0123abcd.localhost',
      ],
      // Another alphabet in the name of the app.
      ...['web.shöp-0123abcd.localhost', 'web.shоp-0123abcd.localhost'],
    ]
    for (const host of others) {
      const origin = app.at(host)
      assert.deepEqual(takenForLab(origin), NOT_A_LAB, origin)
      assert.notEqual(await signInWith(origin, 'local_lab'), 'sent', origin)
    }
    const withUser = app.at(`ann:secret@${WEB}`)
    assert.equal(isLocalLabAutoApprovalOrigin(withUser), false)
    assert.notEqual(await signInWith(withUser, 'local_lab'), 'sent')
    assert.deepEqual(app.asked(), [])

    assert.equal(await signInWith(app.at(WEB), 'local_lab'), 'sent')
    assert.deepEqual(app.asked(), [`POST ${WEB}/login`])
  })

  test('an unusual writing of a lab address is that address, and is sent under its one spelling', async t => {
    const app = await receiver(t)
    const spellings = [
      ...['WEB.Shop-0123ABCD.LocalHost', 'web%2eshop-0123abcd.localhost'],
      ...['web。shop-0123abcd．localhost', 'ｗeb.shop-０123abcd.localhost'],
      ...['we­b.shop-0123abcd.localhost', 'we\tb.shop-0123abcd.localhost'],
    ]
    for (const host of spellings) {
      assert.equal(new URL(app.at(host)).hostname, WEB, host)
      assert.deepEqual(takenForLab(app.at(host)), A_LAB, host)
      assert.equal(await signInWith(app.at(host), 'local_lab'), 'sent', host)
    }
    assert.deepEqual(
      app.asked(),
      spellings.map(() => `POST ${WEB}/login`),
    )
  })

  for (const [what, host] of [
    ['service', 'wéb.shop-0123abcd.localhost'],
    ['service, in Cyrillic letters that look like `web`', 'wеb.shop-0123abcd.localhost'],
    ['app, written as DNS writes it', 'web.xn--shop-0123abcd.localhost'],
  ] as const)
    test(
      `a name in another alphabet is no lab: the ${what}`,
      {
        expectFailure:
          'a label that starts with `xn--` has only letters, digits and hyphens, so LAB_HOST takes it ' +
          '(src/server/core/ports/floor-and-load.ts, `secureLabAppOf`)',
      },
      async t => {
        const app = await receiver(t)
        assert.match(new URL(app.at(host)).hostname, /xn--/)
        await signInWith(app.at(host), 'local_lab')
        assert.deepEqual(app.came, [], 'the password went to it over plain HTTP')
        assert.deepEqual(takenForLab(app.at(host)), NOT_A_LAB)
      },
    )
})

describe('a project that is no local lab', () => {
  test('sends no password and no bearer to a lab address', async t => {
    const app = await receiver(t)
    assert.match(await signInWith(app.at(WEB), 'https_only'), /never sent over plaintext HTTP/)
    assert.deepEqual(app.came, [])
  })

  test('sends no request, no cookie and no WebSocket there, not even to an address in its scope', async t => {
    const app = await receiver(t)
    const origin = app.at(WEB)
    const broker = brokerOf(t, here)
    const ws = {
      ...{ origin, pathAndQuery: '/ws', persona: 'owner', timeoutMs: 5_000 },
      custody: { kind: 'grant' },
    } as const
    const refusedAll = async (allowLocalLab: boolean) => {
      const grant = grantFor([origin], { allowLocalLab })
      await assert.rejects(sendAs(broker, grant, origin))
      await assert.rejects(sendAs(broker, grant, origin, '/', { method: 'POST', body: 'a=1' }))
      await assert.rejects(broker.probeWebsocket(ws, grant, AbortSignal.timeout(10_000)))
    }
    await refusedAll(false)
    process.env.KOVO_ALLOW_LOCAL_LAB = '0'
    try {
      await refusedAll(true)
    } finally {
      process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    }
    assert.deepEqual(app.came, [])

    // The same three, in a local lab.
    const lab = grantFor([origin])
    await sendAs(broker, lab, origin)
    await sendAs(broker, lab, origin, '/', { method: 'POST', body: 'a=1' })
    await broker.probeWebsocket(ws, lab, AbortSignal.timeout(10_000))
    assert.deepEqual(app.asked(), [`GET ${WEB}/`, `POST ${WEB}/`, `WS ${WEB}/ws`])
    for (const { cookie } of app.came) assert.equal(cookie, `sid=session_of_${WEB}`)
  })

  test('gets no approval without a person', async () => {
    const asked = {
      ...{ policy: 'auto_review' as const, origin: requireCanonicalOrigin(`http://${WEB}:3000`) },
      ...{ method: 'POST', pathAndQuery: '/orders', personaHandle: 'owner', bodyPreview: '{}' },
      offline: true,
    }
    const by = async (environment: 'public' | 'local-lab' | undefined) =>
      (await evaluateTier3Approval({ ...asked, ...(environment ? { environment } : {}) })).stage
    assert.equal(await by('local-lab'), 'local_lab')
    assert.notEqual(await by('public'), 'local_lab')
    assert.notEqual(await by(undefined), 'local_lab')
  })
})

describe('two services of one lab on one port', () => {
  test('a session goes to the host that issued it: not to the other service, another lab or this computer', async t => {
    const app = await receiver(t)
    const hosts = [WEB, API, OTHER, 'localhost']
    const broker = brokerOf(t, here)
    const everywhere = grantFor(hosts.map(app.at))
    for (const host of hosts) await sendAs(broker, everywhere, app.at(host))
    assert.deepEqual(
      app.came.splice(0).map(({ asked, cookie }) => [asked, cookie]),
      hosts.map(host => [`GET ${host}/`, `sid=session_of_${host}`]),
    )
    // Signed in at one alone, the account has nothing for the others, though all of them are its own.
    const atWeb = grantFor(hosts.map(app.at), { signedInAt: [WEB] })
    for (const host of [API, OTHER, 'localhost'])
      await assert.rejects(sendAs(broker, atWeb, app.at(host)), /active authenticated session/)
    assert.deepEqual(app.came, [])
  })

  test('scope for one is none for the other, asked at once or by a redirect', async t => {
    const app = await receiver(t, (req, res) => {
      if (req.url === '/hop') res.writeHead(302, { location: app.at(API) })
      res.end('ok')
    })
    const broker = brokerOf(t, here)
    const grant = grantFor([app.at(WEB)])
    await assert.rejects(sendAs(broker, grant, app.at(API)))
    const hop = await sendAs(broker, grant, app.at(WEB), '/hop').then(
      ({ status }) => status,
      () => 'refused',
    )
    assert.ok(hop === 302 || hop === 'refused', String(hop))
    assert.deepEqual(app.asked(), [`GET ${WEB}/hop`])
  })

  test('a finding of one is no finding of the other', () => {
    const [web, api] = [WEB, API].map(host => `http://${host}:3000`)
    assert.equal(DEFAULT_ORIGIN_POLICY.equivalent(web, api), false)
    assert.equal(DEFAULT_ORIGIN_POLICY.equivalent(web, 'http://localhost:3000'), false)
    assert.equal(DEFAULT_ORIGIN_POLICY.equivalent(web, web), true)
  })

  test('a copy of the lab under the name of one gets nothing that is meant for the other', async t => {
    const [live, copy] = [await receiver(t), await receiver(t)]
    const forkDial = {
      ...{ forkId: `kovo-copy-${'ab'.repeat(16)}`, s0Epoch: null, templateId: null },
      ...{ canonicalOrigin: live.at(WEB), loopbackOrigin: `http://127.0.0.1:${copy.port}` },
    }
    const broker = brokerOf(t, here)
    const grant = grantFor([live.at(WEB), live.at(API)])
    await sendAs(broker, grant, live.at(WEB), '/items', { forkDial })
    await assert.rejects(sendAs(broker, grant, live.at(API), '/items', { forkDial }))
    const signIn = forkLoginEgress(defaultEgressBoundary, forkDial)
    await signIn.fetch(live.at(WEB))
    await assert.rejects(signIn.fetch(live.at(API)), /not served/)
    assert.deepEqual(copy.asked(), [`GET ${WEB}/items`, `GET ${WEB}/`])
    assert.deepEqual(live.came, [])
  })

  const personaAt = (seed: string, origin: string) => {
    const storage = {
      project: () => ({ id: 'project', seeds: [seed], defaultScope: [] }),
      boundaryRows: { projectAssetOrigins: () => [] },
    } as unknown as Parameters<typeof assertOriginsWithinProjectScope>[0]
    return assertOriginsWithinProjectScope(storage, 'project', [origin])
  }
  test('an account of a project on one lab cannot be given an origin of another lab or of this computer', () => {
    const seed = `http://${WEB}:3000`
    assert.deepEqual(personaAt(seed, seed), [seed])
    for (const host of [OTHER, 'localhost', 'evil.localhost', 'shop-0123abcd-web'])
      assert.throws(() => personaAt(seed, `http://${host}:3000`), /outside the project scope/, host)
    const [web, api] = ['http://shop-0123abcd-web:3000', 'http://shop-0123abcd-api:3000']
    assert.throws(() => personaAt(web!, api!), /outside the project scope/)
  })
  test(
    'an account of a project on one service cannot be given the origin of the other',
    {
      expectFailure:
        'the two share `shop-0123abcd.localhost`, which the rule for sibling hosts takes for one site; with the old names ' +
        'the same is refused (src/server/boundary/custody/vault-scope-anchors.ts, `originMatchesScopeAnchors`)',
    },
    () => assert.throws(() => personaAt(`http://${WEB}:3000`, `http://${API}:3000`)),
  )
})
