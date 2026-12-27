/**
 * A bare `kovo-run --prove` settles an SSO callback recording, so it must also admit the captured token the way a
 * declared `browser_sso` round does: `anon.fetch` presenting it as `Authorization: Bearer`, through the REAL run broker
 * and real Chromium. The clean twin, a forged token and a leaked vault credential never confirm, and a round that marks
 * a `kovo.prove` probe never turns the captured bearer into an anonymous-access finding (0 FP).
 */
import assert from 'node:assert/strict'
import { after, before, describe, test } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  BEARER_NO_DEFENSES,
  type BearerApp,
  type BearerDefenses,
  FRAGMENT_BEARER_SCRIPT,
  runBearerScript,
} from './helpers/cross-site-sso-bearer.ts'

const DENIED = /Header "Authorization" cannot be set directly/
const REGISTERED = 'coding_prove.cross_site_token.registered'

/** `FRAGMENT_BEARER_SCRIPT` with one statement replaced (a script edit that no longer applies fails the suite). */
function scriptWith(statement: string, replacement: string): string {
  assert.equal(FRAGMENT_BEARER_SCRIPT.split(statement).length, 2, statement)
  return FRAGMENT_BEARER_SCRIPT.replace(statement, () => replacement)
}

/** The redeemed read itself marked as the probe, beside the owner's served read and the refused anonymous one. */
const MARKED_REDEMPTION_SCRIPT = scriptWith(
  "console.log('redeemed', String(me.status))",
  `console.log('redeemed', String(me.status))
    const control = await owner.fetch('/api/me')
    await kovo.prove({ probe: me, control })`,
)

/** A probe marked before the cross-site page opens: the round's claim is that probe. */
const MARKED_FIRST_SCRIPT = scriptWith(
  "await anon.fetch('/api/me')\n",
  "await kovo.prove({ probe: await anon.fetch('/api/me') })\n",
)

describe('universal --prove: 3A bearer redemption through the real run broker (real Chromium)', () => {
  const apps: BearerApp[] = []
  const priorLocalLab = process.env.KOVO_ALLOW_LOCAL_LAB
  let chromiumGap: string | null = null
  before(async () => {
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    try {
      const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions({ env: process.env }),
      )
      await browser.close()
    } catch (err) {
      chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
    }
  })
  after(async () => {
    if (priorLocalLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = priorLocalLab
    for (const app of apps) await app.close()
  })

  const run = (
    defenses: BearerDefenses,
    script = FRAGMENT_BEARER_SCRIPT,
    args: Record<string, string> = {},
  ) => runBearerScript(apps, defenses, script, { oracle: UNIVERSAL_PROVE_ORACLE, args })

  test('TP twin: the captured token redeems as an anonymous bearer and confirms the leak', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const out = await run(BEARER_NO_DEFENSES)
    assert.equal(out.result.confirmed, true, JSON.stringify(out.result, null, 2))
    assert.match(JSON.stringify(out.result.receipt), /"vulnClass":"sso_credential_leak"/)
    assert.equal(out.app.bearerReads.count, 2, 'one authenticated read per proof round')
    assert.equal(out.admitted, 2, 'one broker admission per proof round')
    assert.ok(out.counters.includes(REGISTERED))
  })

  test('clean twin: a registered callback origin never hands the token cross-site (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const out = await run({ ...BEARER_NO_DEFENSES, registeredRedirectOnly: true })
    assert.equal(out.result.confirmed, false, JSON.stringify(out.result, null, 2))
    assert.equal(out.notes['leaked'], 'no')
    assert.equal(out.app.bearerReads.count, 0)
    assert.equal(out.admitted, 0)
  })

  test('a bearer the cross-site origin never received stays refused', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const out = await run(BEARER_NO_DEFENSES, FRAGMENT_BEARER_SCRIPT, { present: 'forged' })
    assert.equal(out.result.confirmed, false, JSON.stringify(out.result, null, 2))
    assert.equal(out.notes['leaked'], 'yes')
    assert.match(out.notes['redeemed'] ?? '', DENIED)
    assert.equal(out.admitted, 0)
  })

  test('a persona vault credential leaked into the callback is never registered or admitted', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const out = await run({ ...BEARER_NO_DEFENSES, tokenIsSessionId: true })
    assert.equal(out.result.confirmed, false, JSON.stringify(out.result, null, 2))
    assert.match(out.notes['redeemed'] ?? '', DENIED)
    assert.equal(out.admitted, 0)
    assert.ok(!out.counters.includes(REGISTERED))
  })

  test('a round that already marked a probe registers nothing', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const out = await run(BEARER_NO_DEFENSES, MARKED_FIRST_SCRIPT)
    assert.equal(out.result.confirmed, false, JSON.stringify(out.result, null, 2))
    assert.equal(out.notes['leaked'], 'yes')
    assert.match(out.notes['redeemed'] ?? '', DENIED)
    assert.ok(!out.counters.some(c => c.startsWith('coding_prove.cross_site_token.')))
  })

  test('the redeemed read marked as the probe is never an anonymous-access finding (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const out = await run(BEARER_NO_DEFENSES, MARKED_REDEMPTION_SCRIPT)
    assert.equal(out.notes['redeemed'], '200', JSON.stringify(out.result, null, 2))
    assert.ok(out.admitted > 0, 'the bearer really read the profile')
    assert.equal(out.result.confirmed, false, JSON.stringify(out.result, null, 2))
    // The kernel's own reason: the marked read carried a credential, so nothing about it is anonymous.
    assert.equal(out.result.reasonCode, 'unauth_probe_not_credential_free')
  })
})
