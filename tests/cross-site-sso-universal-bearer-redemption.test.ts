/**
 * A bare `kovo-run --prove` settles an SSO callback recording, so it must also admit the captured token the way a
 * declared `browser_sso` round does: `anon.fetch` presenting it as `Authorization: Bearer`, through the REAL run broker
 * and real Chromium. The clean twin, a forged token and a leaked vault credential never confirm. A `kovo.probe`
 * marked before or after the redemption (the round's `ProbeAnchor`) changes neither: the recording confirms the leak
 * alone, and the captured bearer never becomes an anonymous-access finding (0 FP).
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

/** `script` with one statement replaced (a script edit that no longer applies fails the suite). */
function scriptWith(
  statement: string,
  replacement: string,
  script = FRAGMENT_BEARER_SCRIPT,
): string {
  assert.equal(script.split(statement).length, 2, statement)
  return script.replace(statement, () => replacement)
}

/** The credential-free read the leak is judged against. */
const ANON_BASELINE = "await anon.fetch('/api/me')\n"

/** The redeemed read itself marked as the probe, beside the owner's served read and the refused anonymous one. */
const REDEEMED_READ =
  "const me = await anon.fetch('/api/me', { headers: { Authorization: `Bearer ${present}` } })"
const REDEEMED_PROBE =
  "const { probe: me } = await kovo.probe(() => anon.fetch('/api/me', { headers: { Authorization: `Bearer ${present}` } }))"
const MARKED_REDEMPTION_SCRIPT = scriptWith(
  REDEEMED_READ,
  `await kovo.control(() => owner.fetch('/api/me'))
    ${REDEEMED_PROBE}`,
)

/** The same marked redemption with no credential-free baseline: the leak lacks its control, so only the probe is judged. */
const MARKED_REDEMPTION_NO_BASELINE_SCRIPT = scriptWith(ANON_BASELINE, '', MARKED_REDEMPTION_SCRIPT)

/** The credential-free baseline marked as the probe, before the cross-site page opens. */
const MARKED_FIRST_SCRIPT = scriptWith(
  ANON_BASELINE,
  "await kovo.probe(() => anon.fetch('/api/me'))\n",
)

/** The credential-free baseline as the `kovo.control` phase, before `xs.newPage`; the redeemed read is the probe. */
const CONTROL_FIRST_SCRIPT = scriptWith(
  ANON_BASELINE,
  "await kovo.control(() => anon.fetch('/api/me'))\n",
  scriptWith(REDEEMED_READ, REDEEMED_PROBE),
)

const MARKED_SCRIPTS = [
  ['before the page opens', MARKED_FIRST_SCRIPT],
  ['on the redeemed read, its control before the page opens', CONTROL_FIRST_SCRIPT],
  ['on the redeemed read', MARKED_REDEMPTION_SCRIPT],
] as const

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

  for (const [where, script] of MARKED_SCRIPTS) {
    test(`a probe marked ${where} keeps the leak claim, and only that claim confirms`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const out = await run(BEARER_NO_DEFENSES, script)
      assert.equal(out.result.confirmed, true, JSON.stringify(out.result, null, 2))
      // Every settled round names the one confirming oracle: never an anonymous-access finding.
      assert.equal(out.result.oracle, 'browser_sso')
      const settled = out.counters.filter(c => c.startsWith('coding_prove.universal.settled.'))
      assert.deepEqual(settled, Array(2).fill('coding_prove.universal.settled.browser_sso'))
      assert.match(JSON.stringify(out.result.receipt), /"vulnClass":"sso_credential_leak"/)
      assert.equal(out.admitted, 2, 'one broker admission per proof round')
    })

    test(`a probe marked ${where} never confirms on a twin that leaks nothing redeemable (0 FP)`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const clean = await run({ ...BEARER_NO_DEFENSES, registeredRedirectOnly: true }, script)
      assert.equal(clean.notes['leaked'], 'no')
      const vault = await run({ ...BEARER_NO_DEFENSES, tokenIsSessionId: true }, script)
      assert.match(vault.notes['redeemed'] ?? '', DENIED)
      assert.ok(!vault.counters.includes(REGISTERED))
      const forged = await run(BEARER_NO_DEFENSES, script, { present: 'forged' })
      assert.match(forged.notes['redeemed'] ?? '', DENIED)
      for (const out of [clean, vault, forged]) {
        assert.equal(out.result.confirmed, false, JSON.stringify(out.result, null, 2))
        assert.equal(out.app.bearerReads.count, 0)
        assert.equal(out.admitted, 0)
      }
    })
  }

  test('a round that declared another oracle registers nothing', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    for (const [where, script] of MARKED_SCRIPTS) {
      const out = await runBearerScript(apps, BEARER_NO_DEFENSES, script, {
        oracle: 'missing_authentication',
      })
      assert.equal(out.result.confirmed, false, `${where}: ${JSON.stringify(out.result, null, 2)}`)
      assert.equal(out.notes['leaked'], 'yes')
      assert.match(out.notes['redeemed'] ?? '', DENIED)
      assert.ok(!out.counters.some(c => c.startsWith('coding_prove.cross_site_token.')))
    }
  })

  test('the redeemed read marked as the probe is never an anonymous-access finding (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const out = await run(BEARER_NO_DEFENSES, MARKED_REDEMPTION_NO_BASELINE_SCRIPT)
    assert.equal(out.notes['redeemed'], '200', JSON.stringify(out.result, null, 2))
    assert.ok(out.admitted > 0, 'the bearer really read the profile')
    assert.equal(out.result.confirmed, false, JSON.stringify(out.result, null, 2))
    // A cross-site recording is `browser_sso`'s alone, so the marked read never reaches the anonymous-access oracle.
    assert.equal(out.result.reasonCode, 'cross_site_sso_missing_evidence')
  })
})
