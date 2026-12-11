// @kernel @fixes BH73
/**
 * BH73 (`hasNonceInExecutableMarkupContext`): a host nonce merely present in a `<script>` body, an `on<event>=` value
 * or a script open tag does not prove the reflection escaped its JS string, URL or attribute context. The nonce must
 * sit in a JS code token (structural tokenizer state, `jsCodeCarriesNonce`) of an executable script. The rejecting pins
 * (safely encoded reflections) confirmed on main; the clean twins (a nonce that broke out into code) still confirm.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  isExecutableScriptOpenTag,
  jsCodeCarriesNonce,
  scriptUrlCarriesNonce,
} from '../src/server/kernel/invariants/markup-exec-context.ts'
import {
  assessMarkupImpact,
  hasNonceInExecutableMarkupContext,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const N = 'kovoNonce7f3a9c21'
const html = { 'content-type': 'text/html; charset=utf-8' }
const actor: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'acme',
  auth: 'cookie',
  sameSite: 'Lax',
}
const reflected = (body: string) =>
  assessMarkupImpact({
    impactClass: 'markup',
    probeNonces: [N],
    steps: [
      {
        id: 'c',
        arm: 'control',
        method: 'GET',
        route: '/search',
        pathAndQuery: '/search?q=plain',
        status: 200,
        actor,
        responseHeaders: html,
        body: '<p>plain</p>',
      },
      {
        id: 'p',
        arm: 'probe',
        method: 'GET',
        route: '/search',
        pathAndQuery: `/search?q=${N}`,
        status: 200,
        actor,
        responseHeaders: html,
        body,
      },
    ] satisfies ImpactStep[],
  })
const exec = (body: string) => hasNonceInExecutableMarkupContext(body, N)

describe('markup oracle: the nonce must escape its JS string / URL / attribute context', () => {
  test('a JSON-escaped SSR hydration string inside an inline script does not confirm', () => {
    const body = `<html><script>window.__STATE__={"q":"${N}"}</script></html>`
    assert.equal(exec(body), false)
    const r = reflected(body)
    assert.equal(r.satisfied, false, r.reason)
  })

  test('string, template-text, comment and regex tokens are not code', () => {
    for (const body of [
      `<script>var q='${N}';</script>`,
      `<script>var q = "a\\"${N}";</script>`,
      `<script>var q = \`row ${N} \${1 + 1}\`;</script>`,
      `<script>// ${N}\nrun()</script>`,
      `<script>/* ${N} */ run()</script>`,
      `<script>var re = /${N}/g; run(re)</script>`,
      `<script>if (x) { y() } /${N}/.test(z)</script>`,
      `<script><!-- ${N}\nrun()</script>`,
    ]) {
      assert.equal(exec(body), false, body)
    }
  })

  test('non-executable script types and script open-tag attribute values do not confirm', () => {
    assert.equal(exec(`<script type="application/json">{"q": 1, ${N}: 2}</script>`), false)
    assert.equal(exec(`<script type="application/json">${N}</script>`), false)
    assert.equal(exec(`<script type="text/template">${N}()</script>`), false)
    assert.equal(exec(`<script src="/app.js?v=${N}"></script>`), false)
    assert.equal(exec(`<script data-q="${N}">run()</script>`), false)
  })

  test('event-handler and javascript: URL values carrying the nonce only in a JS string do not confirm', () => {
    assert.equal(exec(`<button onclick="go('${N}')">x</button>`), false)
    assert.equal(exec(`<button onclick="go(&quot;${N}&quot;)">x</button>`), false)
    assert.equal(exec(`<a href="javascript:go('${N}')">x</a>`), false)
    assert.equal(exec(`<a href="javascript:go(%27${N}%27)">x</a>`), false)
    assert.equal(exec(`<a href="vbscript:${N}">x</a>`), false)
  })

  test('source that does not tokenize (would not run) does not confirm', () => {
    assert.equal(exec(`<script>var q = "${N}\n";</script>`), false)
    assert.equal(exec(`<script>${N}(); var s = 'open</script>`), false)
    assert.equal(exec(`<script>${N}(); /* open</script>`), false)
  })

  test('clean twin: a nonce that broke out of its string into code confirms', () => {
    for (const body of [
      `<script>var q = "";${N}();//";</script>`,
      `<script>window.${N} = 1</script>`,
      `<script type="module">${N}()</script>`,
      `<script type="text/javascript">var t = \`\${${N}()}\`</script>`,
      `<script>var r = a / ${N} / 2</script>`,
      `<img src=x onerror="${N}()">`,
      `<button onclick="go(&quot;&quot;);${N}()">x</button>`,
      `<a href="javascript:${N}()">x</a>`,
      `<a href="java&#x09;script:void(${N})">x</a>`,
      `<iframe srcdoc="&lt;script&gt;${N}()&lt;/script&gt;"></iframe>`,
    ]) {
      assert.equal(exec(body), true, body)
    }
    const r = reflected(`<html><script>var q = "";${N}();//";</script></html>`)
    assert.equal(r.satisfied, true, r.reason)
    assert.equal(r.evidence.nonceBound, true)
  })

  test('tokenizer units: code state, executable types and javascript: URL bodies', () => {
    assert.equal(jsCodeCarriesNonce(`f('${N}')`, N), false)
    assert.equal(jsCodeCarriesNonce(`f(${N})`, N), true)
    assert.equal(jsCodeCarriesNonce(`'a'+${N}+"b"`, N), true)
    assert.equal(jsCodeCarriesNonce(`return /'/.test(${N})`, N), true)
    assert.equal(isExecutableScriptOpenTag('<script>'), true)
    assert.equal(isExecutableScriptOpenTag('<script type="text/javascript">'), true)
    assert.equal(isExecutableScriptOpenTag("<script type='application/ld+json'>"), false)
    assert.equal(isExecutableScriptOpenTag('<script type=importmap>'), false)
    assert.equal(scriptUrlCarriesNonce(`javascript:${N}()`, N), true)
    assert.equal(scriptUrlCarriesNonce(`javascript:${N}()%E0%A4%A`, N), false)
    assert.equal(scriptUrlCarriesNonce(`https://x.test/${N}`, N), false)
  })
})
