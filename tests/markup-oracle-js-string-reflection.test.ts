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

  test('n14 / R3-05: quote-aware and HTML5-state-aware markup scanner rejects inert contexts', () => {
    for (const inert of [
      // n14: markup quoted inside attribute value, inside end tag, inside script string, <script src>, unterminated tags
      `<div title="x <img src=x onerror=${N}()> y">ok</div>`,
      `<div title='<script>${N}()</script>'>ok</div>`,
      `</div title="<img src=x onerror=${N}()>">`,
      `<script src="/app.js">${N}()</script>`,
      `<script src>${N}()</script>`,
      `<div title="unclosed <img src=x onerror=${N}()>`,
      // R3-05 #1: HTML comment markers inside quoted attrs, script strings, or textarea must not splice tags/quotes
      `<p title="<!--">safe --> <img alt=" onclick=${N}() ">`,
      `<div data-a="<!--" data-b='-->' data-c=" onclick=${N}() "></div>`,
      `<script>const a = '<!--'; const b = "-->"; const c = ' + ${N}(); // ';</script>`,
      `<div data-x="<!--"><textarea> --> " ><script>${N}()</script></textarea></div>`,
      `<!-- <script>${N}()</script> --!>`,
      `<!-- <script>${N}()</script>`,
      // R3-05 #2: raw-text closing end-tag attributes are consumed as part of the end tag, never top-level markup
      `<textarea>safe</textarea foo="<img src=x onerror=${N}()>">`,
      `<script>const x = 1;</script foo="> <img src=x onerror=${N}()>">`,
      `<style>body{}</style <img src=x onerror=${N}()>>`,
      // R3-05 #3: WHATWG RAWTEXT / PLAINTEXT / inert <template> subtrees
      `<iframe src="/p"><script>${N}()</script></iframe>`,
      `<noembed><img src=x onerror=${N}()></noembed>`,
      `<noframes><script>${N}()</script></noframes>`,
      `<plaintext><script>${N}()</script>`,
      `<template><script>${N}()</script></template>`,
      `<template><template><img src=x onerror=${N}()></template><script>${N}()</script></template>`,
      // R3-05 #4: non-executable script type must read parsed first-wins attrs, not raw openTag regex
      `<script data-x=" type=text/javascript " type="application/json">${N}()</script>`,
      `<script/type="application/json">${N}()</script>`,
      `<script id="d"type="application/json">${N}()</script>`,
      `<script type="application/json" type="text/javascript">${N}()</script>`,
      // R3-05 #5: HTML5 first-wins duplicate attributes discard later duplicates
      `<a href="/safe" href="javascript:${N}()">link</a>`,
      `<img src=x onerror="void 0" onerror="${N}()">`,
      `<iframe srcdoc="safe" srcdoc="&lt;script&gt;${N}()&lt;/script&gt;"></iframe>`,
      // R3-05 #6: CDATA runs to ]]>, ignoring embedded >
      `<svg><![CDATA[> <script>${N}()</script>]]></svg>`,
      // R3-05 #7: srcdoc executes only on unsandboxed (or allow-scripts) <iframe>
      `<div srcdoc="&lt;script&gt;${N}()&lt;/script&gt;">ok</div>`,
      `<iframe sandbox srcdoc="&lt;script&gt;${N}()&lt;/script&gt;"></iframe>`,
      `<iframe sandbox="allow-same-origin" srcdoc="&lt;script&gt;${N}()&lt;/script&gt;"></iframe>`,
      `<iframe sandbox="allow-same-origin" sandbox="allow-scripts" srcdoc="&lt;script&gt;${N}()&lt;/script&gt;"></iframe>`,
      // R3-05 #8: HTML5 script-data double-escaped state (<!-- <script>...</script> -->)
      `<script>// <!-- <script> </script> <img src=x onerror=${N}()>\n</script>`,
    ]) {
      assert.equal(exec(inert), false, `inert context must reject: ${inert}`)
      assert.equal(reflected(inert).satisfied, false, `assessMarkupImpact must reject: ${inert}`)
    }

    // Clean twins: real executable contexts adjacent to comments/raw-text/templates/sandbox still confirm
    for (const active of [
      `<!-- comment --!><script>${N}()</script>`,
      `<!--><img src=x onerror="${N}()">`,
      `<template><p>inert</p></template><script>${N}()</script>`,
      `<script data-x=" src=/a.js ">${N}()</script>`,
      `<script type="text/javascript" type="application/json">${N}()</script>`,
      `<iframe sandbox="allow-same-origin allow-scripts" srcdoc="&lt;script&gt;${N}()&lt;/script&gt;"></iframe>`,
      `<script><!--\n${N}()\n--></script>`,
    ]) {
      assert.equal(exec(active), true, `clean twin must confirm: ${active}`)
      assert.equal(
        reflected(active).satisfied,
        true,
        `assessMarkupImpact clean twin must confirm: ${active}`,
      )
    }
  })

  test('R3-05 (oracle-invariants-4): unclosed script, foreign svg/math script, non-navigable/sandboxed js URLs, language/nomodule, and ASCII-only folding', () => {
    for (const inert of [
      // #1: Unclosed <script> or unterminated </script end tag at EOF never executes in HTML5 (13.2.6.4.8)
      `<script>${N}()`,
      `<script>${N}()</script foo="bar"`,
      `<script>${N}()</script foo="unclosed>`,
      `<script>var s = "<!-- <script> </script>"; ${N}()`,
      // #2: Non-navigable javascript: URL tags and sandboxed <iframe sandbox src="javascript:...">
      `<img src="javascript:${N}()">`,
      `<script src="javascript:${N}()"></script>`,
      `<link rel="stylesheet" href="javascript:${N}()">`,
      `<div href="javascript:${N}()">x</div>`,
      `<p data="javascript:${N}()">x</p>`,
      `<iframe sandbox src="javascript:${N}()"></iframe>`,
      `<iframe sandbox="allow-same-origin" src="javascript:${N}()"></iframe>`,
      `<iframe sandbox="allow-same-origin" sandbox="allow-scripts" src="javascript:${N}()"></iframe>`,
      // #3: Foreign content <svg>/<math> script semantics (WHATWG 13.2.6.5)
      `<svg><script/>${N}()</script></svg>`,
      `<svg><script />${N}()</svg>`,
      `<svg><script><!--\n${N}()\n--></script></svg>`,
      `<svg><script><!-- </script><img src=x onerror=${N}()> --></script></svg>`,
      `<svg><script>${N}()`,
      `<math><script>${N}()</script></math>`,
      // #4: Non-JS script language attribute and classic nomodule
      `<script language="vbscript">${N}()</script>`,
      `<script language="json">${N}()</script>`,
      `<script nomodule>${N}()</script>`,
      `<script type="text/javascript" nomodule>${N}()</script>`,
      // #5: HTML5 ASCII-only case folding (U+212A Kelvin sign) and ASCII-only whitespace in script type
      `<div onclic\u212A="${N}()">x</div>`,
      `<a xlin\u212A:href="javascript:${N}()">x</a>`,
      `<script type="&nbsp;">${N}()</script>`,
      `<script type="&nbsp;text/javascript">${N}()</script>`,
    ]) {
      assert.equal(exec(inert), false, `inert context must reject: ${inert}`)
      assert.equal(reflected(inert).satisfied, false, `assessMarkupImpact must reject: ${inert}`)
    }

    // Clean twins: genuinely executable HTML/SVG/MathML contexts still confirm
    for (const active of [
      `<script>${N}()</script foo=">">`,
      `<script>var s = "<!-- <script> </script>"; ${N}()</script>`,
      `<script/>${N}()</script>`,
      `<a href="javascript:${N}()">x</a>`,
      `<area href="javascript:${N}()">`,
      `<svg><a xlink:href="javascript:${N}()">x</a></svg>`,
      `<iframe src="javascript:${N}()"></iframe>`,
      `<iframe sandbox="allow-scripts" src="javascript:${N}()"></iframe>`,
      `<form action="javascript:${N}()"></form>`,
      `<button formaction="javascript:${N}()"></button>`,
      `<object data="javascript:${N}()"></object>`,
      `<svg><script>${N}()</script></svg>`,
      `<svg><script><!-- comment -->\n${N}()</script></svg>`,
      `<svg><script><![CDATA[${N}()]]></script></svg>`,
      `<svg><foreignObject><script>${N}()</script></foreignObject></svg>`,
      `<math><mtext><script>${N}()</script></mtext></math>`,
      `<math><p><script>${N}()</script></math>`,
      `<template><svg></template><script/>${N}()</script>`,
      `<script language="javascript">${N}()</script>`,
      `<script language="">${N}()</script>`,
      `<script type="" language="vbscript">${N}()</script>`,
      `<script type="module" nomodule>${N}()</script>`,
      `<div ONCLICK="${N}()">x</div>`,
      `<a XLINK:HREF="javascript:${N}()">x</a>`,
      `<script type="&#x09;text/javascript ">${N}()</script>`,
    ]) {
      assert.equal(exec(active), true, `clean twin must confirm: ${active}`)
      assert.equal(
        reflected(active).satisfied,
        true,
        `assessMarkupImpact clean twin must confirm: ${active}`,
      )
    }
  })
})
