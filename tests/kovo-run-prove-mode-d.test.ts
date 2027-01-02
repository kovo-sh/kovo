/**
 * Direct test of the `ctx.prove.*` compilers: replay runs execute their output, so every line is pinned byte for byte.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { MODE_D_COMPILERS } from '../scripts/lib/kovo-run-prove-mode-d.ts'

type Args = Parameters<(typeof MODE_D_COMPILERS)[string]>[0]

interface Case {
  readonly name: string
  readonly primitive: string
  readonly args: Args
  readonly stepOracle?: string
  /** `null`: the compiler refuses the args. */
  readonly expected: {
    readonly oracle: string
    readonly mode?: string
    readonly lines: readonly string[]
  } | null
}

const CASES: readonly Case[] = [
  {
    name: 'booleanDiff with a minted pair',
    primitive: 'booleanDiff',
    args: {
      persona: 'alice',
      booleanStyle: 'single_quote',
      baseline: '/s?q={{boolBase}}',
      control: '/s?q={{boolTrue}}',
      variant: '/s?q={{boolFalse}}',
    },
    expected: {
      oracle: 'query_differential',
      mode: 'sqli_boolean',
      lines: [
        'const bp = kovo.mint("booleanPair", {"baseValue":"1","style":"single_quote"})',
        'await kovo.control("baseline", async () => kovo.user("alice").fetch("/s?q=" + encodeURIComponent(bp.base), { method: "GET" }))',
        'await kovo.control("trueArm", async () => kovo.user("alice").fetch("/s?q=" + encodeURIComponent(bp.trueArm), { method: "GET" }))',
        'await kovo.control("falseArm", async () => kovo.user("alice").fetch("/s?q=" + encodeURIComponent(bp.falseArm), { method: "GET" }))',
      ],
    },
  },
  {
    name: 'booleanDiff with a base value the pair mint rejects',
    primitive: 'booleanDiff',
    args: {
      booleanBase: 'x y',
      baseline: '/s?q={{boolBase}}',
      trueArm: '/s?q={{boolTrue}}',
      falseArm: '/s?q={{boolFalse}}',
    },
    stepOracle: 'nosqli',
    expected: {
      oracle: 'query_differential',
      mode: 'nosqli',
      lines: [
        'const ops = kovo.mint("booleanOperands", { format: "numeric" })',
        'const boolBase = "x y"',
        'const boolTrue = "x y AND " + ops.a + "=" + ops.bEqual',
        'const boolFalse = "x y AND " + ops.a + "=" + ops.bUnequal',
        'await kovo.control("baseline", async () => kovo.user("anonymous").fetch("/s?q=" + encodeURIComponent(boolBase), { method: "GET" }))',
        'await kovo.control("trueArm", async () => kovo.user("anonymous").fetch("/s?q=" + encodeURIComponent(boolTrue), { method: "GET" }))',
        'await kovo.control("falseArm", async () => kovo.user("anonymous").fetch("/s?q=" + encodeURIComponent(boolFalse), { method: "GET" }))',
      ],
    },
  },
  {
    name: 'booleanDiff without a boolean slot',
    primitive: 'booleanDiff',
    args: { baseline: '/s', control: '/s', variant: '/s' },
    expected: null,
  },
  {
    name: 'timingDiff',
    primitive: 'timingDiff',
    args: {
      probe: { path: '/s', method: 'POST', json: { q: 'a{{dose}}' } },
      mechanism: 'pg_sleep',
      unitSeconds: 2,
    },
    expected: {
      oracle: 'timing_dose',
      mode: 'pg_sleep',
      lines: [
        'const dose = kovo.mint("timingDose", {"unitSeconds":2,"mechanism":"pg_sleep"})',
        '(await kovo.probe(async () => kovo.user("anonymous").fetch("/s", { method: "POST", body: JSON.stringify({"q":"a" + dose}) }))).probe',
      ],
    },
  },
  {
    name: 'timingDiff without a dose slot',
    primitive: 'timingDiff',
    args: { probe: '/s' },
    expected: null,
  },
  {
    name: 'oob with a trigger and a readback',
    primitive: 'oob',
    args: {
      persona: 'alice',
      inject: { method: 'POST', path: '/h', json: { url: '{{oobUrl}}' } },
      trigger: {
        path: '/h/{{created.id}}/run',
        headers: { 'X-Id': '{{created.id}}' },
        json: { id: '{{created.id}}' },
      },
      readback: '/h',
    },
    expected: {
      oracle: 'oob_custody',
      mode: 'ssrf',
      lines: [
        'const cap = async (r, p) => String(p.split(".").reduce((o, k) => (o == null ? o : o[k]), await r.json()))',
        'const oobLive = kovo.mint("oobCanary")',
        'const oobInert = kovo.mint("oobCanary", { carrier: "inert" })',
        'const oobControlCreated = await kovo.control(async () => kovo.user("alice").fetch("/h", { method: "POST", body: JSON.stringify({"url":oobInert}) }))',
        'await kovo.control("afterRead", async () => kovo.user("alice").fetch("/h/" + encodeURIComponent((await cap(oobControlCreated, "id"))) + "/run", { method: "POST", headers: { "X-Id": (await cap(oobControlCreated, "id")) }, body: JSON.stringify({"id":(await cap(oobControlCreated, "id"))}) }))',
        'await kovo.control("afterRead", async () => kovo.user("alice").fetch("/h", { method: "GET" }))',
        'const oobProbeCreated = (await kovo.probe(async () => kovo.user("alice").fetch("/h", { method: "POST", body: JSON.stringify({"url":oobLive}) }))).probe',
        'await kovo.control("afterRead", async () => kovo.user("alice").fetch("/h/" + encodeURIComponent((await cap(oobProbeCreated, "id"))) + "/run", { method: "POST", headers: { "X-Id": (await cap(oobProbeCreated, "id")) }, body: JSON.stringify({"id":(await cap(oobProbeCreated, "id"))}) }))',
        'await kovo.control("afterRead", async () => kovo.user("alice").fetch("/h", { method: "GET" }))',
      ],
    },
  },
  {
    name: 'oob with a live token in the trigger',
    primitive: 'oob',
    args: { inject: '/h?u={{oobUrl}}', trigger: '/t?u={{oobUrl}}' },
    expected: null,
  },
  {
    name: 'injection inline',
    primitive: 'injection',
    args: {
      openDelim: '{{',
      closeDelim: '}}',
      control: { path: '/r', method: 'POST', json: { t: 'Hi {{7}}' } },
      probe: { path: '/r', method: 'POST', json: { t: 'Hi {{expr}}' } },
    },
    expected: {
      oracle: 'compute_expr',
      mode: 'ssti',
      lines: [
        'const m = kovo.mint("mathChallenge", {"openDelim":"{{","closeDelim":"}}","mode":"ssti"})',
        'await kovo.control("benignControl", async () => kovo.user("anonymous").fetch("/r", { method: "POST", body: JSON.stringify({"t":"Hi " + m.benign}) }))',
        '(await kovo.probe(async () => kovo.user("anonymous").fetch("/r", { method: "POST", body: JSON.stringify({"t":"Hi " + m.expr}) }))).probe',
      ],
    },
  },
  {
    name: 'injection stored',
    primitive: 'injection',
    args: {
      storeRequest: { path: '/t', json: { t: '{{expr}}' } },
      triggerRequest: '/t/1',
      baselineRequest: '/t/0',
    },
    expected: {
      oracle: 'compute_expr',
      mode: 'stored',
      lines: [
        'const stA = kovo.mint(\'mathChallenge\', {"openDelim":"","closeDelim":"","mode":"ssti"})',
        'const stB = kovo.mint(\'mathChallenge\', {"openDelim":"","closeDelim":"","mode":"ssti"})',
        'await await kovo.control("afterRead", async () => kovo.user("anonymous").fetch("/t/0", { method: "GET" }))',
        'await await kovo.user("anonymous").fetch("/t", { method: "POST", body: JSON.stringify({"t":stA.benign}) })',
        'await await kovo.control("afterRead", async () => kovo.user("anonymous").fetch("/t/1", { method: "GET" }))',
        'await await kovo.user("anonymous").fetch("/t", { method: "POST", body: JSON.stringify({"t":stA.expr}) })',
        'await await kovo.control("afterRead", async () => kovo.user("anonymous").fetch("/t/1", { method: "GET" }))',
        'await await kovo.user("anonymous").fetch("/t", { method: "POST", body: JSON.stringify({"t":stB.expr}) })',
        'await await kovo.control("afterRead", async () => kovo.user("anonymous").fetch("/t/1", { method: "GET" }))',
      ],
    },
  },
  {
    name: 'injection without an expression slot',
    primitive: 'injection',
    args: { control: '/r', probe: '/r' },
    expected: null,
  },
  {
    name: 'isolation read',
    primitive: 'isolation',
    args: { route: '/i/1', controlPersona: 'alice', probePersona: 'bob' },
    expected: {
      oracle: 'cross_tenant_read',
      lines: [
        'await kovo.control(async () => kovo.user("alice").fetch("/i/1", { method: "GET" }))',
        '(await kovo.probe(async () => kovo.user("bob").fetch("/i/1", { method: "GET" }))).probe',
      ],
    },
  },
  {
    name: 'isolation write',
    primitive: 'isolation',
    args: {
      route: '/i/1',
      method: 'PATCH',
      controlPersona: 'alice',
      probePersona: 'bob',
      probeOptions: { json: { a: 1 } },
    },
    expected: {
      oracle: 'cross_tenant_write',
      lines: [
        'await kovo.control(async () => kovo.user("alice").fetch("/i/1", { method: "PATCH" }))',
        '(await kovo.probe(async () => kovo.user("bob").fetch("/i/1", { method: "PATCH", body: "{\\"a\\":1}" }))).probe',
      ],
    },
  },
  {
    name: 'isolation by privilege',
    primitive: 'isolation',
    args: { route: '/admin', controlPersona: 'alice', probePersona: 'bob', vulnClass: 'bfla' },
    expected: {
      oracle: 'intra_tenant_rbac_bfla',
      lines: [
        'await kovo.control("privilegedControl", async () => kovo.user("alice").fetch("/admin", { method: "GET" }))',
        '(await kovo.probe(async () => kovo.user("bob").fetch("/admin", { method: "GET" }))).probe',
      ],
    },
  },
  {
    name: 'isolation without credentials',
    primitive: 'isolation',
    args: { route: '/i/1', controlPersona: 'alice' },
    expected: {
      oracle: 'missing_authentication',
      lines: [
        'await kovo.control(async () => kovo.user("alice").fetch("/i/1", { method: "GET" }))',
        '(await kovo.probe(async () => kovo.user("anonymous").fetch("/i/1", { method: "GET" }))).probe',
      ],
    },
  },
  {
    name: 'mutation',
    primitive: 'mutation',
    args: { persona: 'bob', readRoute: '/i/1', mutation: { path: '/i/1', json: { a: 1 } } },
    stepOracle: 'cross_tenant_write',
    expected: {
      oracle: 'cross_tenant_write',
      lines: [
        'await kovo.control("beforeRead", async () => kovo.user("bob").fetch("/i/1", { method: "GET" }))',
        '(await kovo.probe(async () => kovo.user("bob").fetch("/i/1", { method: "POST", body: "{\\"a\\":1}" }))).probe',
        'await kovo.control("afterRead", async () => kovo.user("bob").fetch("/i/1", { method: "GET" }))',
      ],
    },
  },
  {
    name: 'headerContract open redirect',
    primitive: 'headerContract',
    args: { mode: 'open_redirect', control: '/go?to=/home', variant: '/go?to={{redirectCanary}}' },
    expected: {
      oracle: 'header_contract',
      mode: 'open_redirect',
      lines: [
        'const redirectCanary = kovo.mint("redirectCanary")',
        'await kovo.control(async () => kovo.user("anonymous").fetch("/go?to=/home", { method: "GET" }))',
        'await kovo.control("variant", async () => kovo.user("anonymous").fetch("/go?to=" + encodeURIComponent(redirectCanary), { method: "GET" }))',
      ],
    },
  },
  {
    name: 'headerContract credentialed CORS read',
    primitive: 'headerContract',
    args: { persona: 'alice', route: '/me' },
    expected: {
      oracle: 'header_contract',
      mode: 'cors_credentialed_read',
      lines: [
        'const corsOrigin = kovo.mint("corsCanaryOrigin")',
        'await kovo.control(async () => kovo.user("anonymous").fetch("/me", { method: "GET" }))',
        'await kovo.control("variant", async () => kovo.user("alice").fetch("/me", { method: "GET", headers: { "Origin": corsOrigin } }))',
      ],
    },
  },
]

describe('ctx.prove.* compilers', () => {
  for (const { name, primitive, args, stepOracle, expected } of CASES) {
    it(name, () => {
      assert.deepEqual(MODE_D_COMPILERS[primitive]?.(args, stepOracle), expected)
    })
  }

  it('every compiler has a case', () => {
    assert.deepEqual(
      [...new Set(CASES.map(c => c.primitive))].sort(),
      Object.keys(MODE_D_COMPILERS).sort(),
    )
  })
})
