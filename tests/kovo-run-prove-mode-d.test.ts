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
        'await kovo.http("alice", { method: "GET", url: "/s?q=" + encodeURIComponent(bp.base) }).then(res => (kovo.bind({ baseline: res }), res))',
        'await kovo.http("alice", { method: "GET", url: "/s?q=" + encodeURIComponent(bp.trueArm) }).then(res => (kovo.bind({ trueArm: res }), res))',
        'await kovo.http("alice", { method: "GET", url: "/s?q=" + encodeURIComponent(bp.falseArm) }).then(res => (kovo.bind({ falseArm: res }), res))',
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
        'await kovo.http("anonymous", { method: "GET", url: "/s?q=" + encodeURIComponent(boolBase) }).then(res => (kovo.bind({ baseline: res }), res))',
        'await kovo.http("anonymous", { method: "GET", url: "/s?q=" + encodeURIComponent(boolTrue) }).then(res => (kovo.bind({ trueArm: res }), res))',
        'await kovo.http("anonymous", { method: "GET", url: "/s?q=" + encodeURIComponent(boolFalse) }).then(res => (kovo.bind({ falseArm: res }), res))',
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
        '(await kovo.diff({ probe: async () => kovo.http("anonymous", { method: "POST", url: "/s", body: JSON.stringify({"q":"a" + dose}) }) })).probe',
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
        'const oobControlCreated = await kovo.http("alice", { method: "POST", url: "/h", body: JSON.stringify({"url":oobInert}) }).then(res => (kovo.bind({ control: res }), res))',
        'await kovo.http("alice", { method: "POST", url: "/h/" + encodeURIComponent((await cap(oobControlCreated, "id"))) + "/run", headers: { "X-Id": (await cap(oobControlCreated, "id")) }, body: JSON.stringify({"id":(await cap(oobControlCreated, "id"))}) }).then(res => (kovo.bind({ afterRead: res }), res))',
        'await kovo.http("alice", { method: "GET", url: "/h" }).then(res => (kovo.bind({ afterRead: res }), res))',
        'const oobProbeCreated = (await kovo.diff({ probe: async () => kovo.http("alice", { method: "POST", url: "/h", body: JSON.stringify({"url":oobLive}) }) })).probe',
        'await kovo.http("alice", { method: "POST", url: "/h/" + encodeURIComponent((await cap(oobProbeCreated, "id"))) + "/run", headers: { "X-Id": (await cap(oobProbeCreated, "id")) }, body: JSON.stringify({"id":(await cap(oobProbeCreated, "id"))}) }).then(res => (kovo.bind({ afterRead: res }), res))',
        'await kovo.http("alice", { method: "GET", url: "/h" }).then(res => (kovo.bind({ afterRead: res }), res))',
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
        'await kovo.http("anonymous", { method: "POST", url: "/r", body: JSON.stringify({"t":"Hi " + m.benign}) }).then(res => (kovo.bind({ benignControl: res }), res))',
        '(await kovo.diff({ probe: async () => kovo.http("anonymous", { method: "POST", url: "/r", body: JSON.stringify({"t":"Hi " + m.expr}) }) })).probe',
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
        'await await kovo.http("anonymous", { method: "GET", url: "/t/0" }).then(res => (kovo.bind({ afterRead: res }), res))',
        'await await kovo.http("anonymous", { method: "POST", url: "/t", body: JSON.stringify({"t":stA.benign}) })',
        'await await kovo.http("anonymous", { method: "GET", url: "/t/1" }).then(res => (kovo.bind({ afterRead: res }), res))',
        'await await kovo.http("anonymous", { method: "POST", url: "/t", body: JSON.stringify({"t":stA.expr}) })',
        'await await kovo.http("anonymous", { method: "GET", url: "/t/1" }).then(res => (kovo.bind({ afterRead: res }), res))',
        'await await kovo.http("anonymous", { method: "POST", url: "/t", body: JSON.stringify({"t":stB.expr}) })',
        'await await kovo.http("anonymous", { method: "GET", url: "/t/1" }).then(res => (kovo.bind({ afterRead: res }), res))',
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
        'await kovo.http("alice", { method: "GET", url: "/i/1" }).then(res => (kovo.bind({ control: res }), res))',
        '(await kovo.diff({ probe: async () => kovo.http("bob", { method: "GET", url: "/i/1" }) })).probe',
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
        'await kovo.http("alice", { method: "PATCH", url: "/i/1" }).then(res => (kovo.bind({ control: res }), res))',
        '(await kovo.diff({ probe: async () => kovo.http("bob", { method: "PATCH", url: "/i/1", body: "{\\"a\\":1}" }) })).probe',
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
        'await kovo.http("alice", { method: "GET", url: "/admin" }).then(res => (kovo.bind({ privilegedControl: res }), res))',
        '(await kovo.diff({ probe: async () => kovo.http("bob", { method: "GET", url: "/admin" }) })).probe',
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
        'await kovo.http("alice", { method: "GET", url: "/i/1" }).then(res => (kovo.bind({ control: res }), res))',
        '(await kovo.diff({ probe: async () => kovo.http("anonymous", { method: "GET", url: "/i/1" }) })).probe',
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
        'await kovo.http("bob", { method: "GET", url: "/i/1" }).then(res => (kovo.bind({ beforeRead: res }), res))',
        '(await kovo.diff({ probe: async () => kovo.http("bob", { method: "POST", url: "/i/1", body: "{\\"a\\":1}" }) })).probe',
        'await kovo.http("bob", { method: "GET", url: "/i/1" }).then(res => (kovo.bind({ afterRead: res }), res))',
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
        'await kovo.http("anonymous", { method: "GET", url: "/go?to=/home" }).then(res => (kovo.bind({ control: res }), res))',
        'await kovo.http("anonymous", { method: "GET", url: "/go?to=" + encodeURIComponent(redirectCanary) }).then(res => (kovo.bind({ variant: res }), res))',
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
        'await kovo.http("anonymous", { method: "GET", url: "/me" }).then(res => (kovo.bind({ control: res }), res))',
        'await kovo.http("alice", { method: "GET", url: "/me", headers: { "Origin": corsOrigin } }).then(res => (kovo.bind({ variant: res }), res))',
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
