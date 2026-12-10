/**
 * Rung-1 suite for the strict canonical `prove.injection` / `prove.booleanDiff` argument schemas: canonical calls pass,
 * obsolete aliases and ambiguous shapes fail with one-line `invalid_prove_args` messages naming the canonical fields,
 * and arm identity / boolean base parity rejections hold.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  canonicalArmRequest,
  encodeQueryHashInPath,
  validateBooleanDiffArgs,
  validateInjectionArgs,
  type ProveArgSchemaResult,
} from '../src/server/verify/inline/prove-arg-schemas.ts'

const ORIGIN = 'http://127.0.0.1:4010'

function rejection<T>(res: ProveArgSchemaResult<T>): string {
  assert.equal(res.ok, false, 'expected invalid_prove_args rejection')
  if (res.ok) throw new Error('unreachable')
  assert.equal(res.code, 'invalid_prove_args')
  assert.ok(!/[\r\n]/.test(res.message), `message must be one line: ${res.message}`)
  return res.message
}

function accepted<T>(res: ProveArgSchemaResult<T>): T {
  if (!res.ok) assert.fail(`expected canonical args, got: ${res.message}`)
  return res.canonical
}

const canonicalInjection = {
  method: 'GET',
  path: '/render',
  persona: 'member',
  control: { query: { name: 'kovo' } },
  probe: { query: { name: '{{{{expr}}}}' } },
}

describe('prove.injection canonical schema', () => {
  test('canonical shared-request call passes with shared fields lent to both arms', () => {
    const c = accepted(validateInjectionArgs({ ...canonicalInjection, vulnClass: 'ssti' }, ORIGIN))
    assert.equal(c.differingParam, 'name')
    assert.equal(c.control.path, '/render')
    assert.equal(c.probe.persona, 'member')
    assert.equal(c.vulnClass, 'ssti')
    assert.equal(c.expressionFamily, null)
    assert.deepEqual(canonicalArmRequest(c.control), {
      path: '/render',
      method: 'GET',
      persona: 'member',
      query: { name: 'kovo' },
    })
  })

  test('JSON-body arms and an exact expressionFamily pass', () => {
    const c = accepted(
      validateInjectionArgs(
        {
          method: 'POST',
          path: '/calc',
          expressionFamily: 'cmdi',
          control: { json: { cmd: 'kovo' } },
          probe: { json: { cmd: '$({{expr}})' } },
        },
        ORIGIN,
      ),
    )
    assert.equal(c.expressionFamily, 'cmdi')
    assert.equal(c.differingParam, 'body:cmd')
  })

  for (const [alias, extra] of [
    ['controlArm', { controlArm: { query: { name: 'kovo' } } }],
    ['variant', { variant: { query: { name: '{{expr}}' } } }],
    ['params', { params: { page: '1' } }],
    ['as', { as: 'member' }],
    ['url', { url: '/render' }],
    ['expression_family', { expression_family: 'ssti' }],
  ] as const) {
    test(`obsolete alias ${alias} fails with the canonical field list`, () => {
      const res = validateInjectionArgs({ ...canonicalInjection, ...extra }, ORIGIN)
      const msg = rejection(res)
      assert.match(msg, /^prove\.injection: unknown field/)
      assert.ok(msg.includes(JSON.stringify(alias)))
      assert.ok(msg.includes('control, probe'))
      if (!res.ok)
        assert.match(res.canonicalExample, /^await ctx\.prove\.injection\(\{ .*control: .*probe: /)
    })
  }

  test('alias-only arms (controlBody / probeBody) never stand in for control / probe', () => {
    const msg = rejection(
      validateInjectionArgs(
        { path: '/x', controlBody: { a: 1 }, probeBody: { a: '{{expr}}' } },
        ORIGIN,
      ),
    )
    assert.ok(msg.includes('"controlBody"'))
  })

  test('missing control is not auto-derived from the probe template', () => {
    const msg = rejection(
      validateInjectionArgs({ path: '/r', probe: { query: { q: '{{expr}}' } } }, ORIGIN),
    )
    assert.match(msg, /requires both control and probe/)
  })

  test('bare-string and bare-body arms fail instead of being promoted', () => {
    assert.match(
      rejection(validateInjectionArgs({ control: '/r?q=kovo', probe: '/r?q={{expr}}' }, ORIGIN)),
      /control must be a request object/,
    )
    assert.match(
      rejection(
        validateInjectionArgs(
          { path: '/r', control: { q: 'kovo' }, probe: { q: '{{expr}}' } },
          ORIGIN,
        ),
      ),
      /unknown field "q" in control/,
    )
  })

  test('brace-alias and percent-encoded placeholders are not canonicalized', () => {
    assert.match(
      rejection(
        validateInjectionArgs(
          {
            path: '/r',
            control: { query: { q: 'kovo' } },
            probe: { query: { q: '%7B%7Bexpr%7D%7D' } },
          },
          ORIGIN,
        ),
      ),
      /percent-encoded \{\{expr\}\}/,
    )
    // `{{ expression }}` is plain text (no alias rewrite): it reaches the arms verbatim.
    const c = accepted(
      validateInjectionArgs(
        {
          path: '/r',
          control: { query: { q: 'kovo' } },
          probe: { query: { q: '{{ expression }}' } },
        },
        ORIGIN,
      ),
    )
    assert.deepEqual(c.probe.query, { q: '{{ expression }}' })
  })

  test('expressionFamily must be an exact construct family', () => {
    const msg = rejection(
      validateInjectionArgs(
        { ...canonicalInjection, expressionFamily: 'command_injection' },
        ORIGIN,
      ),
    )
    assert.match(msg, /expressionFamily must be exactly one of ssti, cmdi, sqli, expression/)
  })

  test('arm identity parity: a second differing param is rejected (no absent-param copying)', () => {
    const msg = rejection(
      validateInjectionArgs(
        {
          path: '/r',
          control: { query: { q: 'kovo' } },
          probe: { query: { q: '{{expr}}', guard: '1' } },
        },
        ORIGIN,
      ),
    )
    assert.match(
      msg,
      /arm identity parity \(control vs probe\): control and probe differ in 2 parameters/,
    )
  })

  test('arm identity parity: persona, method and path mismatches are rejected', () => {
    const base = { path: '/r', control: { query: { q: 'kovo' } } }
    assert.match(
      rejection(
        validateInjectionArgs(
          { ...base, probe: { persona: 'admin', query: { q: '{{expr}}' } } },
          ORIGIN,
        ),
      ),
      /persona mismatch/,
    )
    assert.match(
      rejection(
        validateInjectionArgs(
          { ...base, probe: { method: 'POST', query: { q: '{{expr}}' } } },
          ORIGIN,
        ),
      ),
      /method mismatch/,
    )
    assert.match(
      rejection(
        validateInjectionArgs(
          { ...base, probe: { path: '/other', query: { q: '{{expr}}' } } },
          ORIGIN,
        ),
      ),
      /path mismatch/,
    )
    assert.match(
      rejection(validateInjectionArgs({ ...base, probe: { query: { q: 'kovo' } } }, ORIGIN)),
      /parameters are identical/,
    )
  })

  test('request field shape errors are crisp', () => {
    assert.match(
      rejection(validateInjectionArgs({ ...canonicalInjection, path: 'https://h/render' }, ORIGIN)),
      /path must be a string starting with '\/' \(put scheme\+host in origin\)/,
    )
    assert.match(
      rejection(validateInjectionArgs({ ...canonicalInjection, path: '/render#frag' }, ORIGIN)),
      /URL fragment/,
    )
    assert.match(
      rejection(
        validateInjectionArgs(
          {
            ...canonicalInjection,
            control: { json: { a: 1 }, body: 'a=1' },
            probe: { json: { a: '{{expr}}' } },
          },
          ORIGIN,
        ),
      ),
      /both json and body/,
    )
    assert.match(
      rejection(
        validateInjectionArgs(
          { path: '/r?q=kovo', control: { query: { q: 'x' } }, probe: { query: { q: 'y' } } },
          ORIGIN,
        ),
      ),
      /query param "q" in both path and query/,
    )
  })
})

describe('encodeQueryHashInPath invariant', () => {
  test('encodes # only inside the query part', () => {
    assert.equal(encodeQueryHashInPath("/s?q=1'#--&x=#"), "/s?q=1'%23--&x=%23")
    assert.equal(encodeQueryHashInPath('/plain'), '/plain')
  })

  test('canonical arm paths carry the encoded query hash', () => {
    const c = accepted(
      validateInjectionArgs(
        { control: { path: '/s?q=a#1' }, probe: { path: '/s?q={{expr}}#1' } },
        ORIGIN,
      ),
    )
    assert.equal(c.control.path, '/s?q=a%231')
    assert.equal(c.differingParam, 'q')
  })
})

const canonicalBoolean = {
  method: 'POST',
  path: '/search',
  persona: 'member',
  booleanBase: 'open',
  baseline: { json: { status: '{{boolBase}}' } },
  control: { json: { status: '{{boolTrue}}' } },
  variant: { json: { status: '{{boolFalse}}' } },
}

describe('prove.booleanDiff canonical schema', () => {
  test('canonical explicit arms pass identity, baseline and base parity', () => {
    const c = accepted(
      validateBooleanDiffArgs(
        { ...canonicalBoolean, booleanStyle: 'single_quote', rounds: 3 },
        ORIGIN,
      ),
    )
    assert.equal(c.source, 'arms')
    assert.equal(c.differingParam, 'body:status')
    assert.equal(c.booleanBase, 'open')
    assert.equal(c.booleanStyle, 'single_quote')
    assert.equal(c.rounds, 3)
    assert.ok(c.baseline)
  })

  for (const [alias, extra] of [
    ['trueArm', { trueArm: { json: { status: '{{boolTrue}}' } } }],
    ['probe', { probe: { json: { status: '{{boolFalse}}' } } }],
    ['boolean_base', { boolean_base: 'open' }],
    ['param', { param: 'status' }],
  ] as const) {
    test(`obsolete alias ${alias} fails with the canonical field list`, () => {
      const res = validateBooleanDiffArgs({ ...canonicalBoolean, ...extra }, ORIGIN)
      const msg = rejection(res)
      assert.match(msg, /^prove\.booleanDiff: unknown field/)
      assert.ok(msg.includes(JSON.stringify(alias)))
      if (!res.ok)
        assert.match(
          res.canonicalExample,
          /^await ctx\.prove\.booleanDiff\(\{ .*variant: .*template: .*slot: /,
        )
    })
  }

  test('booleanStyle shorthand and timing mode are rejected', () => {
    assert.match(
      rejection(validateBooleanDiffArgs({ ...canonicalBoolean, booleanStyle: 'single' }, ORIGIN)),
      /booleanStyle must be exactly one of numeric, single_quote, double_quote/,
    )
    assert.match(
      rejection(validateBooleanDiffArgs({ ...canonicalBoolean, mode: 'timing' }, ORIGIN)),
      /timingDiff/,
    )
  })

  test('brace-alias placeholders are not rewritten and percent-encoded ones fail', () => {
    assert.match(
      rejection(
        validateBooleanDiffArgs(
          {
            ...canonicalBoolean,
            variant: { path: '/search?status=%7B%7BboolFalse%7D%7D' },
            method: 'GET',
          },
          ORIGIN,
        ),
      ),
      /percent-encoded \{\{boolFalse\}\}/,
    )
  })

  test('arm identity parity: control and variant differing in two leaves is rejected', () => {
    const msg = rejection(
      validateBooleanDiffArgs(
        { ...canonicalBoolean, variant: { json: { status: '{{boolFalse}}', sort: 'desc' } } },
        ORIGIN,
      ),
    )
    assert.match(msg, /arm identity parity \(control vs variant\)/)
  })

  test('arm identity parity: baseline differing off the injected slot is rejected', () => {
    const msg = rejection(
      validateBooleanDiffArgs(
        { ...canonicalBoolean, baseline: { json: { status: '{{boolBase}}', page: 2 } } },
        ORIGIN,
      ),
    )
    assert.match(msg, /arm identity parity \(baseline\)/)
  })

  test('kernel base parity: concrete arms with same-truth predicates are rejected', () => {
    const msg = rejection(
      validateBooleanDiffArgs(
        {
          method: 'GET',
          path: '/items',
          control: { query: { id: "1' AND '1'='1" } },
          variant: { query: { id: "1' AND '2'='2" } },
        },
        ORIGIN,
      ),
    )
    assert.match(msg, /^prove\.booleanDiff: boolean base parity: /)
  })

  test('template + query slot renders base / true / false arms through the slot codec', () => {
    const c = accepted(
      validateBooleanDiffArgs(
        {
          method: 'GET',
          path: '/items',
          persona: 'member',
          template: { query: { status: 'open', page: '1' } },
          slot: 'query.status',
        },
        ORIGIN,
      ),
    )
    assert.equal(c.source, 'template_slot')
    assert.equal(c.booleanBase, 'open')
    assert.deepEqual(c.control.query, { status: '{{boolTrue}}', page: '1' })
    assert.deepEqual(c.variant.query, { status: '{{boolFalse}}', page: '1' })
    assert.deepEqual(c.baseline?.query, { status: '{{boolBase}}', page: '1' })
    assert.equal(c.control.path, '/items')
    assert.equal(c.differingParam, 'status')
  })

  test('template + JSON body slot renders nested leaves', () => {
    const c = accepted(
      validateBooleanDiffArgs(
        {
          method: 'POST',
          path: '/q',
          template: { json: { filter: { name: 'bob' }, n: 3 } },
          slot: 'body.filter.name',
        },
        ORIGIN,
      ),
    )
    assert.deepEqual(c.control.body, {
      kind: 'json',
      value: { filter: { name: '{{boolTrue}}' }, n: 3 },
    })
    assert.equal(c.booleanBase, 'bob')
  })

  test('template slot failures are crisp and fail closed', () => {
    const tpl = { method: 'GET', path: '/items', template: { query: { status: 'open' } } }
    assert.match(
      rejection(validateBooleanDiffArgs({ ...tpl, slot: 'status' }, ORIGIN)),
      /slot "status" is not a mutable scalar leaf of template; name it query.<key> or body.<json.path>/,
    )
    assert.match(
      rejection(
        validateBooleanDiffArgs({ ...tpl, slot: 'query.status', booleanBase: 'closed' }, ORIGIN),
      ),
      /booleanBase "closed" differs from template slot value "open"/,
    )
    assert.match(
      rejection(validateBooleanDiffArgs({ ...tpl, slot: 'path.0' }, ORIGIN)),
      /template\+slot supports one query.<key> entry or a JSON body.<path> leaf/,
    )
    assert.match(
      rejection(
        validateBooleanDiffArgs(
          { ...tpl, slot: 'query.status', control: { query: { status: 'x' } } },
          ORIGIN,
        ),
      ),
      /exactly one form/,
    )
  })
})
