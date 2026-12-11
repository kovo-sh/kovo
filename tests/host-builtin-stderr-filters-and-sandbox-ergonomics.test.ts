/**
 * Wave-3 SDK friction: worker idioms that used to bounce off the host.
 *   1. `kovo-run ... 2>&1 | head` / `2>/dev/null | jq` / `| grep` / `| wc -l` reach one stdin-only filter, while file
 *      redirections, recursive / file-reading filter forms and shell chaining stay `exit=2` refusals;
 *   2. `new Blob('text')` fails with a TypeError naming the received type and the array form to use;
 *   3. a proof script's response `headers` carry non-enumerable fetch-style `get` / `has` / `forEach` / `entries` reads
 *      across the realm membrane without changing the record's enumerable keys.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Script } from 'node:vm'

import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/index.ts'
import { buildProveSandboxGlobals } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'

const parse = (command: string) => parseCodingSwarmCommand(command, undefined, 'execute')

describe('kovo-run stderr forms before a read-only filter', () => {
  const accepted: ReadonlyArray<readonly [string, readonly string[]]> = [
    ['kovo-run --json 2>&1 | head -40', ['head', '-n', '40']],
    ['kovo-run --json 2>/dev/null | jq .', ['jq', '.']],
    ['kovo-run --json 2> /dev/null | tail -5', ['tail', '-n', '5']],
    [
      "kovo-run <<'EOF' 2>&1 | grep -i -A2 status\nkovo.get('alice', '/x')\nEOF",
      ['grep', '-i', '-A2', '--', 'status'],
    ],
    ['kovo-board list 2>&1 | wc -l', ['wc', '-l']],
    ['kovo-run --json | grep -c -- -x', ['grep', '-c', '--', '-x']],
  ]
  for (const [command, pipeArgv] of accepted) {
    it(`accepts ${JSON.stringify(command)}`, () => {
      const p = parse(command)
      assert.equal(p.kind, 'builtin', JSON.stringify(p))
      if (p.kind === 'builtin') assert.deepEqual('pipeArgv' in p ? p.pipeArgv : undefined, pipeArgv)
    })
  }

  it('2>/dev/null without a pipe is an inert word on the builtin argv', () => {
    const p = parse('kovo-run --json 2>/dev/null')
    assert.equal(p.kind, 'builtin')
    if (p.kind === 'builtin') assert.deepEqual([p.argv, p.pipeTail], [['--json'], undefined])
  })

  const refused = [
    'kovo-run 2>/tmp/x | head',
    'kovo-run 2>/dev/nullx | head',
    'kovo-run >/dev/null | head',
    'kovo-run &>/dev/null | head',
    'kovo-run 2>>/dev/null | head',
    'kovo-run 2>&1 ; | head',
    'kovo-run 2>&1 | grep -r secret',
    'kovo-run | grep -f patterns.txt',
    'kovo-run | grep x /etc/passwd',
    'kovo-run | grep -e x',
    'kovo-run | wc -l /etc/passwd',
    'kovo-run | wc --files0-from=list',
    'kovo-run | grep x | wc -l',
    'kovo-run 2>/dev/null | head > /tmp/x',
  ]
  for (const command of refused) {
    it(`refuses ${JSON.stringify(command)}`, () => {
      const p = parse(command)
      assert.equal(p.kind, 'error', JSON.stringify(p))
      if (p.kind === 'error') assert.equal(p.exit, 2)
    })
  }

  it('the refusal lists every accepted filter and the inert stderr words', () => {
    const p = parse('kovo-run | tee out.txt')
    assert.equal(p.kind, 'error')
    if (p.kind === 'error')
      assert.match(p.message, /jq, rg, grep, wc, head, tail.*2>&1.*2>\/dev\/null/)
  })

  it('a non-builtin command with 2>/dev/null stays a shell command', () => {
    assert.deepEqual(parse('ls 2>/dev/null | head'), {
      kind: 'shell',
      command: 'ls 2>/dev/null | head',
    })
  })
})

describe('sandbox Blob / File part-list errors', () => {
  const realm = () =>
    buildProveSandboxGlobals(
      Object.freeze({ http: async () => Object.freeze({ status: 200 }) }),
      Object.freeze({ log: () => undefined }),
      new ProveRoundClock(),
    )
  const messageOf = (src: string): string =>
    new Script(
      `(() => { try { ${src}; return 'no throw' } catch (e) { return e.name + ': ' + e.message } })()`,
    ).runInContext(realm()) as string

  it('new Blob(string) names the received type and the array form', () => {
    assert.equal(
      messageOf("new Blob('hello')"),
      "TypeError: new Blob(parts) must be an array (or iterable) of parts, got string; use new Blob(['text', bytes], { type })",
    )
  })

  it('new File(string, name) fails the same way before construction', () => {
    assert.match(
      messageOf("new File('x', 'a.txt')"),
      /^TypeError: new File\(bits, name\) must be an array .* got string; use new File\(\['text'/,
    )
  })

  it('the array form still builds the blob', () => {
    assert.equal(new Script("new Blob(['hello']).size").runInContext(realm()), 5)
  })
})

describe('proof-script response headers: fetch-style reads', () => {
  it('get / has / forEach / entries work in the realm; enumeration lists only header names; no host Function', async () => {
    const sent: unknown[] = []
    const send = (async (_persona: string, req: Parameters<CodingProveHostOptions['send']>[1]) => {
      if (req.body !== undefined) sent.push(JSON.parse(req.body))
      return {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'X-Tenant': 't-a' },
        body: '{}',
      }
    }) as CodingProveHostOptions['send']
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'wave3-sdk-friction-headers',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true },
      ]),
      send,
    })
    await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const r = await kovo.get('alice', '/me')
        const seen = []
        r.headers.forEach((v, k) => seen.push(k + '=' + v))
        await kovo.http('alice', 'POST /echo', { json: {
          get: r.headers.get('X-TENANT'), missing: r.headers.get('nope'), has: r.headers.has('Content-Type'),
          seen, entries: r.headers.entries(), keys: Object.keys(r.headers), json: JSON.stringify(r.headers),
          escape: (() => { try { return r.headers.get.constructor('return typeof process')() } catch (e) { return e.message } })(),
        } })
      `,
    })
    assert.deepEqual(sent, [
      {
        get: 't-a',
        missing: null,
        has: true,
        seen: ['content-type=application/json', 'x-tenant=t-a'],
        entries: [
          ['content-type', 'application/json'],
          ['x-tenant', 't-a'],
        ],
        keys: ['content-type', 'x-tenant'],
        json: '{"content-type":"application/json","x-tenant":"t-a"}',
        escape: 'Code generation from strings disallowed for this context',
      },
    ])
  })
})
