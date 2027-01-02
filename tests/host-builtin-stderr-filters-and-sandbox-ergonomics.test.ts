/**
 * Wave-3 SDK friction: worker idioms that used to bounce off the host.
 *   1. `kovo-run ... 2>&1` / `2>/dev/null` stay one direct builtin call; any pipe or redirection (`| head`, `| jq`,
 *      `> file`) is a `relay` call the sandbox bash runs, its builtin served through the relay shims;
 *   2. `new Blob('text')` fails with a TypeError naming the received type and the array form to use;
 *   3. a proof script's response `headers` carry non-enumerable fetch-style `get` / `has` / `forEach` / `entries` reads
 *      across the realm membrane without changing the record's enumerable keys.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { Script } from 'node:vm'

import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/index.ts'
import { buildProveSandboxGlobals } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { INERT_PROVE_SCRIPT_GLOBALS } from './helpers/inert-prove-script-globals.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'

const parse = (command: string) => parseCodingSwarmCommand(command, undefined, 'execute')

describe('kovo-run stderr forms and filters', () => {
  it('2>&1 / 2>/dev/null without a pipe are inert words on a direct builtin call', () => {
    for (const command of ['kovo-run --json 2>/dev/null', 'kovo-run --json 2> /dev/null 2>&1'])
      assert.deepEqual(parse(command), {
        kind: 'builtin',
        builtin: 'kovo-run',
        argv: ['--json'],
        stdin: undefined,
      })
  })

  const relayed = [
    'kovo-run --json 2>&1 | head -40',
    'kovo-run --json 2>/dev/null | jq .',
    "kovo-run <<'EOF' 2>&1 | grep -i -A2 status\nkovo.get('alice', '/x')\nEOF",
    'kovo-board list 2>&1 | wc -l',
    'kovo-run 2>/tmp/x | head',
    'kovo-run >/dev/null | head',
    'kovo-run | grep x | wc -l',
    'kovo-run | tee out.txt',
  ]
  for (const command of relayed) {
    it(`${JSON.stringify(command)} is a relay call (the sandbox bash runs every filter)`, () => {
      const p = parse(command)
      assert.equal(p.kind, 'relay', JSON.stringify(p))
      if (p.kind === 'relay') assert.equal(p.command, command)
    })
  }

  it('a non-builtin command with 2>/dev/null stays a shell command', () => {
    assert.deepEqual(parse('ls 2>/dev/null | head'), {
      kind: 'shell',
      command: 'ls 2>/dev/null | head',
      lineArgv: ['ls', '|', 'head'],
    })
  })
})

describe('sandbox Blob / File part-list errors', () => {
  const realm = () =>
    buildProveSandboxGlobals(
      Object.freeze({ http: async () => Object.freeze({ status: 200 }) }),
      Object.freeze({ log: () => undefined }),
      new ProveRoundClock(liveHostRuntime),
      INERT_PROVE_SCRIPT_GLOBALS,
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
        { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      ]),
      send,
    })
    await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const r = await kovo.user('alice').fetch('/me')
        const seen = []
        r.headers.forEach((v, k) => seen.push(k + '=' + v))
        await kovo.user('alice').fetch('/echo', { method: 'POST', json: {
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
