/**
 * Permanent SDK v2 cutover guard (<1s, `$0`, no network): the deleted SDK v1 script aliases never come back.
 *
 * Banned script-facing aliases: `kovo.note` (-> `console.log`), `kovo.adopt` (-> firstSight / DOMParser / FormData),
 * `kovo.burst` / `kovo.race` (-> `kovo.sync`), `kovo.defer` (-> `afterEach`) and the top-level verbs
 * `kovo.get` / `post` / `put` / `patch` / `delete` (-> `user.fetch(url, { method })`), and the v1 helpers
 * `kovo.storedCompute` (-> two `kovo.mint('mathChallenge')` + plain `user.fetch` stored order), `kovo.bracket`
 * (-> `kovo.probe(fn, { observe })`), `kovo.oob` (host settlement drains OOB callbacks itself), `kovo.login`
 * and `kovo.authHandshake` (-> `anon.loginAs(owner)` / `anon.loginAs({ label, steps })`) and the top-level
 * `kovo.secret(persona, slot)` (-> per-user `user.secret(slot)`). The linear SDK module (`prove-linear-sdk.ts`) stays
 * deleted, and so do the superseded members ({@link SUPERSEDED_MEMBERS}) and their modules. Scanned: the materialized `/kovo-shared/kovo.d.ts` and topic docs, every `/kovo-sdk/*` doc (per-oracle
 * contracts, examples, error cards), the plane README, the tool schemas, the proof preamble and `kovo-run --help` (no
 * positive or negative mention), the surface spec's member table, and the source of every script-facing surface /
 * example / registry file.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  KOVO_SDK_DOCS,
  renderKovoRunHelp,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { renderSharedPlaneReadme } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { renderProveSdkDocs } from '../src/server/verify/coding-prove/prove-sdk-docs.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'

const PROVE_DIR = 'src/server/verify/coding-prove'
const DELETED_MEMBERS = [
  'note',
  'adopt',
  'burst',
  'race',
  'defer',
  'get',
  'post',
  'put',
  'patch',
  'delete',
  'storedCompute',
  'bracket',
  'oob',
  'login',
  'secret',
  'authHandshake',
]
/** The v1 proof / transport members the `kovo.setup` / `kovo.control` / `kovo.probe` blocks and `user.*` replaced. */
const SUPERSEDED_MEMBERS = ['prove', 'diff', 'bind', 'http', 'browser']
/** Every member no script-facing text or member table may name again. */
const RETIRED_MEMBERS = [...DELETED_MEMBERS, ...SUPERSEDED_MEMBERS]
/** The modules that carried the superseded members. */
const SUPERSEDED_MODULES = [
  'prove-bind-setup.ts',
  'prove-playwright-page-wrap.ts',
  'prove-prove-api.ts',
  'prove-prove-roles.ts',
  'prove-race-probe.ts',
]
/** Support declarations of the deleted helpers: none may be rendered into `kovo.d.ts` again. */
const DELETED_TYPES = [
  'KovoStoredComputeOptions',
  'KovoStoredComputeResult',
  'KovoBracketOptions',
  'KovoBracketResult',
  'KovoOob',
  'KovoAuthHandshakeSpec',
  'KovoAuthHandshakeResult',
]
// A `kovo.<member>` reference (call, value or sub-member such as `kovo.oob.received`), never a longer member such as
// `kovo.getX` or `kovo.post-land`; a per-user member (`kovo.users.owner.secret`) is not a top-level `kovo.<member>`.
const DELETED_ALIAS = new RegExp(
  String.raw`\bkovo\s*\.\s*(${RETIRED_MEMBERS.join('|')})\b(?![-\w])`,
  'g',
)

const sourceFiles = (): readonly string[] => [
  'sdk-surface-spec.ts',
  'sdk-support-declarations.ts',
  'prove-host-sandbox.ts',
  'kovo-sdk-examples.ts',
  ...readdirSync(PROVE_DIR).filter(f => f.startsWith('oracle-spec-') && f.endsWith('.ts')),
]

const hitsOf = (label: string, text: string): readonly string[] =>
  text
    .split('\n')
    .flatMap((line, i) => [...line.matchAll(DELETED_ALIAS)].map(m => `${label}:${i + 1}: ${m[0]}`))

describe('SDK v2: deleted SDK v1 aliases stay deleted', () => {
  it('the materialized kovo.d.ts and topic docs name no deleted alias', () => {
    const hits = [
      ...hitsOf('/kovo-shared/kovo.d.ts', renderKovoSdkDts()),
      ...renderProveSdkDocs().flatMap(d => hitsOf(`/kovo-shared/docs/${d.file}`, d.markdown)),
    ]
    assert.deepEqual(hits, [])
  })

  it('the materialized kovo.d.ts declares no deleted helper type', () => {
    const dts = renderKovoSdkDts()
    assert.deepEqual(
      DELETED_TYPES.filter(t => new RegExp(String.raw`\b${t}\b`).test(dts)),
      [],
    )
  })

  it('the sandbox kovo member table has no deleted member', () => {
    const members = Object.keys(SDK_SURFACE_SPEC.members)
    for (const m of ['setup', 'control', 'probe', 'sync', 'user', 'users'])
      assert.ok(members.includes(m), `the v2 surface has kovo.${m}`)
    assert.deepEqual(
      members.filter(m => RETIRED_MEMBERS.includes(m)),
      [],
    )
  })

  it('script-facing surface, example and oracle-spec registry sources name no deleted alias', () => {
    const files = sourceFiles()
    assert.ok(
      files.some(f => f.startsWith('oracle-spec-')),
      'the oracle-spec registry files are scanned',
    )
    const hits = files.flatMap(f => hitsOf(f, readFileSync(join(PROVE_DIR, f), 'utf8')))
    assert.deepEqual(hits, [])
  })

  it('no rendered LLM-facing surface names a deleted alias, not even as a negative warning', () => {
    const texts: ReadonlyArray<readonly [string, string]> = [
      ...Object.entries(KOVO_SDK_DOCS).map(([f, render]) => [`/kovo-sdk/${f}`, render()] as const),
      ['/kovo-shared/README.md', renderSharedPlaneReadme()],
      ...CODING_SWARM_TOOLS.map(
        t =>
          [
            `tool:${t.function.name}`,
            `${t.function.description}\n${JSON.stringify(t.function.parameters)}`,
          ] as const,
      ),
      ['preamble', CODING_SWARM_PROOF_API_PREAMBLE],
      ['kovo-run --help', renderKovoRunHelp()],
    ]
    assert.ok(
      texts.some(([f]) => f.startsWith('/kovo-sdk/oracles/')),
      'the per-oracle docs are scanned',
    )
    const hits = texts.flatMap(([where, text]) => [
      ...hitsOf(where, text),
      ...DELETED_TYPES.filter(t => text.includes(t)).map(t => `${where}: ${t}`),
    ])
    assert.deepEqual(hits, [])
  })

  it('the linear SDK and the superseded v1 modules stay deleted', () => {
    assert.ok(existsSync(join(PROVE_DIR, 'prove-host-sandbox.ts')), 'the module directory is right')
    for (const file of ['prove-linear-sdk.ts', ...SUPERSEDED_MODULES])
      assert.equal(existsSync(join(PROVE_DIR, file)), false, file)
  })

  it('the alias pattern catches every deleted spelling (negative control)', () => {
    const probe = RETIRED_MEMBERS.map(m => `await kovo.${m}(x)`).join('\n')
    assert.equal(hitsOf('probe', probe).length, RETIRED_MEMBERS.length)
    assert.equal(hitsOf('probe', 'await kovo.oob.received()').length, 1)
    assert.deepEqual(
      hitsOf(
        'probe',
        "kovo.probe(x); kovo.getX; 'kovo.post-land/v1'; kovo.mint.race; kovo.users.owner.secret('p'); kovo-secret-1; kovo.bindFromHop(h)",
      ),
      [],
    )
  })
})
