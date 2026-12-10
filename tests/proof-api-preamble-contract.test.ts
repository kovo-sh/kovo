/**
 * Proof-script API preamble contract (Shift-Left Audit L5 #4, `LLM-FIRST-LIVE-DISCOVERY: a`; C48 prompt diet).
 *
 * The engine-neutral Script API core (`CODING_SWARM_PROOF_API_PREAMBLE`) stays a small static pointer into the host
 * catalogs, never a hand-copied SDK: it fits the ~500-token budget, carries no hand-written skeleton scripts, lists
 * exactly the `SDK_SURFACE_SPEC` members, points at the generated `kovo.d.ts` (which carries every route note the
 * prompt no longer repeats), names no verdict tool, and keeps the no-module-syntax and source-to-live guidance.
 * Hermetic, `$0`, well under 5s.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import {
  CODING_SWARM_PROOF_API_PREAMBLE as CORE,
  codingSwarmProofApiPreamble,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { compileProveScript } from '../src/server/verify/coding-prove/prove-explore.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'

/**
 * ~544 tokens at 4 bytes / token: the static Script API core never regrows into a hand-written SDK copy (the
 * registry-derived oracle menu line grows one row per route, e.g. the `xss_stored` browser_exec route, and one token
 * per registry mode: SDK S1 gave every route >= 1 mode row and registered the settlement-accepted modes).
 */
const CORE_BYTE_BUDGET = 2176

describe('proof API preamble contract: a static pointer into the host catalogs', () => {
  test('the core fits the ~500-token budget and carries no hand-written skeleton scripts', () => {
    assert.ok(Buffer.byteLength(CORE) <= CORE_BYTE_BUDGET, `core ${Buffer.byteLength(CORE)} B`)
    assert.doesNotMatch(CORE, /Skeleton|Template -|const c = kovo\.mint/)
  })

  test('the member line lists exactly the SDK_SURFACE_SPEC kovo.* members', () => {
    const line = /^- kovo members: (.+)$/m.exec(CORE)
    assert.ok(line, 'member line present')
    assert.deepEqual(line[1]!.split(' '), Object.keys(SDK_SURFACE_SPEC.members))
  })

  test('the core points at the generated kovo.d.ts, which carries every route note and mint kind', () => {
    assert.match(CORE, /\/kovo-shared\/kovo-sdk\/kovo\.d\.ts/)
    const dts = renderKovoSdkDts()
    for (const r of describeOracles()) {
      if (r.note)
        assert.ok(dts.includes(r.note.split('\n')[0]!.slice(0, 60)), `${r.canonical} note`)
      for (const d of r.dialects) for (const k of d.mintKinds) assert.ok(dts.includes(k), k)
    }
  })

  test('top-level module syntax fails to compile in the sandbox (why the core forbids it)', () => {
    assert.throws(
      () => compileProveScript("import x from 'node:fs'\nreturn x", 'imp.js', false),
      SyntaxError,
    )
    assert.throws(() => compileProveScript('export const x = 1', 'exp.js', false), SyntaxError)
  })

  test('core carries the no-import/require, minted-value and source-to-live guidance (no Next.js nouns)', () => {
    assert.match(CORE, /BODY of an async function with kovo as a global/)
    assert.match(CORE, /NEVER top-level import \/ export or require\(\)/)
    assert.match(CORE, /Every live HTTP request goes through kovo\.http \/ kovo\.get/)
    assert.match(CORE, /kovo\.mint values verbatim in the target slot/)
    assert.match(CORE, /Source-to-live discovery/)
    assert.match(CORE, /advisory surface index/)
    assert.match(CORE, /<script src> bundles/)
    assert.doesNotMatch(CORE, /Server Action|lazy chunks/)
    // The no-curl rule lives once, in the bash tool schema (tool-surface.ts), never repeated in the Script API.
    assert.doesNotMatch(CORE, /curl|wget/)
  })

  test('live-read discovery: the core points at explore rounds, the bash channel at kovo.get explore reads', () => {
    assert.match(CORE, /in an explore round/)
    assert.match(
      codingSwarmProofApiPreamble('bash'),
      /Resolve missing live ids with kovo\.get reads in an explore/,
    )
  })

  test('core is engine-neutral: it names no verdict tool or shell command', () => {
    for (const name of [
      'kovo-run',
      'kovo-board',
      'run_proof_script',
      'prove_kernel',
      'http_request',
    ]) {
      assert.equal(CORE.includes(name), false, name)
    }
    assert.equal(/(?<![\w-])prove(?![\w-])/.test(CORE), false, 'bare prove tool name')
  })

  test('the one preamble is the core plus the kovo-run verdict channel', () => {
    const full = codingSwarmProofApiPreamble('bash')
    assert.ok(full.startsWith(`${CORE}\n`))
    assert.match(full, /kovo-run --prove <oracle> --mode <mode>/)
    assert.doesNotMatch(full, /run_proof_script|prove_kernel|http_request|Briefing channel/)
  })
})
