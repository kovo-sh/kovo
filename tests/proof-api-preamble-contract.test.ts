/**
 * Proof-script API preamble contract (Shift-Left Audit L5 #4, `LLM-FIRST-LIVE-DISCOVERY: a`; C48 prompt diet).
 *
 * The engine-neutral Script API core (`CODING_SWARM_PROOF_API_PREAMBLE`) stays a small static pointer into the host
 * catalogs, never a hand-copied SDK: it fits the ~500-token budget, carries no hand-written skeleton scripts, lists
 * exactly the `SDK_SURFACE_SPEC` members, points at the generated SDK docs, names no verdict tool, and keeps the
 * no-module-syntax and source-to-live guidance. The bash schema carries the command grammar.
 * Hermetic, `$0`, well under 5s.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'

import { CODING_SWARM_PROOF_API_PREAMBLE as CORE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  KOVO_SDK_DIR,
  KOVO_SDK_DOCS,
  KOVO_SDK_DTS_FILE,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import { renderKovoRunDiscoveryLine } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { compileProveScript } from '../src/server/verify/coding-prove/prove-explore.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'

describe('proof API preamble contract: a static pointer into the host catalogs', () => {
  test('the core carries no hand-written skeleton scripts', () => {
    assert.doesNotMatch(CORE, /Skeleton|Template -|const c = kovo\.mint/)
  })

  test('the member line lists exactly the SDK_SURFACE_SPEC kovo.* members', () => {
    const line = /^- kovo members: (.+)$/m.exec(CORE)
    assert.ok(line, 'member line present')
    assert.deepEqual(line[1]!.split(' '), Object.keys(SDK_SURFACE_SPEC.members))
  })

  test('the bash discovery line (not the core) points at the generated SDK docs, which carry route notes and mint kinds', () => {
    // One pointer: the bash tool's discovery line names the SDK docs; the core never repeats it (no orientation bait).
    assert.ok(renderKovoRunDiscoveryLine().includes(`${KOVO_SDK_DIR}/${KOVO_SDK_DTS_FILE}`))
    assert.ok(renderKovoRunDiscoveryLine().includes(`${KOVO_SDK_DIR}/oracles/<oracle>.md`))
    assert.equal(CORE.includes(`${KOVO_SDK_DIR}/`), false)
    const dts = renderKovoSdkDts()
    for (const r of describeOracles()) {
      const doc = KOVO_SDK_DOCS[`oracles/${r.canonical}.md`]!()
      if (r.note)
        assert.ok(doc.includes(r.note.split('\n')[0]!.slice(0, 60)), `${r.canonical} note`)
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
    assert.match(CORE, /Live HTTP goes through user\.fetch\. /)
    assert.doesNotMatch(CORE, /kovo\.http/)
    // Canonical cross-tenant write (mutationCanary + observe readback) and vertical RBAC (lower-role control).
    assert.match(CORE, /observe: \(\) => owner\.fetch\('\/api\/items\/' \+ id\), probe: \(\) =>/)
    assert.match(CORE, /kovo\.mint\('mutationCanary'\)/)
    assert.match(CORE, /kovo\.prove\(\{ control: \(\) => viewer\.fetch\(/)
    assert.match(CORE, /without a fork, \[prove-only\] personas send only inside\s+kovo\.prove/)
    // ONE proof path: the universal kovo.prove marker; no competing kovo.diff / kovo.bind lead instruction.
    assert.match(CORE, /^Proofs: mark the ONE probe once with ONE call/m)
    assert.match(
      CORE,
      /await kovo\.prove\(\{ probe, control\?, observe\?, setup\?, before\?, after\?, witness\? \}\)/,
    )
    assert.doesNotMatch(CORE, /kovo\.(?:diff|bind)\b/)
    // The user lookup idiom (never a kovo.personas.<id> map) and the anonymous user.
    assert.match(CORE, /const alice = kovo\.user\('<id>'\)/)
    assert.match(CORE, /kovo\.users\.anon is the unauthenticated 'anonymous' user/)
    // Every mint kind and every witness kind inline (rendered / pinned against the SDK manifest).
    const mintLine = /^- Mints: kovo\.mint\((.*)$/m.exec(CORE)?.[1] ?? ''
    assert.deepEqual(
      [...mintLine.matchAll(/'(\w+)'/g)].map(m => m[1]).sort(),
      Object.keys(SDK_SURFACE_SPEC.mints).sort(),
    )
    assert.deepEqual(
      [...CORE.matchAll(/^ {2}- '(\w+)': /gm)].map(m => m[1]).sort(),
      [...SDK_SURFACE_SPEC.prove.witnessKinds].sort(),
    )
    assert.match(CORE, /kovo\.mint values verbatim in the target slot/)
    assert.match(CORE, /Source-to-live discovery/)
    assert.match(CORE, /advisory surface index/)
    assert.match(CORE, /<script src> bundles/)
    assert.doesNotMatch(CORE, /Server Action|lazy chunks/)
    // The no-curl rule lives once, in the bash tool schema (tool-surface.ts), never repeated in the Script API.
    assert.doesNotMatch(CORE, /curl|wget/)
  })

  test('live-read discovery points at explore rounds; no empty verdict-channel section rides the core', () => {
    assert.match(CORE, /in an explore round/)
    assert.doesNotMatch(CORE, /Verdict channel|command grammar in the bash tool description/)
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
    // `prove` appears only as the `kovo.prove` SDK member (member list, call) and witness kinds, never a tool name.
    const sdkProve = CORE.replaceAll('kovo.prove(', '').replace(/^- kovo members: .*$/m, '')
    assert.equal(/(?<![\w-])prove(?![\w-])/.test(sdkProve), false, 'bare prove tool name')
  })

  test('the bash schema supplies the kovo-run grammar the core never repeats', () => {
    // The discovery forms (`kovo-run --help`, `/kovo-sdk/oracles/<oracle>.md`) live once, in the generated bash schema.
    assert.equal(CORE.includes('--oracle'), false)
    const bash = CODING_SWARM_TOOLS.find(tool => tool.function.name === 'bash')
    assert.ok(bash)
    assert.ok(bash.function.description.split('\n').includes(renderKovoRunDiscoveryLine()))
    // ONE unified script command (a kovo.prove script / --oracle proves), plus the legacy `--prove` alias line.
    assert.match(bash.function.description, /^  kovo-run \[--oracle <o>\] \[--mode <mode>\]/m)
    assert.match(bash.function.description, /Legacy alias: kovo-run --prove \[<oracle>\]$/m)
    assert.doesNotMatch(CORE, /kovo-run --prove/)
    assert.doesNotMatch(CORE, /run_proof_script|prove_kernel|http_request|Briefing channel/)
  })
})
