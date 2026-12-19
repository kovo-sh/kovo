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

import {
  CODING_SWARM_PROOF_API_PREAMBLE as CORE,
  codingSwarmProofApiPreamble,
} from '../src/server/engine/coding-swarm/swarm-floor.ts'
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

/**
 * ~590 tokens at 4 bytes per token, including the registry-derived menu and the generated types and recipes pointers.
 * The member line is rendered from `SDK_SURFACE_SPEC`, so each new `kovo.*` member (e.g. `storedCompute`, `settle`,
 * `oob`, `burst`) grows it, each new registry route adds one menu row (e.g. `tenancy_handle_squat`), each route
 * alias one menu token (e.g. `self_role_grant`) and each new catalog dialect mode one menu word (e.g. `derived_copy`,
 * `archive_entry_traversal`; c80's `identity_binding` mode and its `identity_binding` / `password_recovery` aliases;
 * c80's `blind_exec_sentinel` route row, `blind_exec` alias and mode; c80's `oob_custody` `xxe`/`blind_oob` modes and `mixed_op_race` row;
 * C92 M6's retired `authHandshake` / `login` / `secret` members (now `user.loginAs` / `user.secret`);
 * c90 M5-A's matrix-first `kovo.matrix` / `--from r<N> --cell` replay line;
 * C96 M4's `principals` / `seed` / `bracket` / `race` choreography members;
 * PGT-E5's `sensitive_disclosure` route row; PROOF-GT-ACCEL-2's `xff_ratelimit_bypass` row +35 B;
 * PGT2-K4's `tenancy_aggregate_count` row +42 B;
 * PGT-A4's `forced_session_invalidation` / `credential_redemption` route rows +97 B;
 * APP-STATED-LIMITS' `app_stated_limits` row +28 B;
 * c111 W0-C's linear `view` / `attempt` / `expectDenied` / `expectChanged` members +40 B;
 * SDK v2 hop 1b's `sync` / `users` members +11 B).
 */
const CORE_BYTE_BUDGET = 3000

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
    assert.match(CORE, /Live HTTP goes through user\.fetch \/ kovo\.http/)
    assert.match(CORE, /ONE kovo\.diff\(\{ control:[^]*never by eye over a user\.fetch loop/)
    assert.match(CORE, /kovo\.mint values verbatim in the target slot/)
    assert.match(CORE, /Source-to-live discovery/)
    assert.match(CORE, /advisory surface index/)
    assert.match(CORE, /<script src> bundles/)
    assert.doesNotMatch(CORE, /Server Action|lazy chunks/)
    // The no-curl rule lives once, in the bash tool schema (tool-surface.ts), never repeated in the Script API.
    assert.doesNotMatch(CORE, /curl|wget/)
  })

  test('live-read discovery points at explore rounds and the bash command grammar', () => {
    assert.match(CORE, /in an explore round/)
    assert.match(
      codingSwarmProofApiPreamble('bash'),
      /command grammar in the bash tool description/,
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

  test('the preamble points to the verdict channel and the bash schema supplies its grammar', () => {
    const full = codingSwarmProofApiPreamble('bash')
    assert.ok(full.startsWith(`${CORE}\n`))
    // The discovery forms (`kovo-run --help`, `/kovo-sdk/oracles/<oracle>.md`) live once, in the generated bash schema.
    assert.equal(full.includes('--oracle'), false)
    const bash = CODING_SWARM_TOOLS.find(tool => tool.function.name === 'bash')
    assert.ok(bash)
    assert.ok(bash.function.description.split('\n').includes(renderKovoRunDiscoveryLine()))
    assert.match(bash.function.description, /^  kovo-run --prove <oracle> \[--mode <mode>\]/m)
    assert.doesNotMatch(full, /kovo-run --prove <oracle>/)
    assert.doesNotMatch(full, /run_proof_script|prove_kernel|http_request|Briefing channel/)
  })
})
