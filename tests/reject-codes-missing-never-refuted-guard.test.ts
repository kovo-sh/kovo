/**
 * QA-365D135ED (<5s, $0): missing / unobserved evidence never refutes a lead. Scans EVERY reject-code registry module
 * under `src/server/verify/leads/reject-codes/`:
 *   - Hard ban: a `refuted` code naming an evidence-visibility gap (`unobserved` / `unrecorded` / `truncated` /
 *     `unsealed` / `lossy`) fails with no exemption.
 *   - Audited ratchet: a `refuted` code naming an absence (`missing` / `absent` / `redacted`) is only allowed when the
 *     audit ledger below records why it is an OBSERVED absence (cleanly read target behaviour), a caller declaration
 *     gap, or an emission still pending an out-of-lease unobserved/observed split (follow-up streams in
 *     plans/QA-365D135ED-REJECT-CODE-MISSING-GUARD.md). New or stale entries fail until re-audited.
 *   - Behavioural pins n9 / n10 / n11: an unobserved benign / probe body or an unrecorded privileged-control role still
 *     rejects (`confirmed: false`) but classifies `inconclusive`; the observed-absence twins keep refuting.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'
import type { OracleRejectCodes } from '../src/server/verify/leads/reject-codes/types.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const REGISTRY_DIR = join(ROOT, 'src/server/verify/leads/reject-codes')
const CASE_ID = 'r305-qa-365d135ed-protocol-state-unobserved-fp'
const REVIEW_CASE_ID = 'r305-review-365d135ed-dup-key-last-wins-fp'

const VISIBILITY_GAP = /(?:^|_)(?:unobserved|unrecorded|truncated|unsealed|lossy)(?:_|$)/
const ABSENCE = /(?:^|_)(?:missing|absent|redacted)(?:_|$)/

type Audit = 'observed_absence' | 'declaration_gap' | 'no_emitter' | 'pending_split'

/** `<registry>.<code>` -> audit verdict for every refuted absence-named code (QA-365D135ED audit, 2026-12-12). */
const AUDITED_ABSENCE_REFUTATIONS: Readonly<Record<string, Audit>> = {
  // Observed absence: the exchange / artifact was read cleanly and the target genuinely lacks the thing.
  'protocol-state.benign_missing_field': 'observed_absence',
  'protocol-state.probe_missing_restricted_field': 'observed_absence',
  'signed-url.missing_azure_sas': 'observed_absence',
  'signed-url.missing_bucket_or_key': 'observed_absence',
  'signed-url.missing_gcs_signature': 'observed_absence',
  'signed-url.missing_s3_signature': 'observed_absence',
  'file-boundary.archive_canary_missing': 'observed_absence',
  'tenancy.canary_absent_from_probe_data': 'observed_absence',
  // C111 k2 Stage E: reached only past a complete, sealed 2xx after-read ordered after the probe (an unsealed /
  // bodiless after-read drops `wire_effect_after_read_unsealed`, inconclusive) — the write genuinely did not persist.
  'tenancy.canary_absent_after_read': 'observed_absence',
  'xff-ratelimit.missing_ratelimit_policy_quota': 'observed_absence',
  // Caller / script declaration or citation gap (never target evidence visibility).
  'browser.xss_stored_missing_write': 'declaration_gap',
  'identity-binding.binding_missing': 'declaration_gap',
  'identity-binding.self_read_missing': 'declaration_gap',
  'rbac.readback_marker_missing_or_weak': 'declaration_gap',
  'sca.missing_config_symbol': 'declaration_gap',
  'sca.missing_in_scope_origins': 'declaration_gap',
  'sca.missing_version_bound': 'declaration_gap',
  'sca.route_missing_base_path': 'declaration_gap',
  'signed-url.missing_bucket_allowlist': 'declaration_gap',
  'signed-url.missing_handler_symbol': 'declaration_gap',
  'tenancy.missing_secondary_fk_field': 'declaration_gap',
  'tenancy.mutation_canary_missing_or_weak': 'declaration_gap',
  'tenancy.object_missing': 'declaration_gap',
  'timing-dose.timing_dose_missing_zero_baseline': 'declaration_gap',
  // Registered but emitted by no oracle.
  'shared.redeem_missing_artifact': 'no_emitter',
  // At least one emission folds an unobserved / unrecorded reading into the refuted code; out of this lease, each is a
  // follow-up split stream (plan file). Ratchet: this list may only shrink.
  'browser.xss_clean_twin_binding_absent': 'pending_split',
  'browser.xss_probe_binding_absent': 'pending_split',
  'browser.xss_stored_persona_missing': 'pending_split',
  'compute-expr.inert_control_missing': 'pending_split',
  'conservation.conservation_leaf_missing_or_non_numeric': 'pending_split',
  'file-boundary.sentinel_absent_from_variant': 'pending_split',
  'protocol-state.probe_missing_canary': 'pending_split',
  'sca.missing_body_hash': 'pending_split',
  'sca.missing_content_type_and_body': 'pending_split',
  'signed-url.missing_or_invalid_expiry': 'pending_split',
  'signed-url.missing_or_redacted': 'pending_split',
  'signed-url.missing_response_json': 'pending_split',
  'signed-url.missing_upload_intent': 'pending_split',
  'tenancy.missing_or_invalid_after_readback': 'pending_split',
  'xff-ratelimit.missing_or_invalid_control_remaining': 'pending_split',
  'xff-ratelimit.missing_or_invalid_followup_remaining': 'pending_split',
  'xff-ratelimit.missing_or_invalid_limit_policy': 'pending_split',
  'xff-ratelimit.missing_or_invalid_remaining': 'pending_split',
  'xff-ratelimit.missing_or_invalid_spoofed_remaining': 'pending_split',
  'xff-ratelimit.missing_or_invalid_spoofed_xff': 'pending_split',
  'xff-ratelimit.missing_request_body_hash': 'pending_split',
}

/** Codes this fix moved off `refuted` (n9 / n10 / csrf twin, n11): never a refutation, bare or oracle-prefixed. */
const NEVER_REFUTED = [
  'benign_field_unobserved',
  'authority_twin_mass_assign_benign_field_unobserved',
  'probe_restricted_field_unobserved',
  'authority_twin_mass_assign_probe_restricted_field_unobserved',
  'probe_canary_unobserved',
  'csrf_bypass_probe_canary_unobserved',
  'missing_principal_role',
  // QA-00A3229A9 field_scope_rls: cut / unadmitted cited, public or mask response bodies.
  'object_response_unobserved',
  'anon_public_veto_unobserved',
  'mask_canary_unobserved',
]

const refutedCodes = (): { key: string; code: string }[] =>
  ORACLE_REJECT_CODE_REGISTRIES.flatMap(r =>
    Object.keys(r.refuted).map(code => ({ key: `${r.registry}.${code}`, code })),
  )

describe('QA-365D135ED: missing / unobserved reject codes never map to refuted', () => {
  it('every registry module under reject-codes/ is aggregated (the scan sees all of them)', async () => {
    const stems = readdirSync(REGISTRY_DIR)
      .filter(f => f.endsWith('.ts') && f !== 'types.ts' && f !== 'registry.ts')
      .map(f => f.slice(0, -3))
      .sort()
    const aggregated = new Set(ORACLE_REJECT_CODE_REGISTRIES.map(r => r.registry))
    for (const stem of stems) {
      const mod = (await import(pathToFileURL(join(REGISTRY_DIR, `${stem}.ts`)).href)) as Record<
        string,
        unknown
      >
      const exported = Object.values(mod).filter(
        (v): v is OracleRejectCodes => typeof v === 'object' && v !== null && 'refuted' in v,
      )
      assert.equal(exported.length, 1, `${stem}.ts must export exactly one OracleRejectCodes`)
      assert.equal(exported[0]!.registry, stem, `${stem}.ts registry id must equal its file stem`)
      assert.ok(aggregated.has(stem), `${stem}.ts is not in ORACLE_REJECT_CODE_REGISTRIES`)
      assert.ok(ORACLE_REJECT_CODE_REGISTRIES.includes(exported[0]!), `${stem}: aggregated object`)
    }
    assert.deepEqual([...aggregated].sort(), stems)
  })

  it('no refuted code names an evidence-visibility gap (no exemptions)', () => {
    const bad = refutedCodes().filter(c => VISIBILITY_GAP.test(c.code))
    assert.deepEqual(
      bad.map(c => c.key),
      [],
    )
  })

  it('every refuted absence-named code is audited; the ledger has no stale entries', () => {
    const named = refutedCodes()
      .filter(c => ABSENCE.test(c.code))
      .map(c => c.key)
      .sort()
    const unaudited = named.filter(k => !Object.hasOwn(AUDITED_ABSENCE_REFUTATIONS, k))
    assert.deepEqual(
      unaudited,
      [],
      'refuted absence codes need an audit verdict (or a non-refuted class)',
    )
    const stale = Object.keys(AUDITED_ABSENCE_REFUTATIONS).filter(k => !named.includes(k))
    assert.deepEqual(stale, [], 'ledger entries no longer registered as refuted: delete them')
  })

  it('n9 / n10 / n11 codes classify inconclusive and are never a kernel refutation', () => {
    for (const code of NEVER_REFUTED) {
      assert.equal(classifyKernelRejectCode(code), 'inconclusive', code)
      assert.equal(isKernelRefutation(code), false, code)
    }
    const refutedKeys = new Set(refutedCodes().map(c => c.code))
    for (const code of NEVER_REFUTED) assert.ok(!refutedKeys.has(code), code)
    // The observed-absence twins keep refuting (the split narrows, never widens, what is refuted).
    for (const code of [
      'authority_twin_mass_assign_benign_missing_field',
      'authority_twin_mass_assign_probe_missing_restricted_field',
      'csrf_bypass_probe_missing_canary',
    ]) {
      assert.equal(classifyKernelRejectCode(code), 'refuted', code)
    }
  })

  it('DJ-SDR G1: an unobserved R-unique leak-leaf walk is premise_gap; only the observed absence refutes', () => {
    const pin = JSON.parse(
      readFileSync(
        join(ROOT, 'tests/parity/pin-signatures/r305-dj-sdr-g1-unobserved-leak-leaf-fp.json'),
        'utf8',
      ),
    ) as { signature: string }
    assert.equal(pin.signature, 'intra_tenant_rbac_bfla/visibility_leak_leaf_unobserved')
    const refutedKeys = new Set(refutedCodes().map(c => c.code))
    assert.ok(!refutedKeys.has('visibility_leak_leaf_unobserved'))
    assert.equal(classifyKernelRejectCode('visibility_leak_leaf_unobserved'), 'premise_gap')
    assert.equal(isKernelRefutation('visibility_leak_leaf_unobserved'), false)
    assert.equal(classifyKernelRejectCode('visibility_no_r_unique_leak_leaf'), 'refuted')
  })

  it('n11: the unrecorded privileged-control role still rejects under missing_principal_role', () => {
    const pin = JSON.parse(
      readFileSync(
        join(ROOT, 'tests/parity/pin-signatures/c10-fp-rbac-missing-principal-role.json'),
        'utf8',
      ),
    ) as { signature: string }
    assert.equal(pin.signature, 'intra_tenant_rbac_bfla/missing_principal_role')
  })

  it('n9 / n10 rejecting FP pin: unobserved bodies stay confirmed:false, classify inconclusive', () => {
    const corpus = JSON.parse(
      readFileSync(join(ROOT, 'tests/parity/corpus', `${CASE_ID}.json`), 'utf8'),
    ) as {
      side: string
      expected: { confirmed: boolean }
      evPins: {
        id: string
        side: 'tp' | 'fp'
        oracle: string
        expectedRejectedBy?: string
        input: unknown
      }[]
    }
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    const classes = new Map<string, string>()
    for (const p of corpus.evPins) {
      const v = evaluateProtocolStateOracle({ oracle: p.oracle, input: p.input } as never)
      if (p.side === 'tp') {
        assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
        continue
      }
      assert.equal(v.confirmed, false, p.id)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      classes.set(p.id, classifyKernelRejectCode(String(v.rejectedBy)))
    }
    assert.deepEqual(Object.fromEntries(classes), {
      'n9-mass-benign-body-unobserved-fp': 'inconclusive',
      'n9-mass-benign-field-observed-absent-fp': 'refuted',
      'n10-mass-probe-body-unobserved-fp': 'inconclusive',
      'csrf-probe-body-unobserved-fp': 'inconclusive',
      'csrf-probe-canary-observed-absent-fp': 'refuted',
    })
  })

  it('R3-05 review pin: last-wins / same-value repeated keys never credit, classify inconclusive', () => {
    const corpus = JSON.parse(
      readFileSync(join(ROOT, 'tests/parity/corpus', `${REVIEW_CASE_ID}.json`), 'utf8'),
    ) as {
      side: string
      expected: { confirmed: boolean }
      evPins: {
        id: string
        side: 'tp' | 'fp'
        oracle: string
        expectedRejectedBy?: string
        input: unknown
      }[]
    }
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.evPins.some(p => p.side === 'tp') && corpus.evPins.some(p => p.side === 'fp'))
    for (const p of corpus.evPins) {
      const v = evaluateProtocolStateOracle({ oracle: p.oracle, input: p.input } as never)
      if (p.side === 'tp') {
        assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
        continue
      }
      assert.equal(v.confirmed, false, p.id)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
      assert.equal(classifyKernelRejectCode(String(v.rejectedBy)), 'inconclusive', p.id)
    }
  })
})
