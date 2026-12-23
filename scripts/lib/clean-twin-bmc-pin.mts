/**
 * Corpus pins of clean-twin counterexamples (pure: returns `{ path, bytes }`, writes nothing).
 *
 * `formatBmcCorpusPin` turns one shrunk BMC witness into a standalone, content-addressed parity case
 * (`tests/parity/corpus/clean-twin-bmc-<family>-<sha12>-fp.json`) that `tests/kernel-clean-twin-bmc-pins.test.ts`
 * discovers by its archetype: no registry names it. Its `bmcPins` record holds the rejecting witness and a confirming
 * true positive of the same family, so a kernel that rejects everything never satisfies the pin.
 *
 * Every parity case must also reach a verdict entry point of `tests/kernel-parity-pin.test.ts`. The outer proof receipt
 * here is that carrier only (a permit-all route whose garbage-token control is served like the probe); the
 * counterexample itself lives in the family record.
 */
import { createHash } from 'node:crypto'

import {
  admitsGuard,
  type BmcFamilyFact,
  type BmcVerdict,
  type BoundedTrace,
  isGenericReject,
} from './clean-twin-bmc.mts'
import { type BmcShrunkWitness, canonicalJsonOf } from './clean-twin-bmc-shrink.mts'
import { rejectingCase } from './clean-twin-mutant-case.mts'

export const BMC_PIN_ARCHETYPE = 'clean-twin-bmc'

export interface BmcPinInput {
  readonly witness: BmcShrunkWitness
  /** The verdict the fixed kernel owes the witness. */
  readonly fixedVerdict: BmcVerdict
  /** A confirming true positive of the same family. */
  readonly positiveTwin: BoundedTrace
  /** The outer receipt's `<stage>/<rejecter>` signature (`null`: no `pin-signatures` file). */
  readonly outerSignature: string | null
}
export interface PinFile {
  readonly path: string
  readonly bytes: string
}
/** One side of a pin's family record, replayed by the family's own `evaluate`. */
export interface BmcTracePin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly trace: BoundedTrace
  readonly expected:
    | { readonly confirmed: true }
    | { readonly confirmed: false; readonly rejectedBy: string }
}

const FAMILY_CASE: {
  readonly [F in BmcFamilyFact['family']]: {
    readonly cwe: string
    readonly vulnClass: string
    readonly files: readonly string[]
    readonly outerSignature: string
  }
} = {
  jwt_auth: {
    cwe: 'CWE-347',
    vulnClass: 'auth_bypass',
    files: [
      'src/server/kernel/causal/adapters/jwt-forgery-gate.ts',
      'src/server/kernel/causal/adapters/auth-lifecycle-causal-adapter.ts',
    ],
    outerSignature: 'proof_receipt/auth_bypass:oracle_disagreement',
  },
  header_redirect_cors: {
    cwe: 'CWE-601',
    vulnClass: 'header_contract',
    files: ['src/server/kernel/oracles/header-contract.ts'],
    outerSignature: 'proof_receipt/none:receipt_unbuildable',
  },
  causal_tenancy_rbac: {
    cwe: 'CWE-639',
    vulnClass: 'bola',
    files: [
      'src/server/kernel/causal/adapters/authz-causal-bridge.ts',
      'src/server/kernel/causal/adapters/intra-tenant-causal-sealer.ts',
    ],
    outerSignature: 'proof_receipt/impact:oracle_disagreement',
  },
  state_race: {
    cwe: 'CWE-362',
    vulnClass: 'race_condition',
    files: [
      'src/server/kernel/causal/state-transition-stage.ts',
      'src/server/kernel/causal/transition-value.ts',
      'src/server/kernel/causal/transition-cross-key.ts',
    ],
    outerSignature: 'proof_receipt/conserved_balance:oracle_disagreement',
  },
  db_bracket: {
    cwe: 'CWE-639',
    vulnClass: 'bola',
    files: [
      'src/server/kernel/causal/db-row-diff-stage.ts',
      'src/server/kernel/causal/db-row-read-stage.ts',
    ],
    outerSignature: 'proof_receipt/impact:oracle_disagreement',
  },
  browser_csrf: {
    cwe: 'CWE-352',
    vulnClass: 'csrf',
    files: ['src/server/kernel/oracles/browser-csrf.ts'],
    outerSignature: 'proof_receipt/impact:oracle_disagreement',
  },
  missing_auth: {
    cwe: 'CWE-306',
    vulnClass: 'missing_authentication',
    files: [
      'src/server/kernel/oracles/missing-authentication-unauth-read.ts',
      'src/server/kernel/causal/adapters/missing-authn-causal-adapter.ts',
    ],
    outerSignature: 'proof_receipt/auth_bypass:oracle_disagreement',
  },
}
/** The signature the carrier receipt of `family`'s pins rejects with. */
export const bmcOuterSignatureOf = (family: BmcFamilyFact['family']): string =>
  FAMILY_CASE[family].outerSignature

/** Reserved-TLD hosts only. Two sites, because no two `*.example.test` hosts are provably cross-site to the kernel. */
const SYNTHETIC_HOST_SUFFIXES = ['.example.test', '.example.invalid'] as const
/** Every absolute URL host in `text`, percent-encoded query values included. */
function hostsIn(text: string): string[] {
  const decoded = text.replace(/%(?:3a|2f)/gi, m => decodeURIComponent(m))
  return [...decoded.matchAll(/\bhttps?:\/\/[^\s"'\\<>/?#&]+/gi)].map(
    m => URL.parse(m[0])?.hostname ?? m[0],
  )
}
const PRIVATE_CASE_ID = /(?:-vuln|decoy)-0\d\d/

/**
 * The witness's corpus case (and its signature file when `outerSignature` is given). Throws instead of emitting a pin
 * that could not hold: a fixed verdict that confirms, names a harness-misuse code or rejects by a guard the witness's own
 * facts do not name (that pin would record another guard's rejection as this one's), a host outside
 * `SYNTHETIC_HOST_SUFFIXES`, a private case id, or a malformed signature.
 */
export function formatBmcCorpusPin(input: BmcPinInput): readonly PinFile[] {
  const { witness, fixedVerdict, positiveTwin, outerSignature } = input
  const { family, trace } = witness
  const refuse = (why: string): never => {
    throw new Error(`bmc pin: ${family}: ${why}`)
  }
  if (fixedVerdict.confirmed) return refuse('the fixed verdict still confirms the witness')
  const rejectedBy = fixedVerdict.rejectCode
  if (isGenericReject(rejectedBy))
    return refuse(`generic reject code ${JSON.stringify(rejectedBy)}`)
  if (!admitsGuard(witness.expectedCleanTwin, rejectedBy))
    return refuse(
      `the fixed verdict rejects by ${rejectedBy}, not ${witness.expectedCleanTwin.guard}`,
    )
  if (positiveTwin.family !== family) return refuse(`paired with a ${positiveTwin.family} positive`)
  const digest = createHash('sha256').update(canonicalJsonOf(trace)).digest('hex').slice(0, 12)
  const id = `clean-twin-bmc-${family}-${digest}-fp`
  const pins: readonly BmcTracePin[] = [
    { id: `${id}-witness`, side: 'fp', trace, expected: { confirmed: false, rejectedBy } },
    { id: `${id}-positive`, side: 'tp', trace: positiveTwin, expected: { confirmed: true } },
  ]
  const { cwe, vulnClass, files } = FAMILY_CASE[family]
  const pinCase = {
    ...rejectingCase({
      id,
      archetype: BMC_PIN_ARCHETYPE,
      description: `Bounded model checker clean twin (${family}): ${witness.expectedCleanTwin.why}`,
      files,
      cwe,
      vulnClass,
      expected: { confirmed: false, rejectedBy },
    }),
    bmcPins: pins,
  }
  const bytes = `${JSON.stringify(pinCase, null, 2)}\n`
  if (PRIVATE_CASE_ID.test(bytes)) return refuse('it names a private case id')
  const foreign = hostsIn(bytes).find(h => !SYNTHETIC_HOST_SUFFIXES.some(s => h.endsWith(s)))
  if (foreign !== undefined) return refuse(`host ${foreign} is not synthetic`)
  const corpus: PinFile = { path: `tests/parity/corpus/${id}.json`, bytes }
  if (outerSignature === null) return [corpus]
  if (!/^[^/\s]+\/\S+$/.test(outerSignature))
    return refuse(`malformed outer signature ${JSON.stringify(outerSignature)}`)
  const signature = `${JSON.stringify({ id, signature: outerSignature }, null, 2)}\n`
  return [corpus, { path: `tests/parity/pin-signatures/${id}.json`, bytes: signature }]
}
