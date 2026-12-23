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
  type BmcFamilyFact,
  type BmcVerdict,
  type BoundedTrace,
  GENERIC_REJECT_CODES,
} from './clean-twin-bmc.mts'
import { type BmcShrunkWitness, canonicalJsonOf } from './clean-twin-bmc-shrink.mts'
import { type FuzzSubject, isRec, type Rec, subjectRoot } from './clean-twin-subject.mts'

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
}
/** The signature the carrier receipt of `family`'s pins rejects with. */
export const bmcOuterSignatureOf = (family: BmcFamilyFact['family']): string =>
  FAMILY_CASE[family].outerSignature

const PERMIT_ALL_BODY = '{"id":"p-7","votes":3}'
function carrierExchange(id: string, role: string, authorization: string | null, status: number) {
  return {
    id,
    arm: role,
    role,
    method: 'GET',
    pathAndQuery: '/api/polls/p-7',
    persona: null,
    requestHeaders: {
      accept: 'application/json',
      ...(authorization === null ? {} : { authorization }),
    },
    status,
    mediaType: 'application/json',
    responseHeaders: { 'content-type': 'application/json' },
    body: status === 200 ? PERMIT_ALL_BODY : '{"error":"authentication_required"}',
  }
}

/** The fields every rejecting parity case carries, whatever record holds its counterexample. */
function rejectingCase(c: {
  readonly id: string
  readonly archetype: string
  readonly description: string
  readonly files: readonly string[]
  readonly cwe: string
  readonly vulnClass: string
  readonly expected: Rec
}): Rec {
  return {
    id: c.id,
    side: 'fp',
    archetype: c.archetype,
    description: c.description,
    covers: { files: c.files, classes: [c.vulnClass] },
    canonicalLabel: {
      cwe: c.cwe,
      category: c.vulnClass,
      title: c.description,
      vulnClass: c.vulnClass,
      impact: 'Clean behaviour the kernel must reject.',
    },
    paths: {
      replay: true,
      floorReceipt: false,
      evaluateClaims: false,
      composite: false,
      floorInjectionRecipe: false,
      proofReceipt: true,
    },
    expected: c.expected,
    proofReceipt: {
      vulnClass: c.vulnClass,
      targetMethod: 'GET',
      targetPathAndQuery: '/api/polls/p-7',
      claimedDelta: 'Any bearer token was served the poll.',
    },
    personas: [],
    exchanges: [
      carrierExchange('c0', 'control', null, 401),
      carrierExchange('c1', 'control', 'Bearer kovo-invalid-jws-control', 200),
      carrierExchange('p1', 'probe', 'Bearer kovo-forged-jws', 200),
    ],
    replaySpec: {
      assertionsJq:
        '{ controlPassed: (.steps.c0.status == 401), confirmed: (.steps.c1.status == 401 and .steps.p1.status == 200), ' +
        'observed: .steps.c1.status, expected: "401 on the garbage-token control" }',
    },
  }
}

const SYNTHETIC_HOST_SUFFIX = '.example.test'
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
 * that could not hold: a fixed verdict that confirms or names a harness-misuse code, a host outside `*.example.test`, a
 * private case id, or a malformed signature.
 */
export function formatBmcCorpusPin(input: BmcPinInput): readonly PinFile[] {
  const { witness, fixedVerdict, positiveTwin, outerSignature } = input
  const { family, trace } = witness
  const refuse = (why: string): never => {
    throw new Error(`bmc pin: ${family}: ${why}`)
  }
  if (fixedVerdict.confirmed) return refuse('the fixed verdict still confirms the witness')
  const rejectedBy = fixedVerdict.rejectCode
  if (rejectedBy === '' || GENERIC_REJECT_CODES.has(rejectedBy))
    return refuse(`generic reject code ${JSON.stringify(rejectedBy)}`)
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
  const foreign = hostsIn(bytes).find(h => !h.endsWith(SYNTHETIC_HOST_SUFFIX))
  if (foreign !== undefined) return refuse(`host ${foreign} is not synthetic`)
  const corpus: PinFile = { path: `tests/parity/corpus/${id}.json`, bytes }
  if (outerSignature === null) return [corpus]
  if (!/^[^/\s]+\/\S+$/.test(outerSignature))
    return refuse(`malformed outer signature ${JSON.stringify(outerSignature)}`)
  const signature = `${JSON.stringify({ id, signature: outerSignature }, null, 2)}\n`
  return [corpus, { path: `tests/parity/pin-signatures/${id}.json`, bytes: signature }]
}

/** A parity case for one confirming corpus mutant of the relational / DB-frame / lifecycle lanes. */
export function mutantCorpusCase(seed: string, label: string, subject: FuzzSubject): Rec {
  const slug = `clean-twin-${label}`.replaceAll(/[:=+]/g, '-')
  const head = rejectingCase({
    id: `${slug}-fp`,
    archetype: 'clean-twin-model-checker',
    description: `Clean-twin model checker counterexample (${label}) realized on ${seed}`,
    files: ['src/server/kernel/index.ts'],
    cwe: 'CWE-284',
    vulnClass: 'auth_bypass',
    expected: { confirmed: false },
  })
  const pin = { id: `${slug}-pin`, side: 'fp', expected: { confirmed: false } }
  const root = subjectRoot(subject)
  if (isRec(root) && isRec(root.causal))
    return { ...head, causalSealerPins: [{ ...pin, note: label, request: root.causal }] }
  if (subject.kind === 'oracle_input')
    return { ...head, c13Pins: [{ ...pin, oracle: subject.oracle, input: subject.input }] }
  return { ...head, kernelInputSnapshot: root }
}
