/**
 * The rejecting parity case both clean-twin checkers emit (pure: returns the record, writes nothing): `rejectingCase` is
 * the carrier every pinned counterexample shares (`clean-twin-bmc-pin.mts` adds its family record), `mutantCorpusCase`
 * the finished case of one confirming corpus mutant of the relational model checker (`clean-twin-model-checker.mts`).
 */
import { type FuzzSubject, isRec, type Rec, subjectRoot } from './clean-twin-subject.mts'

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
export function rejectingCase(c: {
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
