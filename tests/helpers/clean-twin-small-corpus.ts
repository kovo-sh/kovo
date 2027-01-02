/**
 * A small parity corpus on which the real clean-twin fuzzer still exits 0, for the suites that prove how the fuzzer is
 * launched rather than that the kernel passes it. The one run over the whole corpus is
 * `tests/pre-enqueue-clean-twin-fuzz.test.ts`, which also pins that these files seed every lane.
 */
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

import type { CorpusPin } from '../../scripts/lib/clean-twin-corpus-seeds.mts'
import type { FuzzFixture } from '../../scripts/lib/clean-twin-mutator.mts'
import { type CausalSealerPin, noiseSeedOf } from '../../scripts/lib/clean-twin-noise-lane.mts'

const REPO = resolve(import.meta.dirname, '../..')

/**
 * One file per seed lane of the fuzzer, holding few and small seeds that a mutator of the lane rewrites, and one relational
 * causal seed (any one realizes every Tier-B axiom). Named, not searched for: finding them takes the kernel's verdict on
 * every recorded true positive (about 5 CPU-s). A new lane needs a line here: without one the fuzzer refuses the lane as
 * `VACUOUS`.
 */
export const SMALL_CORPUS = [
  'aks-w1c-wire-rbac-core-sibling-403-fp.json',
  'algebraic-eval-non-2xx-plane-tp.json',
  'c23-fp-conservation-burst-conserved-clean-twin.json',
  'cswsh-matrix-fp.json',
  'jwt-respelled-served-jws-30431cad129d-fp.json',
  'k3-cae-tp-04-recovery-code-exchanged-short.json',
  'r305-bcsrf-twin-first-on-already-set-value-fp.json',
  'r305-c60cred-own-object-outside-body-strings-fp.json',
  'r305-cc-r3-k4-read-owner-grantee-0219dcce916b-fp.json',
  'r305-fsi-keyed-failure-both-reads-94f11c24bb37-fp.json',
  'r305-gap2a-render-supersession-7323f09b0b6b-fp.json',
  'r305-k2-trial-upgrade-multipart-fp.json',
  'r305-p2-2b4-temporal-write-effect-arm-876fafa78bb0-fp.json',
  'r305-pm-exec-message-delivery-fp.json',
  'r305-ppir-w0-race-quiet-kernel-b5eba5bc1c38-fp.json',
  'r305-prereq-omission-fp.json',
  'r305-private-read-rescaled-prior-sight-b9a7ccb5ae6b-fp.json',
  'r305-qa-c60-a316122738-clickjack-twin-prestate-e713498c9405-fp.json',
  'r305-r6k1-path-query-diff-tp.json',
  'r305-r6k2-binary-part-fp.json',
  'r305-sql-canary.json',
  'r305-strict-invariants-family-tampered-control-arm-tp.json',
  'r305-wru-gap1-missing-auth-read-private-note-tp.json',
] as const

/** The recorded sealer pin `fixture` (`<repo-relative corpus file>#<pin id>`), read from its own file. */
export function recordedPin(fixture: string): CorpusPin {
  const [file, pinId] = fixture.split('#') as [string, string]
  const c = JSON.parse(readFileSync(join(REPO, file), 'utf8')) as {
    readonly id: string
    readonly causalSealerPins?: readonly CausalSealerPin[]
  }
  const pin = c.causalSealerPins?.find(p => p.id === pinId)
  if (pin === undefined) throw new Error(`${fixture}: no such recorded pin`)
  return { fixture, caseId: c.id, pin }
}

/** The recorded pin `fixture` as the seed `loadAllCorpusSeeds` makes of it. */
export function recordedSeed(fixture: string): FuzzFixture {
  const { caseId, pin } = recordedPin(fixture)
  return { fixture, subject: noiseSeedOf(caseId, pin).capture().subject }
}
