/**
 * PPIR Wave-0 Track B1: the kernel facade exposes the single-source `KernelConfirmedVerdict` witness.
 *
 * Compile time (`tsc` checks every `@ts-expect-error` below): the type re-exported by `src/server/kernel/index.ts`
 * is the very `src/shared/brands.ts` brand (no dual witness), and a raw `true`, a structurally forged
 * `{ confirmed: true }` envelope or a `confirmed: boolean` verdict never satisfies a host seam that requires the
 * witness. Runtime: `mintKernelConfirmedVerdict()` returns a frozen witness only for a synchronous `confirmed: true`
 * verdict, and the brand registry names exactly one proven-tier witness with exactly one minter.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import {
  mintKernelConfirmedVerdict,
  type KernelConfirmedVerdict as FacadeWitness,
} from '../src/server/kernel/index.ts'
import type { KernelConfirmedVerdict as SpiWitness } from '../src/server/kernel/spi.ts'
import type { KernelConfirmedVerdict as BrandWitness } from '../src/shared/brands.ts'

type V = { readonly confirmed: boolean; readonly reason: string }

type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false

/** A Track B2-style host seam: settlement accepts only a kernel-minted witness, never a raw boolean. */
function settle(witness: FacadeWitness<V>): string {
  return witness.reason
}

/* --- Compile-time witness checks (never executed; `tsc` is the assertion) --- */
export function witnessTypeChecks(raw: boolean, verdict: V, witness: BrandWitness<V>): void {
  const facadeIsBrand: Equal<FacadeWitness<V>, BrandWitness<V>> = true
  const spiIsBrand: Equal<SpiWitness<V>, BrandWitness<V>> = true
  // @ts-expect-error A raw boolean `true` is not a kernel-minted witness.
  settle(true)
  // @ts-expect-error A raw boolean is not a kernel-minted witness.
  settle(raw)
  // @ts-expect-error A structurally forged `{ confirmed: true }` envelope lacks the kernel brand.
  settle({ confirmed: true, reason: 'forged' })
  // @ts-expect-error A plain `confirmed: boolean` verdict is never a witness until the kernel mints it.
  settle(verdict)
  // @ts-expect-error A lookalike string-keyed tag does not forge the unique-symbol brand.
  settle({ confirmed: true, reason: 'forged', kernelConfirmedVerdict: true })
  // @ts-expect-error A minted witness is read-only: `confirmed` cannot be flipped after minting.
  witness.confirmed = true
  const minted: string = settle(mintKernelConfirmedVerdict(verdict))
  const fromBrand: string = settle(witness)
  void [facadeIsBrand, spiIsBrand, minted, fromBrand]
}

test('mintKernelConfirmedVerdict produces a frozen branded witness the host seam accepts', () => {
  const source = { confirmed: true, reason: 'host-attested differential' }
  const witness = mintKernelConfirmedVerdict(source)
  assert.equal(settle(witness), 'host-attested differential')
  assert.equal(witness.confirmed, true)
  assert.ok(Object.isFrozen(witness))
  assert.notEqual(witness, source, 'the witness is a fresh envelope, never the caller-owned object')
})

test('mintKernelConfirmedVerdict fails closed on unconfirmed, raw and thenable inputs', () => {
  assert.throws(() => mintKernelConfirmedVerdict({ confirmed: false, reason: 'no' }), TypeError)
  const thenable = { confirmed: true, reason: 'x', then: () => undefined }
  assert.throws(() => mintKernelConfirmedVerdict(thenable), /thenable/)
  for (const raw of [true, null, undefined] as const) {
    assert.throws(
      () => mintKernelConfirmedVerdict(raw as unknown as Pick<V, 'confirmed'>),
      TypeError,
    )
  }
})

test('the brand registry names exactly one proven-tier witness, minted only by mintKernelConfirmedVerdict', () => {
  const registry = JSON.parse(
    readFileSync(new URL('../scripts/brand-registry.json', import.meta.url), 'utf8'),
  ) as { brands: Record<string, { ownerFile: string; minter?: string; tier?: string }> }
  const proven = Object.entries(registry.brands).filter(([, b]) => b.tier === 'proven')
  assert.deepEqual(
    proven.map(([name, b]) => [name, b.ownerFile, b.minter]),
    [['KernelConfirmedVerdict', 'src/server/kernel/spi.ts', 'mintKernelConfirmedVerdict']],
  )
})
