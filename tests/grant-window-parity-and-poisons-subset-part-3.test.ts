// @kernel
/**
 * c111 W2-A corpus subset `veto(poisons) ⊆ veto(evaluateGrantWindow)`, round-robin pin slice 3 (see the base
 * `grant-window-parity-and-poisons-subset.test.ts`, which also checks the parts partition the corpus exactly).
 */
import { describe } from 'node:test'
import { runCorpusSubsetPart } from './helpers/grant-window-subset-corpus.ts'
import { discoverFilePart } from './helpers/test-file-parts.ts'

describe('c111 W2-A: veto(poisons) ⊆ veto(evaluateGrantWindow)', () => {
  runCorpusSubsetPart(discoverFilePart('grant-window-parity-and-poisons-subset', import.meta.url))
})
