/**
 * Unified `kovo-run --prove` script builder for scripted Synth-LLM drivers (upper-bound runner, cutover e2e tests).
 *
 * The coding swarm's only verdict channel is `kovo-run --prove <oracle>` with a proof script replayed in two isolated
 * rounds. This module lifts:
 *   - Mode A (exchange citations) & Mode C (reproducers) onto ONE `kovo.http(...)` proof script;
 *   - Mode D (`ctx.prove.*`: `booleanDiff`, `timingDiff`, `oob`, `injection` inline/stored, `isolation`, `mutation`,
 *     `headerContract`) onto their real `kovo-run --prove <oracle>` SDK primitives (`kovo.mint`, `kovo.http`,
 *     `kovo.bind`).
 *
 * Only the untouched confirmation kernel settles every verdict.
 *
 * This file only re-exports: `kovo-run-prove-render.ts` holds the expressions and HTTP calls and
 * `kovo-run-prove-chain.ts` the claims -> `kovo_prove` steps, which use one compiler per `ctx.prove.*` primitive
 * (`kovo-run-prove-mode-d.ts`).
 */
export {
  type ProveExchangeRole,
  type ProveScriptRequest,
  renderProveScript,
} from './kovo-run-prove-render.ts'
export { kovoRunChain } from './kovo-run-prove-chain.ts'
