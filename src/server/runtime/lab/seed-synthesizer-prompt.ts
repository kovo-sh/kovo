/**
 * c57 M4 synthesizer prompt: the frozen Turn-0 KV prefix (`messages[0]` system prompt + `messages[1]` dossier) and the
 * per-turn raw host-fact message. The prefix is rendered once per synthesis and never re-rendered or mutated; every
 * later message is appended verbatim. Host facts are raw values (spend, elapsed, verified counts, last drift site),
 * never advice or a phase label, and the only limits they report are the operator budget and timeout.
 */
import type { SeedRecipe } from '../../../domain/seed-recipe.ts'
import type { SeedDrift } from './seed-apply-drift.ts'

export const SEED_SYNTH_TOOL_NAMES = [
  'set_draft',
  'run_step',
  'declare_need',
  'propose_recipe',
] as const
export type SeedSynthToolName = (typeof SEED_SYNTH_TOOL_NAMES)[number]

export type SeedSynthRole = 'system' | 'user' | 'assistant' | 'tool'

/** Wire-compatible with the engine `ContextMessage` (role, content, optional tool-call name). */
export interface SeedSynthMessage {
  readonly role: SeedSynthRole
  readonly content: string
  readonly name?: string
}

const SYSTEM_PROMPT = `You synthesize a secret-free, replayable seed-recipe.json for a local multi-tenant lab.

Goal: a recipe that, replayed from scratch on a fresh container stack with zero model calls, signs in every persona
with a distinct principal, creates every declared object, and passes owner readback (private objects echo their minted
canary) and shared-audience readback. The host replays your proposal on a fresh stack; only a verified replay is
accepted.

Tools (arguments are JSON objects):
- set_draft({ boot, personas, objects }): replace the recipe draft. boot = { env: {NAME: value} } (set once before
  container boot). personas/objects follow the seed-recipe schema (persona whoami + principalIdCapture; private or
  shared objects with a readback).
- run_step({ step }): execute ONE recipe step on the exploratory stack. step.kind is ext_mock | http | container_exec |
  browser | assert with the seed-recipe step fields and a fresh unique id. Completed steps are recorded by id; drifted
  steps are not. Requires a draft with at least one persona.
  An ext_mock oidc step that captures /unverifiedEmail/<as>/<emailOf>/consentTicket gets a one-time login_hint for which
  the IdP signs persona <as> in with a fresh sub, <emailOf>'s address and email_verified: false.
- declare_need({ reason, fileLine, unblockAction }): a prerequisite that genuinely cannot be automated.
  fileLine is <path relative to the source root>:<line> and must exist.
- propose_recipe({ stepIds }): compile the draft plus the recorded steps (in the given order) and submit it to the
  clean-room replay. On drift you receive the typed drift site; fix the draft or record new steps and propose again.

Secret discipline: never write a literal credential, email, token, cookie, or canary. Use symbolic slots only:
$ref(mint:secret:<handle>), $ref(mint:email:<handle>), $ref(mint:canary:<tenant>:<slug>), $ref(capture:<name>),
$ref(ext:<name>), $ref(smtp_link:<name>), $ref(origin:<service>), $ref(cookie:<name>) / $ref(cookie:<handle>:<name>).
Observations you receive show host-minted and app-issued values only as these slots or as [cookie:<name>] /
[header:<name>] / [redacted] placeholders; $ref(cookie:…) echoes a live [cookie:<name>] (double-submit CSRF).

Each turn begins with raw host facts (spend vs operator budget, elapsed vs operator timeout, last clean-room result).
Those operator limits are the only limits.`

/** Frozen system prompt (`messages[0]`). */
export function renderSeedSynthSystemPrompt(): string {
  return SYSTEM_PROMPT
}

export interface SeedSynthDossier {
  /** Operator-pinned lab inputs (the host stamps this pin into the recipe; the model never writes it). */
  readonly pin: SeedRecipe['pin']
  /** `$ref(origin:<service>)` names the recipe may target besides the base origin. */
  readonly originNames: readonly string[]
  /** Free-form operator brief (target description, persona roles to seed). */
  readonly brief: string
}

/** Frozen Turn-0 dossier (`messages[1]`). */
export function renderSeedSynthDossier(dossier: SeedSynthDossier): string {
  return JSON.stringify({
    dossier: {
      pin: dossier.pin,
      originNames: [...dossier.originNames].sort(),
      brief: dossier.brief,
    },
  })
}

/** Raw per-turn host facts (appended as a `user` message; never edits earlier messages). */
export interface SeedSynthHostFacts {
  readonly turn: number
  readonly spendUsd: number
  readonly budgetUsd: number
  readonly elapsedSec: number
  readonly timeoutSec: number
  readonly recordedStepIds: readonly string[]
  readonly verifiedPersonas: number
  readonly verifiedPrivateObjects: number
  readonly lastDriftSite: SeedDrift | null
}

export function renderSeedSynthHostFacts(facts: SeedSynthHostFacts): string {
  return JSON.stringify({ hostFacts: facts })
}
