/** Persona sign-in check → row status pill. Labels key off the server's typed outcome, never the message text. */
import type { PersonaAuthTestOutcome } from '../../domain.ts'
import type { PersonaTestState } from './types.ts'

const PERSONA_TEST_OUTCOME_LABELS: Record<PersonaAuthTestOutcome, string> = {
  ok: 'Verified',
  inconclusive: 'Inconclusive',
  expired: 'Session expired',
  blocked: 'Blocked',
  rejected: 'Auth rejected',
  failed: 'Check failed',
  refused: 'Refused by policy',
  rate_limited: 'Rate limited',
}

/** Concise status chip label; the full server/error message renders in the tooltip and inline callout. */
export function formatPersonaTestStatusLabel(test: PersonaTestState): string {
  switch (test.status) {
    case 'testing':
      return test.message
    case 'error':
      return 'Sign-in failed'
    case 'ok':
    case 'warn':
      return PERSONA_TEST_OUTCOME_LABELS[test.outcome]
  }
}
