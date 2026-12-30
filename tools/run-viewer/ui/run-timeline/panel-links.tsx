/**
 * Links inside a step's details, which open in the same side panel. Relative and with untyped search, because the typed
 * links know the addresses of Kovo's own web app only.
 */
import { Link } from '@tanstack/react-router'
import type { ReactNode } from 'react'

function PanelLink({ change, children }: { change: object; children: ReactNode }) {
  return (
    <Link
      to="."
      search={(previous: object) => ({ ...previous, ...change })}
      replace
      resetScroll={false}
      className="text-accent-text no-underline hover:underline"
    >
      {children}
    </Link>
  )
}

/** Another step. A chat under the panel stays, so that "Back to chat" still finds it. */
export const StepLink = ({ stepId, children }: { stepId: string; children: ReactNode }) => (
  <PanelLink change={{ step: stepId }}>{children}</PanelLink>
)

/** An agent's chat, in place of the step. */
export const AgentLink = ({ agentId, children }: { agentId: string; children: ReactNode }) => (
  <PanelLink change={{ agent: agentId, turn: undefined, part: undefined, step: undefined }}>{children}</PanelLink>
)
