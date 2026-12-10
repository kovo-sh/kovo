import { Component } from 'react'
import type { ErrorInfo, ReactNode } from 'react'
import { Button } from '../ui/button.tsx'
import { StatePanel, errorMessage } from '../ui/state-panel.tsx'

export interface PanelErrorBoundaryProps {
  /** Human-readable panel name shown in the isolated recovery card. */
  panelName: string
  /** When this key changes (e.g., view or selected entity changed), the boundary auto-recovers. */
  resetKey?: string
  /** Optional entity or view identifier included in the diagnostic summary. */
  entityId?: string
  /** Optional close handler (e.g., close the right-hand inspector pane). */
  onClose?: () => void
  /** Optional error hook for diagnostics or unit tests. */
  onError?: (error: Error, componentStack: string) => void
  children: ReactNode
}

/** A caught render failure; `componentStack` arrives later via componentDidCatch. */
interface PanelFailure {
  message: string
  componentStack: string
}

interface PanelErrorBoundaryState {
  failure: PanelFailure | null
  retryNonce: number
}

/**
 * Isolated React Error Boundary for RunShell panels (`<View />` and right-hand `<aside>` panes).
 * Keeps SSE streaming, navigation, and sibling panes alive if a malformed finding/event field throws.
 * Recovery UI is the shared `StatePanel kind="error"` (collapsed diagnostics + copy with failure feedback).
 */
export class PanelErrorBoundary extends Component<PanelErrorBoundaryProps, PanelErrorBoundaryState> {
  override state: PanelErrorBoundaryState = { failure: null, retryNonce: 0 }

  static getDerivedStateFromError(error: unknown): Partial<PanelErrorBoundaryState> {
    return { failure: { message: errorMessage(error).trim() || 'Unexpected rendering error.', componentStack: '' } }
  }

  override componentDidCatch(error: Error, info: ErrorInfo): void {
    const componentStack = info.componentStack ?? ''
    this.setState(prev => (prev.failure ? { failure: { ...prev.failure, componentStack } } : null))
    this.props.onError?.(error, componentStack)
  }

  override componentDidUpdate(prevProps: PanelErrorBoundaryProps): void {
    if (this.state.failure && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ failure: null })
    }
  }

  private readonly handleReload = () => {
    this.setState(prev => ({ failure: null, retryNonce: prev.retryNonce + 1 }))
  }

  private diagnostic(failure: PanelFailure): string {
    const stack = failure.componentStack
      .split('\n')
      .map(line => line.trim())
      .filter(Boolean)
    return [
      `Panel: ${this.props.panelName}`,
      ...(this.props.entityId ? [`Entity: ${this.props.entityId}`] : []),
      `Error: ${failure.message}`,
      ...(stack.length ? [`Stack:\n${stack.join('\n')}`] : []),
    ].join('\n')
  }

  override render(): ReactNode {
    const { failure, retryNonce } = this.state
    if (!failure) {
      return (
        <div key={retryNonce} className="flex min-h-0 min-w-0 flex-1 flex-col">
          {this.props.children}
        </div>
      )
    }

    const { panelName, entityId, onClose } = this.props
    return (
      <div
        className="flex min-h-0 min-w-0 flex-1 items-center justify-center"
        data-testid="panel-error-boundary"
        data-panel-name={panelName}
      >
        <StatePanel
          kind="error"
          variant="section"
          role="alert"
          headingLevel="h2"
          title="This panel encountered an error"
          description={`${panelName}${entityId ? ` (${entityId})` : ''} failed to render. Live updates and other panels remain active.`}
          details={this.diagnostic(failure)}
          detailsLabel="Diagnostic"
          copyDetails
          action={
            <Button type="button" variant="default" data-testid="panel-error-reload" onClick={this.handleReload}>
              Reload panel
            </Button>
          }
          secondaryAction={
            onClose ? (
              <Button type="button" variant="ghost" data-testid="panel-error-close" onClick={onClose}>
                Close panel
              </Button>
            ) : undefined
          }
        />
      </div>
    )
  }
}
