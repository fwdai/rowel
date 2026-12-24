import { Component, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { finishSplash } from '@/lib/splash'
import AuthShell from './AuthShell'
import EmptyState from './EmptyState'
import Mascot from './Mascot'

// Says nothing of the error itself: its message can quote what was being
// rendered, and that may be a secret.
function Fallback() {
  const { t } = useTranslation()
  return (
    <AuthShell>
      <div className="flex justify-center">
        <EmptyState
          testid="error-fallback"
          mark={<Mascot state="error" />}
          title={t('Something went wrong')}
          primary={{
            label: t('Try again'),
            onClick: () => window.location.reload(),
            testid: 'error-reload-button'
          }}
        />
      </div>
    </AuthShell>
  )
}

// The app's one boundary, around its root: a render that throws leaves a way
// back to the lock screen instead of an empty window.
export default class ErrorBoundary extends Component<{ children?: ReactNode }> {
  state = { failed: false }

  static getDerivedStateFromError = () => ({ failed: true })

  // The splash still covers the window when the first render is what threw.
  componentDidCatch() {
    finishSplash()
  }

  render() {
    return this.state.failed ? <Fallback /> : this.props.children
  }
}
