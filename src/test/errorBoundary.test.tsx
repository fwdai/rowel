import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import ErrorBoundary from '@/components/elements/ErrorBoundary'

const Broken = () => {
  throw new Error('hunter2')
}

describe('ErrorBoundary', () => {
  it('renders its children while nothing throws', () => {
    render(<ErrorBoundary>content</ErrorBoundary>)

    expect(screen.getByText('content')).toBeInTheDocument()
    expect(screen.queryByTestId('error-fallback')).not.toBeInTheDocument()
  })

  it('shows a way to reload, and nothing of the error, over a child that throws', () => {
    // React reports a caught error to the console.
    const logged = vi.spyOn(console, 'error').mockImplementation(() => {})
    document.documentElement.classList.remove('splash-done')

    const { container } = render(
      <ErrorBoundary>
        <Broken />
      </ErrorBoundary>
    )

    expect(screen.getByTestId('error-fallback')).toHaveTextContent('Something went wrong')
    expect(screen.getByTestId('error-reload-button')).toBeEnabled()
    expect(container).not.toHaveTextContent('hunter2')
    // Thrown on the first render, it would otherwise sit under the splash.
    expect(document.documentElement).toHaveClass('splash-done')
    logged.mockRestore()
  })
})
