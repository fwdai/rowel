import { describe, it, expect } from 'vitest'
import { render, screen, within } from '@testing-library/react'
import AuditList from '@/components/Main/Body/List/Audit'
import AuditAside from '@/components/Main/Body/Aside/Audit'
import type { Audit } from '@/api/tools'
import { setPref, usePrefs } from '@/store'
import { resetStores, withEntries, loginMeta } from './utils'

const audit: Audit = {
  l1: { score: 0, isWeak: true, isRepeating: false, breached: false, breachCount: 0 },
  l2: { score: 2, isWeak: false, isRepeating: true, breached: true, breachCount: 3 }
}

const seed = () =>
  withEntries(
    [loginMeta({ id: 'l1', title: 'Weakling' }), loginMeta({ id: 'l2', title: 'Reuser' })],
    audit
  )

describe('Audit list', () => {
  it('groups entries by weakness and reuse', () => {
    seed()
    render(<AuditList />)
    expect(screen.getByText('Weak')).toBeInTheDocument()
    expect(screen.getByText('Weakling')).toBeInTheDocument()
    expect(screen.getByText('Reused')).toBeInTheDocument()
    expect(screen.getByText('Reuser')).toBeInTheDocument()
  })

  it('hides breached results until the breach check is enabled', () => {
    seed()
    render(<AuditList />)
    expect(screen.queryByText('Breached')).not.toBeInTheDocument()
  })

  it('shows breached results when the breach check is enabled', () => {
    seed()
    setPref('breachCheck', true)
    render(<AuditList />)
    expect(screen.getByText('Breached')).toBeInTheDocument()
    setPref('breachCheck', false)
  })

  it('shows a loading state before results arrive', () => {
    withEntries([loginMeta()])
    render(<AuditList />)
    expect(screen.getByText('Loading Results..')).toBeInTheDocument()
  })
})

describe('Audit aside', () => {
  it('renders the score and counts', () => {
    seed()
    render(<AuditAside />)
    expect(screen.getByText('Password Audit')).toBeInTheDocument()
    expect(screen.getByText('Overall Score')).toBeInTheDocument()
  })

  // The dial numeral is on a 0-10 scale with one decimal — always one, or the
  // numeral changes width as the vault improves.
  it('always shows the score to one decimal', () => {
    seed()
    render(<AuditAside />)
    expect(screen.getByTestId('audit-score')).toHaveTextContent('0.0')

    resetStores()
    withEntries([loginMeta()], {
      l1: { score: 4, isWeak: false, isRepeating: false, breached: false }
    })
    render(<AuditAside />)
    expect(screen.getAllByTestId('audit-score')[1]).toHaveTextContent('10.0')
  })

  const breachedStat = () =>
    within(screen.getByTestId('audit-stat-breached')).getByTestId('audit-stat-value')

  // Monitoring on, every lookup failed (offline): nothing was checked, so
  // there is no breach count to give rather than a clean 0.
  it('gives no breach count while the lookups have not answered', () => {
    usePrefs.setState({ breachCheck: true })
    withEntries([loginMeta({ id: 'l1' }), loginMeta({ id: 'l2' })], {
      l1: { score: 4, isWeak: false, isRepeating: false, breached: false },
      l2: { score: 4, isWeak: false, isRepeating: false, breached: false }
    })
    render(<AuditAside />)
    expect(breachedStat()).toHaveTextContent('—')
    expect(breachedStat()).not.toHaveTextContent('0')
  })

  it('counts the breaches found even where other lookups failed', () => {
    usePrefs.setState({ breachCheck: true })
    withEntries([loginMeta({ id: 'l1' }), loginMeta({ id: 'l2' }), loginMeta({ id: 'l3' })], {
      l1: { score: 4, isWeak: false, isRepeating: false, breached: true, breachCount: 12 },
      l2: { score: 4, isWeak: false, isRepeating: false, breached: false },
      l3: { score: 4, isWeak: false, isRepeating: false, breached: false, breachCount: 0 }
    })
    render(<AuditAside />)
    expect(breachedStat()).toHaveTextContent('1')
  })

  it('counts zero breaches once every lookup has answered', () => {
    usePrefs.setState({ breachCheck: true })
    withEntries([loginMeta({ id: 'l1' })], {
      l1: { score: 4, isWeak: false, isRepeating: false, breached: false, breachCount: 0 }
    })
    render(<AuditAside />)
    expect(breachedStat()).toHaveTextContent('0')
  })
})
