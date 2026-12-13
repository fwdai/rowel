import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import { FieldsProvider } from '@/components/elements/fields'
import type { EntryDraft } from '@/kinds/draft'
import Token from './Token'

const edit = (tokenUrl: string) => {
  const entry: EntryDraft = { type: 'apikey', title: 'Coupler.io', tokenUrl }
  render(
    <FieldsProvider value={{ entry, set: vi.fn(), attempted: true }}>
      <Token />
    </FieldsProvider>
  )
}

describe('how a key mints tokens, editing', () => {
  it('offers the three rows for every key, the client secret behind an eye', () => {
    edit('')
    expect(screen.getByRole('textbox', { name: 'Token URL' })).toBeInTheDocument()
    expect(screen.getByRole('textbox', { name: 'Client ID' })).toBeInTheDocument()
    expect(screen.getByRole('textbox', { name: 'Client secret' })).toBeInTheDocument()
    expect(screen.getByTestId('reveal-clientSecret')).toBeInTheDocument()
    expect(screen.queryByText('Not an HTTPS address')).toBeNull()
  })

  // The refresh token is exchanged over HTTPS alone.
  it('says so at the box when the endpoint is not HTTPS', () => {
    edit('http://auth.coupler.io/oauth/token')
    expect(screen.getByText('Not an HTTPS address')).toBeInTheDocument()
  })
})
