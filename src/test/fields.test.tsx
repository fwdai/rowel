import { describe, it, expect, beforeEach, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import Show from '@/components/Main/Body/Aside/Show'
import type { Entry, ExtraField, LoginEntry, Passkey } from '@/api/types'
import { setPrefill } from '@/store'
import { loginEntry, loginMeta } from './utils'
import { calls, mockCommand } from './ipc'
import { toEntryMeta } from './meta'

const input = (name: string) =>
  document.querySelector<HTMLInputElement>(`input[name="${name}"]`)!

beforeEach(() => {
  vi.clearAllMocks()
  mockCommand('save_entry', ({ entry }) => toEntryMeta(entry as Entry))
})

// One behaviour per type-aware field: the thing that field knows and a plain
// text box doesn't.
describe('Type-aware fields', () => {
  // Every editor input is reachable by the name the row shows, so a screen
  // reader (and a test) can name what it is typing into.
  it('names its inputs after their labels', async () => {
    render(<Show type="login" editing />)

    expect(screen.getByLabelText('Password')).toBe(input('password'))
    expect(screen.getByLabelText('Username')).toBe(input('username'))
    // The label is the translated one the row shows, not the draft key.
    expect(screen.getByLabelText('URL')).toBe(input('website'))
    expect(screen.getByLabelText('Email')).toBe(input('email'))
    expect(screen.getByLabelText('One-time code')).toBe(input('otp'))
  })

  // The code is a row of the card like the password it goes with, in both
  // modes and whether or not there is one yet: no verb to press first, and no
  // panel of its own for the box to move into.
  it('keeps the one-time code as a plain row of the card, under the password', async () => {
    mockCommand('reveal_entry', () => loginEntry())
    render(<Show entry={loginMeta()} editing />)

    // The editor mounts once the reveal lands.
    await waitFor(() => expect(input('username')).not.toBeNull())
    expect(input('otp')).not.toBeNull()
    expect(input('password').closest('.rounded-lg')).toContainElement(input('otp'))
    const names = Array.from(document.querySelectorAll<HTMLInputElement>('input[name]')).map(
      box => box.name
    )
    expect(names.indexOf('otp')).toBe(names.indexOf('password') + 1)
  })

  it('names a full-bleed note body, which has no label column', () => {
    render(<Show type="note" editing />)

    expect(screen.getByLabelText('Note')).toBe(
      document.querySelector('textarea[name="note"]')
    )
  })

  it('gives a URL the scheme the user left out', async () => {
    render(<Show type="login" editing />)
    await userEvent.type(input('website'), 'example.com')
    // Normalization lands on blur, so the caret is never fighting the cursor.
    expect(input('website').value).toBe('example.com')

    await userEvent.tab()
    expect(input('website').value).toBe('https://example.com')
  })

  it('leaves a URL that already has a scheme alone', async () => {
    render(<Show type="login" editing />)
    await userEvent.type(input('website'), 'http://intranet')
    await userEvent.tab()
    expect(input('website').value).toBe('http://intranet')
  })

  it('says so inline when an email is not one, once the box has been left', async () => {
    render(<Show type="login" editing />)
    // Half an address is not a wrong one: nothing is said while it is typed.
    await userEvent.type(input('email'), 'me@example')
    expect(screen.queryByText('Not an email address')).not.toBeInTheDocument()

    await userEvent.tab()
    expect(screen.getByText('Not an email address')).toBeInTheDocument()

    // Having complained, the row follows the fix as it is typed.
    await userEvent.type(input('email'), '.com')
    expect(screen.queryByText('Not an email address')).not.toBeInTheDocument()
  })

  it('refuses to save a login whose email is not one', async () => {
    render(<Show type="login" editing />)
    await userEvent.type(input('title'), 'Acme')
    await userEvent.type(input('username'), 'octocat')
    await userEvent.type(input('password'), 'hunter2')
    await userEvent.type(input('email'), 'me@example')

    await userEvent.click(screen.getByText('Save'))

    expect(calls('save_entry')).toHaveLength(0)
    expect(screen.getByText('Not an email address')).toBeInTheDocument()
  })

  it('groups a card number as it is typed and names the network', async () => {
    render(<Show type="card" editing />)
    await userEvent.type(input('number'), '4111111111111111')

    expect(input('number').value).toBe('4111 1111 1111 1111')
    // On the card, and on the header's tile beside the title, as it is read.
    expect(screen.getAllByLabelText('visa')).toHaveLength(2)
  })

  it('splits the one MM/YY box back into the month and year the vault stores', async () => {
    render(<Show type="card" editing />)
    await userEvent.type(input('title'), 'Visa')
    await userEvent.type(input('number'), '4111111111111111')
    await userEvent.type(input('expiry'), '1230')
    await userEvent.type(input('cvc'), '123')

    expect(input('expiry').value).toBe('12/30')

    await userEvent.click(screen.getByText('Save'))
    expect(calls('save_entry')).toContainEqual(
      { entry: expect.objectContaining({ month: '12', year: '30' }) }
    )
  })

  it('says so when only half of the MM/YY box has been typed', async () => {
    render(<Show type="card" editing />)
    await userEvent.type(input('title'), 'Visa')
    await userEvent.type(input('number'), '4111111111111111')
    await userEvent.type(input('cvc'), '123')
    await userEvent.type(input('expiry'), '12')

    await userEvent.click(screen.getByText('Save'))

    // The box is not empty, so only the pair-aware check can complain — and
    // without it the refusal to save was silent.
    expect(screen.getByText('Required')).toBeInTheDocument()
    expect(calls('save_entry')).toHaveLength(0)
  })

  // The identity form is cut from its document's template, so the rows on
  // screen are the document's. Which document was settled by the add picker
  // before the form opened; its answer rides in on the vault's prefill.
  it('renders the rows the chosen document has, and only those', () => {
    render(<Show type="identity" editing />)

    // Nothing chosen: a passport, the document the defaults start from.
    expect(screen.getByTestId('identity-doc-type')).toHaveTextContent('Passport')
    expect(screen.getByLabelText('Holder')).toBe(input('name'))
    expect(screen.getByLabelText('Number')).toBe(input('number'))
    expect(screen.getByLabelText('Nationality')).toBe(input('nationality'))
    expect(screen.getByLabelText('Personal no.')).toBe(input('personal_number'))
  })

  it('cuts the form to the document the picker chose', () => {
    setPrefill({ doc_type: 'driver_license' })
    render(<Show type="identity" editing />)

    expect(screen.getByTestId('identity-doc-type')).toHaveTextContent('Driver license')
    // A licence has neither, and says so by not offering them.
    expect(screen.queryByLabelText('Nationality')).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Personal no.')).not.toBeInTheDocument()
    expect(screen.getByLabelText('Number')).toBe(input('number'))
    // No switch: the document is not changed from inside its own form.
    expect(screen.queryByTestId('identity-doc-type-trigger')).not.toBeInTheDocument()
  })

  it('saves the document type the picker chose', async () => {
    setPrefill({ doc_type: 'driver_license' })
    render(<Show type="identity" editing />)
    await userEvent.type(input('title'), 'Ada')
    await userEvent.type(input('name'), 'ADA LOVELACE')
    await userEvent.type(input('number'), 'X1234567')
    await userEvent.type(input('country'), 'GBR')
    await userEvent.type(input('expiry_date'), '06/01/2035')

    await userEvent.click(screen.getByText('Save'))

    expect(calls('save_entry')).toContainEqual({
      entry: expect.objectContaining({
        type: 'identity',
        doc_type: 'driver_license',
        number: 'X1234567'
      })
    })
  })

  it('stores a date as ISO and reads it back in the user’s pattern', async () => {
    render(<Show type="identity" editing />)
    await userEvent.type(input('title'), 'Ada')
    await userEvent.type(input('name'), 'ADA LOVELACE')
    await userEvent.type(input('number'), 'X1234567')
    await userEvent.type(input('country'), 'GBR')
    await userEvent.type(input('expiry_date'), '6/1/2035')

    // Normalization lands on blur, like the URL row's.
    await userEvent.tab()
    expect(input('expiry_date').value).toBe('06/01/2035')

    await userEvent.click(screen.getByText('Save'))
    expect(calls('save_entry')).toContainEqual(
      { entry: expect.objectContaining({ expiry_date: '2035-06-01' }) }
    )
  })

  // ⌘⏎ saves with the caret still in the box: what is stored is what leaving
  // the box would have stored.
  it('stores a date ISO when saved from inside the box, without leaving it first', async () => {
    render(<Show type="identity" editing />)
    await userEvent.type(input('title'), 'Ada')
    await userEvent.type(input('name'), 'ADA LOVELACE')
    await userEvent.type(input('number'), 'X1234567')
    await userEvent.type(input('country'), 'GBR')
    await userEvent.type(input('expiry_date'), '6/1/2035')
    await userEvent.keyboard('{Meta>}{Enter}{/Meta}')

    expect(calls('save_entry')).toContainEqual({
      entry: expect.objectContaining({ expiry_date: '2035-06-01' })
    })
  })

  it('takes an otpauth:// link and keeps only the secret inside it', async () => {
    render(<Show type="login" editing />)
    await userEvent.click(input('otp'))
    await userEvent.paste('otpauth://totp/Acme:me@acme.io?secret=JBSWY3DPEHPK3PXP&issuer=Acme')
    await userEvent.tab()

    expect(input('otp').value).toBe('JBSWY3DPEHPK3PXP')
    expect(calls('generate_otp')).toContainEqual({ secret: 'JBSWY3DPEHPK3PXP' })
    expect(screen.queryByText('Not a one-time-password secret')).not.toBeInTheDocument()
  })

  it('refuses an OTP secret it cannot read', async () => {
    render(<Show type="login" editing />)
    await userEvent.type(input('otp'), 'not-a-secret')
    expect(screen.queryByText('Not a one-time-password secret')).not.toBeInTheDocument()

    await userEvent.tab()
    expect(screen.getByText('Not a one-time-password secret')).toBeInTheDocument()
    expect(calls('generate_otp')).toHaveLength(0)
  })

  // A pre-redesign vault can hold something `otpSecret` cannot read. The
  // backend would reject it too, so there is no code to offer and no panel.
  it('shows no dial for a stored secret it cannot read', async () => {
    mockCommand('reveal_entry', () => loginEntry({ otp: 'legacy-garbage' }))
    render(<Show entry={loginMeta()} />)

    await waitFor(() => expect(screen.getByTestId('entry-value-username')).toBeInTheDocument())
    expect(screen.queryByLabelText('Copy code')).not.toBeInTheDocument()
    expect(calls('generate_otp')).toHaveLength(0)
  })

  // Reading, the code is a row under the password — its value the copy
  // control, as every row's is, and how long it has left a ring in the rail.
  // The editor's live preview offers no copy: while typing, the code only
  // proves the secret works.
  it('reads the code as a row that copies when pressed', async () => {
    mockCommand('generate_otp', () => ({ code: '123456', time: 25 }))
    mockCommand('reveal_entry', () => loginEntry({ otp: 'JBSWY3DPEHPK3PXP' }))
    render(<Show entry={loginMeta()} />)

    const code = await screen.findByTestId('entry-value-otp')
    expect(code).toHaveTextContent('123 456')
    expect(screen.getByLabelText('One-time code · Copy')).toBe(code)
    expect(screen.getByTestId('otp-countdown')).toHaveAttribute('aria-label', 'refreshes in 25s')
    expect(screen.queryByLabelText('Copy code')).not.toBeInTheDocument()

    await userEvent.click(code)
    expect(calls('copy_to_clipboard')[0]).toMatchObject({ value: '123456' })
  })

  it('offers no copy on the editor preview', async () => {
    mockCommand('generate_otp', () => ({ code: '123456', time: 25 }))
    mockCommand('reveal_entry', () => loginEntry({ otp: 'JBSWY3DPEHPK3PXP' }))
    render(<Show entry={loginMeta()} editing />)

    // The proof the secret parses is the ring in the rail, as when read; the
    // code itself is not on the editor to be taken.
    expect(await screen.findByTestId('otp-countdown')).toBeInTheDocument()
    expect(screen.queryByText('123 456')).not.toBeInTheDocument()
    expect(screen.queryByLabelText('Copy code')).not.toBeInTheDocument()
  })

  it('previews the live code for a secret that is already saved', async () => {
    mockCommand('generate_otp', () => ({ code: '123456', time: 25 }))
    mockCommand('reveal_entry', () => loginEntry({ otp: 'JBSWY3DPEHPK3PXP' }))
    render(<Show entry={loginMeta()} editing />)

    await waitFor(() => expect(input('otp').value).toBe('JBSWY3DPEHPK3PXP'))
    expect(await screen.findByTestId('otp-countdown')).toHaveAttribute(
      'aria-label',
      'refreshes in 25s'
    )
  })

  // The draft is seeded from the reveal, so an editor offered before the reveal
  // lands takes typing it is about to throw away.
  it('offers no editor until an existing entry has been decrypted', async () => {
    let resolveReveal: (entry: ReturnType<typeof loginEntry>) => void = () => {}
    mockCommand('reveal_entry', () => new Promise(resolve => {
        resolveReveal = resolve
      }))
    render(<Show entry={loginMeta()} editing />)

    expect(document.querySelector('input[name="title"]')).toBeNull()

    resolveReveal(loginEntry())
    await waitFor(() => expect(input('title').value).toBe('Google'))

    await userEvent.type(input('title'), '!')
    expect(input('title').value).toBe('Google!')
  })

  // The e2e suite opens the generator through this link; a testid survives a
  // rewording of the label, which matching on its text did not.
  it('marks the generator link with a testid', () => {
    render(<Show type="login" editing />)
    expect(screen.getByTestId('generate-password-link')).toBeInTheDocument()
  })

  it('counts a recent rotation as a duration', async () => {
    const threeHoursAgo = new Date(Date.now() - 3 * 60 * 60 * 1000).toISOString()
    mockCommand('reveal_entry', () => loginEntry({ password_updated_at: threeHoursAgo }))
    render(<Show entry={loginMeta()} editing />)

    expect(await screen.findByText('Changed 3h ago')).toBeInTheDocument()
  })

  // Past a week the duration runs out; a date belongs in its own sentence and
  // not inside "Changed ... ago".
  it('names the date once the rotation is older than a week', async () => {
    const longAgo = new Date(Date.now() - 120 * 24 * 60 * 60 * 1000).toISOString()
    mockCommand('reveal_entry', () => loginEntry({ password_updated_at: longAgo }))
    render(<Show entry={loginMeta()} editing />)

    const stamp = await screen.findByText(/^Changed /)
    expect(stamp.textContent).toMatch(/^Changed on /)
  })

  it('rates the password being typed', async () => {
    render(<Show type="login" editing />)
    await userEvent.type(input('title'), 'Acme')
    await userEvent.type(input('username'), 'octocat')
    await userEvent.type(input('password'), 'correct horse battery staple')

    // The strength meter is debounced through a timeout.
    expect(await screen.findByText('Very strong')).toBeInTheDocument()
    // The stamp belongs to the saved password, and the core writes it.
    expect(screen.queryByText('Changed just now')).not.toBeInTheDocument()
  })

  // The rotation stamp is the core's to move (`Entry::record_password_change`),
  // so a save sends the password and leaves the stamp as it was revealed —
  // whether the password changed or not.
  it('leaves the rotation stamp to the core', async () => {
    const stamp = '2024-01-01T00:00:00.000Z'
    mockCommand('reveal_entry', () => loginEntry({ password_updated_at: stamp }))
    render(<Show entry={loginMeta()} editing />)

    await waitFor(() => expect(input('password').value).toBe('secret'))
    await userEvent.type(input('password'), '2')

    await userEvent.click(screen.getByText('Save'))
    expect(calls('save_entry')).toContainEqual({
      entry: expect.objectContaining({ password: 'secret2', password_updated_at: stamp })
    })
  })
})

const PASSKEY: Passkey = {
  credentialId: 'Y3JlZDE',
  rpId: 'acme.test',
  rpName: 'Acme',
  userHandle: 'dWgx',
  userName: 'alice@acme.test',
  userDisplayName: 'Alice',
  counter: 0,
  createdAt: '2024-02-01T00:00:00.000Z'
}

const passkeyLogin = (passkeys: Passkey[] = [PASSKEY]) =>
  loginEntry({ passkeys }) as LoginEntry

describe('Passkeys on a login', () => {
  it('identifies each passkey by its site and account', async () => {
    mockCommand('reveal_entry', () => passkeyLogin())
    render(<Show entry={loginMeta()} />)

    expect(await screen.findByText('Passkeys')).toBeInTheDocument()
    // The site's own name, not the bare rpId, when it has one.
    expect(screen.getByText('Acme')).toBeInTheDocument()
    expect(screen.getByText(/alice@acme\.test/)).toBeInTheDocument()
  })

  it('falls back to the relying-party id when the site named itself nothing', async () => {
    mockCommand('reveal_entry', () => passkeyLogin([{ ...PASSKEY, rpName: undefined }]))
    render(<Show entry={loginMeta()} />)

    expect(await screen.findByText('acme.test')).toBeInTheDocument()
  })

  // The private key never leaves Rust (see `Passkey` in `@/api/types`), and the
  // handle and credential id name the credential to the site and to nobody
  // else. Neither has any business on screen — or on a clipboard, so no row
  // offers a copy button either.
  it('never puts the user handle or credential id on screen', async () => {
    mockCommand('reveal_entry', () => passkeyLogin())
    const { container } = render(<Show entry={loginMeta()} />)

    await screen.findByText('Passkeys')
    const rendered = container.textContent ?? ''
    expect(rendered).not.toContain(PASSKEY.userHandle)
    expect(rendered).not.toContain(PASSKEY.credentialId)
  })

  it('shows nothing at all for a login with no passkeys', async () => {
    mockCommand('reveal_entry', () => loginEntry())
    render(<Show entry={loginMeta()} />)

    await screen.findByTestId('entry-value-username')
    expect(screen.queryByText('Passkeys')).not.toBeInTheDocument()
  })

  it('drops one from the draft when its remove button is pressed', async () => {
    const other = { ...PASSKEY, credentialId: 'Y3JlZDI', rpName: 'Beta' }
    mockCommand('reveal_entry', () => passkeyLogin([PASSKEY, other]))
    render(<Show entry={loginMeta()} editing />)

    await screen.findByText('Acme')
    await userEvent.click(screen.getAllByTitle('Remove passkey')[0])

    // Gone from the pane, and gone from what a save would send.
    expect(screen.queryByText('Acme')).not.toBeInTheDocument()
    expect(screen.getByText('Beta')).toBeInTheDocument()

    await userEvent.click(screen.getByText('Save'))
    expect(calls('save_entry')).toContainEqual(
      { entry: expect.objectContaining({ passkeys: [other] }) }
    )
  })

  it('offers no remove button while reading', async () => {
    mockCommand('reveal_entry', () => passkeyLogin())
    render(<Show entry={loginMeta()} />)

    await screen.findByText('Passkeys')
    expect(screen.queryByTitle('Remove passkey')).not.toBeInTheDocument()
  })

  // A passkey IS the credential, so the password row stops demanding one —
  // both in the complaint it shows and in what the save lets through.
  it('saves a passkey-only login with no password', async () => {
    mockCommand('reveal_entry', () => passkeyLogin() as LoginEntry & { password: string })
    render(<Show entry={loginMeta()} editing />)

    await screen.findByText('Acme')
    await userEvent.clear(input('password'))
    await userEvent.click(screen.getByText('Save'))

    expect(screen.queryByText('Required')).not.toBeInTheDocument()
    expect(calls('save_entry')).toContainEqual(
      { entry: expect.objectContaining({ password: '' }) }
    )
  })
})

// Free-form label/value pairs. Every kind renders them; the block itself knows
// nothing about the kind it renders for, so it is tested through the identity
// form.
const identityMeta = () =>
  loginMeta({ id: 'i1', type: 'identity', title: 'UK Passport', urlHost: '' })

const identityEntry = (extra?: ExtraField[]): Entry =>
  ({
    id: 'i1',
    type: 'identity',
    title: 'UK Passport',
    doc_type: 'passport',
    name: 'ADA LOVELACE',
    number: 'X1234567',
    country: 'GBR',
    nationality: '',
    birth_date: '',
    sex: '',
    issue_date: '',
    expiry_date: '2035-06-01',
    authority: '',
    categories: '',
    color: '',
    personal_number: '',
    note: '',
    portrait: '',
    tags: [],
    ...(extra ? { extra } : {})
  }) as Entry

const savedDraft = () => calls('save_entry')[0].entry as Entry

describe('Custom fields', () => {
  it('reads one row per pair, with the label the user wrote', async () => {
    mockCommand('reveal_entry', () => (identityEntry([
        { label: 'Categories', value: 'B, BE' },
        { label: 'Blood type', value: 'O+' }
      ])))
    render(<Show entry={identityMeta()} />)

    expect(await screen.findByTestId('entry-extra-label-0')).toHaveTextContent('Categories')
    expect(screen.getByTestId('entry-extra-value-0')).toHaveTextContent('B, BE')
    expect(screen.getByTestId('entry-extra-label-1')).toHaveTextContent('Blood type')
    // A value is the copy control, like any other row's.
    await userEvent.click(screen.getByTestId('entry-extra-value-0'))
    expect(calls('copy_to_clipboard')).toContainEqual(
      expect.objectContaining({ value: 'B, BE' })
    )
  })

  it('shows nothing at all when the entry has no extra fields', async () => {
    mockCommand('reveal_entry', () => identityEntry())
    render(<Show entry={identityMeta()} />)

    await screen.findByTestId('entry-value-name')
    expect(screen.queryByTestId('entry-extra-label-0')).not.toBeInTheDocument()
  })

  // A blank row is the editor's own scaffolding, so reading skips it — an empty
  // row on a read view explains nothing.
  it('skips a blank row while reading', async () => {
    mockCommand('reveal_entry', () => (identityEntry([
        { label: '', value: '' },
        { label: 'Blood type', value: 'O+' }
      ])))
    render(<Show entry={identityMeta()} />)

    expect(await screen.findByTestId('entry-extra-label-0')).toHaveTextContent('Blood type')
    expect(screen.queryByTestId('entry-extra-label-1')).not.toBeInTheDocument()
  })

  it('appends a row, takes a label and a value, and saves the pair', async () => {
    mockCommand('reveal_entry', () => identityEntry())
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('name').value).toBe('ADA LOVELACE'))
    await userEvent.click(screen.getByTestId('add-extra-field'))
    await userEvent.type(input('extra-label-0'), 'Categories')
    await userEvent.type(input('extra-value-0'), 'B, BE')

    await userEvent.click(screen.getByText('Save'))
    expect(savedDraft()).toEqual(
      expect.objectContaining({ extra: [{ label: 'Categories', value: 'B, BE' }] })
    )
  })

  it('drops the row whose remove button is pressed', async () => {
    mockCommand('reveal_entry', () => (identityEntry([
        { label: 'Categories', value: 'B, BE' },
        { label: 'Blood type', value: 'O+' }
      ])))
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-0').value).toBe('B, BE'))
    await userEvent.click(screen.getByTestId('remove-extra-0'))

    expect(input('extra-value-0').value).toBe('O+')
    expect(document.querySelector('input[name="extra-value-1"]')).toBeNull()

    await userEvent.click(screen.getByText('Save'))
    expect(savedDraft()).toEqual(
      expect.objectContaining({ extra: [{ label: 'Blood type', value: 'O+' }] })
    )
  })

  it('edits a stored value in place', async () => {
    mockCommand('reveal_entry', () => identityEntry([{ label: 'Blood type', value: 'O+' }]))
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-0').value).toBe('O+'))
    await userEvent.clear(input('extra-value-0'))
    await userEvent.type(input('extra-value-0'), 'A-')

    await userEvent.click(screen.getByText('Save'))
    expect(savedDraft()).toEqual(
      expect.objectContaining({ extra: [{ label: 'Blood type', value: 'A-' }] })
    )
  })

  // Enter is inert in the editor (only ⌘⏎ saves), so the last row spends it on
  // the next one — a list of fields is filled without reaching for the mouse.
  it('adds a row on Enter in the last value box', async () => {
    mockCommand('reveal_entry', () => identityEntry([{ label: 'Categories', value: 'B, BE' }]))
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-0').value).toBe('B, BE'))
    await userEvent.type(input('extra-value-0'), '{Enter}')

    expect(input('extra-value-1')).toBeInTheDocument()
    // Only the last row appends, and that is now the new one.
    await userEvent.type(input('extra-value-0'), '{Enter}')
    expect(document.querySelector('input[name="extra-value-2"]')).toBeNull()
  })

  // An entry the user never gave an extra field has to stay without one, so a
  // row that was added and left alone is not something the vault ever sees.
  it('sends no extra key when every row is blank', async () => {
    mockCommand('reveal_entry', () => identityEntry())
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('name').value).toBe('ADA LOVELACE'))
    await userEvent.click(screen.getByTestId('add-extra-field'))
    await userEvent.click(screen.getByTestId('add-extra-field'))

    await userEvent.click(screen.getByText('Save'))
    expect('extra' in savedDraft()).toBe(false)
  })

  it('keeps the rows that say something and drops the blank ones', async () => {
    mockCommand('reveal_entry', () => identityEntry())
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('name').value).toBe('ADA LOVELACE'))
    await userEvent.click(screen.getByTestId('add-extra-field'))
    await userEvent.type(input('extra-label-0'), 'Categories')
    // Enter leaves a second row behind, untouched.
    await userEvent.type(input('extra-value-0'), '{Enter}')

    await userEvent.click(screen.getByText('Save'))
    expect(savedDraft()).toEqual(
      expect.objectContaining({ extra: [{ label: 'Categories', value: '' }] })
    )
  })

  // Most entries never get one, so the card ends on the add row alone until the
  // first row is asked for — and the row it adds takes the caret, so "Add
  // field" is followed by typing the label, not by a second tap.
  it('offers only the add action until a row is added, then focuses the new label', async () => {
    mockCommand('reveal_entry', () => identityEntry())
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('name').value).toBe('ADA LOVELACE'))
    expect(document.querySelector('input[name="extra-label-0"]')).toBeNull()

    await userEvent.click(screen.getByTestId('add-extra-field'))
    expect(input('extra-label-0')).toHaveFocus()
  })

  // The rows are the card's own, not a card of their own: the add row sits in
  // the same panel as the fixed fields, and a pair lands above it.
  it('keeps the pairs and the add row on the fixed fields’ card', async () => {
    mockCommand('reveal_entry', () => identityEntry([{ label: 'Blood type', value: 'O+' }]))
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-0').value).toBe('O+'))
    // The document's own cells are on its face; the user's pairs share the
    // note's panel beside it, with the row that adds one.
    const panel = document.querySelector('textarea[name="note"]')!.closest('.rounded-lg')!
    expect(panel).not.toContainElement(input('name'))
    expect(panel).toContainElement(input('extra-label-0'))
    expect(panel).toContainElement(screen.getByTestId('add-extra-field'))
  })

  it('masks a concealed value until it is revealed, and keeps it copyable', async () => {
    mockCommand('reveal_entry', () => identityEntry([
        { label: 'Blood type', value: 'O+' },
        { label: 'Recovery PIN', value: '8842', secret: true }
      ]))
    render(<Show entry={identityMeta()} />)

    const value = await screen.findByTestId('entry-extra-value-1')
    expect(value).not.toHaveTextContent('8842')
    // A plain one has nothing to reveal.
    expect(screen.getByTestId('entry-extra-value-0')).toHaveTextContent('O+')
    expect(screen.queryByTestId('reveal-extra-0')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('reveal-extra-1'))
    expect(value).toHaveTextContent('8842')
    await userEvent.click(screen.getByTestId('reveal-extra-1'))
    expect(value).not.toHaveTextContent('8842')
  })

  // An older build's conceal button set the flag and left the type an import
  // gave the field. Such a field is a secret: masked until revealed, with a
  // secret's sigil and no link to open, whatever type it also carries.
  it('masks a concealed field whatever type it also carries', async () => {
    mockCommand('reveal_entry', () =>
      identityEntry([
        { label: 'Portal', value: 'https://vault.example/s3cret', type: 'url', secret: true },
        { label: 'Born', value: '1990-02-03', type: 'date', secret: true }
      ])
    )
    render(<Show entry={identityMeta()} />)

    const portal = await screen.findByTestId('entry-extra-value-0')
    expect(portal).not.toHaveTextContent('vault.example')
    expect(screen.getByTestId('entry-extra-value-1')).not.toHaveTextContent('1990')
    expect(screen.queryByTestId('open-extra-0')).not.toBeInTheDocument()

    await userEvent.click(screen.getByTestId('reveal-extra-0'))
    expect(portal).toHaveTextContent('https://vault.example/s3cret')
  })

  it('names a concealed typed field a secret in the editor, and saves it as it came', async () => {
    const concealed = { label: 'Portal', value: 'https://vault.example', type: 'url', secret: true }
    mockCommand('reveal_entry', () => identityEntry([concealed]))
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-0').value).toBe('https://vault.example'))
    expect(screen.getByTestId('type-extra-0')).toHaveAttribute('title', 'Field type: Secret')
    await userEvent.click(screen.getByText('Save'))
    expect(savedDraft().extra).toEqual([concealed])
  })

  it('conceals a value from the editor and saves it so', async () => {
    mockCommand('reveal_entry', () => identityEntry([{ label: 'Recovery PIN', value: '8842' }]))
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-0').value).toBe('8842'))
    expect(screen.getByTestId('type-extra-0')).toHaveAttribute('title', 'Field type: Text')
    await retype(0, 'secret')
    // The box's dots are a WebKit style jsdom does not keep, so the menu's own
    // state is what can be read here.
    expect(screen.getByTestId('type-extra-0')).toHaveAttribute('title', 'Field type: Secret')

    await userEvent.click(screen.getByText('Save'))
    expect(savedDraft()).toEqual(
      expect.objectContaining({
        extra: [{ label: 'Recovery PIN', value: '8842', secret: true }]
      })
    )
  })
})

const retype = async (index: number, type: string) => {
  await userEvent.click(screen.getByTestId(`type-extra-${index}`))
  await userEvent.click(screen.getByTestId(`type-extra-${index}-${type}`))
}

const textarea = (name: string) =>
  document.querySelector<HTMLTextAreaElement>(`textarea[name="${name}"]`)!

// A field's type decides its box and its read face; the block still knows
// nothing about the kind it is drawn for, so it is tested through the
// identity form like the rest.
describe('Typed custom fields', () => {
  it('offers the seven types, the current one checked', async () => {
    mockCommand('reveal_entry', () => identityEntry([{ label: 'Member since', value: 'x' }]))
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-0').value).toBe('x'))
    await userEvent.click(screen.getByTestId('type-extra-0'))
    const items = screen.getAllByRole('menuitemradio')
    expect(items.map(item => item.textContent)).toEqual([
      'Text',
      'Secret',
      'Multiline',
      'Date',
      'URL',
      'Email',
      'Phone'
    ])
    expect(screen.getByTestId('type-extra-0-text')).toHaveAttribute('aria-checked', 'true')
  })

  // A type is how the value is drawn, never what it is: retyping keeps every
  // character, and each type is written in the one form the core reads it in.
  it('keeps the value through every change of type', async () => {
    mockCommand('reveal_entry', () => identityEntry([{ label: 'Code', value: 'A1 b2' }]))
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-0').value).toBe('A1 b2'))
    await retype(0, 'secret')
    await retype(0, 'multiline')
    expect(textarea('extra-value-0').value).toBe('A1 b2')
    await retype(0, 'phone')
    expect(input('extra-value-0').value).toBe('A1 b2')

    await userEvent.click(screen.getByText('Save'))
    expect(savedDraft().extra).toEqual([{ label: 'Code', value: 'A1 b2', type: 'phone' }])
  })

  it('stores a secret as the flag and text as neither', async () => {
    mockCommand('reveal_entry', () =>
      identityEntry([
        { label: 'A', value: '1', type: 'url' },
        { label: 'B', value: '2', type: 'date' }
      ])
    )
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-0').value).toBe('1'))
    await retype(0, 'secret')
    await retype(1, 'text')

    await userEvent.click(screen.getByText('Save'))
    expect(savedDraft().extra).toEqual([
      { label: 'A', value: '1', secret: true },
      { label: 'B', value: '2' }
    ])
  })

  // What every field written before types existed is: an edit that does not
  // touch it sends it back as it came, and a type a newer build wrote too.
  it('saves untouched fields exactly as they came, an unknown type included', async () => {
    const extra: ExtraField[] = [
      { label: 'Blood type', value: 'O+' },
      { label: 'PIN', value: '8842', secret: true },
      { label: 'Account', value: 'DE89', type: 'iban', key: 'iban' }
    ]
    mockCommand('reveal_entry', () => identityEntry(extra))
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-2').value).toBe('DE89'))
    // Drawn as text, which is all this build knows of it.
    expect(screen.getByTestId('type-extra-2')).toHaveAttribute('title', 'Field type: Text')
    await userEvent.type(input('name'), 'X')

    await userEvent.click(screen.getByText('Save'))
    expect(savedDraft().extra).toEqual(extra)
  })

  it('types a multiline value on several lines, Enter making a new line', async () => {
    mockCommand('reveal_entry', () =>
      identityEntry([{ label: 'Address', value: '1 Main St', type: 'multiline' }])
    )
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(textarea('extra-value-0').value).toBe('1 Main St'))
    await userEvent.type(textarea('extra-value-0'), '{Enter}Springfield')
    expect(document.querySelector('[name="extra-value-1"]')).toBeNull()

    await userEvent.click(screen.getByText('Save'))
    expect(savedDraft().extra).toEqual([
      { label: 'Address', value: '1 Main St\nSpringfield', type: 'multiline' }
    ])
  })

  it('reads a multiline value whole', async () => {
    mockCommand('reveal_entry', () =>
      identityEntry([{ label: 'Address', value: '1 Main St\nSpringfield', type: 'multiline' }])
    )
    render(<Show entry={identityMeta()} />)

    const value = await screen.findByTestId('entry-extra-value-0')
    expect(value.textContent).toBe('1 Main St\nSpringfield')
    expect(value.className).toContain('whitespace-pre-wrap')
  })

  // The user's pattern both ways, ISO in the vault — as a document's dates.
  it('shows a date in the user’s pattern and stores it ISO', async () => {
    mockCommand('reveal_entry', () =>
      identityEntry([{ label: 'Since', value: '2021-03-04', type: 'date' }])
    )
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-0').value).toBe('03/04/2021'))
    expect(input('extra-value-0')).toHaveAttribute('placeholder', 'MM/DD/YYYY')
    await userEvent.clear(input('extra-value-0'))
    await userEvent.type(input('extra-value-0'), '12/31/2024')
    await userEvent.tab()

    await userEvent.click(screen.getByText('Save'))
    expect(savedDraft().extra).toEqual([{ label: 'Since', value: '2024-12-31', type: 'date' }])
  })

  it('stores a date ISO when saved from inside its box, without leaving it first', async () => {
    mockCommand('reveal_entry', () =>
      identityEntry([
        { label: 'Since', value: '2021-03-04', type: 'date' },
        { label: 'Portal', value: '', type: 'url' }
      ])
    )
    render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-0').value).toBe('03/04/2021'))
    await userEvent.type(input('extra-value-1'), 'example.com')
    await userEvent.clear(input('extra-value-0'))
    await userEvent.type(input('extra-value-0'), '12/31/2024')
    await userEvent.keyboard('{Control>}{Enter}{/Control}')

    expect(savedDraft().extra).toEqual([
      { label: 'Since', value: '2024-12-31', type: 'date' },
      { label: 'Portal', value: 'https://example.com', type: 'url' }
    ])
  })

  it('reads a date in the user’s pattern, and copies it so', async () => {
    mockCommand('reveal_entry', () =>
      identityEntry([{ label: 'Since', value: '2021-03-04', type: 'date' }])
    )
    render(<Show entry={identityMeta()} />)

    const value = await screen.findByTestId('entry-extra-value-0')
    expect(value).toHaveTextContent('03/04/2021')
    await userEvent.click(value)
    expect(calls('copy_to_clipboard')).toContainEqual(
      expect.objectContaining({ value: '03/04/2021' })
    )
  })

  it('gives a URL its scheme on leaving the box, and opens it while reading', async () => {
    mockCommand('reveal_entry', () => identityEntry([{ label: 'Portal', value: '', type: 'url' }]))
    const { unmount } = render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-0')).toBeInTheDocument())
    await userEvent.type(input('extra-value-0'), 'example.com/login')
    await userEvent.tab()
    expect(input('extra-value-0').value).toBe('https://example.com/login')
    unmount()

    mockCommand('reveal_entry', () =>
      identityEntry([{ label: 'Portal', value: 'https://example.com/login', type: 'url' }])
    )
    render(<Show entry={identityMeta()} />)
    await userEvent.click(await screen.findByTestId('open-extra-0'))
    const { openUrl } = await import('@tauri-apps/plugin-opener')
    expect(openUrl).toHaveBeenCalledWith('https://example.com/login')
  })

  // The keyboard a phone brings up is the type's own.
  it('asks for the e-mail and phone keyboards, and copies both while reading', async () => {
    const extra: ExtraField[] = [
      { label: 'Mail', value: 'ada@example.com', type: 'email' },
      { label: 'Desk', value: '+44 20 7946 0000', type: 'phone' }
    ]
    mockCommand('reveal_entry', () => identityEntry(extra))
    const { unmount } = render(<Show entry={identityMeta()} editing />)

    await waitFor(() => expect(input('extra-value-0').value).toBe('ada@example.com'))
    expect(input('extra-value-0')).toHaveAttribute('type', 'email')
    expect(input('extra-value-1')).toHaveAttribute('type', 'tel')
    unmount()

    render(<Show entry={identityMeta()} />)
    await userEvent.click(await screen.findByTestId('entry-extra-value-1'))
    expect(calls('copy_to_clipboard')).toContainEqual(
      expect.objectContaining({ value: '+44 20 7946 0000' })
    )
    expect(screen.getByTestId('entry-extra-value-0')).toHaveTextContent('ada@example.com')
  })

  // Laid out by a template and never filled in, a row is the editor's to keep.
  it('reads past a template’s row that has no value', async () => {
    mockCommand('reveal_entry', () =>
      identityEntry([
        { label: 'IBAN', value: '', key: 'iban' },
        { label: 'Bank name', value: 'Lloyds', key: 'bank_name' }
      ])
    )
    render(<Show entry={identityMeta()} />)

    expect(await screen.findByTestId('entry-extra-label-0')).toHaveTextContent('Bank name')
    expect(screen.queryByTestId('entry-extra-label-1')).not.toBeInTheDocument()
  })
})

// What the read view adds to the stored values: where the document type is
// said, how long the document has left, and what the country code means.
describe('Identity read view', () => {
  // Days out rather than a fixed date, so the assertions cannot rot.
  const away = (days: number) => {
    const date = new Date()
    date.setDate(date.getDate() + days)
    return date.toISOString().slice(0, 10)
  }

  const document_ = (expiry: string) =>
    ({ ...identityEntry(), expiry_date: expiry }) as Entry

  it('names the document in the eyebrow instead of a line of its own', async () => {
    mockCommand('reveal_entry', () => identityEntry())
    render(<Show entry={identityMeta()} />)

    expect(await screen.findByTestId('entry-value-doc_type')).toHaveTextContent('Passport')
  })

  // The face captions the date "Expires", so the time left stands on its own
  // line under it rather than repeating the word.
  it('says how long the document has left', async () => {
    mockCommand('reveal_entry', () => document_(away(400)))
    render(<Show entry={identityMeta()} />)

    expect(await screen.findByText('in 1 year')).toBeInTheDocument()
  })

  it('says so once it has run out', async () => {
    mockCommand('reveal_entry', () => document_(away(-1)))
    render(<Show entry={identityMeta()} />)

    expect(await screen.findByText('Expired')).toBeInTheDocument()
  })

  // The code is what the document prints and what a click copies; the face's
  // header names the country in full beside the document's type.
  it('names the country beside its alpha-3 code', async () => {
    mockCommand('reveal_entry', () => identityEntry())
    render(<Show entry={identityMeta()} />)

    expect(await screen.findByTestId('entry-value-country')).toHaveTextContent('GBR')
    expect(screen.getByTestId('identity-doc-type').parentElement).toHaveTextContent(
      'Passport · United Kingdom'
    )
  })
})
