import { useUi } from '@/store'
import AssociateDialog from './AssociateDialog'
import PasskeyDialog from './PasskeyDialog'
import GrantDialog from './GrantDialog'
import FillDialog from './FillDialog'

/**
 * The one gate for every security decision the browser extension puts to the
 * user: an extension asking to connect, a page's passkey ceremony, an agent
 * asking to use a login, or a page asking for a card or an address. One
 * dialog at most, whichever kind — Rust holds one ask at a time in one slot,
 * and the store one field — and a newer ask replaces the one on screen. Each
 * dialog is keyed by its ask, so nothing typed or picked for the last one
 * carries over to the next.
 */
export default function BrowserConsent() {
  const ask = useUi(state => state.consentAsk)

  if (!ask) return null
  switch (ask.kind) {
    case 'associate':
      return <AssociateDialog key={ask.ask.id} ask={ask.ask} />
    case 'passkey':
      return <PasskeyDialog key={ask.ask.id} ask={ask.ask} />
    case 'grant':
      return <GrantDialog key={ask.ask.id} ask={ask.ask} />
    case 'fill':
      return <FillDialog key={ask.ask.id} ask={ask.ask} />
  }
}
