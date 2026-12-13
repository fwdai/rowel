import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { WebDavLogin } from '@/api/provider'
import { useApp } from '@/store'
import { cx } from '@/utils/cx'
import Button from '../Button'
import Note from '../Note'
import TextField from '../TextField'
import { check, hasProblems, type Problems } from './validate'

interface Props {
  /** Connect with what was typed, once it passes the checks made here. */
  onConnect: (login: WebDavLogin) => void
  /** Leave the form. Left out where the screen has its own way back. */
  onCancel?: () => void
  /** Full-width buttons, as the first run's calls to action are. */
  block?: boolean
  testid?: string
}

/**
 * A WebDAV server's sign-in: the folder's address, the user name and the
 * password, in place of the consent a cloud's press opens. The same form on
 * every screen that connects an account, and what the connect is doing is
 * read off the store like any connect: waiting while it is out, and the
 * reason it failed under the fields, which keep what was typed so it can be
 * put right. The password is handed to Rust with the connect and lives here
 * only until the form goes.
 */
export default function WebDavForm({ onConnect, onCancel, block, testid = 'webdav' }: Props) {
  const { t } = useTranslation()
  const id = useId()
  const account = useApp(state => state.setupAccount)
  const mine = account.provider === 'webDav'
  const pending = mine && account.status === 'pending'
  const failure =
    mine && account.status === 'error' ? account.error || t('Something went wrong') : null

  const [login, setLogin] = useState<WebDavLogin>({ url: '', user: '', password: '' })
  const [problems, setProblems] = useState<Problems>({})

  // An edit takes back the complaint about the field it changes.
  const edit = (field: keyof WebDavLogin) => (value: string) => {
    setLogin(current => ({ ...current, [field]: value }))
    setProblems(current => ({ ...current, [field]: undefined }))
  }

  const submit = () => {
    if (pending) return
    const found = check(t, login)
    setProblems(found)
    if (hasProblems(found)) return
    onConnect({ ...login, url: login.url.trim() })
  }

  return (
    <div data-testid={testid} className="flex flex-col gap-4">
      <Note>
        {t(
          'The WebDAV address of a folder on your server. Rowel keeps its encrypted files in a Rowel folder inside it.'
        )}
      </Note>
      <TextField
        id={`${id}-url`}
        label={t('Folder address')}
        type="url"
        inputMode="url"
        placeholder="https://cloud.example.com/remote.php/dav/files/alex/"
        value={login.url}
        problem={problems.url}
        disabled={pending}
        autoFocus
        testid={`${testid}-url`}
        onChange={edit('url')}
        onEnter={submit}
      />
      <TextField
        id={`${id}-user`}
        label={t('Username')}
        type="text"
        value={login.user}
        problem={problems.user}
        disabled={pending}
        testid={`${testid}-user`}
        onChange={edit('user')}
        onEnter={submit}
      />
      <TextField
        id={`${id}-password`}
        label={t('Password')}
        type="password"
        value={login.password}
        hint={t('If your server makes app passwords, use one here.')}
        problem={problems.password}
        disabled={pending}
        testid={`${testid}-password`}
        onChange={edit('password')}
        onEnter={submit}
      />
      {failure && (
        <div role="alert">
          <Note tone="bad" testid={`${testid}-error`}>
            {failure}
          </Note>
        </div>
      )}
      {/* Connect first, for the keyboard and on top of a stack; beside
          Cancel it sits on the right, where a dialog's answer does. */}
      <div
        className={cx(
          'flex gap-2',
          block ? 'flex-col' : 'flex-row-reverse flex-wrap justify-start max-md:flex-col'
        )}
      >
        <Button
          size="lg"
          block={block}
          loading={pending}
          testid={`${testid}-connect`}
          onClick={submit}
        >
          {t('Connect')}
        </Button>
        {onCancel && (
          <Button
            variant="pale"
            size="lg"
            block={block}
            testid={`${testid}-cancel`}
            onClick={onCancel}
          >
            {t('Cancel')}
          </Button>
        )}
      </div>
    </div>
  )
}
