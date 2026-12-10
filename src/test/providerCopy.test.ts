import { describe, expect, it } from 'vitest'
import { t } from '@/i18n'
import {
  connectingTo,
  restoreFrom,
  syncFailedWith,
  syncedWith,
  syncsThrough,
  syncsTo
} from '@/components/elements/providerCopy'

// A cloud is a product with a name the sentence takes as it is. A folder is
// not, and "Folder" dropped into the cloud's sentence does not read: each one
// has a folder form.
describe('copy that names where a vault syncs', () => {
  it('names a cloud by its product', () => {
    expect(connectingTo(t, 'dropbox')).toBe('Connecting to Dropbox…')
    expect(syncedWith(t, 'googleDrive')).toBe('Synced with Google Drive')
    expect(syncFailedWith(t, 'iCloud')).toBe('iCloud sync failed')
    expect(syncsThrough(t, 'dropbox', false)).toBe('Through Dropbox')
    expect(syncsThrough(t, 'dropbox', true)).toBe('Through Dropbox and nearby devices')
    expect(syncsTo(t, 'googleDrive')).toBe('Syncs to Google Drive')
    expect(restoreFrom(t, 'dropbox')).toBe('Restore from Dropbox')
  })

  it('speaks of a folder as a folder', () => {
    expect(connectingTo(t, 'folder')).toBe('Waiting for you to choose a folder…')
    expect(syncedWith(t, 'folder')).toBe('Synced with a folder')
    expect(syncFailedWith(t, 'folder')).toBe('Folder sync failed')
    expect(syncsThrough(t, 'folder', false)).toBe('Through a folder')
    expect(syncsThrough(t, 'folder', true)).toBe('Through a folder and nearby devices')
    expect(syncsTo(t, 'folder')).toBe('Syncs to a folder')
    expect(restoreFrom(t, 'folder')).toBe('Restore from a folder')
  })
})
