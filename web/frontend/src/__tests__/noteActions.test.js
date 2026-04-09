import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import {
  createNote,
  updateNote,
  deleteNote,
  restoreNote,
} from '../hooks/useNoteActions'

vi.mock('../hooks/useApi', () => ({
  apiFetch: vi.fn(),
}))

vi.mock('../components/ActionToast', () => ({
  showToast: vi.fn(),
}))

import { apiFetch } from '../hooks/useApi'
import { showToast } from '../components/ActionToast'

describe('noteActions', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  describe('createNote', () => {
    it('returns true on success', async () => {
      apiFetch.mockResolvedValue({ id: 1 })
      const result = await createNote({
        title: 'Test',
        note: 'Content',
        operator: 'user1',
        tag: 'tag1',
      })
      expect(result).toBe(true)
      expect(showToast).toHaveBeenCalledWith('Note saved')
    })

    it('returns false and toasts error when API returns error', async () => {
      apiFetch.mockResolvedValue({ error: 'bad request' })
      const result = await createNote({
        title: 'Test',
        note: 'Content',
        operator: 'user1',
        tag: 'tag1',
      })
      expect(result).toBe(false)
      expect(showToast).toHaveBeenCalledWith('bad request', 'error')
    })

    it('returns false on network failure', async () => {
      apiFetch.mockResolvedValue(null)
      const result = await createNote({
        title: 'Test',
        note: 'Content',
        operator: 'user1',
        tag: 'tag1',
      })
      expect(result).toBe(false)
      expect(showToast).toHaveBeenCalledWith('Failed to save note', 'error')
    })
  })

  describe('updateNote', () => {
    it('returns true on success', async () => {
      apiFetch.mockResolvedValue({ ok: true })
      const result = await updateNote(1, 'Updated text')
      expect(result).toBe(true)
      expect(showToast).toHaveBeenCalledWith('Note updated')
    })

    it('returns false on API error', async () => {
      apiFetch.mockResolvedValue({ error: 'update failed' })
      const result = await updateNote(1, 'Updated text')
      expect(result).toBe(false)
      expect(showToast).toHaveBeenCalledWith('update failed', 'error')
    })

    it('returns false on network failure', async () => {
      apiFetch.mockResolvedValue(null)
      const result = await updateNote(1, 'Updated text')
      expect(result).toBe(false)
      expect(showToast).toHaveBeenCalledWith('Failed to update note', 'error')
    })
  })

  describe('deleteNote', () => {
    it('returns true on success', async () => {
      apiFetch.mockResolvedValue({ deleted: true })
      const result = await deleteNote(1)
      expect(result).toBe(true)
      expect(showToast).toHaveBeenCalledWith(
        'Note deleted — click Undo to restore',
        'warning'
      )
    })

    it('returns false on failure', async () => {
      apiFetch.mockResolvedValue({ error: 'cannot delete' })
      const result = await deleteNote(1)
      expect(result).toBe(false)
      expect(showToast).toHaveBeenCalledWith('cannot delete', 'error')
    })
  })

  describe('restoreNote', () => {
    it('returns true on success', async () => {
      apiFetch.mockResolvedValue({ restored: true })
      const result = await restoreNote(1)
      expect(result).toBe(true)
      expect(showToast).toHaveBeenCalledWith('Note restored')
    })

    it('returns false on failure', async () => {
      apiFetch.mockResolvedValue({ error: 'cannot restore' })
      const result = await restoreNote(1)
      expect(result).toBe(false)
      expect(showToast).toHaveBeenCalledWith('cannot restore', 'error')
    })
  })
})
