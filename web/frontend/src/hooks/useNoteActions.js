/**
 * Shared note CRUD actions — used by NoteCompose, EventCard, and EventCardMenus.
 * All calls go through apiFetch for consistent timeout/retry/logging.
 */
import { apiFetch } from './useApi'
import { showToast } from '../components/ActionToast'

export async function createNote({ title, note, operator, tag, investigation_id = '' }) {
  const result = await apiFetch('/api/notes', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ title: (title || '').trim(), note: note.trim(), operator, tag, investigation_id }),
  }, { retries: 1, allowHttpError: true })
  if (result?.error) {
    showToast(result.error, 'error')
    return false
  }
  if (result !== null) {
    showToast('Note saved')
    return true
  }
  showToast('Failed to save note', 'error')
  return false
}

export async function updateNote(id, text) {
  const result = await apiFetch(`/api/notes/${id}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ note: text.trim() }),
  }, { retries: 1, allowHttpError: true })
  if (result?.error) {
    showToast(result.error, 'error')
    return false
  }
  if (result !== null) {
    showToast('Note updated')
    return true
  }
  showToast('Failed to update note', 'error')
  return false
}

export async function deleteNote(id) {
  const result = await apiFetch(`/api/notes/${id}`, {
    method: 'DELETE',
  }, { retries: 1, confirm: true, allowHttpError: true })
  if (result?.error) {
    showToast(result.error, 'error')
    return false
  }
  if (result !== null) {
    showToast('Note deleted — click Undo to restore', 'warning')
    return true
  }
  showToast('Failed to delete note', 'error')
  return false
}

export async function restoreNote(id) {
  const result = await apiFetch(`/api/notes/${id}/restore`, {
    method: 'POST',
  }, { retries: 1, confirm: true, allowHttpError: true })
  if (result?.error) {
    showToast(result.error, 'error')
    return false
  }
  if (result !== null) {
    showToast('Note restored')
    return true
  }
  showToast('Failed to restore note', 'error')
  return false
}
