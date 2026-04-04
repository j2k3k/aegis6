/**
 * Investigation CRUD actions — used by InvestigationsTab, EntityActions, etc.
 * All calls go through apiFetch for consistent timeout/retry/logging.
 */
import { apiFetch } from './useApi'
import { showToast } from '../components/ActionToast'

/**
 * Create a new investigation.
 * @param {{title: string, description: string, severity: string, tags: string[]}} opts - Investigation data.
 * @returns {Promise<string|null>} Investigation ID if successful, null otherwise.
 */
export async function createInvestigation({ title, description, severity, tags }) {
  const result = await apiFetch('/api/investigations', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ title, description, severity, tags }),
  }, { retries: 1, allowHttpError: true })
  if (result?.error) {
    showToast(result.error, 'error')
    return null
  }
  if (result?.id) {
    showToast('Investigation created')
    return result.id
  }
  showToast('Failed to create investigation', 'error')
  return null
}

/**
 * Update an investigation.
 * @param {string} id - Investigation ID.
 * @param {Object} updates - Fields to update.
 * @returns {Promise<boolean>} True if successful.
 */
export async function updateInvestigation(id, updates) {
  const result = await apiFetch(`/api/investigations/${id}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(updates),
  }, { retries: 1, allowHttpError: true })
  if (result?.error) {
    showToast(result.error, 'error')
    return false
  }
  if (result !== null) {
    showToast('Investigation updated')
    return true
  }
  showToast('Failed to update investigation', 'error')
  return false
}

/**
 * Delete an investigation.
 * @param {string} id - Investigation ID.
 * @returns {Promise<boolean>} True if successful.
 */
export async function deleteInvestigation(id) {
  const result = await apiFetch(`/api/investigations/${id}`, {
    method: 'DELETE',
  }, { retries: 1, confirm: true, allowHttpError: true })
  if (result?.error) {
    showToast(result.error, 'error')
    return false
  }
  if (result !== null) {
    showToast('Investigation deleted')
    return true
  }
  showToast('Failed to delete investigation', 'error')
  return false
}

/**
 * Fetch investigation details.
 * @param {string} id - Investigation ID.
 * @param {{silent?: boolean}} [opts] - Options (silent errors).
 * @returns {Promise<Object>} Investigation object or {error}.
 */
export async function fetchInvestigationDetail(id, { silent = false } = {}) {
  const result = await apiFetch(`/api/investigations/${id}`, {
    method: 'GET',
  }, { retries: 0, allowHttpError: true, silent })
  if (result?.error) {
    if (!silent) showToast(result.error, 'error')
    return { error: result.error }
  }
  return result
}

/**
 * Add item to investigation (with auto-correlation).
 * @param {string} invId - Investigation ID.
 * @param {{item_type: string, item_id: string, item_label: string, item_data: Object, gather_correlations?: boolean}} opts - Item data.
 * @returns {Promise<Object|null>} Result object or null on failure.
 */
export async function addItemToInvestigation(invId, { item_type, item_id, item_label, item_data, gather_correlations = true }) {
  const result = await apiFetch(`/api/investigations/${invId}/items`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ item_type, item_id, item_label, item_data, gather_correlations }),
  }, { retries: 1, allowHttpError: true })
  if (result?.error) {
    showToast(result.error, 'error')
    return null
  }
  if (result?.added) {
    const msg = result.added > 1
      ? `Added with ${result.added - 1} correlations`
      : 'Added to investigation'
    showToast(msg)
    return result
  }
  showToast('Failed to add item', 'error')
  return null
}

/**
 * Remove item from investigation.
 * @param {string} invId - Investigation ID.
 * @param {string} itemId - Item ID to remove.
 * @returns {Promise<boolean>} True if successful.
 */
export async function removeItemFromInvestigation(invId, itemId) {
  const result = await apiFetch(`/api/investigations/${invId}/items/${itemId}`, {
    method: 'DELETE',
  }, { retries: 1, confirm: true, allowHttpError: true })
  if (result?.error) {
    showToast(result.error, 'error')
    return false
  }
  if (result !== null) {
    showToast('Item removed')
    return true
  }
  return false
}

/**
 * Generate investigation report.
 * @param {string} invId - Investigation ID.
 * @returns {Promise<string|null>} Report path if successful, null otherwise.
 */
export async function generateInvestigationReport(invId) {
  const result = await apiFetch(`/api/investigations/${invId}/report`, {
    method: 'POST',
  }, { retries: 1, allowHttpError: true })
  if (result?.error) {
    showToast(result.error, 'error')
    return null
  }
  if (result?.path) {
    showToast('Report generated')
    return result.path
  }
  showToast('Failed to generate report', 'error')
  return null
}
