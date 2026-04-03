import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import {
  createInvestigation,
  updateInvestigation,
  deleteInvestigation,
  fetchInvestigationDetail,
  addItemToInvestigation,
  removeItemFromInvestigation,
  generateInvestigationReport,
} from '../hooks/useInvestigationActions'

vi.mock('../hooks/useApi', () => ({
  apiFetch: vi.fn(),
}))

vi.mock('../components/ActionToast', () => ({
  showToast: vi.fn(),
}))

import { apiFetch } from '../hooks/useApi'
import { showToast } from '../components/ActionToast'

describe('investigationActions', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  describe('createInvestigation', () => {
    it('returns id on success', async () => {
      apiFetch.mockResolvedValue({ id: 'inv-1' })
      const result = await createInvestigation({
        title: 'Test Investigation',
        description: 'Description',
        severity: 'HIGH',
        tags: ['tag1'],
      })
      expect(result).toBe('inv-1')
      expect(showToast).toHaveBeenCalledWith('Investigation created')
    })

    it('returns null on error', async () => {
      apiFetch.mockResolvedValue({ error: 'creation failed' })
      const result = await createInvestigation({
        title: 'Test Investigation',
        description: 'Description',
        severity: 'HIGH',
        tags: ['tag1'],
      })
      expect(result).toBeNull()
      expect(showToast).toHaveBeenCalledWith('creation failed', 'error')
    })

    it('returns null on network failure', async () => {
      apiFetch.mockResolvedValue(null)
      const result = await createInvestigation({
        title: 'Test Investigation',
        description: 'Description',
        severity: 'HIGH',
        tags: ['tag1'],
      })
      expect(result).toBeNull()
      expect(showToast).toHaveBeenCalledWith(
        'Failed to create investigation',
        'error'
      )
    })
  })

  describe('updateInvestigation', () => {
    it('returns true on success', async () => {
      apiFetch.mockResolvedValue({ ok: true })
      const result = await updateInvestigation('inv-1', { title: 'Updated' })
      expect(result).toBe(true)
      expect(showToast).toHaveBeenCalledWith('Investigation updated')
    })

    it('returns false on error', async () => {
      apiFetch.mockResolvedValue({ error: 'update failed' })
      const result = await updateInvestigation('inv-1', { title: 'Updated' })
      expect(result).toBe(false)
      expect(showToast).toHaveBeenCalledWith('update failed', 'error')
    })

    it('returns false on network failure', async () => {
      apiFetch.mockResolvedValue(null)
      const result = await updateInvestigation('inv-1', { title: 'Updated' })
      expect(result).toBe(false)
      expect(showToast).toHaveBeenCalledWith(
        'Failed to update investigation',
        'error'
      )
    })
  })

  describe('deleteInvestigation', () => {
    it('returns true on success', async () => {
      apiFetch.mockResolvedValue({ deleted: true })
      const result = await deleteInvestigation('inv-1')
      expect(result).toBe(true)
      expect(showToast).toHaveBeenCalledWith('Investigation deleted')
    })

    it('returns false on error', async () => {
      apiFetch.mockResolvedValue({ error: 'delete failed' })
      const result = await deleteInvestigation('inv-1')
      expect(result).toBe(false)
      expect(showToast).toHaveBeenCalledWith('delete failed', 'error')
    })

    it('returns false on network failure', async () => {
      apiFetch.mockResolvedValue(null)
      const result = await deleteInvestigation('inv-1')
      expect(result).toBe(false)
      expect(showToast).toHaveBeenCalledWith(
        'Failed to delete investigation',
        'error'
      )
    })
  })

  describe('fetchInvestigationDetail', () => {
    it('returns data on success', async () => {
      const mockData = { id: 'inv-1', title: 'Test' }
      apiFetch.mockResolvedValue(mockData)
      const result = await fetchInvestigationDetail('inv-1')
      expect(result).toEqual(mockData)
    })

    it('returns error object on API error', async () => {
      apiFetch.mockResolvedValue({ error: 'not found' })
      const result = await fetchInvestigationDetail('inv-1')
      expect(result).toEqual({ error: 'not found' })
      expect(showToast).toHaveBeenCalledWith('not found', 'error')
    })

    it('does not toast when silent option is true', async () => {
      apiFetch.mockResolvedValue({ error: 'not found' })
      const result = await fetchInvestigationDetail('inv-1', { silent: true })
      expect(result).toEqual({ error: 'not found' })
      expect(showToast).not.toHaveBeenCalled()
    })
  })

  describe('addItemToInvestigation', () => {
    it('returns result on success', async () => {
      apiFetch.mockResolvedValue({ added: 3 })
      const result = await addItemToInvestigation('inv-1', {
        item_type: 'domain',
        item_id: 'example.com',
        item_label: 'Example',
        item_data: {},
        gather_correlations: true,
      })
      expect(result).toEqual({ added: 3 })
      expect(showToast).toHaveBeenCalledWith('Added with 2 correlations')
    })

    it('returns result when added is 1', async () => {
      apiFetch.mockResolvedValue({ added: 1 })
      const result = await addItemToInvestigation('inv-1', {
        item_type: 'domain',
        item_id: 'example.com',
        item_label: 'Example',
        item_data: {},
        gather_correlations: true,
      })
      expect(result).toEqual({ added: 1 })
      expect(showToast).toHaveBeenCalledWith('Added to investigation')
    })

    it('returns null on error', async () => {
      apiFetch.mockResolvedValue({ error: 'add failed' })
      const result = await addItemToInvestigation('inv-1', {
        item_type: 'domain',
        item_id: 'example.com',
        item_label: 'Example',
        item_data: {},
        gather_correlations: true,
      })
      expect(result).toBeNull()
      expect(showToast).toHaveBeenCalledWith('add failed', 'error')
    })

    it('returns null on network failure', async () => {
      apiFetch.mockResolvedValue(null)
      const result = await addItemToInvestigation('inv-1', {
        item_type: 'domain',
        item_id: 'example.com',
        item_label: 'Example',
        item_data: {},
        gather_correlations: true,
      })
      expect(result).toBeNull()
      expect(showToast).toHaveBeenCalledWith('Failed to add item', 'error')
    })
  })

  describe('removeItemFromInvestigation', () => {
    it('returns true on success', async () => {
      apiFetch.mockResolvedValue({ removed: true })
      const result = await removeItemFromInvestigation('inv-1', 'item-1')
      expect(result).toBe(true)
      expect(showToast).toHaveBeenCalledWith('Item removed')
    })

    it('returns false on error', async () => {
      apiFetch.mockResolvedValue({ error: 'remove failed' })
      const result = await removeItemFromInvestigation('inv-1', 'item-1')
      expect(result).toBe(false)
      expect(showToast).toHaveBeenCalledWith('remove failed', 'error')
    })

    it('returns false on network failure', async () => {
      apiFetch.mockResolvedValue(null)
      const result = await removeItemFromInvestigation('inv-1', 'item-1')
      expect(result).toBe(false)
    })
  })

  describe('generateInvestigationReport', () => {
    it('returns path on success', async () => {
      apiFetch.mockResolvedValue({ path: '/reports/r1.pdf' })
      const result = await generateInvestigationReport('inv-1')
      expect(result).toBe('/reports/r1.pdf')
      expect(showToast).toHaveBeenCalledWith('Report generated')
    })

    it('returns null on error', async () => {
      apiFetch.mockResolvedValue({ error: 'report failed' })
      const result = await generateInvestigationReport('inv-1')
      expect(result).toBeNull()
      expect(showToast).toHaveBeenCalledWith('report failed', 'error')
    })

    it('returns null on network failure', async () => {
      apiFetch.mockResolvedValue(null)
      const result = await generateInvestigationReport('inv-1')
      expect(result).toBeNull()
      expect(showToast).toHaveBeenCalledWith(
        'Failed to generate report',
        'error'
      )
    })
  })
})
