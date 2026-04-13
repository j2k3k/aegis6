/**
 * WiFi channel/band utilities.
 */

/**
 * Return the band label for a WiFi channel number.
 * 6 GHz (UNII-5 through UNII-8) uses channels 1-233 but these are distinct
 * from 2.4 GHz channels 1-14. In practice, the backend reports 6 GHz channels
 * starting at 1 with a separate band indicator. Since we only have channel
 * number here, we use the standard mapping:
 *   2.4 GHz: 1-14
 *   5 GHz:   32-177
 *   6 GHz:   >177  (channels 181-233 in UNII-7/8)
 */
export function bandLabel(ch) {
  if (!ch) return '--'
  const n = typeof ch === 'string' ? parseInt(ch, 10) : ch
  if (Number.isNaN(n)) return '--'
  if (n >= 1 && n <= 14) return '2.4 GHz'
  if (n >= 32 && n <= 177) return '5 GHz'
  if (n > 177) return '6 GHz'
  return '--'
}
