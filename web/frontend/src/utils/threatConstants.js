/**
 * Shared threat severity colors and attack chain template labels.
 * Single source of truth -- used by ThreatCard, ThreatDetailPane, and EventCard.
 */

export const SEVERITY_COLORS = {
  critical: 'var(--aegis-danger)',
  high: '#f97316',
  medium: 'var(--aegis-warning)',
  low: 'var(--aegis-muted)',
}

export const TEMPLATE_LABELS = {
  EVIL_TWIN_SETUP: 'Evil Twin',
  PMKID_SWEEP: 'PMKID Sweep',
  CRYPTO_DOWNGRADE: 'Crypto Downgrade',
  KROOK_EXPLOIT: 'Kr00k Exploit',
  KARMA_DEPLOY: 'KARMA Deploy',
}
