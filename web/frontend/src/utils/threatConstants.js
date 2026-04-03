/**
 * Shared threat severity colors and attack chain template labels.
 * Single source of truth -- used everywhere severity colors appear.
 */

export const SEVERITY_COLORS = {
  critical: 'var(--aegis-danger)',
  high: 'var(--aegis-risk-high)',
  medium: 'var(--aegis-warning)',
  low: 'var(--aegis-muted)',
  info: 'var(--aegis-accent)',
  // UPPERCASE aliases — backend sends severity in CAPS
  CRITICAL: 'var(--aegis-danger)',
  HIGH: 'var(--aegis-risk-high)',
  MEDIUM: 'var(--aegis-warning)',
  LOW: 'var(--aegis-muted)',
  INFO: 'var(--aegis-accent)',
}

export const TEMPLATE_LABELS = {
  EVIL_TWIN_SETUP: 'Evil Twin',
  PMKID_SWEEP: 'PMKID Sweep',
  CRYPTO_DOWNGRADE: 'Crypto Downgrade',
  KROOK_EXPLOIT: 'Kr00k Exploit',
  KARMA_DEPLOY: 'KARMA Deploy',
}
