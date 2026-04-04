/**
 * Shared panel/modal style primitives.
 *
 * Every overlay panel (SetupWizard, PostureDashboard, MissionPanel,
 * BaselinePanel, ExportPanel) was duplicating these.  Import from
 * here instead so changes propagate in one place.
 */

/** Dark semi-transparent backdrop with centered flex container. */
export const overlay = {
  position: 'fixed', inset: 0, zIndex: 9999,
  background: 'rgba(0,0,0,0.6)', display: 'flex',
  alignItems: 'center', justifyContent: 'center',
}

/** Standard modal chrome — flat, bordered, column flex, scroll-safe. */
export const modal = (maxWidth = 680) => ({
  background: 'var(--aegis-bg2)',
  border: '1px solid var(--aegis-border-solid)',
  borderRadius: 8,
  width: '100%', maxWidth,
  maxHeight: '90vh', overflow: 'hidden',
  display: 'flex', flexDirection: 'column',
})

/** Content card used inside panels. */
export const card = {
  background: 'var(--aegis-bg)',
  border: '1px solid var(--aegis-border)',
  borderRadius: 8, overflow: 'hidden',
}

/** Primary action button. */
export const btnPrimary = {
  background: 'var(--aegis-btn-primary-bg)', color: 'var(--aegis-btn-primary-text)',
  border: 'none', borderRadius: 4,
  padding: '8px 20px', fontSize: 12, fontWeight: 500,
  cursor: 'pointer', transition: 'background 0.15s',
}

/** Ghost / secondary button. */
export const btnGhost = {
  background: 'transparent', color: 'var(--aegis-muted)',
  border: '1px solid var(--aegis-border-solid)', borderRadius: 4,
  padding: '8px 16px', fontSize: 12, fontWeight: 500,
  cursor: 'pointer', transition: 'all 0.15s',
}

/** Section title inside cards. */
export const sectionTitle = {
  fontSize: 11, fontWeight: 700, color: 'var(--aegis-text)',
  marginBottom: 8, textTransform: 'uppercase', letterSpacing: '0.5px',
}
