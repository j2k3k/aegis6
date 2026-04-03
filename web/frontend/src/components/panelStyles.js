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
  background: 'rgba(0,0,0,0.7)', display: 'flex',
  alignItems: 'center', justifyContent: 'center',
  backdropFilter: 'blur(4px)',
}

/** Standard modal chrome — rounded, bordered, column flex, scroll-safe. */
export const modal = (maxWidth = 680) => ({
  background: 'var(--aegis-bg2)',
  border: '1px solid var(--aegis-border)',
  borderRadius: 12,
  width: '100%', maxWidth,
  maxHeight: '90vh', overflow: 'hidden',
  display: 'flex', flexDirection: 'column',
  boxShadow: '0 24px 48px rgba(0,0,0,0.4)',
})

/** Content card used inside panels. */
export const card = {
  background: 'var(--aegis-bg)',
  border: '1px solid var(--aegis-border)',
  borderRadius: 8, overflow: 'hidden',
}

/** Primary action button. */
export const btnPrimary = {
  background: 'var(--aegis-accent)', color: 'var(--aegis-on-color)',
  border: 'none', borderRadius: 6,
  padding: '10px 20px', fontSize: 12, fontWeight: 600,
  cursor: 'pointer', transition: 'opacity 0.15s',
}

/** Ghost / secondary button. */
export const btnGhost = {
  background: 'transparent', color: 'var(--aegis-muted)',
  border: '1px solid var(--aegis-border)', borderRadius: 6,
  padding: '10px 16px', fontSize: 12, fontWeight: 500,
  cursor: 'pointer', transition: 'all 0.15s',
}

/** Section title inside cards. */
export const sectionTitle = {
  fontSize: 11, fontWeight: 700, color: 'var(--aegis-text)',
  marginBottom: 8, textTransform: 'uppercase', letterSpacing: '0.5px',
}
