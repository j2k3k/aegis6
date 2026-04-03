import { useState, useEffect, useRef } from 'react'
import { apiFetch } from '../../hooks/useApi'
import * as PS from '../panelStyles'
import { IconLock, IconBuilding, IconUsers, IconRadio, IconSettings, IconCheck } from '../Icons'
import { OfflineMapTiles } from './OfflineMapTiles'

const ENV_PROFILES = [
  { key: 'secure_facility', label: 'Secure Facility', icon: 'lock',
    desc: 'Zero tolerance. Alert on everything. May have OT/ICS equipment or existing WIDS sensors — verify Espressif devices before classifying as threats.' },
  { key: 'corporate', label: 'Corporate Office', icon: 'building',
    desc: 'Balanced thresholds for typical enterprise WiFi. Good default for most deployments.' },
  { key: 'conference', label: 'Conference / Event', icon: 'users',
    desc: 'High noise expected — many APs, clients, and transient devices. Raised thresholds to reduce alert fatigue.' },
  { key: 'field_ops', label: 'Field Operations', icon: 'radio',
    desc: 'Tactical / mobile. Aggressive detection with short cooldowns for rapid response.' },
  { key: 'home_lab', label: 'Home Lab', icon: 'settings',
    desc: 'Development and testing. Relaxed thresholds, longer cooldowns.' },
]

const iconMap = {
  lock: IconLock,
  building: IconBuilding,
  users: IconUsers,
  radio: IconRadio,
  settings: IconSettings,
}

export function EnvironmentPhase({
  envProfile,
  envApplying,
  envApplied,
  envPreview,
  onSelectProfile,
}) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ textAlign: 'center', padding: '4px 0' }}>
        <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--aegis-text)', margin: '0 0 6px' }}>
          Deployment Context
        </h2>
        <p style={{ fontSize: 12, color: 'var(--aegis-muted)', lineHeight: 1.5, maxWidth: 440, margin: '0 auto' }}>
          Aegis-6 adjusts detection thresholds based on your environment. Choose the profile that best matches
          your deployment.
        </p>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {ENV_PROFILES.map(profile => (
          <div
            key={profile.key}
            onClick={() => onSelectProfile(profile.key)}
            style={{
              ...PS.card,
              padding: '12px 14px',
              cursor: 'pointer',
              transition: 'all 0.15s',
              borderColor: envProfile === profile.key ? 'var(--aegis-accent)' : 'var(--aegis-border)',
              background: envProfile === profile.key ? 'color-mix(in srgb, var(--aegis-accent-bg) 8%, var(--aegis-bg2))' : 'var(--aegis-bg2)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
              <div style={{
                fontSize: 18, lineHeight: 1, flexShrink: 0,
                color: envProfile === profile.key ? 'var(--aegis-accent)' : 'var(--aegis-muted)',
                display: 'flex', alignItems: 'center',
              }}>
                {iconMap[profile.icon] && iconMap[profile.icon]({ size: 18 })}
              </div>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--aegis-text)', marginBottom: 4 }}>
                  {profile.label}
                </div>
                <div style={{ fontSize: 10, color: 'var(--aegis-muted)', lineHeight: 1.4 }}>
                  {profile.desc}
                </div>
              </div>
              <div style={{
                width: 18, height: 18, borderRadius: 4, flexShrink: 0,
                border: `2px solid ${envProfile === profile.key ? 'var(--aegis-accent)' : 'var(--aegis-border)'}`,
                background: envProfile === profile.key ? 'var(--aegis-accent)' : 'transparent',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
              }}>
                {envProfile === profile.key && <IconCheck size={10} style={{ color: 'var(--aegis-on-color)' }} />}
              </div>
            </div>
          </div>
        ))}
      </div>

      {envPreview && !envApplied && (
        <div style={{
          padding: '8px 14px', borderRadius: 6, fontSize: 10,
          background: 'var(--aegis-bg2)',
          border: '1px solid var(--aegis-border)',
          color: 'var(--aegis-muted)',
          textAlign: 'center', lineHeight: 1.5,
        }}>
          {envPreview.changed === 0 ? (
            <span>No threshold changes from defaults (reference environment)</span>
          ) : (
            <span>
              <strong style={{ color: 'var(--aegis-text)' }}>{envPreview.changed}</strong> of {envPreview.total} thresholds adjusted
              {envPreview.lowered > 0 && <span> · <span style={{ color: 'var(--aegis-danger)' }}>{envPreview.lowered} lowered</span> (more sensitive)</span>}
              {envPreview.raised > 0 && <span> · <span style={{ color: 'var(--aegis-success)' }}>{envPreview.raised} raised</span> (less sensitive)</span>}
            </span>
          )}
        </div>
      )}
      {envApplied && (
        <div style={{
          padding: '8px 14px', borderRadius: 6, fontSize: 11,
          background: 'color-mix(in srgb, var(--aegis-success) 10%, transparent)',
          color: 'var(--aegis-success)',
          border: '1px solid var(--aegis-success)',
          textAlign: 'center',
        }}>Profile applied — thresholds updated</div>
      )}

      {/* Offline Map Tiles */}
      <OfflineMapTiles />
    </div>
  )
}
