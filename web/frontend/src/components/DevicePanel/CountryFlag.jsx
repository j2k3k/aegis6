/**
 * CountryFlag — renders a small inline SVG flag for a 2-letter ISO country code.
 * Falls back to a "?" icon for unknown countries.
 *
 * Simplified flag designs using actual national colors.
 * These are stylized representations, not pixel-perfect reproductions.
 */

const W = 18
const H = 12

/** Tricolor horizontal (3 equal vertical stripes) */
function Tri3V({ c1, c2, c3 }) {
  return (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={6} height={H} fill={c1} />
      <rect x={6} width={6} height={H} fill={c2} />
      <rect x={12} width={6} height={H} fill={c3} />
    </svg>
  )
}

/** Tricolor horizontal (3 equal horizontal stripes) */
function Tri3H({ c1, c2, c3 }) {
  return (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={4} fill={c1} />
      <rect y={4} width={W} height={4} fill={c2} />
      <rect y={8} width={W} height={4} fill={c3} />
    </svg>
  )
}

/** Bicolor horizontal (2 equal horizontal stripes) */
function Bi2H({ c1, c2 }) {
  return (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={6} fill={c1} />
      <rect y={6} width={W} height={6} fill={c2} />
    </svg>
  )
}

// Per-country flag SVGs
const FLAGS = {
  US: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      {/* Stripes */}
      {[0,2,4,6,8,10].map(y => <rect key={`r${y}`} y={y} width={W} height={1} fill="#B22234" />)}
      {[1,3,5,7,9,11].map(y => <rect key={`w${y}`} y={y} width={W} height={1} fill="#fff" />)}
      {/* Canton */}
      <rect width={7} height={6} fill="#3C3B6E" />
    </svg>
  ),
  CN: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#DE2910" />
      <polygon points="3,2 3.6,3.8 5.2,3.8 3.8,4.8 4.4,6.6 3,5.4 1.6,6.6 2.2,4.8 0.8,3.8 2.4,3.8" fill="#FFDE00" />
    </svg>
  ),
  KR: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#fff" />
      <circle cx={9} cy={6} r={3} fill="#C60C30" />
      <path d="M9,3 A3,3 0 0,1 9,9 A1.5,1.5 0 0,1 9,6 A1.5,1.5 0 0,0 9,3" fill="#003478" />
    </svg>
  ),
  JP: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#fff" />
      <circle cx={9} cy={6} r={3.5} fill="#BC002D" />
    </svg>
  ),
  TW: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#FE0000" />
      <rect width={9} height={6} fill="#000095" />
      <circle cx={4.5} cy={3} r={2} fill="#fff" />
      <circle cx={4.5} cy={3} r={1.2} fill="#000095" />
    </svg>
  ),
  DE: () => <Tri3H c1="#000" c2="#DD0000" c3="#FFCE00" />,
  FR: () => <Tri3V c1="#002395" c2="#fff" c3="#ED2939" />,
  IT: () => <Tri3V c1="#008C45" c2="#F4F5F0" c3="#CD212A" />,
  IE: () => <Tri3V c1="#169B62" c2="#fff" c3="#FF883E" />,
  NL: () => <Tri3H c1="#AE1C28" c2="#fff" c3="#21468B" />,
  BE: () => <Tri3V c1="#000" c2="#FAE042" c3="#ED2939" />,
  AT: () => <Tri3H c1="#ED2939" c2="#fff" c3="#ED2939" />,
  CH: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#FF0000" />
      <rect x={7.5} y={2} width={3} height={8} fill="#fff" />
      <rect x={5} y={4.5} width={8} height={3} fill="#fff" />
    </svg>
  ),
  GB: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#012169" />
      <path d="M0,0 L18,12 M18,0 L0,12" stroke="#fff" strokeWidth="2" />
      <path d="M0,0 L18,12 M18,0 L0,12" stroke="#C8102E" strokeWidth="1" />
      <rect x={7.5} width={3} height={H} fill="#fff" />
      <rect y={4.5} width={W} height={3} fill="#fff" />
      <rect x={8} width={2} height={H} fill="#C8102E" />
      <rect y={5} width={W} height={2} fill="#C8102E" />
    </svg>
  ),
  SE: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#006AA7" />
      <rect x={5} width={2.5} height={H} fill="#FECC00" />
      <rect y={4.5} width={W} height={3} fill="#FECC00" />
    </svg>
  ),
  FI: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#fff" />
      <rect x={5} width={2.5} height={H} fill="#003580" />
      <rect y={4.5} width={W} height={3} fill="#003580" />
    </svg>
  ),
  DK: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#C60C30" />
      <rect x={5} width={2.5} height={H} fill="#fff" />
      <rect y={4.5} width={W} height={3} fill="#fff" />
    </svg>
  ),
  NO: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#EF2B2D" />
      <rect x={4.5} width={3.5} height={H} fill="#fff" />
      <rect y={4} width={W} height={4} fill="#fff" />
      <rect x={5} width={2.5} height={H} fill="#002868" />
      <rect y={4.5} width={W} height={3} fill="#002868" />
    </svg>
  ),
  CA: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={5} height={H} fill="#FF0000" />
      <rect x={5} width={8} height={H} fill="#fff" />
      <rect x={13} width={5} height={H} fill="#FF0000" />
      <path d="M9,2 L9.5,4 L11,4.5 L9.5,5 L10,7 L9,6 L8,7 L8.5,5 L7,4.5 L8.5,4 Z" fill="#FF0000" />
    </svg>
  ),
  IL: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#fff" />
      <rect y={1} width={W} height={2} fill="#0038B8" />
      <rect y={9} width={W} height={2} fill="#0038B8" />
      <polygon points="9,3 11,7 7,7" fill="none" stroke="#0038B8" strokeWidth="0.7" />
      <polygon points="9,9 11,5 7,5" fill="none" stroke="#0038B8" strokeWidth="0.7" />
    </svg>
  ),
  IN: () => <Tri3H c1="#FF9933" c2="#fff" c3="#138808" />,
  AU: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#00008B" />
      <rect width={9} height={6} fill="#00008B" />
      <path d="M0,0 L9,6 M9,0 L0,6" stroke="#fff" strokeWidth="1" />
      <path d="M0,0 L9,6 M9,0 L0,6" stroke="#C8102E" strokeWidth="0.5" />
      <rect x={3} width={1.5} height={6} fill="#fff" />
      <rect y={2.5} width={9} height={1.5} fill="#fff" />
      <rect x={3.3} width={0.9} height={6} fill="#C8102E" />
      <rect y={2.7} width={9} height={1} fill="#C8102E" />
      <circle cx={14} cy={6} r={1} fill="#fff" />
    </svg>
  ),
  BR: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#009739" />
      <polygon points="9,1 17,6 9,11 1,6" fill="#FEDD00" />
      <circle cx={9} cy={6} r={2.5} fill="#012169" />
    </svg>
  ),
  RU: () => <Tri3H c1="#fff" c2="#0039A6" c3="#D52B1E" />,
  ES: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={3} fill="#AA151B" />
      <rect y={3} width={W} height={6} fill="#F1BF00" />
      <rect y={9} width={W} height={3} fill="#AA151B" />
    </svg>
  ),
  PL: () => <Bi2H c1="#fff" c2="#DC143C" />,
  CZ: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={6} fill="#fff" />
      <rect y={6} width={W} height={6} fill="#D7141A" />
      <polygon points="0,0 8,6 0,12" fill="#11457E" />
    </svg>
  ),
  SG: () => <Bi2H c1="#EF3340" c2="#fff" />,
  HK: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#DE2910" />
      <circle cx={9} cy={6} r={2.5} fill="#DE2910" stroke="#fff" strokeWidth="0.5" />
    </svg>
  ),
  VN: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={H} fill="#DA251D" />
      <polygon points="9,2 10,5 13,5 10.5,7 11.5,10 9,8 6.5,10 7.5,7 5,5 8,5" fill="#FFFF00" />
    </svg>
  ),
  MY: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      {[0,2,4,6,8,10].map(y => <rect key={`r${y}`} y={y} width={W} height={1} fill="#CC0001" />)}
      {[1,3,5,7,9,11].map(y => <rect key={`w${y}`} y={y} width={W} height={1} fill="#fff" />)}
      <rect width={9} height={6} fill="#010066" />
    </svg>
  ),
  TH: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={2} fill="#A51931" />
      <rect y={2} width={W} height={2} fill="#F4F5F8" />
      <rect y={4} width={W} height={4} fill="#2D2A4A" />
      <rect y={8} width={W} height={2} fill="#F4F5F8" />
      <rect y={10} width={W} height={2} fill="#A51931" />
    </svg>
  ),
  PH: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={6} fill="#0038A8" />
      <rect y={6} width={W} height={6} fill="#CE1126" />
      <polygon points="0,0 7,6 0,12" fill="#fff" />
    </svg>
  ),
  LV: () => (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`}>
      <rect width={W} height={5} fill="#9E3039" />
      <rect y={5} width={W} height={2} fill="#fff" />
      <rect y={7} width={W} height={5} fill="#9E3039" />
    </svg>
  ),
}

/** Unknown flag — simple "?" in a rounded rect */
function UnknownFlag() {
  return (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} style={{ opacity: 0.4 }}>
      <rect width={W} height={H} rx={1} fill="var(--aegis-border)" />
      <text x={9} y={9.5} textAnchor="middle" fontSize="9" fontWeight="bold" fill="var(--aegis-muted)">?</text>
    </svg>
  )
}

/**
 * Render a small SVG flag for a country code.
 * @param {{ code: string, name: string }} props
 */
export function CountryFlag({ code, name }) {
  const isUnknown = !code || code === '??'
  const FlagComponent = FLAGS[code]
  const title = isUnknown ? 'Unknown -- vendor not mapped' : `${name} (vendor registration)`

  return (
    <span className="inline-flex items-center cursor-default" title={title}>
      {FlagComponent ? <FlagComponent /> : <UnknownFlag />}
    </span>
  )
}
