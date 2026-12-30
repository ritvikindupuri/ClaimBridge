export function ClaimBridgeLogo({ size = 46 }: { size?: number }) {
  const height = Math.round(size * (102 / 132));
  return (
    <svg
      xmlns="http://www.w3.org/2000/svg"
      viewBox="14 26 132 102"
      width={size}
      height={height}
      aria-label="ClaimBridge logo"
      className="shrink-0"
    >
      <defs>
        <linearGradient id="cbShield" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#1E3A8A" />
          <stop offset="100%" stopColor="#2563EB" />
        </linearGradient>
        <linearGradient id="cbBridge" x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stopColor="#2563EB" />
          <stop offset="50%" stopColor="#0D9488" />
          <stop offset="100%" stopColor="#0284C7" />
        </linearGradient>
        <linearGradient id="cbHex" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#0F766E" />
          <stop offset="100%" stopColor="#0369A1" />
        </linearGradient>
      </defs>
      <path d="M 46 66 Q 80 28 114 66" fill="none" stroke="url(#cbBridge)" strokeWidth="8" strokeLinecap="round" />
      <path d="M 48 100 Q 80 124 112 100" fill="none" stroke="#64748B" strokeWidth="3.5" strokeDasharray="5 5" strokeLinecap="round" />
      <polygon points="80,33 92,45 80,57 68,45" fill="#F59E0B" stroke="#FFFFFF" strokeWidth="2.5" />
      <circle cx="80" cy="45" r="3.2" fill="#FFFFFF" />
      <path
        d="M 20 58 L 46 48 L 72 58 L 72 82 C 72 100 59 112 46 119 C 33 112 20 100 20 82 Z"
        fill="url(#cbShield)"
        stroke="#FFFFFF"
        strokeWidth="2.5"
        strokeLinejoin="round"
      />
      <circle cx="46" cy="72" r="8" fill="#FFFFFF" />
      <path d="M 32 94 C 32 84 60 84 60 94" fill="none" stroke="#FFFFFF" strokeWidth="4.4" strokeLinecap="round" />
      <polygon
        points="114,48 140,63 140,94 114,109 88,94 88,63"
        fill="url(#cbHex)"
        stroke="#FFFFFF"
        strokeWidth="2.5"
        strokeLinejoin="round"
      />
      <polygon points="114,61 129,70 114,79 99,70" fill="#E0F2FE" />
      <polygon points="99,70 114,79 114,96 99,87" fill="#7DD3FC" />
      <polygon points="129,70 114,79 114,96 129,87" fill="#38BDF8" />
      <line x1="68" y1="79" x2="92" y2="79" stroke="#0F172A" strokeWidth="3.8" strokeLinecap="round" />
      <circle cx="80" cy="79" r="5.2" fill="#0D9488" stroke="#FFFFFF" strokeWidth="2" />
    </svg>
  );
}
