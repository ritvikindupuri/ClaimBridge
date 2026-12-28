export function ClaimBridgeLogo({ size = 34 }: { size?: number }) {
  return (
    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 160 160" width={size} height={size} aria-label="ClaimBridge logo">
      <defs>
        <linearGradient id="cbShield" x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#1E3A8A" />
          <stop offset="100%" stopColor="#1D4ED8" />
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
      <rect x="6" y="6" width="148" height="148" rx="28" fill="#F8FAFC" stroke="#CBD5E1" strokeWidth="3" />
      <path d="M 46 66 Q 80 30 114 66" fill="none" stroke="url(#cbBridge)" strokeWidth="7.5" strokeLinecap="round" />
      <path d="M 48 100 Q 80 124 112 100" fill="none" stroke="#94A3B8" strokeWidth="3.5" strokeDasharray="5 5" strokeLinecap="round" />
      <polygon points="80,36 91,47 80,58 69,47" fill="#F59E0B" stroke="#FFFFFF" strokeWidth="2.5" />
      <circle cx="80" cy="47" r="3" fill="#FFFFFF" />
      <path d="M 22 58 L 46 49 L 70 58 L 70 81 C 70 98 58 110 46 116 C 34 110 22 98 22 81 Z" fill="url(#cbShield)" stroke="#FFFFFF" strokeWidth="3" strokeLinejoin="round" />
      <circle cx="46" cy="72" r="7.5" fill="#FFFFFF" />
      <path d="M 33 93 C 33 84 59 84 59 93" fill="none" stroke="#FFFFFF" strokeWidth="4.2" strokeLinecap="round" />
      <polygon points="114,49 138,63 138,93 114,107 90,93 90,63" fill="url(#cbHex)" stroke="#FFFFFF" strokeWidth="3" strokeLinejoin="round" />
      <polygon points="114,62 128,70 114,78 100,70" fill="#E0F2FE" />
      <polygon points="100,70 114,78 114,94 100,86" fill="#7DD3FC" />
      <polygon points="128,70 114,78 114,94 128,86" fill="#38BDF8" />
      <line x1="68" y1="79" x2="92" y2="79" stroke="#0F172A" strokeWidth="3.5" strokeLinecap="round" />
      <circle cx="80" cy="79" r="5" fill="#0D9488" stroke="#FFFFFF" strokeWidth="2" />
    </svg>
  );
}
