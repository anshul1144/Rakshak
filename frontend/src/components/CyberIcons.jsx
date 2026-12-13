import React from 'react';
import { ResponsiveContainer, AreaChart, Area, BarChart, Bar } from 'recharts';

export function PhoenixShieldLogo({ size = 56 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 80 80" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <linearGradient id="shieldRim" x1="40" y1="6" x2="40" y2="74" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#38bdf8" />
          <stop offset="50%" stopColor="#2563eb" />
          <stop offset="100%" stopColor="#1d4ed8" />
        </linearGradient>
        <linearGradient id="shieldFill" x1="40" y1="10" x2="40" y2="70" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0f2d6b" />
          <stop offset="100%" stopColor="#05102b" />
        </linearGradient>
        <linearGradient id="phoenixGrad" x1="40" y1="16" x2="40" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#67e8f9" />
          <stop offset="100%" stopColor="#0284c7" />
        </linearGradient>
        <filter id="glowPhoenix" x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="2.5" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>
      {/* Outer glowing shield */}
      <path
        d="M40 6L68 17V39C68 55.5 56 67.5 40 74C24 67.5 12 55.5 12 39V17L40 6Z"
        fill="url(#shieldFill)"
        stroke="url(#shieldRim)"
        strokeWidth="3"
        filter="url(#glowPhoenix)"
      />
      <path
        d="M40 11L63 20V38.5C63 52 53 62.5 40 68C27 62.5 17 52 17 38.5V20L40 11Z"
        stroke="rgba(125,211,252,0.35)"
        strokeWidth="1.2"
        fill="none"
      />
      {/* Stylized Phoenix Wings */}
      <g filter="url(#glowPhoenix)" fill="url(#phoenixGrad)">
        <path d="M40 22C38.5 22 37.5 23.5 38 25L40 28L42 25C42.5 23.5 41.5 22 40 22Z" />
        <path d="M39 30C33 27 25 22 21 19C23 25 27 29 33 32C27 30 22 28 20 26C22 31 27 35 34 37C29 37 25 36 23 35C25 39 30 41 37 42L40 58L43 42C50 41 55 39 57 35C55 36 51 37 46 37C53 35 58 31 60 26C58 28 53 30 47 32C53 29 57 25 59 19C55 22 47 27 41 30H39Z" />
      </g>
    </svg>
  );
}

export function CircuitLockShieldArt() {
  return (
    <svg width="160" height="82" viewBox="0 0 160 82" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <radialGradient id="lockGlow" cx="50%" cy="55%" r="50%">
          <stop offset="0%" stopColor="rgba(56, 189, 248, 0.45)" />
          <stop offset="100%" stopColor="rgba(3, 8, 22, 0)" />
        </radialGradient>
      </defs>
      <ellipse cx="80" cy="48" rx="64" ry="32" fill="url(#lockGlow)" />
      {/* Circuit traces */}
      <path d="M10 66H44L52 58M150 66H116L108 58M22 48H42M138 48H118" stroke="rgba(56, 189, 248, 0.4)" strokeWidth="1.2" />
      <circle cx="10" cy="66" r="2" fill="#38bdf8" />
      <circle cx="150" cy="66" r="2" fill="#38bdf8" />
      <circle cx="22" cy="48" r="2" fill="#38bdf8" />
      <circle cx="138" cy="48" r="2" fill="#38bdf8" />
      {/* Center glowing shield with lock */}
      <path
        d="M80 12L108 22V44C108 59 96 70 80 76C64 70 52 59 52 44V22L80 12Z"
        fill="rgba(14, 46, 110, 0.85)"
        stroke="#38bdf8"
        strokeWidth="2"
      />
      <rect x="70" y="40" width="20" height="16" rx="3" fill="#38bdf8" />
      <path d="M74 40V35C74 31.7 76.7 29 80 29C83.3 29 86 31.7 86 35V40" stroke="#93c5fd" strokeWidth="2.5" strokeLinecap="round" />
      <circle cx="80" cy="47" r="2.2" fill="#07122e" />
    </svg>
  );
}

export function BrainWireframeArt() {
  return (
    <svg width="110" height="82" viewBox="0 0 110 82" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <radialGradient id="brainBg" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="rgba(56, 189, 248, 0.32)" />
          <stop offset="100%" stopColor="rgba(56, 189, 248, 0)" />
        </radialGradient>
      </defs>
      <circle cx="55" cy="41" r="38" fill="url(#brainBg)" />
      <path
        d="M36 52C26 52 21 43 24 34C22 25 30 16 40 18C44 12 56 12 62 18C72 15 83 22 83 33C89 39 86 52 76 54C73 61 63 63 56 59C48 64 38 60 36 52Z"
        fill="rgba(14, 165, 233, 0.14)"
        stroke="#38bdf8"
        strokeWidth="1.8"
      />
      <path d="M55 16V60M34 32L55 38L74 30M31 46L55 48L77 45M43 22L55 30L67 22" stroke="rgba(125,211,252,0.7)" strokeWidth="1.2" />
      {[
        [34, 32], [55, 38], [74, 30], [31, 46], [55, 48], [77, 45], [43, 22], [67, 22], [55, 16]
      ].map(([cx, cy], idx) => (
        <circle key={idx} cx={cx} cy={cy} r="2.5" fill="#7dd3fc" />
      ))}
    </svg>
  );
}

export function RiskGaugeArc({ score = 32 }) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const riskLabel = clamped > 65 ? 'High Risk' : clamped > 35 ? 'Medium Risk' : 'Low Risk';
  const riskColor = clamped > 65 ? '#ef4444' : clamped > 35 ? '#f59e0b' : '#10b981';

  // Semi-circle arc radius 78, center (100, 96)
  const angleDeg = -180 + (clamped / 100) * 180;
  const angleRad = (angleDeg * Math.PI) / 180;
  const dotX = 100 + 78 * Math.cos(angleRad);
  const dotY = 96 + 78 * Math.sin(angleRad);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', padding: '4px 0' }}>
      <svg width="210" height="122" viewBox="0 0 200 116">
        <defs>
          <linearGradient id="riskArcGrad" x1="20" y1="96" x2="180" y2="96" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#10b981" />
            <stop offset="48%" stopColor="#f59e0b" />
            <stop offset="100%" stopColor="#ef4444" />
          </linearGradient>
        </defs>
        {/* Background Track */}
        <path
          d="M 22 96 A 78 78 0 0 1 178 96"
          fill="none"
          stroke="rgba(30, 58, 138, 0.45)"
          strokeWidth="15"
          strokeLinecap="round"
        />
        {/* Colored Spectrum Arc */}
        <path
          d="M 22 96 A 78 78 0 0 1 178 96"
          fill="none"
          stroke="url(#riskArcGrad)"
          strokeWidth="15"
          strokeLinecap="round"
        />
        {/* Active Indicator Dot */}
        <circle cx={dotX} cy={dotY} r="7" fill="#ffffff" stroke={riskColor} strokeWidth="3.5" />
        {/* Score text */}
        <text x="100" y="82" textAnchor="middle" fill="#ffffff" fontSize="30" fontWeight="800" fontFamily="Outfit, Inter, sans-serif">
          {Math.round(clamped)}
        </text>
        <text x="100" y="106" textAnchor="middle" fill={riskColor} fontSize="14" fontWeight="700" fontFamily="Inter, sans-serif">
          {riskLabel}
        </text>
      </svg>
    </div>
  );
}

export function KpiCard({ icon: Icon, label, value, delta, deltaType = 'up', color = 'blue', sparkData, barMode = false }) {
  const strokeMap = {
    blue: '#38bdf8',
    green: '#10b981',
    purple: '#a855f7',
    red: '#ef4444',
    amber: '#f59e0b',
  };
  const stroke = strokeMap[color] || '#38bdf8';
  const gradId = `spark-${color}-${label.replace(/[^a-zA-Z0-9]/g, '')}`;
  const data = sparkData && sparkData.length > 0
    ? sparkData
    : [{ v: 18 }, { v: 26 }, { v: 20 }, { v: 34 }, { v: 24 }, { v: 38 }, { v: 30 }, { v: 42 }];

  return (
    <div className={`kpi-card ${color}`}>
      <div className="kpi-top">
        <div className="kpi-icon-box">
          <Icon size={22} />
        </div>
        <div className="kpi-meta">
          <div className="kpi-label">{label}</div>
          <div className="kpi-value-row">
            <span className="kpi-value">{value}</span>
            {delta && (
              <span className={`kpi-delta ${deltaType}`}>
                {delta}
              </span>
            )}
          </div>
        </div>
      </div>

      {barMode ? (
        <div className="kpi-spark-wrap" style={{ padding: '4px 16px 8px 16px', display: 'flex', justifyContent: 'flex-end', alignItems: 'flex-end', gap: '4px' }}>
          {[35, 55, 75, 100].map((h, i) => (
            <div
              key={i}
              style={{
                width: '10px',
                height: `${Math.round((h / 100) * 22)}px`,
                borderRadius: '3px',
                background: i < 2 ? '#10b981' : '#34d399',
                boxShadow: '0 0 8px rgba(16, 185, 129, 0.5)',
              }}
            />
          ))}
        </div>
      ) : (
        <div className="kpi-spark-wrap">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} margin={{ top: 4, bottom: 0, left: 0, right: 0 }}>
              <defs>
                <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={stroke} stopOpacity={0.4} />
                  <stop offset="100%" stopColor={stroke} stopOpacity={0} />
                </linearGradient>
              </defs>
              <Area
                type="monotone"
                dataKey="v"
                stroke={stroke}
                strokeWidth={2}
                fill={`url(#${gradId})`}
                dot={false}
                isAnimationActive={false}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  );
}
