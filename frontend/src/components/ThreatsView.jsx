import React, { useState } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  PieChart,
  Pie,
  Cell,
} from 'recharts';
import {
  ShieldAlert,
  Bug,
  Monitor,
  Search,
  Lock,
  BarChart2,
  Shield,
  AlertTriangle,
  ArrowRight,
  Zap,
  Brain,
  ChevronRight,
  Ban,
} from 'lucide-react';
import { KpiCard } from './CyberIcons';

const DIST_COLORS = ['#ef4444', '#8b5cf6', '#0ea5e9', '#f59e0b', '#10b981'];

const TREND_SERIES = {
  '1h': [
    { t: '15:00', malware: 10, dos: 7, scan: 5, brute: 3 },
    { t: '15:10', malware: 12, dos: 8, scan: 6, brute: 3 },
    { t: '15:20', malware: 14, dos: 9, scan: 5, brute: 4 },
    { t: '15:30', malware: 18, dos: 11, scan: 7, brute: 4 },
    { t: '15:40', malware: 26, dos: 13, scan: 9, brute: 5 },
    { t: '15:50', malware: 21, dos: 10, scan: 6, brute: 4 },
  ],
  '12h': [
    { t: '04:00', malware: 8, dos: 5, scan: 4, brute: 2 },
    { t: '06:00', malware: 11, dos: 7, scan: 5, brute: 3 },
    { t: '08:00', malware: 15, dos: 9, scan: 7, brute: 4 },
    { t: '10:00', malware: 22, dos: 12, scan: 8, brute: 4 },
    { t: '12:00', malware: 29, dos: 14, scan: 9, brute: 5 },
    { t: '14:00', malware: 24, dos: 11, scan: 7, brute: 4 },
  ],
  '24h': [
    { t: '00:00', malware: 11, dos: 8, scan: 5, brute: 3 },
    { t: '04:00', malware: 13, dos: 7, scan: 6, brute: 3 },
    { t: '08:00', malware: 18, dos: 10, scan: 7, brute: 4 },
    { t: '12:00', malware: 19, dos: 11, scan: 6, brute: 4 },
    { t: '16:00', malware: 34, dos: 14, scan: 9, brute: 6 },
    { t: '20:00', malware: 20, dos: 11, scan: 6, brute: 4 },
  ],
  '7d': [
    { t: 'Mon', malware: 14, dos: 9, scan: 6, brute: 4 },
    { t: 'Tue', malware: 17, dos: 11, scan: 8, brute: 4 },
    { t: 'Wed', malware: 25, dos: 14, scan: 10, brute: 5 },
    { t: 'Thu', malware: 21, dos: 12, scan: 7, brute: 4 },
    { t: 'Fri', malware: 30, dos: 15, scan: 9, brute: 6 },
    { t: 'Sat', malware: 18, dos: 9, scan: 5, brute: 3 },
  ],
  '30d': [
    { t: 'W1', malware: 16, dos: 10, scan: 7, brute: 4 },
    { t: 'W2', malware: 22, dos: 13, scan: 9, brute: 5 },
    { t: 'W3', malware: 28, dos: 15, scan: 11, brute: 6 },
    { t: 'W4', malware: 32, dos: 17, scan: 10, brute: 5 },
  ],
};

export default function ThreatsView({
  snapshot,
  isAdmin,
  onTriggerSimulation,
  onBlockIP,
  onNavigateTab,
}) {
  const [timeframe, setTimeframe] = useState('24h');
  const [selectedThreatIdx, setSelectedThreatIdx] = useState(0);
  const [page, setPage] = useState(1);

  const logs = snapshot.history_logs || [];
  const defaultPairs = [
    ['192.168.1.45', '8.8.8.8', 'Blocked'],
    ['10.0.0.23', '192.168.1.1', 'Mitigated'],
    ['172.16.0.12', '192.168.1.10', 'Blocked'],
    ['192.168.1.87', '192.168.1.1', 'Monitored'],
    ['172.16.0.5', '8.8.4.4', 'Monitored'],
  ];

  const threatRows = (logs.length > 0
    ? logs
    : [
        { time: '15:47:20', attack: 'Malware', severity: 'Critical', confidence: '98.5%', action: 'Blocked & Quarantined' },
        { time: '15:45:12', attack: 'DoS Attack', severity: 'High', confidence: '96.2%', action: 'Mitigated' },
        { time: '15:42:37', attack: 'Port Scan', severity: 'Medium', confidence: '91.4%', action: 'Blocked' },
        { time: '15:40:18', attack: 'Brute Force', severity: 'Medium', confidence: '89.7%', action: 'Monitored' },
        { time: '15:37:55', attack: 'Botnet', severity: 'Low', confidence: '84.1%', action: 'Monitored' },
      ]
  ).map((l, idx) => {
    const pair = defaultPairs[idx % defaultPairs.length];
    const sev = l.severity || 'Medium';
    const act = (l.action || pair[2]).toLowerCase();
    const statusText = act.includes('mitigat')
      ? 'Mitigated'
      : act.includes('block') || act.includes('quarant') || act.includes('terminat')
      ? 'Blocked'
      : 'Monitored';
    return {
      time: l.time || '15:47:20',
      fullTime: l.full_timestamp || `26 Nov 2026, ${l.time || '15:47:20'}`,
      type: l.attack || 'Threat',
      srcIp: l.source_ip || pair[0],
      dstIp: l.dest_ip || pair[1],
      severity: sev,
      status: statusText,
      actionTaken: l.action || (statusText === 'Blocked' ? 'Blocked & Quarantined' : statusText),
      confidence: l.confidence || '96.4%',
    };
  });

  const pageSize = 5;
  const pagedRows = threatRows.slice((page - 1) * pageSize, page * pageSize);
  const selected = threatRows[selectedThreatIdx] || threatRows[0];

  // Category counts
  const malwareCount = Math.max(18, threatRows.filter((r) => r.type.toLowerCase().includes('malware')).length + 16);
  const dosCount = Math.max(12, threatRows.filter((r) => r.type.toLowerCase().includes('dos')).length + 10);
  const scanCount = Math.max(9, threatRows.filter((r) => r.type.toLowerCase().includes('scan')).length + 7);
  const bruteCount = Math.max(6, threatRows.filter((r) => r.type.toLowerCase().includes('brute')).length + 5);
  const totalCount = malwareCount + dosCount + scanCount + bruteCount + 2;

  const distData = [
    { name: 'Malware', value: 38.3 },
    { name: 'DoS Attack', value: 25.5 },
    { name: 'Port Scan', value: 19.1 },
    { name: 'Brute Force', value: 12.8 },
    { name: 'Botnet', value: 4.3 },
  ];

  const getTypeColor = (type) => {
    const t = (type || '').toLowerCase();
    if (t.includes('malware')) return '#f87171';
    if (t.includes('dos')) return '#fbbf24';
    if (t.includes('scan')) return '#f97316';
    if (t.includes('brute') || t.includes('bot')) return '#34d399';
    return '#38bdf8';
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Row 1: 5 KPI Cards */}
      <div className="kpi-grid-5">
        <KpiCard icon={ShieldAlert} label="Total Threats" value={totalCount} delta="↑ +12%" deltaType="down" color="red" />
        <KpiCard icon={Bug} label="Malware" value={malwareCount} delta="↑ +8%" deltaType="down" color="purple" />
        <KpiCard icon={Monitor} label="DoS Attack" value={dosCount} delta="↑ +20%" deltaType="up" color="blue" />
        <KpiCard icon={Search} label="Port Scan" value={scanCount} delta="↑ +13%" deltaType="down" color="amber" />
        <KpiCard icon={Lock} label="Brute Force" value={bruteCount} delta="↑ +0%" deltaType="up" color="green" />
      </div>

      {/* Row 2: Threat Trend + Threat Distribution */}
      <div className="grid-2-main">
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <BarChart2 size={18} style={{ color: '#38bdf8' }} />
              <span>Threat Trend</span>
            </div>

            <div className="timeframe-pills">
              {['1h', '12h', '24h', '7d', '30d'].map((tf) => (
                <button
                  key={tf}
                  type="button"
                  className={`timeframe-pill ${timeframe === tf ? 'active' : ''}`}
                  onClick={() => setTimeframe(tf)}
                >
                  {tf}
                </button>
              ))}
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'center', gap: '18px', fontSize: '0.76rem', marginBottom: '6px' }}>
            {[
              ['Malware', '#ef4444'],
              ['DoS Attack', '#8b5cf6'],
              ['Port Scan', '#0ea5e9'],
              ['Brute Force', '#f59e0b'],
            ].map(([name, c]) => (
              <span key={name} style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', color: '#cbd5e1' }}>
                <span style={{ width: '8px', height: '8px', borderRadius: '50%', background: c }} />
                {name}
              </span>
            ))}
          </div>

          <div style={{ position: 'relative', height: '185px', width: '100%' }}>
            <div
              style={{
                position: 'absolute',
                top: '6px',
                right: '14%',
                zIndex: 5,
                background: 'rgba(127, 29, 29, 0.85)',
                border: '1px solid rgba(239, 68, 68, 0.55)',
                borderRadius: '8px',
                padding: '5px 10px',
                fontSize: '0.73rem',
                color: '#fff',
              }}
            >
              <div style={{ fontWeight: 700 }}>Malware Threats</div>
              <div style={{ color: '#fca5a5', fontSize: '0.68rem' }}>32 at 16:00</div>
            </div>

            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={TREND_SERIES[timeframe]} margin={{ top: 8, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="trendMalware" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#ef4444" stopOpacity={0.32} />
                    <stop offset="100%" stopColor="#ef4444" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(56, 139, 255, 0.1)" />
                <XAxis dataKey="t" stroke="#7c93b8" fontSize={11} tickLine={false} />
                <YAxis stroke="#7c93b8" fontSize={11} tickLine={false} />
                <Tooltip
                  contentStyle={{
                    background: 'rgba(8, 19, 46, 0.95)',
                    border: '1px solid rgba(56, 189, 248, 0.4)',
                    borderRadius: '10px',
                    fontSize: '0.78rem',
                  }}
                />
                <Area type="monotone" dataKey="malware" name="Malware" stroke="#ef4444" strokeWidth={2.2} fill="url(#trendMalware)" dot={{ r: 3, fill: '#ef4444' }} />
                <Area type="monotone" dataKey="dos" name="DoS Attack" stroke="#8b5cf6" strokeWidth={2} fillOpacity={0} dot={{ r: 2.5, fill: '#8b5cf6' }} />
                <Area type="monotone" dataKey="scan" name="Port Scan" stroke="#0ea5e9" strokeWidth={1.8} fillOpacity={0} dot={{ r: 2.5, fill: '#0ea5e9' }} />
                <Area type="monotone" dataKey="brute" name="Brute Force" stroke="#f59e0b" strokeWidth={1.8} fillOpacity={0} dot={{ r: 2.5, fill: '#f59e0b' }} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <span>Threat Distribution</span>
            </div>
          </div>

          <div className="donut-layout">
            <div className="donut-chart-box" style={{ width: '160px', height: '160px' }}>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={distData} cx="50%" cy="50%" innerRadius={48} outerRadius={72} paddingAngle={2} dataKey="value" stroke="none">
                    {distData.map((_, idx) => (
                      <Cell key={idx} fill={DIST_COLORS[idx]} />
                    ))}
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
              <div className="donut-center-label">
                <span className="donut-center-num" style={{ fontSize: '1.65rem' }}>{totalCount}</span>
                <span className="donut-center-sub">Total</span>
              </div>
            </div>

            <div className="donut-legend-list">
              {distData.map((entry, idx) => (
                <div key={entry.name} className="donut-legend-item">
                  <span className="donut-legend-left">
                    <span className="donut-legend-dot" style={{ background: DIST_COLORS[idx] }} />
                    <span>{entry.name}</span>
                  </span>
                  <span className="donut-legend-val">{entry.value}%</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Row 3: Recent Threats Table + Threat Details Card */}
      <div className="grid-2-main">
        <div className="cyber-card">
          <div className="cyber-card-header" style={{ flexWrap: 'wrap' }}>
            <div className="cyber-card-title">
              <Shield size={18} style={{ color: '#38bdf8' }} />
              <span>Recent Threats</span>
            </div>

            {/* Integrated Attack Simulator & EMBER Malware Scanner triggers */}
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px', flexWrap: 'wrap' }}>
              <span style={{ fontSize: '0.72rem', color: '#94a3b8', display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                <Zap size={13} style={{ color: '#f59e0b' }} /> Simulate:
              </span>
              {['DoS', 'PortScan', 'BruteForce', 'Malware'].map((type) => (
                <button
                  key={type}
                  type="button"
                  className={`cyber-btn ${snapshot.simulation === type ? 'danger' : 'ghost'}`}
                  style={{ padding: '4px 9px', fontSize: '0.72rem' }}
                  onClick={() => onTriggerSimulation(type)}
                >
                  {type}
                </button>
              ))}
              {snapshot.simulation && (
                <button
                  type="button"
                  className="cyber-btn green"
                  style={{ padding: '4px 9px', fontSize: '0.72rem' }}
                  onClick={() => onTriggerSimulation('clear')}
                >
                  Stop
                </button>
              )}
              {isAdmin && (
                <button
                  type="button"
                  className="cyber-btn purple"
                  style={{ padding: '4px 10px', fontSize: '0.72rem' }}
                  onClick={() => onNavigateTab('malware')}
                >
                  <Brain size={13} /> EMBER Scan
                </button>
              )}
            </div>
          </div>

          <div className="cyber-table-wrap">
            <table className="cyber-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Threat Type</th>
                  <th>Source IP</th>
                  <th>Destination IP</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {pagedRows.map((row, idx) => {
                  const globalIdx = (page - 1) * pageSize + idx;
                  const sevLower = row.severity.toLowerCase();
                  const sevClass =
                    sevLower === 'critical'
                      ? 'critical'
                      : sevLower === 'high'
                      ? 'high'
                      : sevLower === 'medium'
                      ? 'medium'
                      : 'low';
                  const statusColor =
                    row.status === 'Blocked' ? 'red' : 'green';
                  return (
                    <tr
                      key={idx}
                      className={selectedThreatIdx === globalIdx ? 'row-selected' : ''}
                      onClick={() => setSelectedThreatIdx(globalIdx)}
                    >
                      <td style={{ color: '#94a3b8' }}>{row.time}</td>
                      <td style={{ color: getTypeColor(row.type), fontWeight: 700 }}>{row.type}</td>
                      <td style={{ fontFamily: 'monospace' }}>{row.srcIp}</td>
                      <td style={{ fontFamily: 'monospace' }}>{row.dstIp}</td>
                      <td>
                        <span className={`risk-pill ${sevClass}`}>{row.severity}</span>
                      </td>
                      <td>
                        <span className={`status-dot-label ${statusColor}`}>
                          <span className="dot" /> {row.status}
                        </span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn-view"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedThreatIdx(globalIdx);
                          }}
                        >
                          View
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="cyber-pagination">
            <span>Showing {pagedRows.length} of {threatRows.length} threats</span>
            <div className="cyber-page-btns">
              {[1, 2, 3].map((p) => (
                <button
                  key={p}
                  type="button"
                  className={`cyber-page-btn ${page === p ? 'active' : ''}`}
                  onClick={() => setPage(p)}
                >
                  {p}
                </button>
              ))}
              <button
                type="button"
                className="cyber-page-btn"
                onClick={() => setPage((p) => (p * pageSize < threatRows.length ? p + 1 : 1))}
              >
                <ChevronRight size={14} />
              </button>
            </div>
          </div>
        </div>

        {/* Threat Details Panel */}
        <div className="cyber-card" style={{ justifyContent: 'space-between' }}>
          <div>
            <div className="cyber-card-header">
              <div className="cyber-card-title">
                <AlertTriangle size={18} style={{ color: '#ef4444' }} />
                <span>Threat Details</span>
              </div>
              <span className={`risk-pill ${(selected?.severity || 'critical').toLowerCase()}`}>
                {selected?.severity || 'Critical'}
              </span>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '14px', marginBottom: '14px' }}>
              <div
                style={{
                  width: '54px',
                  height: '54px',
                  borderRadius: '14px',
                  background: 'rgba(239, 68, 68, 0.16)',
                  border: '1px solid rgba(239, 68, 68, 0.45)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  color: '#ef4444',
                  flexShrink: 0,
                  boxShadow: '0 0 18px rgba(239, 68, 68, 0.25)',
                }}
              >
                <Bug size={28} />
              </div>
              <div>
                <div style={{ fontSize: '1.05rem', fontWeight: 800, color: '#f87171' }}>
                  {selected?.type || 'Malware'} Activity Detected
                </div>
                <div style={{ fontSize: '0.78rem', color: '#94a3b8', marginTop: '3px', lineHeight: 1.35 }}>
                  Suspicious payload &amp; traffic signature detected in monitored interface ({selected?.confidence} confidence).
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '7px', fontSize: '0.82rem', marginBottom: '16px' }}>
              {[
                ['Time', selected?.fullTime],
                ['Source IP', selected?.srcIp],
                ['Destination IP', selected?.dstIp],
                ['Threat Type', selected?.type],
                ['Action Taken', selected?.actionTaken, '#34d399'],
              ].map(([k, v, col]) => (
                <div key={k} style={{ display: 'grid', gridTemplateColumns: '115px 1fr', gap: '8px' }}>
                  <span style={{ color: '#94a3b8' }}>{k}</span>
                  <span style={{ color: col || '#f8fafc', fontWeight: 600 }}>: {v}</span>
                </div>
              ))}
            </div>
          </div>

          <div style={{ display: 'flex', gap: '8px' }}>
            <button
              type="button"
              className="cyber-btn danger"
              style={{ flex: 1 }}
              onClick={() => selected?.srcIp && onBlockIP(selected.srcIp)}
            >
              <Ban size={15} />
              <span>Block IP</span>
            </button>
            <button
              type="button"
              className="cyber-btn primary"
              style={{ flex: 1.2 }}
              onClick={() => onNavigateTab('reports')}
            >
              <Shield size={15} />
              <span>Full Report</span>
              <ArrowRight size={14} />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
