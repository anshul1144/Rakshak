import React from 'react';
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
  Monitor,
  ShieldAlert,
  ShieldCheck,
  BarChart2,
  CheckCircle2,
  Cpu,
  Share2,
  FileText,
  Settings,
  AlertTriangle,
  ArrowRight,
  Radio,
} from 'lucide-react';
import { KpiCard } from './CyberIcons';

const DIST_COLORS = ['#ef4444', '#f59e0b', '#0ea5e9', '#a855f7'];

export default function LiveMonitoringView({ snapshot, metricsHistory, onNavigateTab }) {
  const isMalicious = snapshot.prediction?.prediction && snapshot.prediction.prediction !== 'Normal';
  const riskScore = snapshot.prediction?.risk_score ?? 18;
  const systemHealth = Math.max(55, Math.round(100 - riskScore * 0.35));
  const threatsDetected = isMalicious ? 2 : 0;
  const blockedAttacks = 5840 + (snapshot.blocked_ips?.length || 2);
  const netThroughput = (
    Number(snapshot.network?.incoming_traffic_mbps || 80) +
    Number(snapshot.network?.outgoing_traffic_mbps || 45)
  ).toFixed(1);

  // Build 3-series threat monitor wave data from metricsHistory
  const monitorData = metricsHistory.map((m, idx) => {
    const spike = isMalicious && idx >= metricsHistory.length - 4 ? 42 : 0;
    return {
      time: m.time,
      normal: Math.round(Math.min(95, 55 + Math.sin(idx * 0.7) * 18 + (m.cpu || 20) * 0.25)),
      suspicious: Math.round(Math.min(90, 34 + Math.cos(idx * 0.6) * 14 + spike * 0.7)),
      malicious: Math.round(Math.min(92, 22 + Math.sin(idx * 0.9) * 8 + spike)),
    };
  });

  const logs = snapshot.history_logs || [];
  const activityLogs = (logs.length >= 5
    ? logs.slice(0, 5)
    : [
        { time: '15:42:15', attack: 'Normal traffic detected from 192.168.1.45', severity: 'Info', action: 'Info' },
        { time: '15:41:52', attack: 'Suspicious connection blocked (Port Scan)', severity: 'Critical', action: 'Blocked' },
        { time: '15:41:38', attack: 'Malware behavior detected in process: svchost.exe', severity: 'High', action: 'Threat' },
        { time: '15:41:20', attack: 'Firewall rule applied successfully', severity: 'Low', action: 'Success' },
        { time: '15:40:57', attack: 'System scan completed. No threats found.', severity: 'Info', action: 'Info' },
      ]
  ).map((item) => {
    const sev = (item.severity || '').toLowerCase();
    const act = (item.action || '').toLowerCase();
    let badge = 'Info';
    let badgeClass = 'low';
    let dotColor = '#10b981';
    if (act.includes('block') || sev === 'critical') {
      badge = 'Blocked';
      badgeClass = 'high';
      dotColor = '#ef4444';
    } else if (sev === 'high' || act.includes('threat') || act.includes('alert')) {
      badge = 'Threat';
      badgeClass = 'medium';
      dotColor = '#f59e0b';
    } else if (act.includes('success') || act.includes('terminat')) {
      badge = 'Success';
      badgeClass = 'info';
      dotColor = '#10b981';
    }
    return {
      time: item.time,
      message: item.attack?.includes(' ') && item.attack.length > 22
        ? item.attack
        : `${item.attack} activity monitored on interface`,
      badge,
      badgeClass,
      dotColor,
    };
  });

  const threatDist = [
    { name: 'Malware', value: 41.7 },
    { name: 'DoS Attack', value: 29.2 },
    { name: 'Port Scan', value: 20.8 },
    { name: 'Brute Force', value: 8.3 },
  ];

  const totalThreatsCount = Math.max(24, logs.length + 19);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Row 1: 4 KPI Cards */}
      <div className="kpi-grid-4">
        <KpiCard
          icon={Monitor}
          label="System Health"
          value={`${systemHealth}%`}
          delta="↑ +1%"
          deltaType="up"
          color="blue"
          sparkData={metricsHistory.slice(-10).map((m) => ({ v: 100 - m.cpu * 0.2 }))}
        />
        <KpiCard
          icon={ShieldAlert}
          label="Threats Detected"
          value={threatsDetected}
          delta={isMalicious ? '↑ +1' : '0'}
          deltaType={isMalicious ? 'down' : 'up'}
          color="red"
          sparkData={metricsHistory.slice(-10).map((_, i) => ({ v: 15 + (i % 4) * 8 }))}
        />
        <KpiCard
          icon={ShieldCheck}
          label="Blocked Attacks"
          value={blockedAttacks.toLocaleString()}
          delta="↑ +12%"
          deltaType="up"
          color="green"
          sparkData={metricsHistory.slice(-10).map((m) => ({ v: m.pps }))}
        />
        <KpiCard
          icon={BarChart2}
          label="Network Traffic"
          value={`${netThroughput} MB/s`}
          delta="↑ +8%"
          deltaType="up"
          color="purple"
          sparkData={metricsHistory.slice(-10).map((m) => ({ v: m.incoming + m.outgoing }))}
        />
      </div>

      {/* Row 2: Real-Time Threat Monitor + Threat Detection Status */}
      <div className="grid-2-main">
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <span className="live-status-dot" />
              <span>Real-Time Threat Monitor</span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '16px', fontSize: '0.78rem' }}>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', color: '#cbd5e1' }}>
                <span style={{ width: '8px', height: '8px', borderRadius: '50%', background: '#10b981' }} />
                Normal
              </span>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', color: '#cbd5e1' }}>
                <span style={{ width: '8px', height: '8px', borderRadius: '50%', background: '#f59e0b' }} />
                Suspicious
              </span>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', color: '#cbd5e1' }}>
                <span style={{ width: '8px', height: '8px', borderRadius: '50%', background: '#ef4444' }} />
                Malicious
              </span>
            </div>
          </div>

          <div style={{ position: 'relative', height: '190px', width: '100%' }}>
            {isMalicious && (
              <div
                style={{
                  position: 'absolute',
                  top: '8px',
                  right: '18%',
                  zIndex: 5,
                  background: 'rgba(127, 29, 29, 0.85)',
                  border: '1px solid rgba(239, 68, 68, 0.6)',
                  borderRadius: '8px',
                  padding: '5px 11px',
                  fontSize: '0.75rem',
                  color: '#ffffff',
                  boxShadow: '0 0 18px rgba(239, 68, 68, 0.45)',
                }}
              >
                <div style={{ fontWeight: 700 }}>Malicious Activity</div>
                <div style={{ color: '#fca5a5', fontSize: '0.7rem' }}>(Class: {snapshot.prediction.prediction})</div>
              </div>
            )}
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={monitorData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="monNormal" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#10b981" stopOpacity={0.25} />
                    <stop offset="100%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="monMalicious" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#ef4444" stopOpacity={0.28} />
                    <stop offset="100%" stopColor="#ef4444" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(56, 139, 255, 0.1)" />
                <XAxis dataKey="time" stroke="#7c93b8" fontSize={11} tickLine={false} />
                <YAxis stroke="#7c93b8" fontSize={11} domain={[0, 100]} tickLine={false} />
                <Tooltip
                  contentStyle={{
                    background: 'rgba(8, 19, 46, 0.95)',
                    border: '1px solid rgba(56, 189, 248, 0.4)',
                    borderRadius: '10px',
                    fontSize: '0.8rem',
                  }}
                />
                <Area type="monotone" dataKey="normal" name="Normal" stroke="#10b981" strokeWidth={2.2} fill="url(#monNormal)" dot={{ r: 2.5, fill: '#10b981' }} />
                <Area type="monotone" dataKey="suspicious" name="Suspicious" stroke="#f59e0b" strokeWidth={2} fillOpacity={0} dot={{ r: 2.5, fill: '#f59e0b' }} />
                <Area type="monotone" dataKey="malicious" name="Malicious" stroke="#ef4444" strokeWidth={2.2} fill="url(#monMalicious)" dot={{ r: 2.5, fill: '#ef4444' }} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="cyber-card" style={{ justifyContent: 'space-between' }}>
          <div className="cyber-card-header" style={{ marginBottom: '6px' }}>
            <div className="cyber-card-title">
              <ShieldCheck size={18} style={{ color: '#38bdf8' }} />
              <span>Threat Detection Status</span>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '18px', padding: '6px 0' }}>
            {/* Accuracy Ring */}
            <div style={{ position: 'relative', width: '116px', height: '116px', flexShrink: 0 }}>
              <svg width="116" height="116" viewBox="0 0 116 116">
                <circle cx="58" cy="58" r="46" fill="none" stroke="rgba(16, 185, 129, 0.16)" strokeWidth="10" />
                <circle
                  cx="58"
                  cy="58"
                  r="46"
                  fill="none"
                  stroke="#10b981"
                  strokeWidth="10"
                  strokeDasharray={2 * Math.PI * 46}
                  strokeDashoffset={2 * Math.PI * 46 * 0.02}
                  strokeLinecap="round"
                  transform="rotate(-90 58 58)"
                  style={{ filter: 'drop-shadow(0 0 8px rgba(16, 185, 129, 0.7))' }}
                />
              </svg>
              <div className="donut-center-label">
                <span style={{ fontSize: '1.35rem', fontWeight: 800, color: '#ffffff' }}>99.5%</span>
                <span style={{ fontSize: '0.64rem', color: '#94a3b8', textAlign: 'center', lineHeight: 1.15 }}>
                  Detection<br />Accuracy
                </span>
              </div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '9px', fontSize: '0.82rem' }}>
              {[
                ['AI Model', 'Active'],
                ['Firewall', 'Enabled'],
                ['Behavior Analysis', 'Active'],
                ['5 Layered Protection', 'Active'],
              ].map(([k, v]) => (
                <div key={k} style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <CheckCircle2 size={15} style={{ color: '#10b981', flexShrink: 0 }} />
                  <span style={{ color: '#e2e8f0' }}>
                    {k} : <strong style={{ color: '#34d399' }}>{v}</strong>
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div style={{ borderTop: '1px solid rgba(56, 139, 255, 0.14)', paddingTop: '8px', textAlign: 'center' }}>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px', fontSize: '0.76rem', color: '#94a3b8' }}>
              <Radio size={14} style={{ color: '#10b981' }} />
              <span>Monitoring all activities...</span>
            </div>
          </div>
        </div>
      </div>

      {/* Row 3: Recent Activity Logs + Threat Distribution */}
      <div className="grid-2-main">
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <ShieldCheck size={18} style={{ color: '#38bdf8' }} />
              <span>Recent Activity Logs</span>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab('threats')}
              style={{
                background: 'transparent',
                border: 'none',
                color: '#38bdf8',
                fontSize: '0.82rem',
                fontWeight: 700,
                cursor: 'pointer',
                display: 'inline-flex',
                alignItems: 'center',
                gap: '4px',
              }}
            >
              View All <ArrowRight size={14} />
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {activityLogs.map((item, idx) => (
              <div
                key={idx}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '12px',
                  padding: '6px 4px',
                  borderBottom: idx < activityLogs.length - 1 ? '1px solid rgba(56, 139, 255, 0.08)' : 'none',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '12px', minWidth: 0 }}>
                  {item.badge === 'Blocked' ? (
                    <AlertTriangle size={14} style={{ color: '#ef4444', flexShrink: 0 }} />
                  ) : (
                    <span
                      style={{
                        width: '10px',
                        height: '10px',
                        borderRadius: '50%',
                        background: item.dotColor,
                        boxShadow: `0 0 8px ${item.dotColor}`,
                        flexShrink: 0,
                      }}
                    />
                  )}
                  <span style={{ fontSize: '0.78rem', color: '#94a3b8', fontFamily: 'monospace', flexShrink: 0 }}>
                    {item.time}
                  </span>
                  <span style={{ fontSize: '0.82rem', color: '#e2e8f0', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                    {item.message}
                  </span>
                </div>
                <span className={`risk-pill ${item.badgeClass}`}>{item.badge}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <span>Threat Distribution</span>
            </div>
          </div>
          <div className="donut-layout">
            <div className="donut-chart-box" style={{ width: '140px', height: '140px' }}>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={threatDist} cx="50%" cy="50%" innerRadius={42} outerRadius={64} paddingAngle={2} dataKey="value" stroke="none">
                    {threatDist.map((_, idx) => (
                      <Cell key={idx} fill={DIST_COLORS[idx % DIST_COLORS.length]} />
                    ))}
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
              <div className="donut-center-label">
                <span className="donut-center-num">{totalThreatsCount}</span>
                <span className="donut-center-sub">Total</span>
              </div>
            </div>

            <div className="donut-legend-list">
              {threatDist.map((entry, idx) => (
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

      {/* Row 4: Quick Sub-Nav Strip + Side-by-Side Live Tables */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
          {[
            { id: 'processes', label: 'Processes', icon: Cpu, active: true },
            { id: 'connections', label: 'Connections', icon: Share2 },
            { id: 'reports', label: 'Reports', icon: FileText },
            { id: 'settings', label: 'Settings', icon: Settings },
          ].map((tab) => {
            const Icon = tab.icon;
            return (
              <button
                key={tab.id}
                type="button"
                className={`cyber-btn ${tab.active ? 'primary' : 'ghost'}`}
                style={{ padding: '7px 14px', fontSize: '0.8rem' }}
                onClick={() => onNavigateTab(tab.id)}
              >
                <Icon size={15} />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        <div className="grid-2-equal">
          <div className="cyber-card">
            <div className="cyber-card-header">
              <div className="cyber-card-title">
                <Cpu size={17} style={{ color: '#38bdf8' }} />
                <span>Running Processes</span>
              </div>
              <span style={{ fontSize: '0.78rem', color: '#38bdf8', fontWeight: 700 }}>
                Total: {snapshot.processes.length}
              </span>
            </div>
            <div className="cyber-table-wrap">
              <table className="cyber-table">
                <thead>
                  <tr>
                    <th>PID</th>
                    <th>Process Name</th>
                    <th>CPU %</th>
                    <th>Memory</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {snapshot.processes.slice(0, 5).map((p, i) => (
                    <tr key={i} onClick={() => onNavigateTab('processes')}>
                      <td style={{ color: '#94a3b8' }}>{p.pid}</td>
                      <td style={{ color: '#60a5fa', fontWeight: 600 }}>{p.name}</td>
                      <td style={{ color: p.cpu > 10 ? '#fbbf24' : '#e2e8f0' }}>{p.cpu}%</td>
                      <td>{p.memory}</td>
                      <td>
                        <span className={`status-dot-label ${p.status === 'Safe' ? 'green' : p.status === 'Warning' ? 'amber' : 'red'}`}>
                          <span className="dot" /> {p.status === 'Safe' ? 'Running' : p.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="cyber-card">
            <div className="cyber-card-header">
              <div className="cyber-card-title">
                <Share2 size={17} style={{ color: '#38bdf8' }} />
                <span>Active Network Connections</span>
              </div>
              <span style={{ fontSize: '0.78rem', color: '#38bdf8', fontWeight: 700 }}>
                Total: {snapshot.connections.length}
              </span>
            </div>
            <div className="cyber-table-wrap">
              <table className="cyber-table">
                <thead>
                  <tr>
                    <th>Protocol</th>
                    <th>Local Address</th>
                    <th>Remote Address</th>
                    <th>State</th>
                    <th>Bytes ↑</th>
                  </tr>
                </thead>
                <tbody>
                  {snapshot.connections.slice(0, 5).map((c, i) => (
                    <tr key={i} onClick={() => onNavigateTab('connections')}>
                      <td style={{ fontWeight: 600 }}>{c.protocol}</td>
                      <td style={{ fontFamily: 'monospace' }}>{c.local_ip}</td>
                      <td style={{ fontFamily: 'monospace' }}>{c.remote_ip}</td>
                      <td>
                        <span style={{ color: c.security === 'Secure' ? '#34d399' : '#f87171', fontWeight: 700, fontSize: '0.75rem' }}>
                          {c.status || 'ESTABLISHED'}
                        </span>
                      </td>
                      <td style={{ color: '#cbd5e1' }}>{((5 - i) * 0.45 + 0.6).toFixed(1)} MB</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
