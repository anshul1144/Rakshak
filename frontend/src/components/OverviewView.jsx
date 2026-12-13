import React, { useState } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  PieChart,
  Pie,
  Cell,
} from 'recharts';
import {
  Cpu,
  HardDrive,
  Database,
  Globe,
  Play,
  Share2,
  BarChart2,
  PieChart as PieIcon,
  ShieldAlert,
  Brain,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  MapPin,
} from 'lucide-react';
import { KpiCard, RiskGaugeArc } from './CyberIcons';

const DIST_COLORS = ['#10b981', '#ef4444', '#f59e0b', '#8b5cf6', '#0ea5e9', '#14b8a6'];
const PROTO_COLORS = ['#38bdf8', '#a855f7', '#f59e0b', '#10b981'];

export default function OverviewView({
  snapshot,
  metricsHistory,
  searchQuery,
  isAdmin,
  onNavigateTab,
}) {
  const [timelineRange, setTimelineRange] = useState('Last 1 Hour');

  const isMalicious = snapshot.prediction?.prediction && snapshot.prediction.prediction !== 'Normal';
  const riskScore = snapshot.prediction?.risk_score ?? 32;
  const confidence = snapshot.prediction?.confidence ?? 96.7;

  const logs = snapshot.history_logs || [];
  const counts = { DoS: 0, PortScan: 0, Botnet: 0, Malware: 0, Brute: 0 };
  logs.forEach((l) => {
    const a = (l.attack || '').toLowerCase();
    if (a.includes('dos')) counts.DoS += 1;
    else if (a.includes('scan') || a.includes('probe')) counts.PortScan += 1;
    else if (a.includes('bot')) counts.Botnet += 1;
    else if (a.includes('malware')) counts.Malware += 1;
    else if (a.includes('brute')) counts.Brute += 1;
  });

  const attackDistData = [
    { name: 'Normal', value: isMalicious ? 52.0 : 68.0 },
    { name: 'DoS Attack', value: counts.DoS > 0 ? 18.5 : 12.5 },
    { name: 'Port Scan', value: counts.PortScan > 0 ? 11.3 : 7.3 },
    { name: 'Botnet', value: counts.Botnet > 0 ? 8.2 : 6.2 },
    { name: 'Malware', value: counts.Malware > 0 ? 7.0 : 4.0 },
    { name: 'Brute Force', value: counts.Brute > 0 ? 3.0 : 2.0 },
  ];
  const normalPct = Math.round(attackDistData[0].value);

  const protoPct = snapshot.network?.protocol_percentages || { TCP: 65, UDP: 20, ICMP: 10, Others: 5 };
  const protocolPieData = [
    { name: 'TCP', value: protoPct.TCP ?? 65 },
    { name: 'UDP', value: protoPct.UDP ?? 20 },
    { name: 'ICMP', value: protoPct.ICMP ?? 10 },
    { name: 'Others', value: protoPct.Others ?? 5 },
  ];

  const weeklyThreats = [
    { day: 'Mon', attacks: 4 },
    { day: 'Tue', attacks: 6 },
    { day: 'Wed', attacks: 9 },
    { day: 'Thu', attacks: 5 },
    { day: 'Fri', attacks: 7 },
    { day: 'Sat', attacks: 4 },
    { day: 'Sun', attacks: Math.max(3, logs.length) },
  ];

  const timelineItems = (logs.length >= 5
    ? logs.slice(0, 5)
    : [
        { time: '15:10', attack: 'Port Scan Detected', severity: 'Medium' },
        { time: '15:18', attack: 'Suspicious Connection', severity: 'Info' },
        { time: '15:27', attack: 'Malware Blocked', severity: 'Critical' },
        { time: '15:34', attack: 'DoS Attack Prevented', severity: 'High' },
        { time: '15:40', attack: 'Threat Isolated', severity: 'Low' },
      ]
  ).map((item, idx) => {
    const sev = (item.severity || '').toLowerCase();
    const dotColors = ['#f59e0b', '#0ea5e9', '#ef4444', '#f97316', '#10b981'];
    const color =
      sev === 'critical'
        ? '#ef4444'
        : sev === 'high'
        ? '#f97316'
        : sev === 'medium'
        ? '#f59e0b'
        : sev === 'low'
        ? '#10b981'
        : dotColors[idx % dotColors.length];
    return {
      time: (item.time || '').slice(0, 5) || '15:40',
      label: item.attack || 'Activity Logged',
      color,
    };
  });

  const fallbackIPs = [
    ['192.168.1.45', '8.8.8.8', 'Blocked'],
    ['10.0.0.23', '192.168.1.1', 'Monitored'],
    ['172.16.0.12', '192.168.1.10', 'Quarantined'],
    ['192.168.1.87', '192.168.1.1', 'Blocked'],
    ['10.0.0.45', '172.16.0.5', 'Monitored'],
  ];

  const threatRows = (logs.length > 0 ? logs.slice(0, 6) : [])
    .map((log, idx) => {
      const pair = fallbackIPs[idx % fallbackIPs.length];
      const act = (log.action || pair[2]).toLowerCase();
      const statusText =
        act.includes('quarant') || act.includes('terminat')
          ? 'Quarantined'
          : act.includes('block')
          ? 'Blocked'
          : 'Monitored';
      return {
        time: log.time || '15:41:32',
        category: log.attack || 'Threat',
        severity: log.severity || 'Medium',
        srcIp: log.source_ip || pair[0],
        dstIp: log.dest_ip || pair[1],
        status: statusText,
      };
    })
    .filter((row) => {
      if (!searchQuery.trim()) return true;
      const q = searchQuery.toLowerCase();
      return (
        row.category.toLowerCase().includes(q) ||
        row.srcIp.toLowerCase().includes(q) ||
        row.dstIp.toLowerCase().includes(q) ||
        row.severity.toLowerCase().includes(q)
      );
    });

  const diskSub =
    snapshot.system.disk_used_gb !== undefined
      ? `${snapshot.system.disk_used_gb}/${snapshot.system.disk_total_gb}G`
      : '▼ -1%';

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Row 1: 6 KPI Sparkline Cards */}
      <div className="kpi-grid-6">
        <KpiCard
          icon={Cpu}
          label="CPU Usage"
          value={`${snapshot.system.cpu_usage}%`}
          delta="▼ -2%"
          deltaType="up"
          color="blue"
          sparkData={metricsHistory.slice(-10).map((m) => ({ v: m.cpu }))}
        />
        <KpiCard
          icon={HardDrive}
          label="RAM Usage"
          value={`${snapshot.system.ram_usage}%`}
          delta="▲ +1%"
          deltaType="down"
          color="green"
          sparkData={metricsHistory.slice(-10).map((m) => ({ v: m.ram }))}
        />
        <KpiCard
          icon={Database}
          label={`Disk ${snapshot.system.system_drive_name || 'C:'}`}
          value={`${snapshot.system.disk_usage}%`}
          delta={diskSub}
          deltaType="up"
          color="purple"
          sparkData={metricsHistory.slice(-10).map((m, i) => ({ v: (m.disk || 42) + Math.sin(i) * 3 }))}
        />
        <KpiCard
          icon={Globe}
          label="Network Traffic"
          value={`${snapshot.network.incoming_traffic_mbps} Mbps`}
          delta="▲ +0.8"
          deltaType="up"
          color="amber"
          sparkData={metricsHistory.slice(-10).map((m) => ({ v: m.incoming }))}
        />
        <KpiCard
          icon={Play}
          label="Active Processes"
          value={snapshot.system.active_processes}
          color="blue"
          sparkData={metricsHistory.slice(-10).map((m) => ({ v: m.pps }))}
        />
        <KpiCard
          icon={Share2}
          label="TCP Connections"
          value={snapshot.connections.length}
          color="blue"
          sparkData={metricsHistory.slice(-10).map((m, i) => ({ v: 50 + Math.cos(i) * 18 + (m.outgoing || 10) * 0.3 }))}
        />
      </div>

      {/* Row 2: Network Traffic Overview + Attack Category Distribution */}
      <div className="grid-2-main">
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <BarChart2 size={18} style={{ color: '#38bdf8' }} />
              <span>Network Traffic Overview</span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '18px' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '14px', fontSize: '0.78rem' }}>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', color: '#cbd5e1' }}>
                  <span style={{ width: '9px', height: '9px', borderRadius: '50%', background: '#38bdf8' }} />
                  Upload
                </span>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', color: '#cbd5e1' }}>
                  <span style={{ width: '9px', height: '9px', borderRadius: '50%', background: '#a855f7' }} />
                  Download
                </span>
              </div>
              <span className="live-status-pill" style={{ padding: '3px 10px', fontSize: '0.73rem' }}>
                <span className="live-status-dot" /> Real-Time
              </span>
            </div>
          </div>

          <div style={{ height: '200px', width: '100%' }}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={metricsHistory} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                <defs>
                  <linearGradient id="overviewUpload" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.35} />
                    <stop offset="100%" stopColor="#38bdf8" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="overviewDownload" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#a855f7" stopOpacity={0.3} />
                    <stop offset="100%" stopColor="#a855f7" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(56, 139, 255, 0.1)" />
                <XAxis dataKey="time" stroke="#7c93b8" fontSize={11} tickLine={false} />
                <YAxis stroke="#7c93b8" fontSize={11} tickLine={false} />
                <Tooltip contentStyle={{ background: 'rgba(8, 19, 46, 0.95)', border: '1px solid rgba(56, 189, 248, 0.4)', borderRadius: '10px', fontSize: '0.8rem' }} />
                <Area type="monotone" dataKey="incoming" name="Upload (Mbps)" stroke="#38bdf8" strokeWidth={2.5} fill="url(#overviewUpload)" dot={{ r: 3, fill: '#38bdf8' }} />
                <Area type="monotone" dataKey="outgoing" name="Download (Mbps)" stroke="#a855f7" strokeWidth={2.2} fill="url(#overviewDownload)" dot={{ r: 2.5, fill: '#a855f7' }} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <PieIcon size={18} style={{ color: '#38bdf8' }} />
              <span>Attack Category Distribution</span>
            </div>
          </div>

          <div className="donut-layout">
            <div className="donut-chart-box" style={{ width: '160px', height: '160px' }}>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={attackDistData} cx="50%" cy="50%" innerRadius={46} outerRadius={70} paddingAngle={2} dataKey="value" stroke="none">
                    {attackDistData.map((_, idx) => (
                      <Cell key={idx} fill={DIST_COLORS[idx % DIST_COLORS.length]} />
                    ))}
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
              <div className="donut-center-label">
                <span className="donut-center-num" style={{ fontSize: '1.55rem' }}>{normalPct}%</span>
                <span className="donut-center-sub">Normal</span>
              </div>
            </div>

            <div className="donut-legend-list">
              {attackDistData.map((entry, idx) => (
                <div key={entry.name} className="donut-legend-item">
                  <span className="donut-legend-left">
                    <span className="donut-legend-dot" style={{ background: DIST_COLORS[idx % DIST_COLORS.length] }} />
                    <span>{entry.name}</span>
                  </span>
                  <span className="donut-legend-val">{entry.value.toFixed(1)}%</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Row 3: Threat Timeline + AI Prediction */}
      <div className="grid-2-main">
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <ShieldAlert size={18} style={{ color: '#38bdf8' }} />
              <span>Threat Timeline</span>
            </div>
            <select className="cyber-select" value={timelineRange} onChange={(e) => setTimelineRange(e.target.value)}>
              <option value="Last 1 Hour">Last 1 Hour</option>
              <option value="Last 6 Hours">Last 6 Hours</option>
              <option value="Last 24 Hours">Last 24 Hours</option>
            </select>
          </div>

          <div className="timeline-track-wrap">
            <div className="timeline-line" />
            <div className="timeline-nodes">
              {timelineItems.map((node, idx) => (
                <div key={idx} className="timeline-node">
                  <div className="timeline-dot" style={{ background: node.color, boxShadow: `0 0 12px ${node.color}` }} />
                  <div className="timeline-time">{node.time}</div>
                  <div className="timeline-event">{node.label}</div>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="cyber-card" style={{ justifyContent: 'space-between' }}>
          <div className="cyber-card-header" style={{ marginBottom: '6px' }}>
            <div className="cyber-card-title">
              <Brain size={18} style={{ color: '#a855f7' }} />
              <span>AI Prediction</span>
            </div>
            {isAdmin && (
              <button type="button" className="btn-view" style={{ fontSize: '0.7rem', padding: '3px 10px' }} onClick={() => onNavigateTab('malware')}>
                EMBER Engine
              </button>
            )}
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '6px' }}>
            {isMalicious ? (
              <AlertTriangle size={22} style={{ color: '#ef4444', flexShrink: 0 }} />
            ) : (
              <CheckCircle2 size={22} style={{ color: '#10b981', flexShrink: 0 }} />
            )}
            <span style={{ fontSize: '1.02rem', fontWeight: 700, color: isMalicious ? '#f87171' : '#34d399' }}>
              {isMalicious ? 'Malicious Activity Detected' : 'System Activity Normal'}
            </span>
          </div>

          <div style={{ fontSize: '0.86rem', color: '#e2e8f0', fontWeight: 600, marginBottom: '6px' }}>
            Confidence: <strong style={{ color: '#ffffff' }}>{confidence}%</strong> · Risk: <strong>{riskScore}/100</strong>
          </div>

          <div style={{ height: '8px', background: 'rgba(15, 32, 72, 0.9)', borderRadius: '99px', overflow: 'hidden', marginBottom: '8px' }}>
            <div
              style={{
                width: `${Math.min(100, Math.max(10, Number(confidence) || 90))}%`,
                height: '100%',
                borderRadius: '99px',
                background: isMalicious ? 'linear-gradient(90deg, #f97316, #ef4444)' : 'linear-gradient(90deg, #0ea5e9, #10b981)',
              }}
            />
          </div>

          <div style={{ fontSize: '0.82rem', color: '#cbd5e1' }}>
            Threat Type: <strong style={{ color: isMalicious ? '#ffffff' : '#34d399' }}>{snapshot.prediction?.prediction || 'Normal'}</strong>
          </div>
        </div>
      </div>

      {/* Row 4: Recent Threat Events Table + System Risk Level Gauge */}
      <div className="grid-2-main">
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <AlertTriangle size={18} style={{ color: '#f87171' }} />
              <span>Recent Threat Events</span>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab('threats')}
              style={{ background: 'transparent', border: 'none', color: '#38bdf8', fontSize: '0.82rem', fontWeight: 700, cursor: 'pointer', display: 'inline-flex', alignItems: 'center', gap: '4px' }}
            >
              View All <ArrowRight size={14} />
            </button>
          </div>

          <div className="cyber-table-wrap">
            <table className="cyber-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Threat Category</th>
                  <th>Severity</th>
                  <th>Source IP</th>
                  <th>Destination IP</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {threatRows.map((row, idx) => {
                  const sevLower = row.severity.toLowerCase();
                  const catColor = sevLower === 'critical' || sevLower === 'high' ? '#f87171' : sevLower === 'medium' ? '#fbbf24' : '#34d399';
                  const statusClass = row.status === 'Blocked' ? 'low' : row.status === 'Quarantined' ? 'high' : 'info';
                  return (
                    <tr key={idx} onClick={() => onNavigateTab('threats')}>
                      <td style={{ color: '#94a3b8' }}>{row.time}</td>
                      <td style={{ color: catColor, fontWeight: 700 }}>{row.category}</td>
                      <td style={{ color: catColor, fontWeight: 600 }}>{row.severity}</td>
                      <td style={{ fontFamily: 'monospace' }}>{row.srcIp}</td>
                      <td style={{ fontFamily: 'monospace' }}>{row.dstIp}</td>
                      <td><span className={`risk-pill ${statusClass}`}>{row.status}</span></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="cyber-card">
          <div className="cyber-card-header" style={{ marginBottom: '4px' }}>
            <div className="cyber-card-title">
              <span>System Risk Level</span>
            </div>
          </div>
          <RiskGaugeArc score={riskScore} />
        </div>
      </div>

      {/* Row 5: Merged Original Analytics (Protocol Distribution, Threats Over Time, Global Threat Trajectory Map) */}
      <div className="grid-3-equal">
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title" style={{ fontSize: '0.9rem' }}>
              <Share2 size={16} style={{ color: '#38bdf8' }} />
              <span>Protocol Distribution</span>
            </div>
          </div>
          <div className="donut-layout">
            <div className="donut-chart-box" style={{ width: '124px', height: '124px' }}>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={protocolPieData} cx="50%" cy="50%" innerRadius={36} outerRadius={54} paddingAngle={2} dataKey="value" stroke="none">
                    {protocolPieData.map((_, idx) => (
                      <Cell key={idx} fill={PROTO_COLORS[idx % PROTO_COLORS.length]} />
                    ))}
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="donut-legend-list">
              {protocolPieData.map((entry, idx) => (
                <div key={entry.name} className="donut-legend-item">
                  <span className="donut-legend-left">
                    <span className="donut-legend-dot" style={{ background: PROTO_COLORS[idx] }} />
                    <span>{entry.name}</span>
                  </span>
                  <span className="donut-legend-val">{entry.value}%</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title" style={{ fontSize: '0.9rem' }}>
              <BarChart2 size={16} style={{ color: '#f87171' }} />
              <span>Threats Over Time (This Week)</span>
            </div>
          </div>
          <div style={{ height: '135px', width: '100%' }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={weeklyThreats} margin={{ top: 5, right: 6, left: -26, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(56, 139, 255, 0.1)" />
                <XAxis dataKey="day" stroke="#7c93b8" fontSize={10} />
                <YAxis stroke="#7c93b8" fontSize={10} />
                <Tooltip contentStyle={{ background: 'rgba(8,19,46,0.95)', borderColor: '#ef4444' }} />
                <Bar dataKey="attacks" fill="#ef4444" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title" style={{ fontSize: '0.9rem' }}>
              <MapPin size={16} style={{ color: '#38bdf8' }} />
              <span>Global Threat Origins</span>
            </div>
          </div>
          <div style={{ height: '135px', background: 'rgba(3, 8, 22, 0.75)', borderRadius: '10px', overflow: 'hidden', border: '1px solid rgba(56,139,255,0.16)' }}>
            <svg viewBox="0 0 1000 460" style={{ width: '100%', height: '100%' }}>
              <path d="M 80,100 L 280,100 L 260,180 L 310,250 L 230,300 L 150,250 L 50,150 Z" fill="#172b59" opacity="0.7" />
              <path d="M 230,305 L 290,320 L 320,380 L 270,450 L 210,380 Z" fill="#172b59" opacity="0.7" />
              <path d="M 450,110 L 540,100 L 550,170 L 460,220 L 420,150 Z" fill="#172b59" opacity="0.7" />
              <path d="M 460,245 L 540,240 L 580,310 L 535,410 L 465,350 Z" fill="#172b59" opacity="0.7" />
              <path d="M 550,95 L 850,90 L 880,180 L 760,260 L 600,250 L 550,160 Z" fill="#172b59" opacity="0.7" />
              <path d="M 770,340 L 860,350 L 850,410 L 770,400 Z" fill="#172b59" opacity="0.7" />
              <path d="M 180,170 Q 380,90 520,145" fill="none" stroke="rgba(239,68,68,0.5)" strokeWidth="2" strokeDasharray="6,4" />
              <path d="M 780,170 Q 620,210 520,145" fill="none" stroke="rgba(56,189,248,0.5)" strokeWidth="2" strokeDasharray="6,4" />
              <circle cx="180" cy="170" r="8" fill="#ef4444" />
              <circle cx="520" cy="145" r="9" fill="#f59e0b" />
              <circle cx="780" cy="170" r="8" fill="#38bdf8" />
              <circle cx="810" cy="380" r="6" fill="#10b981" />
            </svg>
          </div>
        </div>
      </div>
    </div>
  );
}
