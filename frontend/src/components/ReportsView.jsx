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
  Shield,
  Bug,
  CheckCircle2,
  Monitor,
  BarChart2,
  FileText,
  Download,
  FileSpreadsheet,
  Calendar,
  Printer,
  ArrowRight,
  Lock,
  Crosshair,
} from 'lucide-react';
import { KpiCard, PhoenixShieldLogo } from './CyberIcons';

const DIST_COLORS = ['#ef4444', '#0ea5e9', '#f59e0b', '#10b981', '#a855f7'];

const REPORT_TRENDS = {
  '24h': [
    { day: '20 Nov', total: 15, blocked: 9, quarantined: 5 },
    { day: '21 Nov', total: 24, blocked: 15, quarantined: 9 },
    { day: '22 Nov', total: 26, blocked: 16, quarantined: 10 },
    { day: '24 Nov', total: 29, blocked: 15, quarantined: 9 },
    { day: '25 Nov', total: 35, blocked: 21, quarantined: 14 },
    { day: '26 Nov', total: 47, blocked: 38, quarantined: 12 },
  ],
  '7d': [
    { day: 'Mon', total: 18, blocked: 14, quarantined: 6 },
    { day: 'Tue', total: 24, blocked: 19, quarantined: 8 },
    { day: 'Wed', total: 32, blocked: 25, quarantined: 11 },
    { day: 'Thu', total: 28, blocked: 22, quarantined: 9 },
    { day: 'Fri', total: 41, blocked: 33, quarantined: 13 },
    { day: 'Sat', total: 36, blocked: 29, quarantined: 10 },
    { day: 'Sun', total: 47, blocked: 38, quarantined: 12 },
  ],
  '30d': [
    { day: 'Wk 1', total: 29, blocked: 22, quarantined: 9 },
    { day: 'Wk 2', total: 36, blocked: 28, quarantined: 11 },
    { day: 'Wk 3', total: 42, blocked: 34, quarantined: 14 },
    { day: 'Wk 4', total: 47, blocked: 38, quarantined: 12 },
  ],
  Custom: [
    { day: 'D1', total: 20, blocked: 15, quarantined: 6 },
    { day: 'D2', total: 31, blocked: 24, quarantined: 9 },
    { day: 'D3', total: 39, blocked: 31, quarantined: 11 },
    { day: 'D4', total: 47, blocked: 38, quarantined: 12 },
  ],
};

export default function ReportsView({ snapshot, formattedTimestamp, onExportPDF, onToast }) {
  const [range, setRange] = useState('24h');
  const [selectedReport, setSelectedReport] = useState('Daily Report');
  const [reportType, setReportType] = useState('All');
  const [reportStartDate, setReportStartDate] = useState('2026-11-20');
  const [reportEndDate, setReportEndDate] = useState('2026-11-26');

  const logs = snapshot.history_logs || [];
  const totalThreats = Math.max(47, logs.length + 42);
  const blockedThreats = Math.max(38, Math.round(totalThreats * 0.81));
  const quarantinedFiles = 12;
  const riskScore = snapshot.prediction?.risk_score ?? 28;
  const riskText = riskScore > 65 ? 'High' : riskScore > 35 ? 'Medium' : 'Low';

  const distData = [
    { name: 'Malware', value: 36.2 },
    { name: 'DoS Attack', value: 27.7 },
    { name: 'Port Scan', value: 19.1 },
    { name: 'Brute Force', value: 10.6 },
    { name: 'Botnet', value: 6.4 },
  ];

  const recentReports = [
    { dt: '26 Nov 2026, 14:30', type: 'Daily Report', status: 'Generated' },
    { dt: '25 Nov 2026, 14:27', type: 'Weekly Report', status: 'Generated' },
    { dt: '24 Nov 2026, 14:25', type: 'Threat Summary', status: 'Generated' },
    { dt: '23 Nov 2026, 14:20', type: 'Security Report', status: 'Generated' },
    { dt: '22 Nov 2026, 14:18', type: 'Activity Report', status: 'Generated' },
  ];

  const handleExportExcel = () => {
    const header = 'Time,Attack,Severity,Confidence,Risk Score,Action\n';
    const rows = (logs.length > 0 ? logs : [{ time: '15:47:20', attack: 'Malware', severity: 'Critical', confidence: '98.5%', risk_score: 92, action: 'Blocked' }])
      .map((l) => `"${l.time}","${l.attack}","${l.severity}","${l.confidence}",${l.risk_score},"${l.action}"`)
      .join('\n');
    const blob = new Blob([header + rows], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `AI_Cyber_Shield_Report_${range}.csv`;
    link.click();
    URL.revokeObjectURL(url);
    onToast('Exported CSV/Excel security report successfully.');
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Top Toolbar: Custom Filter + Range Pills + Export Buttons */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap' }}>
          <select className="cyber-select" value={reportType} onChange={(e) => setReportType(e.target.value)}>
            <option value="All">All Summaries</option>
            <option value="Threat">Threat Analysis</option>
            <option value="System">System Activity</option>
            <option value="User">User Activities</option>
            <option value="Alert">Alerts Log</option>
            <option value="Compliance">Compliance Check</option>
          </select>
          <input type="text" className="cyber-input" style={{ width: '115px' }} value={reportStartDate} onChange={(e) => setReportStartDate(e.target.value)} />
          <input type="text" className="cyber-input" style={{ width: '115px' }} value={reportEndDate} onChange={(e) => setReportEndDate(e.target.value)} />
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
          <div className="timeframe-pills">
            {['24h', '7d', '30d'].map((r) => (
              <button key={r} type="button" className={`timeframe-pill ${range === r ? 'active' : ''}`} onClick={() => setRange(r)}>
                {r}
              </button>
            ))}
            <button
              type="button"
              className={`timeframe-pill ${range === 'Custom' ? 'active' : ''}`}
              style={{ display: 'inline-flex', alignItems: 'center', gap: '5px' }}
              onClick={() => setRange('Custom')}
            >
              Custom <Calendar size={13} />
            </button>
          </div>

          <button type="button" className="cyber-btn primary" onClick={() => onExportPDF({ type: reportType, start: reportStartDate, end: reportEndDate })}>
            <FileText size={15} /> Export PDF
          </button>
          <button type="button" className="cyber-btn green" onClick={handleExportExcel}>
            <FileSpreadsheet size={15} /> Export Excel
          </button>
        </div>
      </div>

      {/* Row 1: 4 KPI Cards */}
      <div className="kpi-grid-4">
        <KpiCard icon={Shield} label="Total Threats" value={totalThreats} delta="↓ -18%" deltaType="up" color="blue" />
        <KpiCard icon={Bug} label="Blocked Threats" value={blockedThreats} delta="↑ +5%" deltaType="down" color="red" />
        <KpiCard icon={CheckCircle2} label="Quarantined Files" value={quarantinedFiles} delta="↑ +1%" deltaType="up" color="green" />
        <KpiCard icon={Monitor} label="System Risk" value={riskText} color="purple" barMode />
      </div>

      {/* Row 2: Threat Trend Analysis + Threat Distribution */}
      <div className="grid-2-main">
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <BarChart2 size={18} style={{ color: '#38bdf8' }} />
              <span>Threat Trend Analysis</span>
            </div>
            <div style={{ display: 'flex', gap: '14px', fontSize: '0.76rem' }}>
              <span style={{ color: '#38bdf8' }}>● Total Threats</span>
              <span style={{ color: '#10b981' }}>● Blocked</span>
              <span style={{ color: '#a855f7' }}>● Quarantined</span>
            </div>
          </div>

          <div style={{ position: 'relative', height: '195px', width: '100%' }}>
            <div
              style={{
                position: 'absolute',
                top: '6px',
                right: '24px',
                zIndex: 5,
                background: 'rgba(15, 32, 72, 0.92)',
                border: '1px solid rgba(56, 189, 248, 0.5)',
                borderRadius: '8px',
                padding: '5px 10px',
                fontSize: '0.73rem',
                color: '#fff',
              }}
            >
              <div style={{ fontWeight: 800 }}>{totalThreats} Threats</div>
              <div style={{ color: '#93c5fd', fontSize: '0.68rem' }}>(26 Nov)</div>
            </div>

            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={REPORT_TRENDS[range]} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                <defs>
                  <linearGradient id="repTotalGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.32} />
                    <stop offset="100%" stopColor="#38bdf8" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="repBlkGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#10b981" stopOpacity={0.22} />
                    <stop offset="100%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(56, 139, 255, 0.1)" />
                <XAxis dataKey="day" stroke="#7c93b8" fontSize={11} tickLine={false} />
                <YAxis stroke="#7c93b8" fontSize={11} tickLine={false} />
                <Tooltip contentStyle={{ background: 'rgba(8,19,46,0.95)', borderColor: '#38bdf8', fontSize: '0.8rem' }} />
                <Area type="monotone" dataKey="total" name="Total Threats" stroke="#38bdf8" strokeWidth={2.5} fill="url(#repTotalGrad)" dot={{ r: 3.5, fill: '#38bdf8' }} />
                <Area type="monotone" dataKey="blocked" name="Blocked" stroke="#10b981" strokeWidth={2} fill="url(#repBlkGrad)" dot={{ r: 3, fill: '#10b981' }} />
                <Area type="monotone" dataKey="quarantined" name="Quarantined" stroke="#a855f7" strokeWidth={2} fillOpacity={0} dot={{ r: 3, fill: '#a855f7' }} />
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
            <div className="donut-chart-box" style={{ width: '155px', height: '155px' }}>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={distData} cx="50%" cy="50%" innerRadius={46} outerRadius={68} paddingAngle={2} dataKey="value" stroke="none">
                    {distData.map((_, idx) => (
                      <Cell key={idx} fill={DIST_COLORS[idx]} />
                    ))}
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
              <div className="donut-center-label">
                <span className="donut-center-num" style={{ fontSize: '1.6rem' }}>{totalThreats}</span>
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

      {/* Row 3: Recent Reports + Security Summary + Report Preview */}
      <div className="grid-3-equal" style={{ gridTemplateColumns: '1.35fr 1fr 1fr' }}>
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <FileText size={17} style={{ color: '#38bdf8' }} />
              <span>Recent Reports</span>
            </div>
            <button type="button" className="cyber-btn ghost" style={{ padding: '4px 10px', fontSize: '0.74rem' }} onClick={() => onExportPDF({ type: reportType, start: reportStartDate, end: reportEndDate })}>
              View All <ArrowRight size={13} />
            </button>
          </div>

          <div className="cyber-table-wrap">
            <table className="cyber-table">
              <thead>
                <tr>
                  <th>Date &amp; Time</th>
                  <th>Report Type</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {recentReports.map((r, idx) => (
                  <tr key={idx} onClick={() => setSelectedReport(r.type)}>
                    <td style={{ color: '#cbd5e1', fontSize: '0.78rem' }}>{r.dt}</td>
                    <td style={{ fontWeight: 600 }}>{r.type}</td>
                    <td>
                      <span className="status-dot-label green" style={{ fontSize: '0.74rem' }}>
                        <CheckCircle2 size={13} /> {r.status}
                      </span>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="cyber-btn ghost"
                        style={{ padding: '4px 10px', fontSize: '0.72rem' }}
                        onClick={(e) => {
                          e.stopPropagation();
                          onExportPDF({ type: reportType, start: reportStartDate, end: reportEndDate });
                        }}
                      >
                        <Download size={12} /> Download
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="cyber-card" style={{ justifyContent: 'space-between' }}>
          <div>
            <div className="cyber-card-header">
              <div className="cyber-card-title">
                <Shield size={17} style={{ color: '#38bdf8' }} />
                <span>Security Summary</span>
              </div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '13px', marginTop: '6px' }}>
              {[
                { icon: Bug, color: '#ef4444', label: 'Malware Detections', val: '14', delta: '↑ +12%', dCol: '#f87171' },
                { icon: Crosshair, color: '#f59e0b', label: 'Port Scan Attempts', val: '9', delta: '↓ -10%', dCol: '#34d399' },
                { icon: Lock, color: '#38bdf8', label: 'Blocked Connections', val: String(26 + (snapshot.blocked_ips?.length || 2)), delta: '↑ +7%', dCol: '#fbbf24' },
                { icon: CheckCircle2, color: '#10b981', label: 'System Uptime', val: '99.8%', delta: '', dCol: '#34d399' },
              ].map((item) => {
                const Icon = item.icon;
                return (
                  <div key={item.label} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', fontSize: '0.84rem' }}>
                    <span style={{ display: 'flex', alignItems: 'center', gap: '10px', color: '#e2e8f0' }}>
                      <Icon size={17} style={{ color: item.color }} />
                      <span>{item.label}</span>
                    </span>
                    <span style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <strong style={{ color: '#ffffff', fontSize: '0.95rem' }}>{item.val}</strong>
                      {item.delta && <span style={{ color: item.dCol, fontSize: '0.75rem', fontWeight: 700 }}>{item.delta}</span>}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>

          <div
            style={{
              marginTop: '14px',
              background: 'rgba(6, 78, 59, 0.45)',
              border: '1px solid rgba(16, 185, 129, 0.5)',
              borderRadius: '12px',
              padding: '10px 14px',
              display: 'flex',
              alignItems: 'center',
              gap: '12px',
            }}
          >
            <div style={{ width: '34px', height: '34px', borderRadius: '50%', background: 'rgba(16, 185, 129, 0.25)', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#34d399' }}>
              <CheckCircle2 size={20} />
            </div>
            <div>
              <div style={{ fontSize: '0.74rem', color: '#cbd5e1' }}>Overall Status</div>
              <div style={{ fontSize: '1.1rem', fontWeight: 800, color: '#34d399', lineHeight: 1.1 }}>Secure</div>
            </div>
          </div>
        </div>

        <div className="cyber-card" style={{ justifyContent: 'space-between' }}>
          <div className="cyber-card-header" style={{ marginBottom: '10px' }}>
            <div className="cyber-card-title">
              <FileText size={17} style={{ color: '#38bdf8' }} />
              <span>Report Preview</span>
            </div>
            <button type="button" className="topbar-icon-btn" style={{ width: '28px', height: '28px' }} onClick={() => onExportPDF({ type: reportType, start: reportStartDate, end: reportEndDate })}>
              <Printer size={14} />
            </button>
          </div>

          <div style={{ background: '#f8fafc', borderRadius: '10px', overflow: 'hidden', color: '#0f172a', boxShadow: '0 8px 20px rgba(0,0,0,0.4)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '12px 14px', borderBottom: '1px solid #e2e8f0' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <PhoenixShieldLogo size={32} />
                <div>
                  <div style={{ fontSize: '0.82rem', fontWeight: 800, color: '#0f172a' }}>AI Cyber Shield</div>
                  <div style={{ fontSize: '0.72rem', color: '#475569' }}>{selectedReport}</div>
                </div>
              </div>
              <div style={{ textAlign: 'right', fontSize: '0.66rem', color: '#475569' }}>
                <div>Date: {formattedTimestamp.split(',')[0]}</div>
                <div>Time: {formattedTimestamp.split(',')[1] || '16:05:12'}</div>
              </div>
            </div>

            <div style={{ padding: '12px 14px', fontSize: '0.73rem' }}>
              <div style={{ fontWeight: 800, marginBottom: '8px', color: '#0f172a' }}>Key Insights:</div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', color: '#334155' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <CheckCircle2 size={13} style={{ color: '#10b981', flexShrink: 0 }} />
                  <span>{totalThreats} threats detected in the last {range}.</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <CheckCircle2 size={13} style={{ color: '#10b981', flexShrink: 0 }} />
                  <span>{blockedThreats} threats were successfully blocked.</span>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <CheckCircle2 size={13} style={{ color: '#10b981', flexShrink: 0 }} />
                  <span>System is operating in a secure state.</span>
                </div>
              </div>
            </div>

            <div style={{ background: 'linear-gradient(90deg, #1e40af, #2563eb)', color: '#ffffff', textAlign: 'center', padding: '7px 10px', fontSize: '0.7rem', fontWeight: 700 }}>
              Stay Protected with AI Cyber Shield
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
