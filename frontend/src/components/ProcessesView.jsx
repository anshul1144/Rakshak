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
  Cpu,
  Activity,
  HardDrive,
  ShieldAlert,
  Search,
  Info,
  Bug,
  AlertTriangle,
  Square,
  Shield,
  ChevronRight,
} from 'lucide-react';
import { KpiCard } from './CyberIcons';

const STAT_COLORS = ['#10b981', '#f59e0b', '#ef4444'];

export default function ProcessesView({
  snapshot,
  metricsHistory,
  isAdmin,
  onKillProcess,
  onNavigateTab,
  onToast,
}) {
  const [search, setSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState('All');
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [page, setPage] = useState(1);

  const rawProcs = snapshot.processes || [];
  const enrichedProcs = rawProcs.map((p) => {
    const st = (p.status || 'Safe').toLowerCase();
    const risk =
      st === 'threat' || p.name?.toLowerCase().includes('mal')
        ? 'Critical'
        : st === 'warning' || st === 'suspicious' || p.cpu > 5
        ? 'Medium'
        : 'Low';
    return {
      ...p,
      risk,
      path:
        risk === 'Critical'
          ? `C:\\ProgramData\\${p.name}`
          : `C:\\Windows\\System32\\${p.name}`,
      started: '26 Nov 2026, 15:32:14',
    };
  });

  const filteredProcs = enrichedProcs.filter((p) => {
    const matchesSearch =
      !search.trim() ||
      p.name.toLowerCase().includes(search.toLowerCase()) ||
      String(p.pid).includes(search);
    const matchesFilter = riskFilter === 'All' || p.risk === riskFilter;
    return matchesSearch && matchesFilter;
  });

  const pageSize = 8;
  const pagedProcs = filteredProcs.slice((page - 1) * pageSize, page * pageSize);
  const selected = filteredProcs[selectedIdx] || filteredProcs[0] || enrichedProcs[0];

  const suspiciousCount = enrichedProcs.filter((p) => p.risk === 'Critical' || p.risk === 'Medium').length;
  const totalProcCount = Math.max(snapshot.system?.active_processes || 182, enrichedProcs.length);

  // Top processes horizontal bar data
  const barColors = ['#0ea5e9', '#a855f7', '#10b981', '#ef4444', '#f59e0b'];
  const topProcs = [...enrichedProcs]
    .sort((a, b) => (b.cpu || 0) - (a.cpu || 0))
    .slice(0, 5);
  const maxCpu = Math.max(10, ...topProcs.map((p) => Number(p.cpu) || 0));

  const runningCount = Math.max(120, totalProcCount - 20);
  const suspendedCount = 8;
  const stoppedCount = Math.max(4, totalProcCount - runningCount - suspendedCount);
  const statDonut = [
    { name: 'Running', value: runningCount, pct: ((runningCount / totalProcCount) * 100).toFixed(1) },
    { name: 'Suspended', value: suspendedCount, pct: ((suspendedCount / totalProcCount) * 100).toFixed(1) },
    { name: 'Stopped', value: stoppedCount, pct: ((stoppedCount / totalProcCount) * 100).toFixed(1) },
  ];

  const selectedRiskPct = selected?.risk === 'Critical' ? 95 : selected?.risk === 'Medium' ? 58 : 14;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {/* Row 1: 4 KPI Cards */}
      <div className="kpi-grid-4">
        <KpiCard
          icon={Cpu}
          label="Total Processes"
          value={totalProcCount}
          delta="↑ +2"
          deltaType="up"
          color="blue"
          sparkData={metricsHistory.slice(-10).map((m) => ({ v: m.pps }))}
        />
        <KpiCard
          icon={Activity}
          label="CPU Usage"
          value={`${snapshot.system.cpu_usage}%`}
          color="green"
          sparkData={metricsHistory.slice(-10).map((m) => ({ v: m.cpu }))}
        />
        <KpiCard
          icon={HardDrive}
          label="Memory Usage"
          value={`${snapshot.system.ram_usage}%`}
          color="purple"
          sparkData={metricsHistory.slice(-10).map((m) => ({ v: m.ram }))}
        />
        <KpiCard
          icon={ShieldAlert}
          label="Suspicious Processes"
          value={suspiciousCount}
          delta="↑ +1"
          deltaType="up"
          color="amber"
          sparkData={metricsHistory.slice(-10).map((_, i) => ({ v: 12 + (i % 3) * 10 }))}
        />
      </div>

      {/* Row 2: Running Processes Table + Process Details */}
      <div className="grid-2-main">
        <div className="cyber-card">
          <div className="cyber-card-header" style={{ flexWrap: 'wrap' }}>
            <div className="cyber-card-title">
              <Activity size={18} style={{ color: '#38bdf8' }} />
              <span>Running Processes</span>
            </div>

            <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
              <div style={{ position: 'relative' }}>
                <Search size={14} style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', color: '#7c93b8' }} />
                <input
                  type="text"
                  className="cyber-input"
                  style={{ paddingLeft: '30px', width: '190px' }}
                  placeholder="Search processes..."
                  value={search}
                  onChange={(e) => {
                    setSearch(e.target.value);
                    setPage(1);
                  }}
                />
              </div>

              <select
                className="cyber-select"
                value={riskFilter}
                onChange={(e) => {
                  setRiskFilter(e.target.value);
                  setPage(1);
                }}
              >
                <option value="All">All</option>
                <option value="Low">Low Risk</option>
                <option value="Medium">Medium Risk</option>
                <option value="Critical">Critical</option>
              </select>
            </div>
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
                  <th>Risk Level</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {pagedProcs.map((proc, idx) => {
                  const globalIdx = (page - 1) * pageSize + idx;
                  const isCrit = proc.risk === 'Critical';
                  return (
                    <tr
                      key={`${proc.pid}-${idx}`}
                      className={isCrit ? 'row-alert' : selectedIdx === globalIdx ? 'row-selected' : ''}
                      onClick={() => setSelectedIdx(globalIdx)}
                    >
                      <td style={{ color: '#94a3b8', fontFamily: 'monospace' }}>{proc.pid}</td>
                      <td style={{ fontWeight: 700, color: isCrit ? '#fca5a5' : '#f8fafc' }}>
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
                          <span
                            style={{
                              width: '8px',
                              height: '8px',
                              borderRadius: '50%',
                              background: isCrit ? '#ef4444' : proc.risk === 'Medium' ? '#f59e0b' : '#38bdf8',
                              boxShadow: `0 0 8px ${isCrit ? '#ef4444' : '#38bdf8'}`,
                            }}
                          />
                          {proc.name}
                        </span>
                      </td>
                      <td>{proc.cpu}%</td>
                      <td>{proc.memory}</td>
                      <td>
                        <span className="status-dot-label green">
                          <span className="dot" /> Running
                        </span>
                      </td>
                      <td>
                        <span className={`risk-pill ${proc.risk.toLowerCase()}`}>
                          {proc.risk}
                        </span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn-view"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedIdx(globalIdx);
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
            <span>Showing {pagedProcs.length} of {totalProcCount} processes</span>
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
                onClick={() => setPage((p) => (p * pageSize < filteredProcs.length ? p + 1 : 1))}
              >
                <ChevronRight size={14} />
              </button>
            </div>
          </div>
        </div>

        {/* Process Details Card */}
        <div className="cyber-card" style={{ justifyContent: 'space-between' }}>
          <div>
            <div className="cyber-card-header">
              <div className="cyber-card-title">
                <Info size={18} style={{ color: '#38bdf8' }} />
                <span>Process Details</span>
              </div>
              <span className={`risk-pill ${selected?.risk === 'Critical' ? 'critical' : selected?.risk === 'Medium' ? 'medium' : 'low'}`}>
                {selected?.risk === 'Critical' ? 'Suspicious' : selected?.risk === 'Medium' ? 'Monitored' : 'Safe'}
              </span>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '14px', marginBottom: '14px' }}>
              <div
                style={{
                  width: '58px',
                  height: '58px',
                  borderRadius: '50%',
                  background: selected?.risk === 'Critical' ? 'rgba(239, 68, 68, 0.16)' : 'rgba(14, 165, 233, 0.16)',
                  border: `2px solid ${selected?.risk === 'Critical' ? 'rgba(239, 68, 68, 0.55)' : 'rgba(56, 189, 248, 0.5)'}`,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  color: selected?.risk === 'Critical' ? '#ef4444' : '#38bdf8',
                  flexShrink: 0,
                }}
              >
                {selected?.risk === 'Critical' ? <Bug size={28} /> : <Cpu size={28} />}
              </div>
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: '1.05rem', fontWeight: 800, color: '#ffffff', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                  {selected?.name || 'system.exe'}
                </div>
                <div style={{ fontSize: '0.78rem', color: selected?.risk === 'Critical' ? '#f87171' : '#34d399', marginTop: '2px' }}>
                  {selected?.risk === 'Critical' ? 'Potentially Malicious Process' : 'Verified System Process'}
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', fontSize: '0.8rem', marginBottom: '14px' }}>
              {[
                ['PID', selected?.pid],
                ['Path', selected?.path],
                ['CPU Usage', `${selected?.cpu}%`],
                ['Memory', selected?.memory],
                ['Started', selected?.started],
              ].map(([k, v]) => (
                <div key={k} style={{ display: 'grid', gridTemplateColumns: '88px 1fr', gap: '8px' }}>
                  <span style={{ color: '#94a3b8' }}>{k}</span>
                  <span style={{ color: '#f8fafc', fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    : {v}
                  </span>
                </div>
              ))}
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '12px', fontSize: '0.8rem' }}>
              <span style={{ color: '#cbd5e1', whiteSpace: 'nowrap' }}>Risk Analysis:</span>
              <div style={{ flex: 1, height: '8px', background: 'rgba(15, 32, 72, 0.9)', borderRadius: '99px', overflow: 'hidden' }}>
                <div
                  style={{
                    width: `${selectedRiskPct}%`,
                    height: '100%',
                    borderRadius: '99px',
                    background: selected?.risk === 'Critical' ? 'linear-gradient(90deg, #f59e0b, #ef4444)' : selected?.risk === 'Medium' ? '#f59e0b' : '#10b981',
                  }}
                />
              </div>
              <strong style={{ color: '#ffffff' }}>{selectedRiskPct}%</strong>
            </div>

            {selected?.risk !== 'Low' && (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '10px',
                  background: 'rgba(127, 29, 29, 0.35)',
                  border: '1px solid rgba(239, 68, 68, 0.4)',
                  borderRadius: '10px',
                  padding: '10px 12px',
                  fontSize: '0.78rem',
                  color: '#fecaca',
                  marginBottom: '14px',
                }}
              >
                <AlertTriangle size={18} style={{ color: '#ef4444', flexShrink: 0 }} />
                <span>This process shows elevated resource or suspicious behavior.</span>
              </div>
            )}
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1.15fr', gap: '8px' }}>
            <button
              type="button"
              className="cyber-btn danger"
              style={{ padding: '8px 10px', fontSize: '0.76rem' }}
              onClick={() => selected && onKillProcess(selected.pid, selected.name)}
            >
              <Square size={12} fill="currentColor" /> Terminate
            </button>
            <button
              type="button"
              className="cyber-btn primary"
              style={{ padding: '8px 10px', fontSize: '0.76rem' }}
              onClick={() =>
                isAdmin
                  ? onNavigateTab('malware')
                  : onToast(`Process ${selected?.name} [PID ${selected?.pid}] · CPU ${selected?.cpu}% · ${selected?.memory}`)
              }
            >
              <Search size={12} /> View Details
            </button>
            <button
              type="button"
              className="cyber-btn purple"
              style={{ padding: '8px 10px', fontSize: '0.76rem' }}
              onClick={() => onToast(`Quarantined process ${selected?.name} [PID ${selected?.pid}]`)}
            >
              <Shield size={12} /> Add to Quarantine
            </button>
          </div>
        </div>
      </div>

      {/* Row 3: 3 Bottom Analytics Cards */}
      <div className="grid-3-equal">
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title" style={{ fontSize: '0.9rem' }}>
              <span>CPU &amp; Memory Usage</span>
            </div>
            <div style={{ display: 'flex', gap: '12px', fontSize: '0.74rem' }}>
              <span style={{ color: '#38bdf8' }}>● CPU Usage</span>
              <span style={{ color: '#a855f7' }}>● Memory Usage</span>
            </div>
          </div>
          <div style={{ height: '145px', width: '100%' }}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={metricsHistory} margin={{ top: 5, right: 8, left: -24, bottom: 0 }}>
                <defs>
                  <linearGradient id="procCpuGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.28} />
                    <stop offset="100%" stopColor="#38bdf8" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="procRamGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#a855f7" stopOpacity={0.28} />
                    <stop offset="100%" stopColor="#a855f7" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(56, 139, 255, 0.1)" />
                <XAxis dataKey="time" stroke="#7c93b8" fontSize={10} tickLine={false} />
                <YAxis stroke="#7c93b8" fontSize={10} domain={[0, 100]} tickLine={false} />
                <Tooltip contentStyle={{ background: 'rgba(8,19,46,0.95)', borderColor: '#38bdf8', fontSize: '0.78rem' }} />
                <Area type="monotone" dataKey="cpu" name="CPU %" stroke="#38bdf8" strokeWidth={2} fill="url(#procCpuGrad)" dot={{ r: 2, fill: '#38bdf8' }} />
                <Area type="monotone" dataKey="ram" name="RAM %" stroke="#a855f7" strokeWidth={2} fill="url(#procRamGrad)" dot={{ r: 2, fill: '#a855f7' }} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title" style={{ fontSize: '0.9rem' }}>
              <Shield size={16} style={{ color: '#38bdf8' }} />
              <span>Top Processes by Resource</span>
            </div>
          </div>
          <div className="horiz-bar-list">
            {topProcs.map((p, idx) => {
              const pct = Math.max(8, Math.min(100, ((Number(p.cpu) || 1) / maxCpu) * 100));
              return (
                <div key={idx} className="horiz-bar-item">
                  <span className="horiz-bar-label">{p.name}</span>
                  <div className="horiz-bar-track">
                    <div
                      className="horiz-bar-fill"
                      style={{
                        width: `${pct}%`,
                        background: barColors[idx % barColors.length],
                        boxShadow: `0 0 8px ${barColors[idx % barColors.length]}66`,
                      }}
                    />
                  </div>
                  <span className="horiz-bar-pct">{p.cpu}%</span>
                </div>
              );
            })}
          </div>
        </div>

        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title" style={{ fontSize: '0.9rem' }}>
              <Info size={16} style={{ color: '#38bdf8' }} />
              <span>Process Statistics</span>
            </div>
          </div>
          <div className="donut-layout">
            <div className="donut-chart-box" style={{ width: '130px', height: '130px' }}>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={statDonut} cx="50%" cy="50%" innerRadius={40} outerRadius={58} paddingAngle={2} dataKey="value" stroke="none">
                    {statDonut.map((_, idx) => (
                      <Cell key={idx} fill={STAT_COLORS[idx]} />
                    ))}
                  </Pie>
                </PieChart>
              </ResponsiveContainer>
              <div className="donut-center-label">
                <span className="donut-center-num" style={{ fontSize: '1.25rem' }}>{totalProcCount}</span>
                <span className="donut-center-sub">Total</span>
              </div>
            </div>
            <div className="donut-legend-list">
              {statDonut.map((entry, idx) => (
                <div key={entry.name} className="donut-legend-item">
                  <span className="donut-legend-left">
                    <span className="donut-legend-dot" style={{ background: STAT_COLORS[idx] }} />
                    <span>{entry.name}</span>
                  </span>
                  <span className="donut-legend-val">
                    {entry.value} <span style={{ color: '#94a3b8', fontWeight: 500 }}>({entry.pct}%)</span>
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
