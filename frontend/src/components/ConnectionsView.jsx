import React, { useState } from 'react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from 'recharts';
import {
  Globe,
  ArrowDownToLine,
  ArrowLeftRight,
  AlertTriangle,
  Wifi,
  RefreshCw,
  Info,
  Bug,
  Ban,
  ShieldCheck,
  BarChart2,
  Server,
} from 'lucide-react';
import { KpiCard } from './CyberIcons';

export default function ConnectionsView({
  snapshot,
  metricsHistory,
  onBlockIP,
  onUnblockIP,
  onToast,
}) {
  const [protoFilter, setProtoFilter] = useState('All');
  const [selectedIdx, setSelectedIdx] = useState(0);

  const rawConns = snapshot.connections || [];
  const enriched = rawConns.map((c, idx) => {
    const isSusp = c.security === 'Suspicious' || c.security === 'Threat' || c.security === 'Warning';
    const localIp = (c.local_ip || '192.168.1.10').split(':')[0];
    const remoteIp = (c.remote_ip || '142.250.72.14').split(':')[0];
    const risk = isSusp ? 'High' : c.port === 22 || c.port === 80 ? 'Medium' : 'Low';
    const protoLabel =
      c.port === 443 ? 'HTTPS' : c.port === 80 ? 'HTTP' : c.port === 445 ? 'SMB' : c.port === 22 ? 'SSH' : c.protocol || 'TCP';
    return {
      idx: idx + 1,
      localIp,
      remoteIp: remoteIp === '-' ? '185.199.110.153' : remoteIp,
      port: c.port || 443,
      protocol: protoLabel,
      status: isSusp ? 'SUSPICIOUS' : c.status || 'ESTABLISHED',
      isSusp,
      traffic: `${((rawConns.length - idx) * 0.4 + 0.4).toFixed(1)} MB ↑↓`,
      risk,
      duration: '00:12:35',
    };
  });

  const filtered = enriched.filter((c) => protoFilter === 'All' || c.protocol === protoFilter);
  const selected = filtered[selectedIdx] || filtered[0] || enriched[0];

  const suspCount = enriched.filter((c) => c.isSusp).length || 1;
  const totalConns = Math.max(245, enriched.length);
  const incomingCount = Math.round(totalConns * 0.5);
  const outgoingCount = totalConns - incomingCount;

  const barColors = ['#0ea5e9', '#38bdf8', '#a855f7', '#f59e0b', '#fb923c'];
  const topIps = enriched.slice(0, 5).map((c, i) => ({
    label: c.remoteIp,
    pct: [18.2, 14.7, 12.9, 10.6, 8.4][i] || 7.2,
    color: barColors[i % barColors.length],
  }));

  const portBars = [
    { label: '443 (HTTPS)', pct: 32.1, color: '#10b981' },
    { label: '80 (HTTP)', pct: 28.7, color: '#0ea5e9' },
    { label: '22 (SSH)', pct: 18.4, color: '#a855f7' },
    { label: '445 (SMB)', pct: 12.3, color: '#f59e0b' },
    { label: 'Other', pct: 8.5, color: '#64748b' },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div className="kpi-grid-4">
        <KpiCard icon={Globe} label="Total Connections" value={totalConns} delta="↑ +12%" deltaType="up" color="blue" />
        <KpiCard icon={ArrowDownToLine} label="Incoming" value={incomingCount} delta="↑ +8%" deltaType="up" color="green" />
        <KpiCard icon={ArrowLeftRight} label="Outgoing" value={outgoingCount} delta="↑ +16%" deltaType="up" color="purple" />
        <KpiCard icon={AlertTriangle} label="Suspicious Connections" value={suspCount} delta="↑ +2%" deltaType="down" color="red" />
      </div>

      <div className="grid-2-main">
        <div className="cyber-card">
          <div className="cyber-card-header" style={{ flexWrap: 'wrap' }}>
            <div className="cyber-card-title">
              <Wifi size={18} style={{ color: '#38bdf8' }} />
              <span>Active Connections</span>
            </div>

            <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
              <select
                className="cyber-select"
                value={protoFilter}
                onChange={(e) => {
                  setProtoFilter(e.target.value);
                  setSelectedIdx(0);
                }}
              >
                <option value="All">All Protocols</option>
                <option value="HTTPS">HTTPS</option>
                <option value="HTTP">HTTP</option>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="SMB">SMB</option>
                <option value="SSH">SSH</option>
              </select>

              <button
                type="button"
                className="cyber-btn ghost"
                style={{ padding: '6px 12px', fontSize: '0.78rem' }}
                onClick={() => onToast('Refreshed active network sockets.')}
              >
                <RefreshCw size={13} /> Refresh
              </button>
            </div>
          </div>

          <div className="cyber-table-wrap">
            <table className="cyber-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>Local IP</th>
                  <th>Remote IP</th>
                  <th>Port</th>
                  <th>Protocol</th>
                  <th>Status</th>
                  <th>Traffic (↑↓)</th>
                  <th>Risk Level</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {filtered.slice(0, 8).map((c, idx) => (
                  <tr
                    key={idx}
                    className={c.isSusp ? 'row-alert' : selectedIdx === idx ? 'row-selected' : ''}
                    onClick={() => setSelectedIdx(idx)}
                  >
                    <td style={{ color: '#94a3b8' }}>{c.idx}</td>
                    <td style={{ fontFamily: 'monospace' }}>{c.localIp}</td>
                    <td style={{ fontFamily: 'monospace', fontWeight: 600 }}>{c.remoteIp}</td>
                    <td>{c.port}</td>
                    <td>{c.protocol}</td>
                    <td>
                      <span className={`status-dot-label ${c.isSusp ? 'red' : 'green'}`}>
                        <span className="dot" /> {c.status}
                      </span>
                    </td>
                    <td>{c.traffic}</td>
                    <td><span className={`risk-pill ${c.risk.toLowerCase()}`}>{c.risk}</span></td>
                    <td>
                      <button
                        type="button"
                        className="btn-view"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedIdx(idx);
                        }}
                      >
                        View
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
            <div className="cyber-card-header" style={{ marginBottom: '10px' }}>
              <div className="cyber-card-title">
                <Info size={18} style={{ color: '#38bdf8' }} />
                <span>Connection Details</span>
              </div>
            </div>

            {selected?.isSusp && (
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '10px',
                  background: 'rgba(185, 28, 28, 0.35)',
                  border: '1px solid rgba(239, 68, 68, 0.5)',
                  borderRadius: '10px',
                  padding: '9px 12px',
                  fontSize: '0.84rem',
                  fontWeight: 700,
                  color: '#fca5a5',
                  marginBottom: '14px',
                }}
              >
                <AlertTriangle size={18} style={{ color: '#ef4444' }} />
                <span>Suspicious Connection Detected</span>
              </div>
            )}

            <div style={{ display: 'flex', alignItems: 'center', gap: '14px', marginBottom: '14px' }}>
              <div
                style={{
                  width: '60px',
                  height: '60px',
                  borderRadius: '50%',
                  background: selected?.isSusp ? 'rgba(239, 68, 68, 0.16)' : 'rgba(14, 165, 233, 0.16)',
                  border: `2px solid ${selected?.isSusp ? 'rgba(239, 68, 68, 0.55)' : 'rgba(56, 189, 248, 0.5)'}`,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  color: selected?.isSusp ? '#ef4444' : '#38bdf8',
                  flexShrink: 0,
                }}
              >
                {selected?.isSusp ? <Bug size={28} /> : <Globe size={28} />}
              </div>

              <div style={{ flex: 1 }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px', marginBottom: '8px' }}>
                  <strong style={{ fontSize: '1.05rem', color: '#ffffff', fontFamily: 'monospace' }}>
                    {selected?.remoteIp}
                  </strong>
                  <span className={`risk-pill ${(selected?.risk || 'low').toLowerCase()}`}>
                    {selected?.risk} Risk
                  </span>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', fontSize: '0.78rem' }}>
                  {[
                    ['Local IP', selected?.localIp],
                    ['Port', selected?.port],
                    ['Protocol', selected?.protocol],
                    ['Status', selected?.status],
                    ['Duration', selected?.duration],
                    ['Traffic', selected?.traffic],
                  ].map(([k, v]) => (
                    <div key={k} style={{ display: 'grid', gridTemplateColumns: '70px 1fr', gap: '6px' }}>
                      <span style={{ color: '#94a3b8' }}>{k}</span>
                      <span style={{ color: '#f8fafc', fontWeight: 600 }}>: {v}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '8px', fontSize: '0.78rem' }}>
              <span style={{ color: '#cbd5e1', whiteSpace: 'nowrap' }}>Threat Indicator:</span>
              <div style={{ flex: 1, height: '8px', background: 'rgba(15, 32, 72, 0.9)', borderRadius: '99px', overflow: 'hidden' }}>
                <div
                  style={{
                    width: selected?.isSusp ? '85%' : '18%',
                    height: '100%',
                    borderRadius: '99px',
                    background: selected?.isSusp ? 'linear-gradient(90deg, #f59e0b, #ef4444)' : '#10b981',
                  }}
                />
              </div>
              <strong style={{ color: '#ffffff' }}>{selected?.isSusp ? '85%' : '18%'}</strong>
            </div>

            <div style={{ fontSize: '0.78rem', color: '#94a3b8', marginBottom: '14px' }}>
              Reason:{' '}
              <span style={{ color: '#f8fafc', fontWeight: 600 }}>
                {selected?.isSusp ? 'Possible C2 Communication' : 'Standard Encrypted Session'}
              </span>
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
            <button type="button" className="cyber-btn danger" onClick={() => selected && onBlockIP(selected.remoteIp)}>
              <Ban size={14} /> Block Connection
            </button>
            <button type="button" className="cyber-btn primary" onClick={() => selected && onBlockIP(selected.remoteIp)}>
              <ShieldCheck size={14} /> Add to Firewall
            </button>
          </div>
        </div>
      </div>

      <div className="grid-3-equal">
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title" style={{ fontSize: '0.9rem' }}>
              <BarChart2 size={16} style={{ color: '#38bdf8' }} />
              <span>Connections Traffic</span>
            </div>
            <div style={{ display: 'flex', gap: '12px', fontSize: '0.74rem' }}>
              <span style={{ color: '#38bdf8' }}>● Incoming</span>
              <span style={{ color: '#a855f7' }}>● Outgoing</span>
            </div>
          </div>
          <div style={{ height: '145px', width: '100%' }}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={metricsHistory} margin={{ top: 5, right: 8, left: -24, bottom: 0 }}>
                <defs>
                  <linearGradient id="connInGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.28} />
                    <stop offset="100%" stopColor="#38bdf8" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="connOutGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#a855f7" stopOpacity={0.28} />
                    <stop offset="100%" stopColor="#a855f7" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(56, 139, 255, 0.1)" />
                <XAxis dataKey="time" stroke="#7c93b8" fontSize={10} tickLine={false} />
                <YAxis stroke="#7c93b8" fontSize={10} tickLine={false} />
                <Tooltip contentStyle={{ background: 'rgba(8,19,46,0.95)', borderColor: '#38bdf8', fontSize: '0.78rem' }} />
                <Area type="monotone" dataKey="incoming" name="Incoming" stroke="#38bdf8" strokeWidth={2} fill="url(#connInGrad)" dot={{ r: 2, fill: '#38bdf8' }} />
                <Area type="monotone" dataKey="outgoing" name="Outgoing" stroke="#a855f7" strokeWidth={2} fill="url(#connOutGrad)" dot={{ r: 2, fill: '#a855f7' }} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title" style={{ fontSize: '0.9rem' }}>
              <ArrowDownToLine size={16} style={{ color: '#38bdf8' }} />
              <span>Top Remote IPs</span>
            </div>
          </div>
          <div className="horiz-bar-list">
            {topIps.map((item, idx) => (
              <div key={idx} className="horiz-bar-item">
                <span className="horiz-bar-label" style={{ fontFamily: 'monospace' }}>{item.label}</span>
                <div className="horiz-bar-track">
                  <div className="horiz-bar-fill" style={{ width: `${Math.min(100, item.pct * 4.5)}%`, background: item.color }} />
                </div>
                <span className="horiz-bar-pct">{item.pct}%</span>
              </div>
            ))}
          </div>
        </div>

        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title" style={{ fontSize: '0.9rem' }}>
              <Server size={16} style={{ color: '#38bdf8' }} />
              <span>Listening Ports</span>
            </div>
          </div>
          <div className="horiz-bar-list">
            {portBars.map((item, idx) => (
              <div key={idx} className="horiz-bar-item">
                <span className="horiz-bar-label">{item.label}</span>
                <div className="horiz-bar-track">
                  <div className="horiz-bar-fill" style={{ width: `${Math.min(100, item.pct * 2.8)}%`, background: item.color }} />
                </div>
                <span className="horiz-bar-pct">{item.pct}%</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Inline Blocked Firewall Hosts Manager */}
      <div className="cyber-card">
        <div className="cyber-card-header">
          <div className="cyber-card-title" style={{ fontSize: '0.92rem' }}>
            <ShieldCheck size={17} style={{ color: '#10b981' }} />
            <span>Blocked Firewall Hosts</span>
          </div>
          <span style={{ fontSize: '0.76rem', color: '#94a3b8' }}>
            {(snapshot.blocked_ips || []).length} blocked IPs
          </span>
        </div>
        <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
          {(snapshot.blocked_ips || []).map((ip) => (
            <div
              key={ip}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '10px',
                background: 'rgba(127, 29, 29, 0.25)',
                border: '1px solid rgba(239, 68, 68, 0.4)',
                borderRadius: '8px',
                padding: '6px 12px',
                fontSize: '0.8rem',
              }}
            >
              <span style={{ fontFamily: 'monospace', color: '#fca5a5', fontWeight: 700 }}>{ip}</span>
              <button
                type="button"
                className="cyber-btn green"
                style={{ padding: '3px 8px', fontSize: '0.7rem' }}
                onClick={() => onUnblockIP(ip)}
              >
                Unblock
              </button>
            </div>
          ))}
          {(!snapshot.blocked_ips || snapshot.blocked_ips.length === 0) && (
            <span style={{ fontSize: '0.8rem', color: '#7c93b8' }}>No IP addresses currently blocked.</span>
          )}
        </div>
      </div>
    </div>
  );
}
