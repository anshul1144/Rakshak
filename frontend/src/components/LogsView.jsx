import React, { useState } from 'react';
import { Terminal, Filter, ChevronRight } from 'lucide-react';

export default function LogsView({ snapshot, onToast }) {
  const [logFilterSeverity, setLogFilterSeverity] = useState('All');
  const [logFilterType, setLogFilterType] = useState('All');
  const [logStartDate, setLogStartDate] = useState('2026-11-20');
  const [logEndDate, setLogEndDate] = useState('2026-11-26');
  const [page, setPage] = useState(1);

  const logs = snapshot.history_logs || [];
  const filteredLogs = logs.filter((l) => {
    if (logFilterSeverity !== 'All' && l.severity !== logFilterSeverity) return false;
    if (logFilterType !== 'All' && !l.attack.toLowerCase().includes(logFilterType.toLowerCase())) return false;
    return true;
  });

  const pageSize = 8;
  const pagedLogs = filteredLogs.slice((page - 1) * pageSize, page * pageSize);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div className="cyber-card">
        <div className="cyber-card-header">
          <div className="cyber-card-title">
            <Filter size={17} style={{ color: '#38bdf8' }} />
            <span>Query Threat &amp; Audit Logs</span>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: '12px', alignItems: 'end' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
            <label style={{ fontSize: '0.73rem', color: '#94a3b8' }}>Start Date</label>
            <input type="text" className="cyber-input" value={logStartDate} onChange={(e) => setLogStartDate(e.target.value)} />
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
            <label style={{ fontSize: '0.73rem', color: '#94a3b8' }}>End Date</label>
            <input type="text" className="cyber-input" value={logEndDate} onChange={(e) => setLogEndDate(e.target.value)} />
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
            <label style={{ fontSize: '0.73rem', color: '#94a3b8' }}>Log Type</label>
            <select className="cyber-select" value={logFilterType} onChange={(e) => setLogFilterType(e.target.value)}>
              <option value="All">All Types</option>
              <option value="DoS">DoS Attack</option>
              <option value="Port Scan">Port Scan</option>
              <option value="Brute">Brute Force</option>
              <option value="Malware">Malware</option>
            </select>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
            <label style={{ fontSize: '0.73rem', color: '#94a3b8' }}>Severity</label>
            <select className="cyber-select" value={logFilterSeverity} onChange={(e) => setLogFilterSeverity(e.target.value)}>
              <option value="All">All Severities</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
          </div>
          <button
            type="button"
            className="cyber-btn primary"
            onClick={() => onToast(`Filtered ${filteredLogs.length} matching security logs.`)}
          >
            Filter Logs
          </button>
        </div>
      </div>

      <div className="cyber-card">
        <div className="cyber-card-header">
          <div className="cyber-card-title">
            <Terminal size={17} style={{ color: '#38bdf8' }} />
            <span>Logs List</span>
          </div>
          <span style={{ fontSize: '0.78rem', color: '#94a3b8' }}>{filteredLogs.length} entries</span>
        </div>

        <div className="cyber-table-wrap">
          <table className="cyber-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Log Type</th>
                <th>Description</th>
                <th>Severity</th>
                <th>Source IP</th>
                <th>Response</th>
              </tr>
            </thead>
            <tbody>
              {pagedLogs.map((log, idx) => {
                const suspConn = snapshot.connections?.find((c) => c.security === 'Suspicious' || c.security === 'Threat');
                const sourceIP = suspConn ? suspConn.remote_ip.split(':')[0] : '185.199.110.153';
                const sevLower = (log.severity || 'Medium').toLowerCase();
                return (
                  <tr key={idx}>
                    <td style={{ color: '#94a3b8', fontFamily: 'monospace' }}>{log.time}</td>
                    <td style={{ fontWeight: 700, color: sevLower === 'critical' ? '#f87171' : '#fbbf24' }}>{log.attack}</td>
                    <td>ML engine classified telemetry event as {log.attack}.</td>
                    <td><span className={`risk-pill ${sevLower}`}>{log.severity}</span></td>
                    <td style={{ fontFamily: 'monospace' }}>{sourceIP}</td>
                    <td style={{ color: '#34d399', fontWeight: 600 }}>{log.action}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <div className="cyber-pagination">
          <span>Showing {pagedLogs.length} of {filteredLogs.length} logs</span>
          <div className="cyber-page-btns">
            {[1, 2].map((p) => (
              <button key={p} type="button" className={`cyber-page-btn ${page === p ? 'active' : ''}`} onClick={() => setPage(p)}>
                {p}
              </button>
            ))}
            <button type="button" className="cyber-page-btn" onClick={() => setPage((p) => (p * pageSize < filteredLogs.length ? p + 1 : 1))}>
              <ChevronRight size={14} />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
