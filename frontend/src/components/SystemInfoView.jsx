import React from 'react';
import { HardDrive, Cpu, ShieldCheck } from 'lucide-react';

export default function SystemInfoView({ snapshot, onUnblockIP }) {
  const sys = snapshot.system || {};
  const disks = sys.disks && sys.disks.length > 0
    ? sys.disks
    : [{ drive: sys.system_drive_name || 'C:\\', percent: sys.disk_usage || 42, used_gb: sys.disk_used_gb || 199.6, total_gb: sys.disk_total_gb || 475.2, fstype: 'NTFS' }];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div className="grid-2-equal">
        {/* Diagnostic Info */}
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <Cpu size={18} style={{ color: '#38bdf8' }} />
              <span>System Information</span>
            </div>
          </div>

          <div className="cyber-table-wrap">
            <table className="cyber-table">
              <tbody>
                {[
                  ['Hostname', 'RAKSHAK-CYBER-NODE'],
                  ['OS', sys.os_name || 'Windows 11 Enterprise'],
                  ['Storage Capacity', sys.disk_total_gb ? `${sys.disk_used_gb} GB Used / ${sys.disk_total_gb} GB Total` : '475.2 GB Total'],
                  ['Active Processes', sys.active_processes || 182],
                  ['Agent Version', '2.1.0 (AI Cyber Shield)'],
                  ['Database Engine', 'Django SQLite ORM'],
                ].map(([k, v]) => (
                  <tr key={k}>
                    <td style={{ fontWeight: 700, color: '#ffffff' }}>{k}</td>
                    <td style={{ fontFamily: 'monospace', color: '#cbd5e1' }}>{v}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Multi-Drive & Resource Bars */}
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <HardDrive size={18} style={{ color: '#38bdf8' }} />
              <span>System Resources &amp; Storage Drives</span>
            </div>
          </div>

          <div className="horiz-bar-list" style={{ gap: '14px' }}>
            <div className="horiz-bar-item" style={{ gridTemplateColumns: '140px 1fr 56px' }}>
              <span className="horiz-bar-label">CPU Usage</span>
              <div className="horiz-bar-track">
                <div className="horiz-bar-fill" style={{ width: `${sys.cpu_usage || 24}%`, background: '#38bdf8' }} />
              </div>
              <span className="horiz-bar-pct">{sys.cpu_usage || 24}%</span>
            </div>

            <div className="horiz-bar-item" style={{ gridTemplateColumns: '140px 1fr 56px' }}>
              <span className="horiz-bar-label">RAM Usage</span>
              <div className="horiz-bar-track">
                <div className="horiz-bar-fill" style={{ width: `${sys.ram_usage || 61}%`, background: '#a855f7' }} />
              </div>
              <span className="horiz-bar-pct">{sys.ram_usage || 61}%</span>
            </div>

            {disks.map((d, idx) => (
              <div key={idx} className="horiz-bar-item" style={{ gridTemplateColumns: '140px 1fr 120px' }}>
                <span className="horiz-bar-label">Drive {d.drive} [{d.fstype || 'NTFS'}]</span>
                <div className="horiz-bar-track">
                  <div className="horiz-bar-fill" style={{ width: `${Math.min(100, d.percent || 40)}%`, background: '#f59e0b' }} />
                </div>
                <span className="horiz-bar-pct">{d.percent}% ({d.used_gb}G)</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Blocked Firewall Hosts */}
      <div className="cyber-card">
        <div className="cyber-card-header">
          <div className="cyber-card-title">
            <ShieldCheck size={18} style={{ color: '#10b981' }} />
            <span>Blocked Firewall Hosts</span>
          </div>
        </div>
        <div className="cyber-table-wrap">
          <table className="cyber-table">
            <thead>
              <tr>
                <th>Host IP Address</th>
                <th>Mitigation Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {(snapshot.blocked_ips || []).map((ip, idx) => (
                <tr key={idx}>
                  <td style={{ fontFamily: 'monospace', fontWeight: 700 }}>{ip}</td>
                  <td><span className="risk-pill critical">Blocked</span></td>
                  <td>
                    <button type="button" className="cyber-btn green" style={{ padding: '4px 12px', fontSize: '0.74rem' }} onClick={() => onUnblockIP(ip)}>
                      Unblock IP
                    </button>
                  </td>
                </tr>
              ))}
              {(!snapshot.blocked_ips || snapshot.blocked_ips.length === 0) && (
                <tr>
                  <td colSpan="3" style={{ textAlign: 'center', color: '#7c93b8', padding: '18px' }}>
                    No blocked hosts currently.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
