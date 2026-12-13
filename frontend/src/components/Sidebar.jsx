import React from 'react';
import {
  Home,
  Activity,
  AlertTriangle,
  Cpu,
  Share2,
  BarChart2,
  Settings,
  ShieldCheck,
  ShieldAlert,
  Clock,
  Brain,
  Terminal,
  Users,
  HardDrive,
} from 'lucide-react';
import { PhoenixShieldLogo, CircuitLockShieldArt } from './CyberIcons';

const PRIMARY_NAV = [
  { id: 'overview', label: 'Overview', icon: Home },
  { id: 'monitor', label: 'Live Monitoring', icon: Activity },
  { id: 'threats', label: 'Threats', icon: AlertTriangle },
  { id: 'processes', label: 'Processes', icon: Cpu },
  { id: 'connections', label: 'Connections', icon: Share2 },
  { id: 'reports', label: 'Reports', icon: BarChart2 },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const MODULE_NAV = [
  { id: 'malware', label: 'Malware Engine', icon: Brain, badge: 'EMBER', badgeColor: '#a855f7' },
  { id: 'logs', label: 'Logs', icon: Terminal },
  { id: 'users', label: 'Users', icon: Users },
  { id: 'system', label: 'System Info', icon: HardDrive },
];

export default function Sidebar({
  activeTab,
  onSelectTab,
  isThreatActive,
  lastUpdated,
  threatCount,
  isAdmin,
}) {
  const visibleModules = MODULE_NAV.filter((item) => isAdmin || item.id !== 'malware');
  const renderButton = (item) => {
    const Icon = item.icon;
    const isActive = activeTab === item.id;
    const badgeText =
      item.badge ||
      (item.id === 'threats' && threatCount > 0 ? threatCount : null);

    return (
      <li key={item.id}>
        <button
          type="button"
          className={`sidebar-nav-btn ${isActive ? 'active' : ''}`}
          style={{ padding: '9px 12px', fontSize: '0.86rem' }}
          onClick={() => onSelectTab(item.id)}
        >
          <span className="sidebar-nav-left">
            <Icon
              size={17}
              style={{
                color: isActive
                  ? '#ffffff'
                  : item.id === 'threats'
                  ? '#f87171'
                  : item.id === 'malware'
                  ? '#c084fc'
                  : '#93c5fd',
              }}
            />
            <span>{item.label}</span>
          </span>
          {badgeText !== null && (
            <span
              className="sidebar-nav-badge"
              style={
                item.badgeColor
                  ? { background: item.badgeColor, color: item.badgeColor === '#f59e0b' ? '#000' : '#fff' }
                  : undefined
              }
            >
              {badgeText}
            </span>
          )}
        </button>
      </li>
    );
  };

  return (
    <aside className="cyber-sidebar" style={{ overflowY: 'auto' }}>
      <svg className="sidebar-circuit-bg" viewBox="0 0 240 240" fill="none">
        <path d="M0 180H40L60 160H180L200 180H240" stroke="rgba(56, 189, 248, 0.25)" strokeWidth="1" />
        <path d="M15 210H70L85 195H155L170 210H225" stroke="rgba(56, 189, 248, 0.2)" strokeWidth="1" />
        <path d="M40 120V160M200 120V160M120 90V160" stroke="rgba(56, 189, 248, 0.15)" strokeWidth="1" />
      </svg>

      {/* Brand */}
      <div className="sidebar-brand" style={{ paddingBottom: '12px', marginBottom: '8px' }}>
        <div className="sidebar-brand-row">
          <PhoenixShieldLogo size={48} />
          <div>
            <div className="sidebar-brand-title">RAKSHAK Shield</div>
            <div className="sidebar-brand-sub">Detect • Defend • Secure</div>
          </div>
        </div>
      </div>

      {/* Primary 7 Navigation Items */}
      <ul className="sidebar-nav" style={{ gap: '4px' }}>
        {PRIMARY_NAV.map(renderButton)}
      </ul>

      <div
        style={{
          margin: '10px 4px 6px 4px',
          paddingTop: '8px',
          borderTop: '1px solid rgba(56, 139, 255, 0.16)',
          fontSize: '0.66rem',
          fontWeight: 700,
          letterSpacing: '0.09em',
          textTransform: 'uppercase',
          color: '#7c93b8',
          position: 'relative',
          zIndex: 1,
        }}
      >
        Defense Modules
      </div>

      <ul className="sidebar-nav" style={{ gap: '4px' }}>
        {visibleModules.map(renderButton)}
      </ul>

      {/* Bottom Protected Card + Last Updated */}
      <div className="sidebar-footer" style={{ paddingTop: '10px' }}>
        <div className="sidebar-shield-art">
          <CircuitLockShieldArt />
        </div>

        <div className={`sidebar-status-box ${isThreatActive ? 'threat' : ''}`} style={{ padding: '10px' }}>
          {isThreatActive ? (
            <ShieldAlert size={24} style={{ color: '#ef4444' }} />
          ) : (
            <ShieldCheck size={24} style={{ color: '#10b981' }} />
          )}
          <div className="sidebar-status-title" style={{ fontSize: '0.86rem' }}>
            {isThreatActive ? 'Threat Active' : 'System Protected'}
          </div>
          <div className="sidebar-status-sub">
            <span className="sidebar-status-dot" />
            <span>{isThreatActive ? 'Mitigation Active' : 'All Systems Secure'}</span>
          </div>
        </div>

        <div className="sidebar-updated-box">
          <Clock size={15} style={{ color: '#60a5fa', flexShrink: 0 }} />
          <div>
            <span>Last Updated</span>
            <strong>{lastUpdated}</strong>
          </div>
        </div>
      </div>
    </aside>
  );
}
