import React, { useRef, useState, useEffect } from 'react';
import {
  Search,
  Clock,
  Bell,
  ChevronDown,
  Activity,
  AlertTriangle,
  Cpu,
  Share2,
  BarChart2,
  Settings,
  ShieldCheck,
  Volume2,
  VolumeX,
  Database,
  Users,
  HardDrive,
  LogOut,
  Brain,
  Terminal,
} from 'lucide-react';

const PAGE_META = {
  monitor: {
    title: 'Live Monitoring',
    subtitle: 'Real-Time Activity & Threat Detection',
    icon: Activity,
    red: false,
  },
  threats: {
    title: 'Threats Dashboard',
    subtitle: 'Monitor and analyze cyber threats in real-time',
    icon: AlertTriangle,
    red: true,
  },
  processes: {
    title: 'Processes Dashboard',
    subtitle: 'Monitor and analyze running processes',
    icon: Cpu,
    red: false,
  },
  connections: {
    title: 'Connections Dashboard',
    subtitle: 'Monitor and analyze network connections in real-time',
    icon: Share2,
    red: false,
  },
  reports: {
    title: 'Reports Dashboard',
    subtitle: 'Security analytics and detailed reports',
    icon: BarChart2,
    red: false,
  },
  settings: {
    title: 'Settings Dashboard',
    subtitle: 'Configure your security preferences and system settings',
    icon: Settings,
    red: false,
  },
  malware: {
    title: 'Malware Engine (EMBER 2018)',
    subtitle: 'Static PE Binary Analysis, Dual Arbiter & Model Retraining',
    icon: Brain,
    red: false,
  },
  logs: {
    title: 'Threat & Audit Logs',
    subtitle: 'Filterable security telemetry & ML classification history',
    icon: Terminal,
    red: false,
  },
  users: {
    title: 'Operators & Access Control',
    subtitle: 'Manage security analysts, administrators, and console accounts',
    icon: Users,
    red: false,
  },
  system: {
    title: 'System Diagnostics & Firewall',
    subtitle: 'Host drives, hardware load, and blocked IP management',
    icon: HardDrive,
    red: false,
  },
};

export default function Topbar({
  activeTab,
  searchQuery,
  onSearchChange,
  isThreatActive,
  decisionState,
  wsStatus,
  dbStatus,
  formattedTimestamp,
  unreadNotifsCount,
  notificationsList,
  onFetchNotifications,
  onMarkNotificationsRead,
  onClearNotifications,
  voiceMuted,
  onToggleVoice,
  username,
  userRole,
  isAdmin,
  onLogout,
  onSelectTab,
}) {
  const [showNotifs, setShowNotifs] = useState(false);
  const [showUserMenu, setShowUserMenu] = useState(false);
  const notifRef = useRef(null);
  const userRef = useRef(null);

  useEffect(() => {
    const handleOutside = (e) => {
      if (notifRef.current && !notifRef.current.contains(e.target)) setShowNotifs(false);
      if (userRef.current && !userRef.current.contains(e.target)) setShowUserMenu(false);
    };
    document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, []);

  const meta = PAGE_META[activeTab];
  const PageIcon = meta?.icon;
  const displayUser = username ? username.charAt(0).toUpperCase() + username.slice(1) : 'Admin';
  const avatarChar = displayUser.charAt(0).toUpperCase();

  const decisionColor =
    decisionState === 'MALWARE'
      ? { bg: 'rgba(168, 85, 247, 0.16)', border: 'rgba(168, 85, 247, 0.5)', text: '#d8b4fe' }
      : decisionState === 'ATTACK'
      ? { bg: 'rgba(239, 68, 68, 0.16)', border: 'rgba(239, 68, 68, 0.5)', text: '#fca5a5' }
      : { bg: 'rgba(16, 185, 129, 0.14)', border: 'rgba(16, 185, 129, 0.4)', text: '#34d399' };

  return (
    <header className="cyber-topbar">
      {activeTab === 'overview' ? (
        <div className="topbar-search-wrap" style={{ width: '310px' }}>
          <Search size={16} className="topbar-search-icon" />
          <input
            type="text"
            className="topbar-search-input"
            placeholder="Search threats, IPs, or processes..."
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
          />
        </div>
      ) : (
        <div className="topbar-title-group">
          <div className={`topbar-icon-badge ${meta?.red ? 'red' : ''}`}>
            {PageIcon && <PageIcon size={21} />}
          </div>
          <div>
            <h1 className="topbar-page-title">{meta?.title}</h1>
            <div className="topbar-page-sub">{meta?.subtitle}</div>
          </div>
        </div>
      )}

      <div className="topbar-right-controls" style={{ gap: '9px' }}>
        {/* Voice Shield Pill */}
        <button
          type="button"
          className="live-status-pill"
          style={{
            background: voiceMuted ? 'rgba(71, 85, 105, 0.2)' : 'rgba(14, 165, 233, 0.14)',
            borderColor: voiceMuted ? 'rgba(100, 116, 139, 0.4)' : 'rgba(56, 189, 248, 0.45)',
            color: voiceMuted ? '#94a3b8' : '#38bdf8',
            padding: '5px 11px',
            fontSize: '0.74rem',
          }}
          onClick={onToggleVoice}
          title="Toggle / Test Voice Shield Announcement"
        >
          {voiceMuted ? <VolumeX size={13} /> : <Volume2 size={13} />}
          <span>{voiceMuted ? 'Voice Muted' : 'Voice Shield: ON'}</span>
        </button>

        {/* Central Decision Badge */}
        <div
          className="live-status-pill"
          style={{
            background: decisionColor.bg,
            borderColor: decisionColor.border,
            color: decisionColor.text,
            padding: '5px 11px',
            fontSize: '0.74rem',
            cursor: isAdmin ? 'pointer' : 'default',
          }}
          onClick={() => isAdmin && onSelectTab('malware')}
          title="RAKSHAK Decision Arbiter"
        >
          <span>DECISION: {decisionState}</span>
        </div>

        {/* Live Monitoring Status Pill */}
        <div
          className={`live-status-pill ${isThreatActive ? 'threat' : ''}`}
          style={{ padding: '5px 11px', fontSize: '0.74rem' }}
          onClick={() => onSelectTab('monitor')}
          title={`WebSocket: ${wsStatus}`}
        >
          <span className="live-status-dot" />
          <span>{isThreatActive ? 'Threat Detected' : 'Live Monitoring'}</span>
        </div>

        {/* DB Status Pill */}
        <div
          className="live-status-pill"
          style={{
            background: dbStatus?.connected ? 'rgba(16, 185, 129, 0.1)' : 'rgba(239, 68, 68, 0.12)',
            borderColor: dbStatus?.connected ? 'rgba(16, 185, 129, 0.32)' : 'rgba(239, 68, 68, 0.35)',
            color: dbStatus?.connected ? '#34d399' : '#fca5a5',
            padding: '5px 10px',
            fontSize: '0.72rem',
          }}
          onClick={() => onSelectTab('system')}
        >
          <Database size={12} />
          <span>{dbStatus?.connected ? 'SQLite Active' : 'DB Offline'}</span>
        </div>

        <div className="topbar-clock" style={{ fontSize: '0.76rem' }}>
          <Clock size={14} style={{ color: '#93c5fd' }} />
          <span>{formattedTimestamp}</span>
        </div>

        {/* Notification Bell */}
        <div ref={notifRef} style={{ position: 'relative' }}>
          <button
            type="button"
            className={`topbar-icon-btn ${showNotifs ? 'active' : ''}`}
            onClick={() => {
              const next = !showNotifs;
              setShowNotifs(next);
              if (next) onFetchNotifications();
            }}
            title="Threat Notifications"
          >
            <Bell size={16} />
            {unreadNotifsCount > 0 && (
              <span className="topbar-bell-badge">{unreadNotifsCount > 9 ? '9+' : unreadNotifsCount}</span>
            )}
          </button>

          {showNotifs && (
            <div className="cyber-dropdown notifications-dropdown">
              <div className="notifications-header">
                <div className="notifications-title">
                  <span>Alert Notifications</span>
                  {unreadNotifsCount > 0 && <span className="unread-pill">{unreadNotifsCount} new</span>}
                </div>
                <div style={{ display: 'flex', gap: '6px' }}>
                  {unreadNotifsCount > 0 && (
                    <button type="button" className="notif-action-btn" onClick={onMarkNotificationsRead}>
                      Mark Read
                    </button>
                  )}
                  {notificationsList.length > 0 && (
                    <button type="button" className="notif-action-btn" onClick={onClearNotifications}>
                      Clear
                    </button>
                  )}
                </div>
              </div>
              <div className="notifications-list">
                {notificationsList.length === 0 ? (
                  <div className="notifications-empty">
                    <ShieldCheck size={26} style={{ color: '#10b981', marginBottom: '6px' }} />
                    <div style={{ color: '#f8fafc', fontWeight: 700 }}>No active alerts</div>
                    <div style={{ fontSize: '0.72rem' }}>Telemetry is nominal and secured</div>
                  </div>
                ) : (
                  notificationsList.map((n, idx) => {
                    const color =
                      n.severity === 'Critical' ? '#ef4444' : n.severity === 'High' ? '#f59e0b' : '#38bdf8';
                    return (
                      <div
                        key={n.id || idx}
                        className={`notification-item ${!n.is_read ? 'unread' : ''}`}
                        onClick={() => {
                          onSelectTab('threats');
                          setShowNotifs(false);
                        }}
                      >
                        <div className="notification-item-top">
                          <span
                            className="notif-severity-badge"
                            style={{ color, borderColor: `${color}55`, background: `${color}18` }}
                          >
                            {n.severity || 'Alert'}
                          </span>
                          <span className="notif-time">{n.timestamp}</span>
                        </div>
                        <div className="notif-title">{n.title}</div>
                        {n.message && <div className="notif-message">{n.message}</div>}
                      </div>
                    );
                  })
                )}
              </div>
              <div style={{ padding: '8px 12px', borderTop: '1px solid rgba(56,139,255,0.16)', textAlign: 'center' }}>
                <button
                  type="button"
                  style={{ background: 'transparent', border: 'none', color: '#38bdf8', fontSize: '0.76rem', fontWeight: 700, cursor: 'pointer' }}
                  onClick={() => {
                    onSelectTab('threats');
                    setShowNotifs(false);
                  }}
                >
                  Open Threats Dashboard →
                </button>
              </div>
            </div>
          )}
        </div>

        {/* User Profile Dropdown */}
        <div ref={userRef} className="topbar-user-wrap">
          <button
            type="button"
            className="topbar-user-btn"
            onClick={() => setShowUserMenu(!showUserMenu)}
          >
            <span className="topbar-avatar">{avatarChar}</span>
            <span>{displayUser} ({userRole})</span>
            <ChevronDown size={14} style={{ color: '#94a3b8' }} />
          </button>

          {showUserMenu && (
            <div className="cyber-dropdown user-menu-dropdown">
              <div className="user-menu-header">
                <div style={{ fontSize: '0.86rem', fontWeight: 700, color: '#fff' }}>{displayUser}</div>
                <div style={{ fontSize: '0.73rem', color: '#94a3b8' }}>Role: {userRole}</div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginTop: '6px', fontSize: '0.72rem', color: dbStatus?.connected ? '#34d399' : '#f87171' }}>
                  <Database size={12} />
                  <span>{dbStatus?.connected ? dbStatus.type : 'Database Offline'}</span>
                </div>
              </div>

              {isAdmin && (
                <button type="button" className="user-menu-item" onClick={() => { onSelectTab('malware'); setShowUserMenu(false); }}>
                  <Brain size={15} style={{ color: '#c084fc' }} />
                  <span>Malware Engine (EMBER)</span>
                </button>
              )}
              <button type="button" className="user-menu-item" onClick={() => { onSelectTab('users'); setShowUserMenu(false); }}>
                <Users size={15} style={{ color: '#38bdf8' }} />
                <span>Operators &amp; Access</span>
              </button>
              <button type="button" className="user-menu-item" onClick={() => { onSelectTab('system'); setShowUserMenu(false); }}>
                <HardDrive size={15} style={{ color: '#34d399' }} />
                <span>System Diagnostics</span>
              </button>
              <button
                type="button"
                className="user-menu-item danger"
                onClick={() => {
                  setShowUserMenu(false);
                  onLogout();
                }}
              >
                <LogOut size={15} />
                <span>Log Out</span>
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
