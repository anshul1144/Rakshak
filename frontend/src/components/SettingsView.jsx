import React, { useState } from 'react';
import {
  Settings,
  Shield,
  Activity,
  Bell,
  Brain,
  User,
  Save,
  Lock,
  RefreshCw,
  ArrowRight,
  CheckCircle2,
  Monitor,
  AlertTriangle,
} from 'lucide-react';
import { PhoenixShieldLogo, BrainWireframeArt } from './CyberIcons';

export default function SettingsView({
  settings,
  onUpdateSettings,
  voiceMuted,
  onToggleVoice,
  unreadNotifsCount,
  username,
  userRole,
  userEmail,
  isAdmin,
  onNavigateTab,
  onToast,
}) {
  const [systemName, setSystemName] = useState('AI Cyber Shield');
  const [theme, setTheme] = useState('Dark Mode');
  const [refreshRate, setRefreshRate] = useState('5 Seconds');
  const [language, setLanguage] = useState('English');
  const [autoStartOs, setAutoStartOs] = useState(true);
  const [startOnLaunch, setStartOnLaunch] = useState(true);

  const [quarantineMode, setQuarantineMode] = useState('Automatic');
  const [dataEncryption, setDataEncryption] = useState(true);
  const [threatIsolation, setThreatIsolation] = useState(true);
  const [monitorProcess, setMonitorProcess] = useState(true);
  const [monitorFile, setMonitorFile] = useState(true);
  const [scanIntervalLabel, setScanIntervalLabel] = useState('1 Minute');
  const [retentionPeriod, setRetentionPeriod] = useState('30 Days');

  const [enableNotifs, setEnableNotifs] = useState(true);
  const [dashAlerts, setDashAlerts] = useState(true);
  const [emailAlerts, setEmailAlerts] = useState(true);
  const [emailAddress, setEmailAddress] = useState('admin@example.com');
  const [alertThreshold, setAlertThreshold] = useState('Medium');

  const [modelVersion, setModelVersion] = useState('v2.1.0');
  const [sensitivity, setSensitivity] = useState(85);
  const [predThreshold, setPredThreshold] = useState(70);
  const [anomalyDetection, setAnomalyDetection] = useState(true);

  const [accUsername, setAccUsername] = useState(username || 'Admin');
  const [accEmail, setAccEmail] = useState(userEmail || 'admin@example.com');
  const [accRole, setAccRole] = useState(userRole === 'Staff' ? 'Security Analyst' : 'Administrator');

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      {!isAdmin && (
        <div
          className="cyber-card"
          style={{
            flexDirection: 'row',
            alignItems: 'center',
            gap: '12px',
            borderColor: 'rgba(245, 158, 11, 0.5)',
            background: 'rgba(120, 53, 15, 0.25)',
            padding: '12px 16px',
          }}
        >
          <Lock size={18} style={{ color: '#fbbf24', flexShrink: 0 }} />
          <span style={{ fontSize: '0.84rem', color: '#fde68a', fontWeight: 600 }}>
            Staff Read-Only Mode: Only Administrators can modify security configurations, AI thresholds, or access the Malware Engine.
          </span>
        </div>
      )}
      <div
        className="grid-2-equal"
        style={!isAdmin ? { pointerEvents: 'none', opacity: 0.65 } : undefined}
      >
      {/* 1. General Configuration */}
      <div className="cyber-card">
        <div className="cyber-card-header">
          <div className="cyber-card-title">
            <Settings size={18} style={{ color: '#38bdf8' }} />
            <span>General Configuration</span>
          </div>
          <button
            type="button"
            className="cyber-btn ghost"
            style={{ padding: '6px 12px', fontSize: '0.76rem' }}
            onClick={() => onToast('General configuration saved.')}
          >
            <Save size={13} /> Save Changes
          </button>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 0.9fr', gap: '16px', alignItems: 'center' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '0.8rem' }}>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>System Name:</span>
              <input className="cyber-input" value={systemName} onChange={(e) => setSystemName(e.target.value)} />
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Theme:</span>
              <select className="cyber-select" value={theme} onChange={(e) => setTheme(e.target.value)}>
                <option>Dark Mode</option>
                <option>Cyber Midnight</option>
              </select>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Dashboard Refresh Rate:</span>
              <select className="cyber-select" value={refreshRate} onChange={(e) => setRefreshRate(e.target.value)}>
                <option>3 Seconds</option>
                <option>5 Seconds</option>
                <option>10 Seconds</option>
              </select>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Language:</span>
              <select className="cyber-select" value={language} onChange={(e) => setLanguage(e.target.value)}>
                <option>English</option>
                <option>Hindi</option>
              </select>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Auto Start with OS:</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <label className="cyber-switch">
                  <input type="checkbox" checked={autoStartOs} onChange={(e) => setAutoStartOs(e.target.checked)} />
                  <span className="cyber-switch-slider blue" />
                </label>
                <span style={{ color: '#e2e8f0' }}>{autoStartOs ? 'Enable' : 'Disabled'}</span>
              </div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Start Monitoring on Launch:</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <label className="cyber-switch">
                  <input type="checkbox" checked={startOnLaunch} onChange={(e) => setStartOnLaunch(e.target.checked)} />
                  <span className="cyber-switch-slider blue" />
                </label>
                <span style={{ color: '#e2e8f0' }}>{startOnLaunch ? 'Enable' : 'Disabled'}</span>
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', textAlign: 'center', gap: '10px' }}>
            <PhoenixShieldLogo size={82} />
            <div style={{ fontSize: '0.84rem', fontWeight: 700, color: '#38bdf8', lineHeight: 1.3 }}>
              Stay Secure,
              <br />
              Stay Protected
            </div>
          </div>
        </div>
      </div>

      {/* 2. Security Settings */}
      <div className="cyber-card">
        <div className="cyber-card-header">
          <div className="cyber-card-title">
            <Shield size={18} style={{ color: '#38bdf8' }} />
            <span>Security Settings</span>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 0.9fr', gap: '16px', alignItems: 'center' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '0.8rem' }}>
            <div style={{ display: 'grid', gridTemplateColumns: '135px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Firewall Status:</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <label className="cyber-switch">
                  <input
                    type="checkbox"
                    checked={settings.auto_response_block_ip}
                    onChange={(e) => onUpdateSettings({ auto_response_block_ip: e.target.checked })}
                  />
                  <span className="cyber-switch-slider green" />
                </label>
                <span>Enable 5 Layer Firewall</span>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '135px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Intrusion Prevention:</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <label className="cyber-switch">
                  <input
                    type="checkbox"
                    checked={settings.auto_response_kill_process}
                    onChange={(e) => onUpdateSettings({ auto_response_kill_process: e.target.checked })}
                  />
                  <span className="cyber-switch-slider green" />
                </label>
                <span>Enable</span>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '135px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Malware Protection:</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <label className="cyber-switch">
                  <input type="checkbox" defaultChecked />
                  <span className="cyber-switch-slider green" />
                </label>
                <span>Enable Real-time Scan</span>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '135px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Data Encryption:</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <label className="cyber-switch">
                  <input type="checkbox" checked={dataEncryption} onChange={(e) => setDataEncryption(e.target.checked)} />
                  <span className="cyber-switch-slider green" />
                </label>
                <span>Encrypt Sensitive Data</span>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '135px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Quarantine Mode:</span>
              <select className="cyber-select" value={quarantineMode} onChange={(e) => setQuarantineMode(e.target.value)}>
                <option>Automatic</option>
                <option>Manual Review</option>
              </select>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '135px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Threat Isolation:</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <label className="cyber-switch">
                  <input type="checkbox" checked={threatIsolation} onChange={(e) => setThreatIsolation(e.target.checked)} />
                  <span className="cyber-switch-slider green" />
                </label>
                <span>Isolate Threats Automatically</span>
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '12px' }}>
            <div
              style={{
                width: '78px',
                height: '78px',
                borderRadius: '20px',
                background: 'rgba(14, 165, 233, 0.16)',
                border: '2px solid rgba(56, 189, 248, 0.5)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#38bdf8',
                boxShadow: '0 0 24px rgba(56, 189, 248, 0.3)',
              }}
            >
              <Lock size={34} />
            </div>
            <div
              style={{
                width: '100%',
                background: 'rgba(6, 78, 59, 0.35)',
                border: '1px solid rgba(16, 185, 129, 0.45)',
                borderRadius: '10px',
                padding: '9px 10px',
                textAlign: 'center',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '6px', fontSize: '0.75rem', color: '#cbd5e1' }}>
                <CheckCircle2 size={14} style={{ color: '#10b981' }} /> Security Level
              </div>
              <div style={{ fontSize: '1.05rem', fontWeight: 800, color: '#34d399', marginTop: '2px' }}>
                Maximum
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* 3. Monitoring Settings */}
      <div className="cyber-card">
        <div className="cyber-card-header">
          <div className="cyber-card-title">
            <Activity size={18} style={{ color: '#38bdf8' }} />
            <span>Monitoring Settings</span>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 0.9fr', gap: '16px', alignItems: 'center' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '0.8rem' }}>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Monitor Network Traffic:</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <label className="cyber-switch">
                  <input type="checkbox" defaultChecked />
                  <span className="cyber-switch-slider green" />
                </label>
                <span>Enable</span>
              </div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Monitor System Processes:</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <label className="cyber-switch">
                  <input type="checkbox" checked={monitorProcess} onChange={(e) => setMonitorProcess(e.target.checked)} />
                  <span className="cyber-switch-slider green" />
                </label>
                <span>Enable</span>
              </div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Monitor File Activity:</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <label className="cyber-switch">
                  <input type="checkbox" checked={monitorFile} onChange={(e) => setMonitorFile(e.target.checked)} />
                  <span className="cyber-switch-slider green" />
                </label>
                <span>Enable</span>
              </div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Scan Interval:</span>
              <select className="cyber-select" value={scanIntervalLabel} onChange={(e) => setScanIntervalLabel(e.target.value)}>
                <option>3 Seconds</option>
                <option>1 Minute</option>
                <option>5 Minutes</option>
              </select>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Log Retention Period:</span>
              <select className="cyber-select" value={retentionPeriod} onChange={(e) => setRetentionPeriod(e.target.value)}>
                <option>7 Days</option>
                <option>30 Days</option>
                <option>90 Days</option>
              </select>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '12px' }}>
            <div
              style={{
                width: '104px',
                height: '72px',
                borderRadius: '10px',
                background: 'rgba(14, 165, 233, 0.14)',
                border: '2px solid rgba(56, 189, 248, 0.45)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: '#38bdf8',
                boxShadow: '0 0 22px rgba(56, 189, 248, 0.25)',
              }}
            >
              <Monitor size={34} />
            </div>
            <div
              style={{
                width: '100%',
                background: 'rgba(6, 78, 59, 0.35)',
                border: '1px solid rgba(16, 185, 129, 0.4)',
                borderRadius: '10px',
                padding: '8px 10px',
                textAlign: 'center',
                fontSize: '0.76rem',
                color: '#34d399',
                fontWeight: 700,
              }}
            >
              ● Real-Time Monitoring Active
            </div>
          </div>
        </div>
      </div>

      {/* 4. Notifications */}
      <div className="cyber-card">
        <div className="cyber-card-header">
          <div className="cyber-card-title">
            <Bell size={18} style={{ color: '#38bdf8' }} />
            <span>Notifications</span>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 0.9fr', gap: '16px', alignItems: 'center' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '0.8rem' }}>
            <div style={{ display: 'grid', gridTemplateColumns: '135px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Enable Notifications:</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <label className="cyber-switch">
                  <input type="checkbox" checked={enableNotifs} onChange={(e) => setEnableNotifs(e.target.checked)} />
                  <span className="cyber-switch-slider blue" />
                </label>
                <span>{enableNotifs ? 'Enable' : 'Disabled'}</span>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '135px 1fr', alignItems: 'start', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Notification Channels:</span>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '10px', fontSize: '0.78rem' }}>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', cursor: 'pointer' }}>
                  <input type="checkbox" checked={dashAlerts} onChange={(e) => setDashAlerts(e.target.checked)} /> Dashboard Alerts
                </label>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', cursor: 'pointer' }}>
                  <input type="checkbox" checked={emailAlerts} onChange={(e) => setEmailAlerts(e.target.checked)} /> Email Alerts
                </label>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: '5px', cursor: 'pointer' }}>
                  <input type="checkbox" checked={!voiceMuted} onChange={onToggleVoice} /> Sound Alerts
                </label>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '135px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Email Address:</span>
              <input className="cyber-input" value={emailAddress} onChange={(e) => setEmailAddress(e.target.value)} />
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '135px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Alert Threshold:</span>
              <select className="cyber-select" value={alertThreshold} onChange={(e) => setAlertThreshold(e.target.value)}>
                <option value="Low">Low</option>
                <option value="Medium">Medium</option>
                <option value="High">High</option>
                <option value="Critical">Critical</option>
              </select>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', textAlign: 'center', gap: '10px' }}>
            <div style={{ position: 'relative' }}>
              <Bell size={54} style={{ color: '#60a5fa', filter: 'drop-shadow(0 0 18px rgba(59,130,246,0.55))' }} />
              <span
                style={{
                  position: 'absolute',
                  top: '-2px',
                  right: '-2px',
                  background: '#ef4444',
                  color: '#fff',
                  width: '22px',
                  height: '22px',
                  borderRadius: '50%',
                  fontSize: '0.75rem',
                  fontWeight: 800,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                }}
              >
                {unreadNotifsCount || 2}
              </span>
            </div>
            <div style={{ fontSize: '0.82rem', color: '#e2e8f0' }}>
              You have <strong style={{ color: '#f87171' }}>{unreadNotifsCount || 2} new alerts</strong>
            </div>
          </div>
        </div>
      </div>

      {/* 5. AI Model Settings */}
      <div className="cyber-card">
        <div className="cyber-card-header">
          <div className="cyber-card-title">
            <Brain size={18} style={{ color: '#38bdf8' }} />
            <span>AI Model Settings</span>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 0.9fr', gap: '16px', alignItems: 'center' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '0.8rem' }}>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Model Version:</span>
              <select className="cyber-select" value={modelVersion} onChange={(e) => setModelVersion(e.target.value)}>
                <option>v2.1.0</option>
                <option>EMBER-2018-v2</option>
              </select>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr 38px', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Detection Sensitivity:</span>
              <input type="range" className="cyber-range" min="10" max="100" value={sensitivity} onChange={(e) => setSensitivity(e.target.value)} />
              <strong>{sensitivity}%</strong>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr 38px', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Prediction Threshold:</span>
              <input type="range" className="cyber-range" min="10" max="100" value={predThreshold} onChange={(e) => setPredThreshold(e.target.value)} />
              <strong>{predThreshold}%</strong>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Enable Anomaly Detection:</span>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                <label className="cyber-switch">
                  <input type="checkbox" checked={anomalyDetection} onChange={(e) => setAnomalyDetection(e.target.checked)} />
                  <span className="cyber-switch-slider blue" />
                </label>
                <span>{anomalyDetection ? 'Enable' : 'Disabled'}</span>
              </div>
            </div>
            {isAdmin && (
              <div style={{ display: 'grid', gridTemplateColumns: '145px 1fr', alignItems: 'center', gap: '8px' }}>
                <span style={{ color: '#cbd5e1' }}>Retrain Model:</span>
                <button type="button" className="cyber-btn primary" onClick={() => onNavigateTab('malware')}>
                  <RefreshCw size={14} /> Start Retraining
                </button>
              </div>
            )}
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', textAlign: 'center', gap: '6px' }}>
            <BrainWireframeArt />
            <div style={{ fontSize: '0.86rem', fontWeight: 700, color: '#34d399', lineHeight: 1.25 }}>
              AI Model
              <br />
              Active
            </div>
          </div>
        </div>
      </div>

      {/* 6. Account Settings */}
      <div className="cyber-card">
        <div className="cyber-card-header">
          <div className="cyber-card-title">
            <User size={18} style={{ color: '#38bdf8' }} />
            <span>Account Settings</span>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1.5fr 0.9fr', gap: '16px', alignItems: 'center' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', fontSize: '0.8rem' }}>
            <div style={{ display: 'grid', gridTemplateColumns: '125px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Username:</span>
              <input className="cyber-input" value={accUsername} onChange={(e) => setAccUsername(e.target.value)} />
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '125px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Email:</span>
              <input className="cyber-input" value={accEmail} onChange={(e) => setAccEmail(e.target.value)} />
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '125px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Role:</span>
              <select className="cyber-select" value={accRole} onChange={(e) => setAccRole(e.target.value)}>
                <option>Administrator</option>
                <option>Security Analyst</option>
                <option>Staff</option>
              </select>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '125px 1fr', alignItems: 'center', gap: '8px' }}>
              <span style={{ color: '#cbd5e1' }}>Change Password:</span>
              <button
                type="button"
                className="cyber-btn primary"
                onClick={() => onToast('Password rotation link queued for operator profile.')}
              >
                <Lock size={14} /> Change Password
              </button>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', textAlign: 'center', gap: '8px' }}>
            <div
              style={{
                width: '62px',
                height: '62px',
                borderRadius: '50%',
                background: 'linear-gradient(135deg, #2563eb, #38bdf8)',
                color: '#ffffff',
                fontSize: '1.65rem',
                fontWeight: 800,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                boxShadow: '0 0 20px rgba(56, 189, 248, 0.45)',
              }}
            >
              {(accUsername || 'A').charAt(0).toUpperCase()}
            </div>
            <div>
              <div style={{ fontWeight: 800, color: '#ffffff', fontSize: '0.95rem' }}>{accUsername || 'Admin'}</div>
              <div style={{ fontSize: '0.73rem', color: '#94a3b8' }}>System {accRole}</div>
            </div>
            <button
              type="button"
              className="cyber-btn ghost"
              style={{ padding: '6px 12px', fontSize: '0.75rem' }}
              onClick={() => onNavigateTab('users')}
            >
              View Profile <ArrowRight size={13} />
            </button>
          </div>
        </div>
      </div>
      </div>
    </div>
  );
}
