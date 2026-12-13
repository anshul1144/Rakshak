import { useEffect, useState, useRef } from 'react';
import { ShieldCheck, CheckCircle2, X, AlertOctagon } from 'lucide-react';
import Sidebar from './components/Sidebar';
import Topbar from './components/Topbar';
import OverviewView from './components/OverviewView';
import LiveMonitoringView from './components/LiveMonitoringView';
import ThreatsView from './components/ThreatsView';
import ProcessesView from './components/ProcessesView';
import ConnectionsView from './components/ConnectionsView';
import ReportsView from './components/ReportsView';
import SettingsView from './components/SettingsView';
import MalwareEngineView from './components/MalwareEngineView';
import LogsView from './components/LogsView';
import UsersView from './components/UsersView';
import SystemInfoView from './components/SystemInfoView';
import LoginView from './components/LoginView';

const formatCyberTimestamp = (d = new Date()) => {
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const day = String(d.getDate()).padStart(2, '0');
  const mon = months[d.getMonth()];
  const year = d.getFullYear();
  const time = d.toTimeString().slice(0, 8);
  return `${day} ${mon} ${year}, ${time}`;
};

const generateBaselineHistory = () => {
  const history = [];
  const baseTime = Date.now() - 60000;
  for (let i = 0; i < 16; i++) {
    const timeStr = new Date(baseTime + i * 3500).toTimeString().slice(0, 5);
    history.push({
      time: timeStr,
      cpu: Math.round(22 + Math.sin(i * 0.5) * 6 + Math.random() * 4),
      ram: Math.round(58 + Math.cos(i * 0.45) * 5 + Math.random() * 3),
      disk: 42,
      pps: Math.round(115 + Math.sin(i * 0.7) * 28 + Math.random() * 8),
      incoming: Number((16 + Math.sin(i * 0.5) * 8 + Math.random() * 5).toFixed(1)),
      outgoing: Number((10 + Math.cos(i * 0.5) * 5 + Math.random() * 3).toFixed(1)),
    });
  }
  return history;
};

const playCyberActivationChime = () => {
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    if (ctx.state === 'suspended') ctx.resume();

    const now = ctx.currentTime;
    const osc1 = ctx.createOscillator();
    const gain1 = ctx.createGain();
    osc1.type = 'sine';
    osc1.frequency.setValueAtTime(440, now);
    osc1.frequency.exponentialRampToValueAtTime(880, now + 0.15);
    gain1.gain.setValueAtTime(0.16, now);
    gain1.gain.exponentialRampToValueAtTime(0.001, now + 0.35);
    osc1.connect(gain1);
    gain1.connect(ctx.destination);
    osc1.start(now);
    osc1.stop(now + 0.35);

    const osc2 = ctx.createOscillator();
    const gain2 = ctx.createGain();
    osc2.type = 'triangle';
    osc2.frequency.setValueAtTime(659.25, now + 0.12);
    osc2.frequency.exponentialRampToValueAtTime(1318.5, now + 0.3);
    gain2.gain.setValueAtTime(0.2, now + 0.12);
    gain2.gain.exponentialRampToValueAtTime(0.001, now + 0.55);
    osc2.connect(gain2);
    gain2.connect(ctx.destination);
    osc2.start(now + 0.12);
    osc2.stop(now + 0.55);
  } catch (e) {
    console.log('Audio chime notice:', e);
  }
};

const speakVoiceAnnouncement = (text = 'Shield activated and monitoring started') => {
  if (typeof window === 'undefined' || !window.speechSynthesis) return;
  try {
    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(text);
    utterance.rate = 1.0;
    utterance.pitch = 1.0;
    utterance.volume = 1.0;
    const voices = window.speechSynthesis.getVoices();
    if (voices && voices.length > 0) {
      const preferred = voices.find(
        (v) =>
          (v.name.includes('David') ||
            v.name.includes('Mark') ||
            v.name.includes('Zira') ||
            v.name.includes('Google') ||
            v.name.includes('Natural') ||
            v.lang.startsWith('en')) &&
          !v.name.includes('Whisper')
      );
      if (preferred) utterance.voice = preferred;
    }
    window.speechSynthesis.speak(utterance);
  } catch (e) {
    console.log('Speech synthesis notice:', e);
  }
};

export default function App() {
  const [isLoggedIn, setIsLoggedIn] = useState(false);
  const [userRole, setUserRole] = useState('Admin');
  const [hasRegisteredAdmin, setHasRegisteredAdmin] = useState(true);
  const [loginUsername, setLoginUsername] = useState('');
  const [loginEmail, setLoginEmail] = useState('');
  const [loginMobile, setLoginMobile] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [loginConfirmPassword, setLoginConfirmPassword] = useState('');
  const [authError, setAuthError] = useState(null);
  const [authLoading, setAuthLoading] = useState(false);
  const [isSignupMode, setIsSignupMode] = useState(false);
  const [loggedInProfile, setLoggedInProfile] = useState({ username: '', email: '', mobile: '' });

  const [activeTab, setActiveTab] = useState('overview');
  const [searchQuery, setSearchQuery] = useState('');

  const [voiceMuted, setVoiceMuted] = useState(false);
  const [showHudBanner, setShowHudBanner] = useState(false);
  const hudTimerRef = useRef(null);

  const [wsStatus, setWsStatus] = useState('disconnected');
  const [dbStatus, setDbStatus] = useState({ connected: false, type: 'Checking...', uri: '' });
  const [metricsHistory, setMetricsHistory] = useState(generateBaselineHistory);
  const [formattedClock, setFormattedClock] = useState(() => formatCyberTimestamp());
  const [lastUpdated, setLastUpdated] = useState(() => formatCyberTimestamp());

  const [notificationsList, setNotificationsList] = useState([]);
  const [unreadNotifsCount, setUnreadNotifsCount] = useState(2);
  const [toastMessage, setToastMessage] = useState(null);

  const [settings, setSettings] = useState({
    auto_response_kill_process: true,
    auto_response_block_ip: false,
    cpu_threshold: 80,
    failed_login_threshold: 5,
    scan_interval: 3.0,
  });

  const [usersList, setUsersList] = useState([]);
  const [newUser, setNewUser] = useState({ username: '', role: 'Threat Analyst' });

  const [scanLoading, setScanLoading] = useState(false);
  const [scanResult, setScanResult] = useState(null);
  const [scanError, setScanError] = useState(null);
  const [modelStatus, setModelStatus] = useState(null);

  const [snapshot, setSnapshot] = useState({
    system: {
      cpu_usage: 24,
      ram_usage: 61,
      disk_usage: 42,
      disk_total_gb: 475.2,
      disk_used_gb: 199.6,
      disk_free_gb: 275.6,
      system_drive_name: 'C:\\',
      disks: [
        { drive: 'C:\\', total_gb: 225.2, used_gb: 107.1, free_gb: 118.2, percent: 47.5, fstype: 'NTFS' },
        { drive: 'D:\\', total_gb: 250.0, used_gb: 92.5, free_gb: 157.5, percent: 37.0, fstype: 'NTFS' },
      ],
      active_processes: 182,
      os_name: 'Windows 11 Enterprise',
      status: 'Safe',
    },
    network: {
      packets_per_sec: 142,
      incoming_traffic_mbps: 12.4,
      outgoing_traffic_mbps: 8.6,
      total_packets: 18452,
      protocol_percentages: { TCP: 65, UDP: 20, ICMP: 10, Others: 5 },
    },
    processes: [
      { pid: 1840, name: 'chrome.exe', cpu: 8.7, memory: '421 MB', user: 'Admin', status: 'Safe' },
      { pid: 2376, name: 'python.exe', cpu: 6.1, memory: '312 MB', user: 'Admin', status: 'Warning' },
      { pid: 4100, name: 'svchost.exe', cpu: 3.4, memory: '157 MB', user: 'SYSTEM', status: 'Safe' },
      { pid: 5232, name: 'explorer.exe', cpu: 1.9, memory: '98 MB', user: 'Admin', status: 'Safe' },
      { pid: 6120, name: 'malicious.exe', cpu: 12.3, memory: '820 MB', user: 'unknown', status: 'Threat' },
      { pid: 7184, name: 'powershell.exe', cpu: 1.2, memory: '110 MB', user: 'SYSTEM', status: 'Warning' },
      { pid: 7320, name: 'notepad++.exe', cpu: 0.8, memory: '75 MB', user: 'Admin', status: 'Safe' },
      { pid: 8456, name: 'msedge.exe', cpu: 2.7, memory: '210 MB', user: 'Admin', status: 'Safe' },
    ],
    connections: [
      { local_ip: '192.168.1.10:443', remote_ip: '142.250.72.14:443', port: 443, protocol: 'TCP', status: 'ESTABLISHED', security: 'Secure' },
      { local_ip: '192.168.1.10:80', remote_ip: '93.184.216.34:80', port: 80, protocol: 'TCP', status: 'ESTABLISHED', security: 'Secure' },
      { local_ip: '192.168.1.10:4444', remote_ip: '185.199.110.153:4444', port: 4444, protocol: 'TCP', status: 'SUSPICIOUS', security: 'Suspicious' },
      { local_ip: '192.168.1.10:443', remote_ip: '172.217.16.142:443', port: 443, protocol: 'TCP', status: 'ESTABLISHED', security: 'Secure' },
      { local_ip: '192.168.1.10:80', remote_ip: '104.21.112.1:80', port: 80, protocol: 'TCP', status: 'ESTABLISHED', security: 'Secure' },
      { local_ip: '192.168.1.10:445', remote_ip: '10.0.0.5:445', port: 445, protocol: 'TCP', status: 'ESTABLISHED', security: 'Secure' },
      { local_ip: '192.168.1.10:137', remote_ip: '192.168.1.255:137', port: 137, protocol: 'UDP', status: 'ESTABLISHED', security: 'Secure' },
      { local_ip: '192.168.1.10:22', remote_ip: '23.45.67.89:22', port: 22, protocol: 'TCP', status: 'ESTABLISHED', security: 'Secure' },
    ],
    prediction: {
      prediction: 'Normal',
      confidence: 96.7,
      severity: 'Low',
      risk_score: 32,
      method: 'Random Forest Model',
    },
    history_logs: [
      { time: '15:47:20', attack: 'Malware', confidence: '98.4%', severity: 'Critical', risk_score: 92, action: 'Blocked & Quarantined' },
      { time: '15:45:12', attack: 'DoS Attack', confidence: '96.7%', severity: 'High', risk_score: 84, action: 'Mitigated' },
      { time: '15:42:37', attack: 'Port Scan', confidence: '91.2%', severity: 'Medium', risk_score: 58, action: 'Blocked' },
      { time: '15:40:18', attack: 'Brute Force', confidence: '89.5%', severity: 'Medium', risk_score: 52, action: 'Monitored' },
      { time: '15:37:55', attack: 'Botnet', confidence: '84.0%', severity: 'Low', risk_score: 31, action: 'Monitored' },
    ],
    blocked_ips: ['185.199.110.153', '192.168.1.45'],
    simulation: null,
    decision: 'NORMAL',
  });

  const socketRef = useRef(null);
  const reconnectTimeoutRef = useRef(null);

  const triggerToast = (msg) => {
    setToastMessage(msg);
    setTimeout(() => setToastMessage(null), 4000);
  };

  useEffect(() => {
    const timer = setInterval(() => setFormattedClock(formatCyberTimestamp()), 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    fetch('http://127.0.0.1:8000/train/status')
      .then((r) => r.json())
      .then((d) => setModelStatus(d))
      .catch(() => {});
  }, []);

  const announceShieldActivation = (force = false) => {
    if (voiceMuted && !force) return;
    setShowHudBanner(true);
    if (hudTimerRef.current) clearTimeout(hudTimerRef.current);
    hudTimerRef.current = setTimeout(() => setShowHudBanner(false), 4500);
    playCyberActivationChime();
    setTimeout(() => speakVoiceAnnouncement('Shield activated and monitoring started'), 160);
  };

  useEffect(() => {
    if (!isLoggedIn) return;

    const connectWS = () => {
      setWsStatus('connecting');
      const ws = new WebSocket('ws://127.0.0.1:8000/ws');
      socketRef.current = ws;

      ws.onopen = () => setWsStatus('connected');

      ws.onmessage = (event) => {
        try {
          const data = JSON.parse(event.data);
          setSnapshot((prev) => ({
            ...prev,
            system: data.system || prev.system,
            network: data.network || prev.network,
            processes: data.processes || prev.processes,
            connections: data.connections || prev.connections,
            prediction: data.prediction || prev.prediction,
            latest_log: data.latest_log || prev.latest_log,
            history_logs: data.history_logs || prev.history_logs,
            blocked_ips: data.blocked_ips || prev.blocked_ips,
            simulation: data.simulation,
            decision: data.decision || data.prediction?.decision || prev.decision,
            rakshak_decision: data.rakshak_decision || null,
          }));

          if (data.db_status) setDbStatus(data.db_status);
          if (data.unread_notifications !== undefined) setUnreadNotifsCount(data.unread_notifications);
          setLastUpdated(formatCyberTimestamp());

          setMetricsHistory((prev) => {
            const next = [
              ...prev,
              {
                time: new Date().toTimeString().slice(0, 5),
                cpu: data.system?.cpu_usage ?? 24,
                ram: data.system?.ram_usage ?? 60,
                disk: data.system?.disk_usage ?? 42,
                pps: data.network?.packets_per_sec ?? 120,
                incoming: data.network?.incoming_traffic_mbps ?? 12,
                outgoing: data.network?.outgoing_traffic_mbps ?? 8,
              },
            ];
            return next.length > 18 ? next.slice(next.length - 18) : next;
          });
        } catch (err) {
          console.error('WS parse error:', err);
        }
      };

      ws.onclose = () => {
        setWsStatus('disconnected');
        reconnectTimeoutRef.current = setTimeout(connectWS, 3000);
      };

      ws.onerror = () => ws.close();
    };

    connectWS();
    fetchSettings();
    fetchUsers();
    fetchDbStatus();
    fetchNotifications();

    return () => {
      if (socketRef.current) socketRef.current.close();
      if (reconnectTimeoutRef.current) clearTimeout(reconnectTimeoutRef.current);
    };
  }, [isLoggedIn]);

  const fetchSettings = async () => {
    try {
      const res = await fetch('http://127.0.0.1:8000/settings');
      if (res.ok) setSettings(await res.json());
    } catch {}
  };

  const fetchUsers = async () => {
    try {
      const res = await fetch('http://127.0.0.1:8000/users');
      if (res.ok) setUsersList(await res.json());
    } catch {}
  };

  const fetchDbStatus = async () => {
    try {
      const res = await fetch('http://127.0.0.1:8000/db/status');
      if (res.ok) setDbStatus(await res.json());
    } catch {}
  };

  const fetchNotifications = async () => {
    try {
      const res = await fetch('http://127.0.0.1:8000/notifications');
      if (res.ok) {
        const data = await res.json();
        setNotificationsList(data.alerts || []);
        setUnreadNotifsCount(data.unread_count || 0);
      }
    } catch {}
  };

  const handleMarkNotificationsRead = async () => {
    try {
      await fetch('http://127.0.0.1:8000/notifications/read', { method: 'POST' });
      setUnreadNotifsCount(0);
      setNotificationsList((prev) => prev.map((n) => ({ ...n, is_read: true })));
      triggerToast('All notifications marked as read');
    } catch {}
  };

  const handleClearNotifications = async () => {
    try {
      await fetch('http://127.0.0.1:8000/notifications/clear', { method: 'POST' });
      setNotificationsList([]);
      setUnreadNotifsCount(0);
      triggerToast('Notifications cleared');
    } catch {}
  };

  const triggerSimulation = async (type) => {
    try {
      await fetch('http://127.0.0.1:8000/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type }),
      });
      triggerToast(type === 'clear' ? 'Simulation cleared. Baseline resumed.' : `Simulation active: ${type}`);
    } catch {
      triggerToast('Could not reach backend simulation endpoint.');
    }
  };

  const updateSettingAPI = async (newVal) => {
    const updated = { ...settings, ...newVal };
    setSettings(updated);
    try {
      await fetch('http://127.0.0.1:8000/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(updated),
      });
      triggerToast('Security setting updated.');
    } catch {}
  };

  const handleKillProcess = async (pid, name) => {
    try {
      await fetch('http://127.0.0.1:8000/action/kill-process', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pid }),
      });
      triggerToast(`Terminated process ${name} [PID: ${pid}]`);
    } catch {
      triggerToast(`Failed to terminate process ${pid}`);
    }
  };

  const handleBlockIP = async (ip) => {
    try {
      await fetch('http://127.0.0.1:8000/action/block-ip', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip }),
      });
      triggerToast(`Blocked IP ${ip} and added to Firewall rules.`);
    } catch {
      triggerToast(`Failed to block IP ${ip}`);
    }
  };

  const handleUnblockIP = async (ip) => {
    try {
      await fetch('http://127.0.0.1:8000/action/unblock-ip', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip }),
      });
      triggerToast(`Unblocked IP ${ip}`);
    } catch {
      triggerToast(`Failed to unblock IP ${ip}`);
    }
  };

  const handleAddUser = async (e) => {
    e.preventDefault();
    if (!newUser.username) return;
    try {
      const res = await fetch('http://127.0.0.1:8000/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(newUser),
      });
      const data = await res.json();
      setUsersList(data.users || []);
      setNewUser({ username: '', role: 'Threat Analyst' });
      triggerToast(`Registered operator ${newUser.username}`);
    } catch {
      triggerToast('Failed to add operator');
    }
  };

  const handleExportPDF = async (opts = {}) => {
    try {
      const res = await fetch('http://127.0.0.1:8000/action/export-report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          type: opts.type || 'All',
          start: opts.start || '2026-11-20',
          end: opts.end || '2026-11-26',
        }),
      });
      const data = await res.json();
      if (res.status === 200) {
        triggerToast(`Saved PDF report: ${data.filename}`);
      } else {
        triggerToast(data.detail || 'PDF export failed');
      }
    } catch {
      triggerToast('Backend unavailable for PDF export');
    }
  };

  const handleScanFile = async (file) => {
    if (!file) return;
    setScanLoading(true);
    setScanError(null);
    setScanResult(null);
    const formData = new FormData();
    formData.append('file', file);
    try {
      const res = await fetch('http://127.0.0.1:8000/action/scan-file', {
        method: 'POST',
        body: formData,
      });
      const data = await res.json();
      if (data.status === 'success') {
        setScanResult(data.scan);
        triggerToast(
          data.scan.is_malware
            ? `Threat Detected: ${data.scan.filename} is MALWARE!`
            : `File Clean: ${data.scan.filename} is BENIGN`
        );
      } else {
        setScanError(data.detail || 'Scan failed');
      }
    } catch (err) {
      setScanError(err.message || 'Malware Engine unreachable');
    } finally {
      setScanLoading(false);
    }
  };

  const apiFetch = async (url, options = {}) => {
    const targets = [];
    if (typeof window !== 'undefined') {
      const host = window.location.hostname || '127.0.0.1';
      targets.push(`http://${host}:8000${url}`);
      if (host !== '127.0.0.1') targets.push(`http://127.0.0.1:8000${url}`);
      if (host !== 'localhost') targets.push(`http://localhost:8000${url}`);
    }
    targets.push(url);
    let lastErr = null;
    for (const target of targets) {
      try {
        return await fetch(target, options);
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error('Backend server unreachable');
  };

  useEffect(() => {
    if (isLoggedIn) return;
    apiFetch('/auth/admin-status')
      .then((r) => r.json())
      .then((d) => {
        const exists = Boolean(d?.has_registered_admin);
        setHasRegisteredAdmin(exists);
        if (!exists && userRole === 'Admin') {
          setIsSignupMode(true);
        }
      })
      .catch(() => {});
  }, [isLoggedIn]);

  const handleLoginSubmit = async (e) => {
    e.preventDefault();
    setAuthError(null);
    setAuthLoading(true);

    try {
      if (isSignupMode) {
        if (userRole === 'Admin' && loginPassword !== loginConfirmPassword) {
          setAuthError('Passwords do not match.');
          setAuthLoading(false);
          return;
        }
        const payload = {
          username: loginUsername.trim(),
          email: loginEmail.trim(),
          mobile: loginMobile.trim(),
          password: loginPassword,
          role: userRole,
        };
        const res = await apiFetch('/auth/signup', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (res.status === 200) {
          if (userRole === 'Admin') {
            setHasRegisteredAdmin(true);
            setLoginUsername(loginEmail.trim() || loginMobile.trim());
            triggerToast('Admin registered! Sign in with your Email ID or Mobile No.');
          } else {
            triggerToast('Staff account registered! Please log in.');
          }
          setLoginPassword('');
          setLoginConfirmPassword('');
          setIsSignupMode(false);
        } else {
          setAuthError(data.detail || 'Registration failed.');
        }
      } else {
        const payload = {
          identifier: loginUsername.trim(),
          username: loginUsername.trim(),
          password: loginPassword,
          role: userRole,
        };
        const res = await apiFetch('/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const data = await res.json();
        if (res.status === 403 && data.requires_registration) {
          setHasRegisteredAdmin(false);
          setIsSignupMode(true);
          setAuthError(data.detail);
        } else if (res.status === 200) {
          if (data.role) setUserRole(data.role);
          setLoggedInProfile({
            username: data.username || payload.username,
            email: data.email || '',
            mobile: data.mobile || '',
          });
          setActiveTab('overview');
          setIsLoggedIn(true);
          announceShieldActivation(true);
          triggerToast(`Welcome back, ${(data.username || payload.username).toUpperCase()}.`);
        } else {
          setAuthError(data.detail || 'Invalid credentials.');
        }
      }
    } catch {
      setAuthError('Backend server is not running on port 8000.');
    } finally {
      setAuthLoading(false);
    }
  };

  const handleLogout = () => {
    setIsLoggedIn(false);
    setLoginUsername('');
    setLoginPassword('');
    setAuthError(null);
    if (socketRef.current) socketRef.current.close();
  };

  if (!isLoggedIn) {
    return (
      <LoginView
        userRole={userRole}
        onChangeRole={(r) => {
          setUserRole(r);
          setAuthError(null);
          if (r === 'Admin' && !hasRegisteredAdmin) {
            setIsSignupMode(true);
          } else {
            setIsSignupMode(false);
          }
        }}
        hasRegisteredAdmin={hasRegisteredAdmin}
        loginUsername={loginUsername}
        onChangeUsername={setLoginUsername}
        loginEmail={loginEmail}
        onChangeEmail={setLoginEmail}
        loginMobile={loginMobile}
        onChangeMobile={setLoginMobile}
        loginPassword={loginPassword}
        onChangePassword={setLoginPassword}
        loginConfirmPassword={loginConfirmPassword}
        onChangeConfirmPassword={setLoginConfirmPassword}
        authError={authError}
        authLoading={authLoading}
        isSignupMode={isSignupMode}
        onToggleSignupMode={(m) => {
          setIsSignupMode(m);
          setAuthError(null);
        }}
        onSubmit={handleLoginSubmit}
      />
    );
  }

  const isAdmin = userRole.toLowerCase().includes('admin');
  const effectiveTab = !isAdmin && activeTab === 'malware' ? 'overview' : activeTab;

  const decisionState =
    snapshot.decision ||
    snapshot.prediction?.decision ||
    (snapshot.prediction?.prediction === 'Normal' ? 'NORMAL' : 'ATTACK');
  const isThreatActive = snapshot.prediction?.prediction !== 'Normal';
  const suspiciousConn = snapshot.connections?.find(
    (c) => c.security === 'Suspicious' || c.security === 'Threat'
  );
  const alertIp = suspiciousConn ? suspiciousConn.remote_ip.split(':')[0] : '185.199.110.153';

  return (
    <div className="cyber-shell">
      {showHudBanner && (
        <div className="shield-activation-banner" role="alert">
          <div className="shield-hud-icon-wrap">
            <ShieldCheck size={24} />
          </div>
          <div>
            <div className="shield-hud-title">
              <span>SHIELD ACTIVATED</span>
              <span className="status-badge-active">ONLINE</span>
            </div>
            <div className="shield-hud-sub">REAL-TIME THREAT MONITORING STARTED</div>
          </div>
          <div className="shield-hud-soundwave">
            <div className="soundwave-bar" />
            <div className="soundwave-bar" />
            <div className="soundwave-bar" />
            <div className="soundwave-bar" />
          </div>
          <button type="button" className="shield-hud-close" onClick={() => setShowHudBanner(false)}>
            <X size={16} />
          </button>
        </div>
      )}

      {toastMessage && (
        <div className="cyber-toast" style={{ bottom: isThreatActive ? '68px' : '24px' }}>
          <CheckCircle2 size={16} style={{ color: '#34d399', flexShrink: 0 }} />
          <span>{toastMessage}</span>
        </div>
      )}

      <Sidebar
        activeTab={effectiveTab}
        onSelectTab={setActiveTab}
        isThreatActive={isThreatActive}
        lastUpdated={lastUpdated}
        threatCount={snapshot.history_logs.length}
        isAdmin={isAdmin}
      />

      <main className="cyber-main" style={{ paddingBottom: isThreatActive ? '58px' : '0' }}>
        <Topbar
          activeTab={effectiveTab}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          isThreatActive={isThreatActive}
          decisionState={decisionState}
          wsStatus={wsStatus}
          dbStatus={dbStatus}
          formattedTimestamp={formattedClock}
          unreadNotifsCount={unreadNotifsCount}
          notificationsList={notificationsList}
          onFetchNotifications={fetchNotifications}
          onMarkNotificationsRead={handleMarkNotificationsRead}
          onClearNotifications={handleClearNotifications}
          voiceMuted={voiceMuted}
          onToggleVoice={() => {
            const next = !voiceMuted;
            setVoiceMuted(next);
            if (!next) announceShieldActivation(true);
            triggerToast(next ? 'Voice Shield muted' : 'Voice Shield enabled');
          }}
          username={loggedInProfile.username || loginUsername}
          userRole={userRole}
          isAdmin={isAdmin}
          onLogout={handleLogout}
          onSelectTab={setActiveTab}
        />

        <div className="cyber-content">
          {effectiveTab === 'overview' && (
            <OverviewView
              snapshot={snapshot}
              metricsHistory={metricsHistory}
              searchQuery={searchQuery}
              isAdmin={isAdmin}
              onNavigateTab={setActiveTab}
            />
          )}
          {effectiveTab === 'monitor' && (
            <LiveMonitoringView
              snapshot={snapshot}
              metricsHistory={metricsHistory}
              onNavigateTab={setActiveTab}
            />
          )}
          {effectiveTab === 'threats' && (
            <ThreatsView
              snapshot={snapshot}
              isAdmin={isAdmin}
              onTriggerSimulation={triggerSimulation}
              onBlockIP={handleBlockIP}
              onNavigateTab={setActiveTab}
            />
          )}
          {effectiveTab === 'processes' && (
            <ProcessesView
              snapshot={snapshot}
              metricsHistory={metricsHistory}
              isAdmin={isAdmin}
              onKillProcess={handleKillProcess}
              onNavigateTab={setActiveTab}
              onToast={triggerToast}
            />
          )}
          {effectiveTab === 'connections' && (
            <ConnectionsView
              snapshot={snapshot}
              metricsHistory={metricsHistory}
              onBlockIP={handleBlockIP}
              onUnblockIP={handleUnblockIP}
              onToast={triggerToast}
            />
          )}
          {effectiveTab === 'reports' && (
            <ReportsView
              snapshot={snapshot}
              formattedTimestamp={formattedClock}
              onExportPDF={handleExportPDF}
              onToast={triggerToast}
            />
          )}
          {effectiveTab === 'settings' && (
            <SettingsView
              settings={settings}
              onUpdateSettings={updateSettingAPI}
              voiceMuted={voiceMuted}
              onToggleVoice={() => setVoiceMuted((v) => !v)}
              unreadNotifsCount={unreadNotifsCount}
              username={loggedInProfile.username || loginUsername || 'Admin'}
              userRole={userRole}
              userEmail={loggedInProfile.email}
              isAdmin={isAdmin}
              onNavigateTab={setActiveTab}
              onToast={triggerToast}
            />
          )}
          {effectiveTab === 'malware' && isAdmin && (
            <MalwareEngineView
              snapshot={snapshot}
              modelStatus={modelStatus}
              scanLoading={scanLoading}
              scanResult={scanResult}
              scanError={scanError}
              onScanFile={handleScanFile}
              onToast={triggerToast}
            />
          )}
          {effectiveTab === 'logs' && (
            <LogsView snapshot={snapshot} onToast={triggerToast} />
          )}
          {effectiveTab === 'users' && (
            <UsersView
              usersList={usersList}
              newUser={newUser}
              onChangeNewUser={setNewUser}
              onAddUser={handleAddUser}
              isAdmin={isAdmin}
            />
          )}
          {effectiveTab === 'system' && (
            <SystemInfoView snapshot={snapshot} onUnblockIP={handleUnblockIP} />
          )}
        </div>

        {/* Sticky Bottom Threat Alert Bar */}
        {isThreatActive && (
          <div
            style={{
              position: 'fixed',
              bottom: 0,
              left: '242px',
              right: 0,
              background: 'rgba(127, 29, 29, 0.92)',
              backdropFilter: 'blur(12px)',
              borderTop: '1px solid rgba(239, 68, 68, 0.55)',
              padding: '10px 24px',
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              zIndex: 50,
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', fontSize: '0.84rem', color: '#ffffff' }}>
              <AlertOctagon size={18} style={{ color: '#fca5a5' }} />
              <span>
                <strong>ALERT: {snapshot.prediction.prediction} Detected</strong> from {alertIp} · Severity:{' '}
                <strong>{(snapshot.prediction.severity || 'HIGH').toUpperCase()}</strong>
              </span>
            </div>
            <button type="button" className="cyber-btn danger" style={{ padding: '6px 14px', fontSize: '0.78rem' }} onClick={() => setActiveTab('threats')}>
              View Details
            </button>
          </div>
        )}
      </main>
    </div>
  );
}
