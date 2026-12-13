import React from 'react';
import {
  AlertTriangle,
  Mail,
  Phone,
  Lock,
  User,
  ShieldCheck,
} from 'lucide-react';
import { PhoenixShieldLogo } from './CyberIcons';

export default function LoginView({
  userRole,
  onChangeRole,
  hasRegisteredAdmin,
  loginUsername,
  onChangeUsername,
  loginEmail,
  onChangeEmail,
  loginMobile,
  onChangeMobile,
  loginPassword,
  onChangePassword,
  loginConfirmPassword,
  onChangeConfirmPassword,
  authError,
  authLoading,
  isSignupMode,
  onToggleSignupMode,
  onSubmit,
}) {
  const isAdminRole = userRole === 'Admin';

  return (
    <div className="login-overlay">
      <div className="login-card" style={{ width: '435px' }}>
        <PhoenixShieldLogo size={64} />
        <h2 style={{ fontSize: '1.45rem', fontWeight: 800, color: '#ffffff', marginTop: '12px' }}>
          AI Cyber Shield
        </h2>
        <p style={{ fontSize: '0.82rem', color: '#94a3b8', marginTop: '4px' }}>
          {isSignupMode
            ? isAdminRole
              ? 'First-Time Admin Registration (Email ID & Mobile No.)'
              : 'Register a new Staff operator profile'
            : isAdminRole
            ? 'Sign in with your registered Email ID or Mobile Number'
            : 'Authenticate to access real-time cyber threat telemetry'}
        </p>

        <div className="role-selector-group">
          <button
            type="button"
            className={`role-btn ${userRole === 'Admin' ? 'active' : ''}`}
            onClick={() => onChangeRole('Admin')}
          >
            Admin Console
          </button>
          <button
            type="button"
            className={`role-btn ${userRole === 'Staff' ? 'active' : ''}`}
            onClick={() => onChangeRole('Staff')}
          >
            Staff Console
          </button>
        </div>

        {isAdminRole && !hasRegisteredAdmin && isSignupMode && (
          <div
            style={{
              width: '100%',
              display: 'flex',
              alignItems: 'center',
              gap: '9px',
              background: 'rgba(14, 165, 233, 0.14)',
              border: '1px solid rgba(56, 189, 248, 0.4)',
              borderRadius: '9px',
              padding: '9px 12px',
              fontSize: '0.76rem',
              color: '#bae6fd',
              marginBottom: '12px',
              textAlign: 'left',
            }}
          >
            <ShieldCheck size={17} style={{ color: '#38bdf8', flexShrink: 0 }} />
            <span>
              First-time Admin setup: register your Email ID, Mobile Number, and Password.
            </span>
          </div>
        )}

        <form
          onSubmit={onSubmit}
          style={{ width: '100%', display: 'flex', flexDirection: 'column', gap: '12px', textAlign: 'left' }}
        >
          {isSignupMode ? (
            <>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
                <label style={{ fontSize: '0.72rem', fontWeight: 700, color: '#94a3b8', textTransform: 'uppercase' }}>
                  {isAdminRole ? 'Admin Name / Operator ID' : 'Staff Operator ID'}
                </label>
                <div style={{ position: 'relative' }}>
                  <User size={15} style={{ position: 'absolute', left: '11px', top: '50%', transform: 'translateY(-50%)', color: '#7c93b8' }} />
                  <input
                    type="text"
                    className="cyber-input"
                    style={{ width: '100%', paddingLeft: '34px' }}
                    placeholder={isAdminRole ? 'e.g. admin' : 'Enter Staff ID'}
                    value={loginUsername}
                    onChange={(e) => onChangeUsername(e.target.value)}
                    required
                  />
                </div>
              </div>

              {isAdminRole && (
                <>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
                    <label style={{ fontSize: '0.72rem', fontWeight: 700, color: '#94a3b8', textTransform: 'uppercase' }}>
                      Admin Email ID
                    </label>
                    <div style={{ position: 'relative' }}>
                      <Mail size={15} style={{ position: 'absolute', left: '11px', top: '50%', transform: 'translateY(-50%)', color: '#7c93b8' }} />
                      <input
                        type="email"
                        className="cyber-input"
                        style={{ width: '100%', paddingLeft: '34px' }}
                        placeholder="admin@example.com"
                        value={loginEmail}
                        onChange={(e) => onChangeEmail(e.target.value)}
                        required
                      />
                    </div>
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
                    <label style={{ fontSize: '0.72rem', fontWeight: 700, color: '#94a3b8', textTransform: 'uppercase' }}>
                      Admin Mobile Number
                    </label>
                    <div style={{ position: 'relative' }}>
                      <Phone size={15} style={{ position: 'absolute', left: '11px', top: '50%', transform: 'translateY(-50%)', color: '#7c93b8' }} />
                      <input
                        type="tel"
                        className="cyber-input"
                        style={{ width: '100%', paddingLeft: '34px' }}
                        placeholder="+91 9876543210"
                        value={loginMobile}
                        onChange={(e) => onChangeMobile(e.target.value)}
                        required
                      />
                    </div>
                  </div>
                </>
              )}

              <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
                <label style={{ fontSize: '0.72rem', fontWeight: 700, color: '#94a3b8', textTransform: 'uppercase' }}>
                  Password
                </label>
                <div style={{ position: 'relative' }}>
                  <Lock size={15} style={{ position: 'absolute', left: '11px', top: '50%', transform: 'translateY(-50%)', color: '#7c93b8' }} />
                  <input
                    type="password"
                    className="cyber-input"
                    style={{ width: '100%', paddingLeft: '34px' }}
                    placeholder="Create password..."
                    value={loginPassword}
                    onChange={(e) => onChangePassword(e.target.value)}
                    required
                  />
                </div>
              </div>

              {isAdminRole && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
                  <label style={{ fontSize: '0.72rem', fontWeight: 700, color: '#94a3b8', textTransform: 'uppercase' }}>
                    Confirm Password
                  </label>
                  <div style={{ position: 'relative' }}>
                    <Lock size={15} style={{ position: 'absolute', left: '11px', top: '50%', transform: 'translateY(-50%)', color: '#7c93b8' }} />
                    <input
                      type="password"
                      className="cyber-input"
                      style={{ width: '100%', paddingLeft: '34px' }}
                      placeholder="Confirm password..."
                      value={loginConfirmPassword}
                      onChange={(e) => onChangeConfirmPassword(e.target.value)}
                      required
                    />
                  </div>
                </div>
              )}
            </>
          ) : (
            <>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
                <label style={{ fontSize: '0.72rem', fontWeight: 700, color: '#94a3b8', textTransform: 'uppercase' }}>
                  {isAdminRole ? 'Email ID or Mobile Number' : 'Operator ID'}
                </label>
                <div style={{ position: 'relative' }}>
                  {isAdminRole ? (
                    <Mail size={15} style={{ position: 'absolute', left: '11px', top: '50%', transform: 'translateY(-50%)', color: '#7c93b8' }} />
                  ) : (
                    <User size={15} style={{ position: 'absolute', left: '11px', top: '50%', transform: 'translateY(-50%)', color: '#7c93b8' }} />
                  )}
                  <input
                    type="text"
                    className="cyber-input"
                    style={{ width: '100%', paddingLeft: '34px' }}
                    placeholder={isAdminRole ? 'Enter registered email or mobile no.' : 'Enter Staff ID (e.g. staff)'}
                    value={loginUsername}
                    onChange={(e) => onChangeUsername(e.target.value)}
                    required
                  />
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '5px' }}>
                <label style={{ fontSize: '0.72rem', fontWeight: 700, color: '#94a3b8', textTransform: 'uppercase' }}>
                  Password
                </label>
                <div style={{ position: 'relative' }}>
                  <Lock size={15} style={{ position: 'absolute', left: '11px', top: '50%', transform: 'translateY(-50%)', color: '#7c93b8' }} />
                  <input
                    type="password"
                    className="cyber-input"
                    style={{ width: '100%', paddingLeft: '34px' }}
                    placeholder="Enter password..."
                    value={loginPassword}
                    onChange={(e) => onChangePassword(e.target.value)}
                    required
                  />
                </div>
              </div>
            </>
          )}

          {authError && (
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '8px',
                background: 'rgba(239, 68, 68, 0.14)',
                border: '1px solid rgba(239, 68, 68, 0.4)',
                borderRadius: '8px',
                padding: '9px 12px',
                fontSize: '0.78rem',
                color: '#fca5a5',
              }}
            >
              <AlertTriangle size={15} style={{ flexShrink: 0 }} />
              <span>{authError}</span>
            </div>
          )}

          <button type="submit" className="cyber-btn primary" disabled={authLoading} style={{ width: '100%', padding: '12px', marginTop: '4px' }}>
            {authLoading
              ? 'Authenticating...'
              : isSignupMode
              ? isAdminRole
                ? 'Register Admin Account'
                : 'Register Staff Account'
              : 'Authenticate & Launch Shield'}
          </button>

          <div style={{ textAlign: 'center', fontSize: '0.78rem', color: '#94a3b8', marginTop: '2px' }}>
            {isSignupMode ? (
              <>
                Already registered?{' '}
                <a
                  href="#login"
                  style={{ color: '#38bdf8', fontWeight: 700 }}
                  onClick={(e) => {
                    e.preventDefault();
                    onToggleSignupMode(false);
                  }}
                >
                  Log In
                </a>
              </>
            ) : (
              <>
                {isAdminRole ? 'First time Admin login?' : "Don't have an account?"}{' '}
                <a
                  href="#signup"
                  style={{ color: '#38bdf8', fontWeight: 700 }}
                  onClick={(e) => {
                    e.preventDefault();
                    onToggleSignupMode(true);
                  }}
                >
                  {isAdminRole ? 'Register Admin' : 'Sign Up'}
                </a>
              </>
            )}
          </div>
        </form>
      </div>
    </div>
  );
}
