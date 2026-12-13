import React, { useState } from 'react';
import { Users, UserPlus } from 'lucide-react';

export default function UsersView({ usersList, newUser, onChangeNewUser, onAddUser, isAdmin }) {
  const [roleTab, setRoleTab] = useState('all');

  const filtered = usersList.filter((u) => {
    const r = (u.role || '').toLowerCase();
    if (roleTab === 'admins') return r.includes('admin');
    if (roleTab === 'analysts') return r.includes('analyst');
    if (roleTab === 'guests') return !r.includes('admin') && !r.includes('analyst');
    return true;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
      <div className="timeframe-pills" style={{ alignSelf: 'flex-start' }}>
        {[
          ['all', 'All Users'],
          ['admins', 'Admins'],
          ['analysts', 'Analysts'],
          ['guests', 'Staff / Guests'],
        ].map(([id, label]) => (
          <button
            key={id}
            type="button"
            className={`timeframe-pill ${roleTab === id ? 'active' : ''}`}
            onClick={() => setRoleTab(id)}
          >
            {label}
          </button>
        ))}
      </div>

      <div className={isAdmin ? 'grid-2-main' : ''}>
        <div className="cyber-card">
          <div className="cyber-card-header">
            <div className="cyber-card-title">
              <Users size={18} style={{ color: '#38bdf8' }} />
              <span>Registered Security Operators</span>
            </div>
          </div>

          <div className="cyber-table-wrap">
            <table className="cyber-table">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Last Login</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((user, idx) => {
                  const r = (user.role || '').toLowerCase();
                  const pillClass = r.includes('admin') ? 'info' : r.includes('analyst') ? 'purple' : 'medium';
                  return (
                    <tr key={idx}>
                      <td style={{ fontWeight: 700 }}>{user.username}</td>
                      <td style={{ fontFamily: 'monospace', color: '#94a3b8' }}>
                        {user.email || `${user.username}@cyber-shield.ai`}
                        {user.mobile ? ` · ${user.mobile}` : ''}
                      </td>
                      <td><span className={`risk-pill ${pillClass}`}>{user.role}</span></td>
                      <td style={{ color: user.status === 'Active' ? '#34d399' : '#94a3b8', fontWeight: 700 }}>
                        {user.status || 'Active'}
                      </td>
                      <td style={{ color: '#94a3b8' }}>{user.last_active || 'Just Now'}</td>
                    </tr>
                  );
                })}
                {filtered.length === 0 && (
                  <tr>
                    <td colSpan="5" style={{ textAlign: 'center', color: '#7c93b8', padding: '18px' }}>
                      No operators found in this role filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {isAdmin && (
          <form onSubmit={onAddUser} className="cyber-card" style={{ gap: '14px', height: 'fit-content' }}>
            <div className="cyber-card-header" style={{ marginBottom: 0 }}>
              <div className="cyber-card-title">
                <UserPlus size={18} style={{ color: '#38bdf8' }} />
                <span>Register Operator Account</span>
              </div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
              <label style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Username</label>
              <input
                type="text"
                className="cyber-input"
                placeholder="Enter operator ID"
                value={newUser.username}
                onChange={(e) => onChangeNewUser({ ...newUser, username: e.target.value })}
                required
              />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
              <label style={{ fontSize: '0.75rem', color: '#94a3b8' }}>Operator Role</label>
              <select
                className="cyber-select"
                value={newUser.role}
                onChange={(e) => onChangeNewUser({ ...newUser, role: e.target.value })}
              >
                <option value="Threat Analyst">Threat Analyst</option>
                <option value="Security Operator">Security Operator</option>
                <option value="Administrator">Administrator</option>
              </select>
            </div>

            <button type="submit" className="cyber-btn primary">
              Add Operator
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
