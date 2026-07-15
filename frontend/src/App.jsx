import React, { useState, useEffect } from 'react';
import { 
  ShieldAlert, 
  Activity, 
  User, 
  MapPin, 
  Briefcase, 
  Calendar, 
  TrendingUp, 
  Clock, 
  FileCheck, 
  ShieldAlert as AlertTriangle, 
  CheckCircle, 
  XCircle,
  Play,
  RotateCcw
} from 'lucide-react';
import { 
  AreaChart, 
  Area, 
  BarChart, 
  Bar, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  ResponsiveContainer 
} from 'recharts';

const BACKEND_URL = 'http://localhost:8000';

function App() {
  const [alerts, setAlerts] = useState([]);
  const [selectedUserId, setSelectedUserId] = useState(null);
  const [selectedAlertId, setSelectedAlertId] = useState(null);
  const [userProfile, setUserProfile] = useState(null);
  const [isReplaying, setIsReplaying] = useState(false);
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('open');

  // Fetch recent alerts
  const fetchAlerts = async () => {
    try {
      const response = await fetch(`${BACKEND_URL}/api/alerts/recent`);
      if (response.ok) {
        const data = await response.json();
        setAlerts(data);
      }
    } catch (error) {
      console.error('Error fetching alerts:', error);
    }
  };

  // Poll alerts every 2s
  useEffect(() => {
    fetchAlerts();
    const interval = setInterval(fetchAlerts, 2000);
    return () => clearInterval(interval);
  }, []);

  // Fetch user profile when user changes
  useEffect(() => {
    if (!selectedUserId) return;

    const fetchUserProfile = async () => {
      try {
        const response = await fetch(`${BACKEND_URL}/api/users/${selectedUserId}/profile`);
        if (response.ok) {
          const data = await response.json();
          setUserProfile(data);
        }
      } catch (error) {
        console.error('Error fetching user profile:', error);
      }
    };

    fetchUserProfile();
    const interval = setInterval(fetchUserProfile, 2000);
    return () => clearInterval(interval);
  }, [selectedUserId]);

  const handleStartReplay = async () => {
    setIsReplaying(true);
    try {
      const response = await fetch(`${BACKEND_URL}/demo/replay`, { method: 'POST' });
      if (response.ok) {
        console.log('Replay started');
        // Clear selection to see logs stream in
        setSelectedUserId(null);
        setSelectedAlertId(null);
        setUserProfile(null);
        // Automatically stop replay indicator after 20 seconds
        setTimeout(() => setIsReplaying(false), 20000);
      } else {
        setIsReplaying(false);
      }
    } catch (error) {
      console.error('Error starting replay:', error);
      setIsReplaying(false);
    }
  };

  const handleResolveAlert = async (alertId, decision) => {
    try {
      const response = await fetch(`${BACKEND_URL}/api/alerts/${alertId}/resolve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ decision })
      });
      if (response.ok) {
        // Optimistically update alerts state
        setAlerts(prev => prev.map(a => a.alert_id === alertId ? { ...a, status: decision } : a));
        // If current profile is showing this user, trigger profile refresh
        if (userProfile) {
          setUserProfile(prev => ({
            ...prev,
            alerts: prev.alerts.map(a => a.alert_id === alertId ? { ...a, status: decision } : a)
          }));
        }
      }
    } catch (error) {
      console.error('Error resolving alert:', error);
    }
  };

  // Filter alerts based on UI filters
  const filteredAlerts = alerts.filter(alert => {
    const matchesSeverity = severityFilter === 'ALL' || alert.severity === severityFilter;
    const matchesStatus = statusFilter === 'ALL' || alert.status === statusFilter;
    return matchesSeverity && matchesStatus;
  });

  const getAlertCardClass = (alert) => {
    let classes = 'alert-card';
    if (alert.severity.toLowerCase() === 'high') classes += ' high';
    else if (alert.severity.toLowerCase() === 'medium') classes += ' medium';
    else classes += ' low';

    if (selectedAlertId === alert.alert_id) classes += ' active';
    return classes;
  };

  // Find the currently selected alert from list or profile
  const activeAlert = alerts.find(a => a.alert_id === selectedAlertId) || 
                      (userProfile && userProfile.alerts.find(a => a.alert_id === selectedAlertId));

  return (
    <div className="dashboard">
      {/* Header */}
      <header className="header">
        <div className="logo-section">
          <ShieldAlert className="logo-icon" size={28} />
          <h1 className="logo-text">APEX SHIELD</h1>
          <span className="logo-badge">Insider Threat Control</span>
        </div>
        
        <div className="actions-section">
          <div className="flex items-center gap-2 mr-4">
            <span className="live-indicator"></span>
            <span style={{ fontSize: '0.85rem', color: 'var(--color-low)', fontFamily: 'var(--font-mono)' }}>LIVE ENGINE STATUS</span>
          </div>

          <button 
            className={`btn btn-primary`} 
            onClick={handleStartReplay}
            disabled={isReplaying}
          >
            <Play size={16} />
            {isReplaying ? 'Replaying Stream...' : 'Start Demo Replay'}
          </button>
        </div>
      </header>

      {/* Main Layout */}
      <div className="layout">
        {/* Sidebar Alerts Feed */}
        <aside className="sidebar">
          <div className="section-header">
            <span className="section-title">Security Alert Feed</span>
            <span style={{ fontSize: '0.75rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
              {filteredAlerts.length} Alerts
            </span>
          </div>

          {/* Severity & Status Filters */}
          <div className="filter-tabs">
            <button 
              className={`filter-tab ${severityFilter === 'ALL' ? 'active' : ''}`}
              onClick={() => setSeverityFilter('ALL')}
            >
              All Severity
            </button>
            <button 
              className={`filter-tab ${severityFilter === 'HIGH' ? 'active' : ''}`}
              onClick={() => setSeverityFilter('HIGH')}
            >
              High
            </button>
            <button 
              className={`filter-tab ${severityFilter === 'MEDIUM' ? 'active' : ''}`}
              onClick={() => setSeverityFilter('MEDIUM')}
            >
              Medium
            </button>
          </div>

          <div className="filter-tabs" style={{ paddingTop: 0 }}>
            <button 
              className={`filter-tab ${statusFilter === 'open' ? 'active' : ''}`}
              onClick={() => setStatusFilter('open')}
            >
              Open
            </button>
            <button 
              className={`filter-tab ${statusFilter === 'ALL' ? 'active' : ''}`}
              onClick={() => setStatusFilter('ALL')}
            >
              All Status
            </button>
          </div>

          {/* List of Alert Cards */}
          <div className="alert-list">
            {filteredAlerts.length === 0 ? (
              <div style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '2rem 0' }}>
                No matching security alerts found.
              </div>
            ) : (
              filteredAlerts.map(alert => (
                <div 
                  key={alert.alert_id} 
                  className={getAlertCardClass(alert)}
                  onClick={() => {
                    setSelectedUserId(alert.user_id);
                    setSelectedAlertId(alert.alert_id);
                  }}
                >
                  <div className="alert-card-header">
                    <div>
                      <div className="alert-user">{alert.user_name}</div>
                      <div className="alert-role">{alert.role.toUpperCase()} // ID: {alert.user_id}</div>
                    </div>
                    <span className={`alert-score-badge ${alert.severity.toLowerCase()}`}>
                      {alert.score}
                    </span>
                  </div>
                  <div className="alert-card-time">{alert.timestamp}</div>
                  
                  {/* Inline list of reasons for instant judicial visibility */}
                  <div className="alert-card-reasons">
                    {alert.reasons.map((reason, i) => (
                      <div key={i} className="reason-item">
                        <span className="reason-bullet">•</span>
                        <span>{reason}</span>
                      </div>
                    ))}
                  </div>

                  {alert.status !== 'open' && (
                    <div style={{ marginTop: '0.5rem', display: 'flex', justifyContent: 'flex-end' }}>
                      <span className={`alert-status-badge ${alert.status}`}>
                        {alert.status === 'confirmed_risk' ? 'Confirmed Risk' : 'False Positive'}
                      </span>
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        </aside>

        {/* Main Work Area */}
        <main className="main-content">
          {isReplaying && (
            <div className="replay-streaming-bar">
              <span className="streaming-text">
                <span className="live-indicator"></span>
                STREAMING SIMULATED TELEMETRY FEED INTO WORKER QUEUE...
              </span>
              <span style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                FastAPI workers processing scored alerts in real-time
              </span>
            </div>
          )}

          {userProfile ? (
            <div className="profile-panel">
              {/* User Identity & Baseline baseline metadata */}
              <div className="profile-card">
                <div className="profile-header">
                  <div className="profile-title-group">
                    <span style={{ fontSize: '0.8rem', color: 'var(--accent-cyan)', fontWeight: 600, fontFamily: 'var(--font-mono)' }}>
                      USER 360 PROFILE
                    </span>
                    <h2 className="profile-name">{userProfile.name}</h2>
                    <div className="profile-meta">
                      <span className="flex items-center gap-1"><User size={14} /> ID: {userProfile.user_id}</span>
                      <span className="flex items-center gap-1"><Briefcase size={14} /> Role: {userProfile.role}</span>
                      <span className="flex items-center gap-1"><MapPin size={14} /> Home Branch: {userProfile.home_branch}</span>
                      <span className="flex items-center gap-1"><Calendar size={14} /> Hired: {userProfile.hire_date}</span>
                    </div>
                  </div>

                  <div className="profile-hr-badge">
                    {userProfile.hr && userProfile.hr.disciplinary_flag && (
                      <span className="hr-alert-tag">DISCIPLINARY ESCALATION</span>
                    )}
                    {userProfile.hr && userProfile.hr.resignation_date && (
                      <span className="hr-alert-tag">RESIGNATION INITIATED ({userProfile.hr.resignation_date})</span>
                    )}
                    {userProfile.hr && userProfile.hr.role_change_date && (
                      <span className="hr-tag">ROLE PROMOTION: {userProfile.hr.role_change_date}</span>
                    )}
                  </div>
                </div>

                {/* Case Resolution Control */}
                {activeAlert && (
                  <div style={{ marginTop: '1rem', borderTop: '1px solid var(--border-color)', paddingTop: '1rem' }}>
                    <h3 style={{ fontSize: '0.95rem', fontWeight: 600, marginBottom: '0.5rem', color: 'var(--text-primary)' }}>
                      Triage Open Alert // ID: {activeAlert.alert_id} (Score: {activeAlert.score})
                    </h3>
                    <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                      Audit log events flagged for anomalous sequence patterns. Select resolution category below.
                    </p>
                    
                    <div className="triage-actions">
                      {activeAlert.status === 'open' ? (
                        <>
                          <button 
                            className="btn btn-danger"
                            onClick={() => handleResolveAlert(activeAlert.alert_id, 'confirmed_risk')}
                          >
                            <XCircle size={16} /> Confirm Threat / Confirmed Risk
                          </button>
                          <button 
                            className="btn btn-success"
                            onClick={() => handleResolveAlert(activeAlert.alert_id, 'false_positive')}
                          >
                            <CheckCircle size={16} /> Dismiss / False Positive
                          </button>
                        </>
                      ) : (
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                          <span style={{ fontSize: '0.9rem', color: 'var(--text-secondary)' }}>Status resolved as:</span>
                          <span className={`alert-status-badge ${activeAlert.status}`}>
                            {activeAlert.status === 'confirmed_risk' ? 'Confirmed Risk' : 'False Positive'}
                          </span>
                          <button 
                            className="btn btn-secondary"
                            style={{ padding: '0.2rem 0.5rem', fontSize: '0.75rem', marginLeft: '1rem' }}
                            onClick={() => handleResolveAlert(activeAlert.alert_id, 'open')}
                          >
                            Re-open Case
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </div>

              {/* Graphical Baselines */}
              <div className="charts-grid">
                {/* 30-Day Activity History */}
                <div className="chart-card">
                  <h3 className="chart-title">
                    <TrendingUp size={16} color="var(--accent-cyan)" />
                    30-Day Access Count Baseline
                  </h3>
                  <div style={{ width: '100%', height: 200 }}>
                    <ResponsiveContainer>
                      <AreaChart data={userProfile.daily_activity} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                        <defs>
                          <linearGradient id="colorCount" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="var(--accent-cyan)" stopOpacity={0.4}/>
                            <stop offset="95%" stopColor="var(--accent-cyan)" stopOpacity={0}/>
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="#242936" />
                        <XAxis dataKey="date" stroke="var(--text-muted)" fontSize={10} />
                        <YAxis stroke="var(--text-muted)" fontSize={10} />
                        <Tooltip 
                          contentStyle={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-color)', color: 'var(--text-primary)' }}
                        />
                        <Area type="monotone" dataKey="count" stroke="var(--accent-cyan)" fillOpacity={1} fill="url(#colorCount)" strokeWidth={2} />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                {/* Login Hour Distribution */}
                <div className="chart-card">
                  <h3 className="chart-title">
                    <Clock size={16} color="var(--accent-purple)" />
                    Access Hours Profile (Daily Cumulative)
                  </h3>
                  <div style={{ width: '100%', height: 200 }}>
                    <ResponsiveContainer>
                      <BarChart data={userProfile.hour_distribution} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#242936" />
                        <XAxis dataKey="hour" stroke="var(--text-muted)" fontSize={10} tickFormatter={(tick) => `${tick}:00`} />
                        <YAxis stroke="var(--text-muted)" fontSize={10} />
                        <Tooltip 
                          contentStyle={{ backgroundColor: 'var(--bg-card)', borderColor: 'var(--border-color)', color: 'var(--text-primary)' }}
                        />
                        <Bar dataKey="count" fill="var(--accent-purple)" radius={[4, 4, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>

              {/* Timeline of All Logged Alerts */}
              <div className="profile-card">
                <h3 style={{ fontSize: '1rem', fontWeight: 600, marginBottom: '1rem', color: 'var(--text-primary)' }}>
                  Anomalous Alert History
                </h3>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                  {userProfile.alerts.length === 0 ? (
                    <div style={{ fontSize: '0.85rem', color: 'var(--text-muted)' }}>
                      No historic alerts reported for this user.
                    </div>
                  ) : (
                    userProfile.alerts.map(alt => (
                      <div 
                        key={alt.alert_id} 
                        style={{ 
                          border: '1px solid var(--border-color)', 
                          borderRadius: '6px', 
                          padding: '0.75rem 1rem',
                          background: alt.alert_id === selectedAlertId ? 'rgba(0, 242, 254, 0.05)' : 'transparent',
                          borderColor: alt.alert_id === selectedAlertId ? 'rgba(0, 242, 254, 0.3)' : 'var(--border-color)'
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.25rem' }}>
                          <span style={{ fontSize: '0.9rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                            Alert {alt.alert_id} (Score: {alt.score})
                          </span>
                          <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                            {alt.timestamp}
                          </span>
                        </div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', marginTop: '0.25rem' }}>
                          {alt.reasons.map((r, i) => (
                            <span 
                              key={i} 
                              style={{ 
                                fontSize: '0.75rem', 
                                padding: '0.1rem 0.4rem', 
                                borderRadius: '4px', 
                                background: 'rgba(255,255,255,0.05)', 
                                color: 'var(--text-secondary)' 
                              }}
                            >
                              {r}
                            </span>
                          ))}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          ) : (
            <div className="welcome-panel">
              <Activity className="welcome-icon" size={60} />
              <h2 className="welcome-title">Apex Shield Control Room</h2>
              <p className="welcome-desc">
                Select an employee alert card from the security alert feed to analyze threat telemetry metrics, inspect rule violations, and assess baseline behavioral graphs.
              </p>
              
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.5rem', width: '100%', maxWidth: '700px', marginTop: '1.5rem' }}>
                <div style={{ padding: '1rem', background: 'var(--bg-card)', border: '1px solid var(--border-color)', borderRadius: '8px', textAlign: 'left' }}>
                  <h4 style={{ color: 'var(--accent-cyan)', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.5rem', fontFamily: 'var(--font-mono)' }}>
                    FUSION DETECTION METHODOLOGY
                  </h4>
                  <ul style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', paddingLeft: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                    <li><b>Pillar 1:</b> IsolationForest + Time & Missing Ticket Heuristics</li>
                    <li><b>Pillar 2:</b> Physical Badge vs Digital IP Branch Match</li>
                    <li><b>Pillar 3:</b> Bipartite Graph Target-Account Deviation</li>
                    <li><b>Pillar 4:</b> Role Centroid Peer Cluster Euclidean Deviation</li>
                    <li><b>Pillar 5:</b> HR Profile Resignation/Disciplinary Multipliers</li>
                  </ul>
                </div>

                <div style={{ padding: '1rem', background: 'var(--bg-card)', border: '1px solid var(--border-color)', borderRadius: '8px', textAlign: 'left' }}>
                  <h4 style={{ color: 'var(--accent-purple)', fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.5rem', fontFamily: 'var(--font-mono)' }}>
                    SYSTEM FEATURES
                  </h4>
                  <ul style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', paddingLeft: '1.25rem', display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
                    <li><b>Reactive Workers:</b> 4 background uvicorn asyncio worker threads</li>
                    <li><b>Reproducible Demography:</b> SQLite data generated via Faker</li>
                    <li><b>Direct Resolution:</b> Audit triage buttons to tag confirmed risks</li>
                    <li><b>Live Stream Replay:</b> Simulation of streaming telemetry logs</li>
                  </ul>
                </div>
              </div>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
