import React, { useState, useEffect } from 'react';

interface Rule {
  id: string;
  name: string;
  description: string;
  condition: string;
  action: string;
  severity: string;
  enabled: boolean;
  created_at: string;
  triggered_count: number;
}

const Rules: React.FC = () => {
  const [rules, setRules] = useState<Rule[]>([]);
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [newRule, setNewRule] = useState({
    name: '',
    description: '',
    condition: '',
    action: 'alert',
    severity: 'medium'
  });

  useEffect(() => {
    loadRules();
  }, []);

  const loadRules = () => {
    // Mock data - in real app, fetch from API
    const mockRules: Rule[] = [
      {
        id: '1',
        name: 'High Traffic Volume',
        description: 'Detect when packet rate exceeds 1000 packets/second',
        condition: 'packet_rate > 1000',
        action: 'alert',
        severity: 'high',
        enabled: true,
        created_at: '2025-09-19T10:00:00Z',
        triggered_count: 45
      },
      {
        id: '2',
        name: 'Suspicious IP Range',
        description: 'Alert on traffic from known malicious IP ranges',
        condition: 'source_ip in malicious_ips',
        action: 'block',
        severity: 'critical',
        enabled: true,
        created_at: '2025-09-19T09:30:00Z',
        triggered_count: 12
      },
      {
        id: '3',
        name: 'Port Scan Detection',
        description: 'Detect port scanning attempts',
        condition: 'unique_ports > 50 AND time_window < 60',
        action: 'alert',
        severity: 'medium',
        enabled: false,
        created_at: '2025-09-19T08:15:00Z',
        triggered_count: 8
      },
      {
        id: '4',
        name: 'DDoS Pattern',
        description: 'Identify potential DDoS attacks',
        condition: 'connection_rate > 500 AND source_diversity < 0.1',
        action: 'block',
        severity: 'critical',
        enabled: true,
        created_at: '2025-09-18T16:20:00Z',
        triggered_count: 23
      }
    ];
    setRules(mockRules);
  };

  const toggleRule = (ruleId: string) => {
    setRules(rules.map(rule => 
      rule.id === ruleId 
        ? { ...rule, enabled: !rule.enabled }
        : rule
    ));
  };

  const deleteRule = (ruleId: string) => {
    if (confirm('Are you sure you want to delete this rule?')) {
      setRules(rules.filter(rule => rule.id !== ruleId));
    }
  };

  const createRule = () => {
    if (!newRule.name || !newRule.condition) {
      alert('Please fill in required fields');
      return;
    }

    const rule: Rule = {
      id: Date.now().toString(),
      ...newRule,
      enabled: true,
      created_at: new Date().toISOString(),
      triggered_count: 0
    };

    setRules([...rules, rule]);
    setNewRule({
      name: '',
      description: '',
      condition: '',
      action: 'alert',
      severity: 'medium'
    });
    setShowCreateForm(false);
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case 'critical': return '#dc2626';
      case 'high': return '#ea580c';
      case 'medium': return '#d97706';
      case 'low': return '#059669';
      default: return '#64748b';
    }
  };

  return (
    <div id="rules" className="content-section">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '2rem' }}>
        <h2 style={{ fontSize: '1.5rem', fontWeight: '600', color: '#1e293b' }}>Detection Rules</h2>
        <button 
          className="btn btn-primary" 
          onClick={() => setShowCreateForm(!showCreateForm)}
        >
          <i className="fas fa-plus"></i>
          Create Rule
        </button>
      </div>

      {showCreateForm && (
        <div className="control-card" style={{ marginBottom: '2rem' }}>
          <div className="control-title">Create New Rule</div>
          <div className="form-group">
            <label className="form-label">Rule Name *</label>
            <input 
              type="text" 
              className="form-input"
              value={newRule.name}
              onChange={(e) => setNewRule({...newRule, name: e.target.value})}
              placeholder="Enter rule name"
            />
          </div>
          <div className="form-group">
            <label className="form-label">Description</label>
            <textarea 
              className="form-input"
              rows={3}
              value={newRule.description}
              onChange={(e) => setNewRule({...newRule, description: e.target.value})}
              placeholder="Describe what this rule detects"
            />
          </div>
          <div className="form-group">
            <label className="form-label">Condition *</label>
            <input 
              type="text" 
              className="form-input"
              value={newRule.condition}
              onChange={(e) => setNewRule({...newRule, condition: e.target.value})}
              placeholder="e.g., packet_rate > 1000"
            />
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
            <div className="form-group">
              <label className="form-label">Action</label>
              <select 
                className="form-input"
                value={newRule.action}
                onChange={(e) => setNewRule({...newRule, action: e.target.value})}
              >
                <option value="alert">Alert</option>
                <option value="block">Block</option>
                <option value="log">Log Only</option>
              </select>
            </div>
            <div className="form-group">
              <label className="form-label">Severity</label>
              <select 
                className="form-input"
                value={newRule.severity}
                onChange={(e) => setNewRule({...newRule, severity: e.target.value})}
              >
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', marginTop: '1rem' }}>
            <button className="btn btn-primary" onClick={createRule}>
              <i className="fas fa-save"></i>
              Create Rule
            </button>
            <button className="btn btn-secondary" onClick={() => setShowCreateForm(false)}>
              <i className="fas fa-times"></i>
              Cancel
            </button>
          </div>
        </div>
      )}

      <div className="rules-grid">
        {rules.map((rule) => (
          <div key={rule.id} className="rule-item">
            <div className="rule-header">
              <div>
                <div className="rule-name">{rule.name}</div>
                <div style={{ 
                  display: 'inline-block', 
                  padding: '0.25rem 0.5rem', 
                  borderRadius: '4px', 
                  fontSize: '0.75rem', 
                  fontWeight: '600',
                  backgroundColor: getSeverityColor(rule.severity) + '20',
                  color: getSeverityColor(rule.severity),
                  marginTop: '0.25rem'
                }}>
                  {rule.severity.toUpperCase()}
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <span className={`rule-status ${rule.enabled ? 'active' : 'inactive'}`}>
                  {rule.enabled ? 'Active' : 'Inactive'}
                </span>
                <button 
                  className="btn btn-secondary"
                  style={{ padding: '0.25rem 0.5rem', fontSize: '0.75rem' }}
                  onClick={() => toggleRule(rule.id)}
                >
                  {rule.enabled ? 'Disable' : 'Enable'}
                </button>
              </div>
            </div>
            
            <div className="rule-description">{rule.description}</div>
            
            <div style={{ 
              background: '#f8fafc', 
              padding: '0.75rem', 
              borderRadius: '6px', 
              marginBottom: '1rem',
              fontFamily: 'monospace',
              fontSize: '0.875rem'
            }}>
              <strong>Condition:</strong> {rule.condition}
            </div>
            
            <div style={{ 
              display: 'grid', 
              gridTemplateColumns: 'repeat(3, 1fr)', 
              gap: '1rem',
              marginBottom: '1rem',
              fontSize: '0.875rem',
              color: '#64748b'
            }}>
              <div>
                <strong>Action:</strong> {rule.action}
              </div>
              <div>
                <strong>Triggered:</strong> {rule.triggered_count} times
              </div>
              <div>
                <strong>Created:</strong> {new Date(rule.created_at).toLocaleDateString()}
              </div>
            </div>
            
            <div className="rule-actions">
              <button className="btn btn-secondary">
                <i className="fas fa-edit"></i>
                Edit
              </button>
              <button className="btn btn-secondary">
                <i className="fas fa-copy"></i>
                Clone
              </button>
              <button className="btn btn-danger" onClick={() => deleteRule(rule.id)}>
                <i className="fas fa-trash"></i>
                Delete
              </button>
            </div>
          </div>
        ))}
      </div>

      {rules.length === 0 && (
        <div style={{ 
          textAlign: 'center', 
          padding: '3rem', 
          color: '#64748b' 
        }}>
          <i className="fas fa-cogs" style={{ fontSize: '3rem', marginBottom: '1rem' }}></i>
          <h3>No Rules Configured</h3>
          <p>Create your first detection rule to start monitoring for specific threats.</p>
        </div>
      )}
    </div>
  );
};

export default Rules;
