import React, { useState, useEffect } from 'react';

interface DatabaseStats {
  total_packets: number;
  attacks_detected: number;
  benign_traffic: number;
  attack_types: { [key: string]: number };
  recent_24h: number;
}

interface AttackRecord {
  timestamp: string;
  attack_type: string;
  confidence: number;
  severity: string;
  source_ip: string;
  destination_ip: string;
  protocol: string;
}

const Database: React.FC = () => {
  const [dbStats, setDbStats] = useState<DatabaseStats | null>(null);
  const [queryResults, setQueryResults] = useState<AttackRecord[]>([]);
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    fetchDatabaseStats();
  }, []);

  const fetchDatabaseStats = async () => {
    try {
      const response = await fetch('/api/database/stats');
      const data = await response.json();
      setDbStats(data);
    } catch (error) {
      console.error('Error fetching database stats:', error);
    }
  };

  const queryDatabase = async () => {
    if (!startDate || !endDate) {
      alert('Please select both start and end dates');
      return;
    }

    setLoading(true);
    try {
      const response = await fetch(`/api/attacks/date-range?start_date=${startDate}&end_date=${endDate}`);
      const data = await response.json();
      setQueryResults(data);
    } catch (error) {
      console.error('Error querying database:', error);
      alert('Error querying database');
    } finally {
      setLoading(false);
    }
  };

  const exportData = async () => {
    try {
      const response = await fetch(`/api/attacks/date-range?start_date=${startDate}&end_date=${endDate}`);
      const data = await response.json();
      
      // Convert to CSV
      const csvContent = [
        ['Timestamp', 'Attack Type', 'Severity', 'Source IP', 'Destination IP', 'Protocol', 'Confidence'].join(','),
        ...data.map((record: AttackRecord) => [
          record.timestamp,
          record.attack_type,
          record.severity,
          record.source_ip,
          record.destination_ip,
          record.protocol,
          record.confidence.toFixed(3)
        ].join(','))
      ].join('\n');

      const blob = new Blob([csvContent], { type: 'text/csv' });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `attacks_${startDate}_to_${endDate}.csv`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch (error) {
      console.error('Error exporting data:', error);
      alert('Error exporting data');
    }
  };

  const clearOldRecords = async () => {
    if (!confirm('Are you sure you want to clear old records? This action cannot be undone.')) {
      return;
    }

    try {
      const response = await fetch('/api/database/clear-old?days=30');
      const data = await response.json();
      alert(data.message);
      fetchDatabaseStats();
    } catch (error) {
      console.error('Error clearing records:', error);
      alert('Error clearing records');
    }
  };

  return (
    <div id="database" className="content-section">
      <div className="database-controls">
        <div className="control-card">
          <div className="control-title">Query Database</div>
          <div className="form-group">
            <label className="form-label">Start Date</label>
            <input 
              type="date" 
              className="form-input" 
              value={startDate}
              onChange={(e) => setStartDate(e.target.value)}
            />
          </div>
          <div className="form-group">
            <label className="form-label">End Date</label>
            <input 
              type="date" 
              className="form-input" 
              value={endDate}
              onChange={(e) => setEndDate(e.target.value)}
            />
          </div>
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <button className="btn btn-primary" onClick={queryDatabase} disabled={loading}>
              <i className="fas fa-search"></i>
              {loading ? 'Querying...' : 'Query'}
            </button>
            <button className="btn btn-secondary" onClick={exportData} disabled={!queryResults.length}>
              <i className="fas fa-download"></i>
              Export CSV
            </button>
          </div>
        </div>

        <div className="control-card">
          <div className="control-title">Database Statistics</div>
          {dbStats ? (
            <div>
              <p><strong>Total Records:</strong> {dbStats.total_packets.toLocaleString()}</p>
              <p><strong>Attack Records:</strong> {dbStats.attacks_detected.toLocaleString()}</p>
              <p><strong>Benign Records:</strong> {dbStats.benign_traffic.toLocaleString()}</p>
              <p><strong>Last 24h:</strong> {dbStats.recent_24h.toLocaleString()}</p>
              <div style={{ marginTop: '1rem' }}>
                <strong>Attack Types:</strong>
                <ul style={{ marginTop: '0.5rem', paddingLeft: '1rem' }}>
                  {Object.entries(dbStats.attack_types).map(([type, count]) => (
                    <li key={type}>{type}: {count}</li>
                  ))}
                </ul>
              </div>
            </div>
          ) : (
            <p>Loading statistics...</p>
          )}
          <div style={{ marginTop: '1rem', display: 'flex', gap: '0.5rem' }}>
            <button className="btn btn-secondary" onClick={fetchDatabaseStats}>
              <i className="fas fa-refresh"></i>
              Refresh
            </button>
            <button className="btn btn-danger" onClick={clearOldRecords}>
              <i className="fas fa-trash"></i>
              Clear Old
            </button>
          </div>
        </div>
      </div>

      {queryResults.length > 0 && (
        <div className="control-card" style={{ marginTop: '2rem' }}>
          <div className="control-title">Query Results ({queryResults.length} records)</div>
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Attack Type</th>
                  <th>Severity</th>
                  <th>Source IP</th>
                  <th>Destination IP</th>
                  <th>Protocol</th>
                  <th>Confidence</th>
                </tr>
              </thead>
              <tbody>
                {queryResults.slice(0, 100).map((record, index) => (
                  <tr key={index}>
                    <td>{new Date(record.timestamp).toLocaleString()}</td>
                    <td>{record.attack_type}</td>
                    <td>
                      <span className={`severity-badge severity-${record.severity.toLowerCase()}`}>
                        {record.severity}
                      </span>
                    </td>
                    <td>{record.source_ip}</td>
                    <td>{record.destination_ip}</td>
                    <td>{record.protocol}</td>
                    <td>{(record.confidence * 100).toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {queryResults.length > 100 && (
              <p style={{ marginTop: '1rem', color: '#64748b' }}>
                Showing first 100 results of {queryResults.length} total records.
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

export default Database;
