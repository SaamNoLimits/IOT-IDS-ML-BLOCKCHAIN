import React from 'react';

interface AttackEvent {
  timestamp: string;
  attack_type: string;
  confidence: number;
  severity: string;
  source_ip: string;
  destination_ip: string;
  protocol: string;
}

interface AttackFeedProps {
  attacks: AttackEvent[];
}

const AttackFeed: React.FC<AttackFeedProps> = ({ attacks }) => {
  const getSeverityClass = (severity: string) => {
    return severity.toLowerCase();
  };

  const formatTime = (timestamp: string) => {
    return new Date(timestamp).toLocaleTimeString();
  };

  const clearFeed = () => {
    // This would typically clear the feed or reset it
    console.log('Clear feed requested');
  };

  return (
    <div className="attack-feed">
      <div className="feed-header">
        <div className="chart-title">Live Attack Feed</div>
        <div>
          <button className="btn btn-secondary" onClick={clearFeed}>
            <i className="fas fa-trash"></i>
            Clear
          </button>
        </div>
      </div>
      <div id="attack-feed">
        {attacks.map((attack, index) => (
          <div key={index} className={`attack-item ${getSeverityClass(attack.severity)}`}>
            <div className="attack-header">
              <div className="attack-type">{attack.attack_type}</div>
              <div className="attack-time">{formatTime(attack.timestamp)}</div>
            </div>
            <div className="attack-details">
              <div>
                <strong>Source:</strong> {attack.source_ip} → <strong>Dest:</strong> {attack.destination_ip}
              </div>
              <div>
                <strong>Protocol:</strong> {attack.protocol} | 
                <strong> Confidence:</strong> {(attack.confidence * 100).toFixed(1)}% |
                <span className={`severity-badge severity-${getSeverityClass(attack.severity)}`}>
                  {attack.severity}
                </span>
              </div>
            </div>
          </div>
        ))}
        {attacks.length === 0 && (
          <div className="attack-item">
            <div className="attack-details">No recent attacks detected</div>
          </div>
        )}
      </div>
    </div>
  );
};

export default AttackFeed;
