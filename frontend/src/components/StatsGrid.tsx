import React from 'react';

interface StatsGridProps {
  stats: {
    total_packets: number;
    attacks_detected: number;
    benign_traffic: number;
  };
  detectionRate: string;
}

const StatsGrid: React.FC<StatsGridProps> = ({ stats, detectionRate }) => {
  const statCards = [
    {
      title: 'Total Packets',
      value: stats.total_packets.toLocaleString(),
      icon: 'fas fa-network-wired',
      type: 'info',
      change: 'Real-time',
      changeType: 'positive'
    },
    {
      title: 'Attacks Detected',
      value: stats.attacks_detected.toLocaleString(),
      icon: 'fas fa-exclamation-triangle',
      type: 'warning',
      change: '+12% from yesterday',
      changeType: 'negative'
    },
    {
      title: 'Benign Traffic',
      value: stats.benign_traffic.toLocaleString(),
      icon: 'fas fa-check-circle',
      type: 'success',
      change: '-5% from yesterday',
      changeType: 'positive'
    },
    {
      title: 'Detection Rate',
      value: `${detectionRate}%`,
      icon: 'fas fa-percentage',
      type: 'info',
      change: '+2.1% accuracy',
      changeType: 'positive'
    }
  ];

  return (
    <div className="stats-grid">
      {statCards.map((card, index) => (
        <div key={index} className={`stat-card ${card.type}`}>
          <div className="stat-header">
            <div className="stat-title">{card.title}</div>
            <div className="stat-icon">
              <i className={card.icon}></i>
            </div>
          </div>
          <div className="stat-value">{card.value}</div>
          <div className={`stat-change ${card.changeType}`}>
            <i className={`fas fa-arrow-${card.changeType === 'positive' ? 'up' : 'down'}`}></i>
            <span>{card.change}</span>
          </div>
        </div>
      ))}
    </div>
  );
};

export default StatsGrid;
