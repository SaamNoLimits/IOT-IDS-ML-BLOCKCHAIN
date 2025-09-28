import React, { useEffect, useState } from 'react';
import StatsGrid from './StatsGrid';
import AttackChart from './AttackChart';
import AttackFeed from './AttackFeed';

interface DashboardStats {
  total_packets: number;
  attacks_detected: number;
  benign_traffic: number;
  attack_types: { [key: string]: number };
}

interface AttackEvent {
  timestamp: string;
  attack_type: string;
  confidence: number;
  severity: string;
  source_ip: string;
  destination_ip: string;
  protocol: string;
}

const Dashboard: React.FC = () => {
  const [stats, setStats] = useState<DashboardStats>({
    total_packets: 0,
    attacks_detected: 0,
    benign_traffic: 0,
    attack_types: {}
  });
  const [attackHistory, setAttackHistory] = useState<AttackEvent[]>([]);

  useEffect(() => {
    // Fetch initial stats
    fetchStats();
    fetchHistory();

    // Set up real-time updates
    const statsInterval = setInterval(fetchStats, 5000);
    const historyInterval = setInterval(fetchHistory, 3000);

    return () => {
      clearInterval(statsInterval);
      clearInterval(historyInterval);
    };
  }, []);

  const fetchStats = async () => {
    try {
      const response = await fetch('/api/stats');
      const data = await response.json();
      setStats(data);
    } catch (error) {
      console.error('Error fetching stats:', error);
    }
  };

  const fetchHistory = async () => {
    try {
      const response = await fetch('/api/history?limit=20');
      const data = await response.json();
      setAttackHistory(data);
    } catch (error) {
      console.error('Error fetching history:', error);
    }
  };

  const detectionRate = stats.total_packets > 0 
    ? ((stats.attacks_detected / stats.total_packets) * 100).toFixed(1)
    : '0';

  return (
    <div id="dashboard" className="content-section active">
      <StatsGrid 
        stats={stats}
        detectionRate={detectionRate}
      />
      
      <div className="main-grid">
        <AttackChart attackTypes={stats.attack_types} />
        <AttackFeed attacks={attackHistory} />
      </div>
    </div>
  );
};

export default Dashboard;
