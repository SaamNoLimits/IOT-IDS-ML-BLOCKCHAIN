import React, { useState, useEffect } from 'react';

interface Block {
  id: number;
  hash: string;
  previousHash: string;
  timestamp: string;
  data: {
    attackId: string;
    sourceIp: string;
    destinationIp: string;
    attackType: string;
    severity: string;
    confidence: number;
    packetSize: number;
    protocol: string;
    verified: boolean;
    timestamp: string;
  };
  nonce: number;
  merkleRoot: string;
  difficulty: number;
  size: number;
}

interface BlockchainStats {
  totalBlocks: number;
  totalTransactions: number;
  verifiedBlocks: number;
  hashRate: string;
  avgBlockTime: string;
  networkNodes: number;
  lastBlockTime: string;
  chainIntegrity: number;
  difficulty: number;
  pendingTransactions: number;
}

const Blockchain: React.FC = () => {
  const [blocks, setBlocks] = useState<Block[]>([]);
  const [stats, setStats] = useState<BlockchainStats>({
    totalBlocks: 0,
    totalTransactions: 0,
    verifiedBlocks: 0,
    hashRate: '0 H/s',
    avgBlockTime: '0s',
    networkNodes: 3,
    lastBlockTime: '',
    chainIntegrity: 100,
    difficulty: 1,
    pendingTransactions: 0
  });
  const [isLoading, setIsLoading] = useState(true);
  const [selectedBlock, setSelectedBlock] = useState<Block | null>(null);

  useEffect(() => {
    // Fetch real blockchain data
    fetchBlockchainData();
    fetchBlockchainStats();
    
    const interval = setInterval(() => {
      fetchBlockchainStats();
    }, 5000);

    return () => clearInterval(interval);
  }, []);

  const fetchBlockchainData = async () => {
    try {
      const response = await fetch('/api/blockchain/blocks');
      const data = await response.json();
      setBlocks(data.blocks || []);
      setIsLoading(false);
    } catch (error) {
      console.error('Error fetching blockchain data:', error);
      // Fallback to mock data if API fails
      generateMockBlockchain();
    }
  };

  const fetchBlockchainStats = async () => {
    try {
      const response = await fetch('/api/blockchain/stats');
      const data = await response.json();
      setStats({
        totalBlocks: data.totalBlocks || 0,
        totalTransactions: data.totalTransactions || 0,
        verifiedBlocks: data.verifiedBlocks || 0,
        hashRate: data.hashRate || '0 H/s',
        avgBlockTime: data.avgBlockTime || '0s',
        networkNodes: data.networkNodes || 0,
        lastBlockTime: data.lastBlockTime || '',
        chainIntegrity: data.chainIntegrity || 100,
        difficulty: data.difficulty || 1,
        pendingTransactions: data.pendingTransactions || 0
      });
    } catch (error) {
      console.error('Error fetching blockchain stats:', error);
    }
  };

  const generateMockBlockchain = () => {
    const mockBlocks: Block[] = [];
    const attackTypes = ['DDoS', 'Malware', 'Brute Force', 'SQL Injection', 'XSS', 'Port Scan'];
    const severities = ['Low', 'Medium', 'High', 'Critical'];
    
    for (let i = 0; i < 10; i++) {
      const block: Block = {
        id: i + 1,
        hash: generateHash(),
        previousHash: i === 0 ? '0000000000000000' : generateHash(),
        timestamp: new Date(Date.now() - (i * 600000)).toISOString(),
        data: {
          attackId: `ATK-${String(Math.floor(Math.random() * 10000)).padStart(4, '0')}`,
          sourceIp: `192.168.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
          destinationIp: `10.0.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
          attackType: attackTypes[Math.floor(Math.random() * attackTypes.length)],
          severity: severities[Math.floor(Math.random() * severities.length)],
          confidence: Math.random() * 0.4 + 0.6,
          packetSize: Math.floor(Math.random() * 1500) + 64,
          protocol: ['TCP', 'UDP', 'ICMP'][Math.floor(Math.random() * 3)],
          verified: Math.random() > 0.1,
          timestamp: new Date(Date.now() - (i * 600000)).toISOString()
        },
        nonce: Math.floor(Math.random() * 1000000),
        merkleRoot: generateHash().substring(0, 16),
        difficulty: Math.floor(Math.random() * 4) + 1,
        size: Math.floor(Math.random() * 500) + 200
      };
      mockBlocks.unshift(block);
    }

    setBlocks(mockBlocks);
    setStats({
      totalBlocks: mockBlocks.length,
      totalTransactions: mockBlocks.length * 3,
      verifiedBlocks: mockBlocks.filter(b => b.data.verified).length,
      hashRate: `${(Math.random() * 1000 + 500).toFixed(1)} H/s`,
      avgBlockTime: `${(Math.random() * 30 + 10).toFixed(1)}s`,
      networkNodes: 3,
      lastBlockTime: mockBlocks[0]?.timestamp || '',
      chainIntegrity: 100,
      difficulty: Math.floor(Math.random() * 4) + 1,
      pendingTransactions: Math.floor(Math.random() * 5)
    });
    setIsLoading(false);
  };

  const generateHash = (): string => {
    return Array.from({ length: 16 }, () => 
      Math.floor(Math.random() * 16).toString(16)
    ).join('');
  };

  const getSeverityColor = (severity: string): string => {
    switch (severity.toLowerCase()) {
      case 'critical': return '#dc2626';
      case 'high': return '#ea580c';
      case 'medium': return '#d97706';
      case 'low': return '#059669';
      default: return '#64748b';
    }
  };

  const formatTimestamp = (timestamp: string): string => {
    return new Date(timestamp).toLocaleString();
  };

  if (isLoading) {
    return (
      <div className="content-section active">
        <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', height: '400px' }}>
          <i className="fas fa-spinner fa-spin" style={{ fontSize: '3rem', color: '#3b82f6' }}></i>
        </div>
      </div>
    );
  }

  return (
    <div className="content-section active">
      {/* Blockchain Stats */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '1rem', marginBottom: '2rem' }}>
        <div className="stat-card">
          <div className="stat-value">{stats.totalBlocks}</div>
          <div className="stat-label">Total Blocks</div>
          <i className="fas fa-cube stat-icon"></i>
        </div>
        <div className="stat-card">
          <div className="stat-value">{stats.verifiedBlocks}</div>
          <div className="stat-label">Verified Blocks</div>
          <i className="fas fa-check-circle stat-icon"></i>
        </div>
        <div className="stat-card">
          <div className="stat-value">{stats.totalTransactions}</div>
          <div className="stat-label">Transactions</div>
          <i className="fas fa-exchange-alt stat-icon"></i>
        </div>
        <div className="stat-card">
          <div className="stat-value">{stats.hashRate}</div>
          <div className="stat-label">Hash Rate</div>
          <i className="fas fa-microchip stat-icon"></i>
        </div>
        <div className="stat-card">
          <div className="stat-value">{stats.avgBlockTime}</div>
          <div className="stat-label">Avg Block Time</div>
          <i className="fas fa-clock stat-icon"></i>
        </div>
        <div className="stat-card">
          <div className="stat-value">{stats.difficulty}</div>
          <div className="stat-label">Difficulty</div>
          <i className="fas fa-cog stat-icon"></i>
        </div>
        <div className="stat-card">
          <div className="stat-value">{stats.chainIntegrity.toFixed(1)}%</div>
          <div className="stat-label">Chain Integrity</div>
          <i className="fas fa-shield-alt stat-icon"></i>
        </div>
        <div className="stat-card">
          <div className="stat-value">{stats.pendingTransactions}</div>
          <div className="stat-label">Pending</div>
          <i className="fas fa-hourglass-half stat-icon"></i>
        </div>
      </div>

      {/* Blockchain Visualization */}
      <div className="chart-container">
        <div className="chart-header">
          <div className="chart-title">
            <i className="fas fa-link"></i>
            Security Event Blockchain
          </div>
          <div>
            <button className="btn btn-primary" onClick={() => { fetchBlockchainData(); fetchBlockchainStats(); }}>
              <i className="fas fa-sync"></i>
              Refresh Chain
            </button>
          </div>
        </div>

        <div style={{ padding: '1.5rem' }}>
          {/* Blockchain Chain Visualization */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', maxHeight: '600px', overflowY: 'auto' }}>
            {blocks.map((block, index) => (
              <div key={block.id} style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                {/* Block */}
                <div 
                  style={{
                    border: '2px solid #3b82f6',
                    borderRadius: '8px',
                    padding: '1rem',
                    backgroundColor: selectedBlock?.id === block.id ? '#eff6ff' : 'white',
                    cursor: 'pointer',
                    minWidth: '300px',
                    transition: 'all 0.3s ease'
                  }}
                  onClick={() => setSelectedBlock(selectedBlock?.id === block.id ? null : block)}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem' }}>
                    <strong style={{ color: '#1e293b' }}>Block #{block.id}</strong>
                    <span 
                      style={{ 
                        padding: '0.25rem 0.5rem', 
                        borderRadius: '4px', 
                        fontSize: '0.75rem',
                        backgroundColor: getSeverityColor(block.data.severity),
                        color: 'white'
                      }}
                    >
                      {block.data.severity}
                    </span>
                  </div>
                  <div style={{ fontSize: '0.875rem', color: '#64748b' }}>
                    <div><strong>Hash:</strong> {block.hash}</div>
                    <div><strong>Attack:</strong> {block.data.attackType}</div>
                    <div><strong>Source:</strong> {block.data.sourceIp} → {block.data.destinationIp}</div>
                    <div><strong>Protocol:</strong> {block.data.protocol} | <strong>Size:</strong> {block.data.packetSize}B</div>
                    <div><strong>Confidence:</strong> {(block.data.confidence * 100).toFixed(1)}%</div>
                    <div><strong>Time:</strong> {formatTimestamp(block.timestamp)}</div>
                  </div>
                  {block.data.verified && (
                    <div style={{ marginTop: '0.5rem', color: '#059669', fontSize: '0.875rem' }}>
                      <i className="fas fa-check-circle"></i> Verified
                    </div>
                  )}
                </div>

                {/* Connection Arrow */}
                {index < blocks.length - 1 && (
                  <div style={{ display: 'flex', alignItems: 'center', color: '#3b82f6' }}>
                    <i className="fas fa-arrow-down" style={{ fontSize: '1.5rem' }}></i>
                  </div>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Block Details Modal */}
      {selectedBlock && (
        <div style={{
          position: 'fixed',
          top: 0,
          left: 0,
          right: 0,
          bottom: 0,
          backgroundColor: 'rgba(0, 0, 0, 0.5)',
          display: 'flex',
          justifyContent: 'center',
          alignItems: 'center',
          zIndex: 1000
        }}>
          <div style={{
            backgroundColor: 'white',
            borderRadius: '8px',
            padding: '2rem',
            maxWidth: '600px',
            width: '90%',
            maxHeight: '80vh',
            overflowY: 'auto'
          }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
              <h3 style={{ margin: 0, color: '#1e293b' }}>Block #{selectedBlock.id} Details</h3>
              <button 
                onClick={() => setSelectedBlock(null)}
                style={{ background: 'none', border: 'none', fontSize: '1.5rem', cursor: 'pointer', color: '#64748b' }}
              >
                <i className="fas fa-times"></i>
              </button>
            </div>
            
            <div style={{ display: 'grid', gap: '1rem' }}>
              <div>
                <strong>Block Hash:</strong>
                <div style={{ fontFamily: 'monospace', backgroundColor: '#f8fafc', padding: '0.5rem', borderRadius: '4px', marginTop: '0.25rem' }}>
                  {selectedBlock.hash}
                </div>
              </div>
              
              <div>
                <strong>Previous Hash:</strong>
                <div style={{ fontFamily: 'monospace', backgroundColor: '#f8fafc', padding: '0.5rem', borderRadius: '4px', marginTop: '0.25rem' }}>
                  {selectedBlock.previousHash}
                </div>
              </div>
              
              <div>
                <strong>Timestamp:</strong>
                <div style={{ marginTop: '0.25rem' }}>{formatTimestamp(selectedBlock.timestamp)}</div>
              </div>
              
              <div>
                <strong>Nonce:</strong>
                <div style={{ marginTop: '0.25rem' }}>{selectedBlock.nonce}</div>
              </div>
              
              <div>
                <strong>Attack Data:</strong>
                <div style={{ backgroundColor: '#f8fafc', padding: '1rem', borderRadius: '4px', marginTop: '0.25rem' }}>
                  <div><strong>Attack ID:</strong> {selectedBlock.data.attackId}</div>
                  <div><strong>Source IP:</strong> {selectedBlock.data.sourceIp}</div>
                  <div><strong>Attack Type:</strong> {selectedBlock.data.attackType}</div>
                  <div><strong>Severity:</strong> 
                    <span style={{ 
                      marginLeft: '0.5rem',
                      padding: '0.25rem 0.5rem', 
                      borderRadius: '4px', 
                      fontSize: '0.875rem',
                      backgroundColor: getSeverityColor(selectedBlock.data.severity),
                      color: 'white'
                    }}>
                      {selectedBlock.data.severity}
                    </span>
                  </div>
                  <div><strong>Verified:</strong> 
                    {selectedBlock.data.verified ? (
                      <span style={{ color: '#059669', marginLeft: '0.5rem' }}>
                        <i className="fas fa-check-circle"></i> Yes
                      </span>
                    ) : (
                      <span style={{ color: '#dc2626', marginLeft: '0.5rem' }}>
                        <i className="fas fa-times-circle"></i> No
                      </span>
                    )}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default Blockchain;
