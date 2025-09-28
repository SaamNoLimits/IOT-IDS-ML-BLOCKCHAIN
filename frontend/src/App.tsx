import React, { useState, useEffect } from 'react';
import Header from './components/Header';
import Navigation from './components/Navigation';
import Dashboard from './components/Dashboard';
import Database from './components/Database';
import Rules from './components/Rules';
import Blockchain from './components/Blockchain';
import './styles/styles.css';

const App: React.FC = () => {
  const [activeSection, setActiveSection] = useState('dashboard');
  const [currentTime, setCurrentTime] = useState('');

  useEffect(() => {
    // Update time every second
    const updateTime = () => {
      setCurrentTime(new Date().toLocaleTimeString());
    };
    
    updateTime();
    const timeInterval = setInterval(updateTime, 1000);

    return () => clearInterval(timeInterval);
  }, []);

  const renderActiveSection = () => {
    switch (activeSection) {
      case 'dashboard':
        return <Dashboard />;
      case 'monitoring':
        return (
          <div className="content-section active">
            <div className="chart-container">
              <div className="chart-header">
                <div className="chart-title">Real-time Threat Monitoring</div>
                <div>
                  <button className="btn btn-primary">
                    <i className="fas fa-play"></i>
                    Start Monitoring
                  </button>
                </div>
              </div>
              <div style={{ padding: '2rem', textAlign: 'center', color: '#64748b' }}>
                <i className="fas fa-eye" style={{ fontSize: '3rem', marginBottom: '1rem' }}></i>
                <h3>Threat Monitoring</h3>
                <p>Real-time monitoring dashboard coming soon...</p>
              </div>
            </div>
          </div>
        );
      case 'database':
        return <Database />;
      case 'analytics':
        return (
          <div className="content-section active">
            <div className="chart-container">
              <div className="chart-header">
                <div className="chart-title">Analytics Dashboard</div>
              </div>
              <div style={{ padding: '2rem', textAlign: 'center', color: '#64748b' }}>
                <i className="fas fa-chart-line" style={{ fontSize: '3rem', marginBottom: '1rem' }}></i>
                <h3>Analytics</h3>
                <p>Advanced analytics and reporting features coming soon...</p>
              </div>
            </div>
          </div>
        );
      case 'reports':
        return (
          <div className="content-section active">
            <div className="chart-container">
              <div className="chart-header">
                <div className="chart-title">Security Reports</div>
                <div>
                  <button className="btn btn-primary">
                    <i className="fas fa-plus"></i>
                    Generate Report
                  </button>
                </div>
              </div>
              <div style={{ padding: '2rem', textAlign: 'center', color: '#64748b' }}>
                <i className="fas fa-file-alt" style={{ fontSize: '3rem', marginBottom: '1rem' }}></i>
                <h3>Security Reports</h3>
                <p>Automated security reporting and compliance features coming soon...</p>
              </div>
            </div>
          </div>
        );
      case 'rules':
        return <Rules />;
      case 'network':
        return (
          <div className="content-section active">
            <div className="chart-container">
              <div className="chart-header">
                <div className="chart-title">Network Monitor</div>
                <div>
                  <button className="btn btn-primary">
                    <i className="fas fa-network-wired"></i>
                    Scan Network
                  </button>
                </div>
              </div>
              <div style={{ padding: '2rem', textAlign: 'center', color: '#64748b' }}>
                <i className="fas fa-network-wired" style={{ fontSize: '3rem', marginBottom: '1rem' }}></i>
                <h3>Network Monitor</h3>
                <p>Network topology and device monitoring features coming soon...</p>
              </div>
            </div>
          </div>
        );
      case 'users':
        return (
          <div className="content-section active">
            <div className="chart-container">
              <div className="chart-header">
                <div className="chart-title">User Management</div>
                <div>
                  <button className="btn btn-primary">
                    <i className="fas fa-user-plus"></i>
                    Add User
                  </button>
                </div>
              </div>
              <div style={{ padding: '2rem', textAlign: 'center', color: '#64748b' }}>
                <i className="fas fa-users" style={{ fontSize: '3rem', marginBottom: '1rem' }}></i>
                <h3>User Management</h3>
                <p>User access control and permissions management coming soon...</p>
              </div>
            </div>
          </div>
        );
      case 'blockchain':
        return <Blockchain />;
      default:
        return <Dashboard />;
    }
  };

  return (
    <div className="App">
      <Header currentTime={currentTime} />
      <Navigation 
        activeSection={activeSection} 
        onSectionChange={setActiveSection} 
      />
      <div className="container">
        {renderActiveSection()}
      </div>
    </div>
  );
};

export default App;
