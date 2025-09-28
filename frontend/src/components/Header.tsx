import React from 'react';

interface HeaderProps {
  currentTime: string;
}

const Header: React.FC<HeaderProps> = ({ currentTime }) => {
  return (
    <>
      {/* Top Navigation */}
      <div className="top-nav">
        <div className="left">
          <div className="status-dot"></div>
          <span>PostgreSQL Connected</span>
          <span>|</span>
          <span>{currentTime}</span>
        </div>
        <div className="right">
          <span><i className="fas fa-user"></i> Admin</span>
          <span><i className="fas fa-cog"></i> Settings</span>
          <span><i className="fas fa-sign-out-alt"></i> Logout</span>
        </div>
      </div>

      {/* Main Header */}
      <div className="main-header">
        <div className="brand">
          <div className="brand-icon">
            <i className="fas fa-shield-alt"></i>
          </div>
          <div>
            <h1>CyberGuard</h1>
            <span className="subtitle">IoT Analytics & Cybersecurity</span>
          </div>
        </div>
        <div className="status-indicator">
          <div className="status-dot"></div>
          <span>System Online</span>
        </div>
      </div>
    </>
  );
};

export default Header;
