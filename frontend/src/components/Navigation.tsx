import React from 'react';

interface NavigationProps {
  activeSection: string;
  onSectionChange: (section: string) => void;
}

const Navigation: React.FC<NavigationProps> = ({ activeSection, onSectionChange }) => {
  const navItems = [
    { id: 'dashboard', icon: 'fas fa-tachometer-alt', label: 'Dashboard' },
    { id: 'monitoring', icon: 'fas fa-eye', label: 'Threat Monitoring' },
    { id: 'database', icon: 'fas fa-database', label: 'Database' },
    { id: 'analytics', icon: 'fas fa-chart-line', label: 'Analytics' },
    { id: 'reports', icon: 'fas fa-file-alt', label: 'Reports' },
    { id: 'rules', icon: 'fas fa-cogs', label: 'Rules' },
    { id: 'network', icon: 'fas fa-network-wired', label: 'Network Monitor' },
    { id: 'users', icon: 'fas fa-users', label: 'Users' },
    { id: 'blockchain', icon: 'fas fa-link', label: 'Blockchain' },
  ];

  return (
    <div className="nav-tabs">
      {navItems.map((item) => (
        <div
          key={item.id}
          className={`nav-tab ${activeSection === item.id ? 'active' : ''}`}
          onClick={() => onSectionChange(item.id)}
        >
          <i className={item.icon}></i>
          {item.label}
        </div>
      ))}
    </div>
  );
};

export default Navigation;
