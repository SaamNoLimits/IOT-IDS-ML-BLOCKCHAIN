// CyberGuard IoT IDS - Dashboard JavaScript

// Initialize Socket.IO connection
const socket = io();

// Global variables
let attackChart = null;
let attackHistory = [];
let currentSection = 'dashboard';
let mockRules = [
    {
        id: 1,
        name: 'High Packet Rate Detection',
        description: 'Detects when packet rate exceeds normal threshold',
        condition: 'packet_rate > 1000',
        action: 'alert',
        severity: 'high',
        status: 'active'
    },
    {
        id: 2,
        name: 'Suspicious Port Scanning',
        description: 'Identifies potential port scanning activities',
        condition: 'unique_ports > 50',
        action: 'block',
        severity: 'critical',
        status: 'active'
    },
    {
        id: 3,
        name: 'Unusual Protocol Usage',
        description: 'Flags uncommon protocol usage patterns',
        condition: 'protocol not in [TCP, UDP, ICMP]',
        action: 'log',
        severity: 'medium',
        status: 'inactive'
    }
];

// Initialize dashboard
document.addEventListener('DOMContentLoaded', function() {
    initializeNavigation();
    initializeChart();
    updateCurrentTime();
    loadDashboardData();
    loadDatabaseStats();
    
    // Update time every second
    setInterval(updateCurrentTime, 1000);
    
    // Refresh dashboard data every 5 seconds
    setInterval(loadDashboardData, 5000);
});

// Navigation functionality
function initializeNavigation() {
    const navTabs = document.querySelectorAll('.nav-tab');
    const sections = document.querySelectorAll('.content-section');
    
    navTabs.forEach(tab => {
        tab.addEventListener('click', () => {
            const targetSection = tab.dataset.section;
            
            // Update active tab
            navTabs.forEach(t => t.classList.remove('active'));
            tab.classList.add('active');
            
            // Update active section
            sections.forEach(s => s.classList.remove('active'));
            document.getElementById(targetSection).classList.add('active');
            
            currentSection = targetSection;
            
            // Load section-specific data
            if (targetSection === 'database') {
                loadDatabaseStats();
                loadRecentDatabaseEntries();
            } else if (targetSection === 'rules') {
                renderRules();
            } else if (targetSection === 'analytics') {
                loadExistingAnalytics();
            }
        });
    });
}

// Update current time display
function updateCurrentTime() {
    const now = new Date();
    const timeString = now.toLocaleString('en-US', {
        year: 'numeric',
        month: 'short',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false
    });
    
    const timeElement = document.getElementById('current-time');
    if (timeElement) {
        timeElement.textContent = timeString;
    }
}

// Initialize attack chart
function initializeChart() {
    const ctx = document.getElementById('attackChart');
    if (!ctx) return;
    
    attackChart = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Benign', 'DDoS', 'DoS', 'Reconnaissance', 'Theft'],
            datasets: [{
                data: [0, 0, 0, 0, 0],
                backgroundColor: [
                    '#10b981',
                    '#ef4444',
                    '#f59e0b',
                    '#8b5cf6',
                    '#06b6d4'
                ],
                borderWidth: 2,
                borderColor: '#ffffff'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        padding: 20,
                        usePointStyle: true
                    }
                }
            }
        }
    });
}

// Load dashboard data
async function loadDashboardData() {
    try {
        // Load statistics
        const statsResponse = await fetch('/api/stats');
        const stats = await statsResponse.json();
        
        // Update stat cards
        updateStatCard('total-packets', stats.total_packets || 0);
        updateStatCard('attacks-detected', stats.attacks_detected || 0);
        updateStatCard('benign-traffic', stats.benign_traffic || 0);
        
        const detectionRate = stats.total_packets > 0 
            ? ((stats.attacks_detected / stats.total_packets) * 100).toFixed(1)
            : '0.0';
        updateStatCard('detection-rate', detectionRate + '%');
        
        // Load recent attacks for feed
        const historyResponse = await fetch('/api/history?limit=10');
        const history = await historyResponse.json();
        
        updateAttackFeed(history);
        updateAttackChart(stats);
        
    } catch (error) {
        console.error('Error loading dashboard data:', error);
    }
}

// Update stat card values
function updateStatCard(elementId, value) {
    const element = document.getElementById(elementId);
    if (element) {
        element.textContent = value;
    }
}

// Update attack feed
function updateAttackFeed(attacks) {
    const feedElement = document.getElementById('attack-feed');
    if (!feedElement || !attacks) return;
    
    feedElement.innerHTML = '';
    
    if (attacks.length === 0) {
        feedElement.innerHTML = '<div style="text-align: center; color: #64748b; padding: 2rem;">No recent attacks detected</div>';
        return;
    }
    
    attacks.forEach(attack => {
        const attackItem = document.createElement('div');
        attackItem.className = `attack-item ${attack.severity || 'medium'}`;
        
        const time = new Date(attack.timestamp).toLocaleTimeString();
        
        attackItem.innerHTML = `
            <div class="attack-header">
                <span class="attack-type">${attack.attack_type || 'Unknown'}</span>
                <span class="attack-time">${time}</span>
            </div>
            <div class="attack-details">
                Source: ${attack.source_ip || 'N/A'} → Destination: ${attack.destination_ip || 'N/A'}
                <span class="severity-badge severity-${attack.severity || 'medium'}">${attack.severity || 'medium'}</span>
            </div>
        `;
        
        feedElement.appendChild(attackItem);
    });
}

// Update attack chart
function updateAttackChart(stats) {
    if (!attackChart || !stats) return;
    
    const data = [
        stats.benign_traffic || 0,
        stats.attack_types?.DDoS || 0,
        stats.attack_types?.DoS || 0,
        stats.attack_types?.Reconnaissance || 0,
        stats.attack_types?.Theft || 0
    ];
    
    attackChart.data.datasets[0].data = data;
    attackChart.update();
}

// Database functionality
async function loadDatabaseStats() {
    try {
        const response = await fetch('/api/database/stats');
        const stats = await response.json();
        
        const statsElement = document.getElementById('db-stats');
        if (statsElement && stats) {
            statsElement.innerHTML = `
                <div style="display: grid; gap: 0.5rem;">
                    <div><strong>Total Records:</strong> ${stats.total_records || 0}</div>
                    <div><strong>Today's Attacks:</strong> ${stats.today_attacks || 0}</div>
                    <div><strong>This Week:</strong> ${stats.week_attacks || 0}</div>
                    <div><strong>Database Size:</strong> ${stats.db_size || 'N/A'}</div>
                    <div><strong>Last Updated:</strong> ${stats.last_attack ? new Date(stats.last_attack).toLocaleString() : 'Never'}</div>
                </div>
            `;
        }
    } catch (error) {
        console.error('Error loading database stats:', error);
        const statsElement = document.getElementById('db-stats');
        if (statsElement) {
            statsElement.innerHTML = '<p style="color: #ef4444;">Error loading statistics</p>';
        }
    }
}

// Load recent database entries automatically
async function loadRecentDatabaseEntries() {
    showLoadingIndicator();
    try {
        const response = await fetch('/api/history?limit=50');
        const results = await response.json();
        
        // Show the query results section
        const resultsSection = document.getElementById('query-results');
        if (resultsSection) {
            resultsSection.style.display = 'block';
        }
        
        // Update the title to show it's recent entries
        const titleElement = resultsSection?.querySelector('.control-title');
        if (titleElement) {
            titleElement.textContent = 'Recent Database Entries (Last 50)';
        }
        
        displayQueryResults(results);
        setupTableFilter();
    } catch (error) {
        console.error('Error loading recent database entries:', error);
        const resultsSection = document.getElementById('query-results');
        if (resultsSection) {
            resultsSection.style.display = 'block';
            const resultsBody = document.getElementById('results-body');
            if (resultsBody) {
                resultsBody.innerHTML = '<tr><td colspan="7" style="text-align: center; color: #ef4444;">Error loading recent entries</td></tr>';
            }
        }
    }
}

// Load all database entries
async function viewAllDatabase() {
    showLoadingIndicator();
    try {
        const response = await fetch('/api/history?limit=1000');
        const results = await response.json();
        
        // Show the query results section
        const resultsSection = document.getElementById('query-results');
        if (resultsSection) {
            resultsSection.style.display = 'block';
        }
        
        // Update the title to show it's all entries
        const titleElement = resultsSection?.querySelector('.control-title');
        if (titleElement) {
            titleElement.textContent = `All Database Entries (${results.length} records)`;
        }
        
        displayQueryResults(results);
        setupTableFilter();
    } catch (error) {
        console.error('Error loading all database entries:', error);
        const resultsSection = document.getElementById('query-results');
        if (resultsSection) {
            resultsSection.style.display = 'block';
            const resultsBody = document.getElementById('results-body');
            if (resultsBody) {
                resultsBody.innerHTML = '<tr><td colspan="7" style="text-align: center; color: #ef4444;">Error loading all entries</td></tr>';
            }
        }
    }
}

async function queryDatabase() {
    const startDate = document.getElementById('start-date').value;
    const endDate = document.getElementById('end-date').value;
    
    if (!startDate || !endDate) {
        alert('Please select both start and end dates');
        return;
    }
    
    showLoadingIndicator();
    try {
        const response = await fetch(`/api/attacks/date-range?start_date=${startDate}&end_date=${endDate}`);
        const results = await response.json();
        
        // Update title for custom query
        const resultsSection = document.getElementById('query-results');
        const titleElement = resultsSection?.querySelector('.control-title');
        if (titleElement) {
            titleElement.textContent = `Query Results (${startDate} to ${endDate})`;
        }
        
        displayQueryResults(results);
        setupTableFilter();
    } catch (error) {
        console.error('Error querying database:', error);
        alert('Error querying database');
    }
}

function displayQueryResults(results) {
    const resultsSection = document.getElementById('query-results');
    const resultsBody = document.getElementById('results-body');
    
    if (!resultsSection || !resultsBody) return;
    
    resultsSection.style.display = 'block';
    resultsBody.innerHTML = '';
    
    if (!results || results.length === 0) {
        resultsBody.innerHTML = '<tr><td colspan="7" style="text-align: center; color: #64748b;">No results found</td></tr>';
        return;
    }
    
    results.forEach(attack => {
        const row = document.createElement('tr');
        const timestamp = new Date(attack.timestamp).toLocaleString();
        
        row.innerHTML = `
            <td>${timestamp}</td>
            <td>${attack.attack_type || 'Unknown'}</td>
            <td><span class="severity-badge severity-${attack.severity || 'medium'}">${attack.severity || 'medium'}</span></td>
            <td>${attack.source_ip || 'N/A'}</td>
            <td>${attack.destination_ip || 'N/A'}</td>
            <td>${attack.protocol || 'N/A'}</td>
            <td>${attack.confidence ? (attack.confidence * 100).toFixed(1) + '%' : 'N/A'}</td>
        `;
        
        resultsBody.appendChild(row);
    });
}

async function exportData() {
    const startDate = document.getElementById('start-date').value;
    const endDate = document.getElementById('end-date').value;
    
    if (!startDate || !endDate) {
        alert('Please select both start and end dates');
        return;
    }
    
    try {
        const response = await fetch(`/api/attacks/export?start_date=${startDate}&end_date=${endDate}&format=csv`);
        
        if (response.ok) {
            const blob = await response.blob();
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `attacks_${startDate}_to_${endDate}.csv`;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            window.URL.revokeObjectURL(url);
        } else {
            alert('Error exporting data');
        }
    } catch (error) {
        console.error('Error exporting data:', error);
        alert('Error exporting data');
    }
}

async function refreshStats() {
    await loadDatabaseStats();
}

async function clearOldRecords() {
    if (!confirm('Are you sure you want to clear old records? This action cannot be undone.')) {
        return;
    }
    
    try {
        const response = await fetch('/api/database/clear-old', { method: 'POST' });
        const result = await response.json();
        
        if (result.success) {
            alert(`Successfully cleared ${result.deleted_count} old records`);
            await loadDatabaseStats();
        } else {
            alert('Error clearing old records');
        }
    } catch (error) {
        console.error('Error clearing old records:', error);
        alert('Error clearing old records');
    }
}

// Rules functionality
function renderRules() {
    const container = document.getElementById('rules-container');
    if (!container) return;
    
    container.innerHTML = '';
    
    mockRules.forEach(rule => {
        const ruleElement = document.createElement('div');
        ruleElement.className = 'rule-item';
        ruleElement.innerHTML = `
            <div class="rule-header">
                <div class="rule-name">${rule.name}</div>
                <div>
                    <span class="rule-status ${rule.status}">${rule.status}</span>
                    <span class="severity-badge severity-${rule.severity}">${rule.severity}</span>
                </div>
            </div>
            <div class="rule-description">${rule.description}</div>
            <div style="margin: 1rem 0; padding: 0.75rem; background: #f8fafc; border-radius: 6px; font-family: monospace; font-size: 0.875rem;">
                ${rule.condition}
            </div>
            <div style="display: flex; justify-content: space-between; align-items: center;">
                <div style="color: #64748b; font-size: 0.875rem;">
                    Action: <strong>${rule.action}</strong>
                </div>
                <div class="rule-actions">
                    <button class="btn btn-secondary" onclick="editRule(${rule.id})">
                        <i class="fas fa-edit"></i>
                        Edit
                    </button>
                    <button class="btn btn-secondary" onclick="toggleRule(${rule.id})">
                        <i class="fas fa-power-off"></i>
                        ${rule.status === 'active' ? 'Disable' : 'Enable'}
                    </button>
                    <button class="btn btn-danger" onclick="deleteRule(${rule.id})">
                        <i class="fas fa-trash"></i>
                        Delete
                    </button>
                </div>
            </div>
        `;
        container.appendChild(ruleElement);
    });
}

function showCreateRuleForm() {
    const form = document.getElementById('create-rule-form');
    if (form) {
        form.style.display = 'block';
        document.getElementById('rule-name').focus();
    }
}

function hideCreateRuleForm() {
    const form = document.getElementById('create-rule-form');
    if (form) {
        form.style.display = 'none';
        // Clear form
        document.getElementById('rule-name').value = '';
        document.getElementById('rule-description').value = '';
        document.getElementById('rule-condition').value = '';
        document.getElementById('rule-action').value = 'alert';
        document.getElementById('rule-severity').value = 'medium';
    }
}

function createRule() {
    const name = document.getElementById('rule-name').value.trim();
    const description = document.getElementById('rule-description').value.trim();
    const condition = document.getElementById('rule-condition').value.trim();
    const action = document.getElementById('rule-action').value;
    const severity = document.getElementById('rule-severity').value;
    
    if (!name || !condition) {
        alert('Please fill in all required fields');
        return;
    }
    
    const newRule = {
        id: Math.max(...mockRules.map(r => r.id)) + 1,
        name,
        description: description || 'No description provided',
        condition,
        action,
        severity,
        status: 'active'
    };
    
    mockRules.push(newRule);
    renderRules();
    hideCreateRuleForm();
    
    alert('Rule created successfully!');
}

function editRule(id) {
    const rule = mockRules.find(r => r.id === id);
    if (!rule) return;
    
    // For demo purposes, just show an alert
    alert(`Edit rule: ${rule.name}\n\nIn a real implementation, this would open an edit form.`);
}

function toggleRule(id) {
    const rule = mockRules.find(r => r.id === id);
    if (!rule) return;
    
    rule.status = rule.status === 'active' ? 'inactive' : 'active';
    renderRules();
    
    alert(`Rule ${rule.status === 'active' ? 'enabled' : 'disabled'} successfully!`);
}

function deleteRule(id) {
    const rule = mockRules.find(r => r.id === id);
    if (!rule) return;
    
    if (!confirm(`Are you sure you want to delete the rule "${rule.name}"?`)) {
        return;
    }
    
    mockRules = mockRules.filter(r => r.id !== id);
    renderRules();
    
    alert('Rule deleted successfully!');
}

// Chart export functionality
function exportChart() {
    if (!attackChart) return;
    
    const url = attackChart.toBase64Image();
    const a = document.createElement('a');
    a.href = url;
    a.download = 'attack_distribution_chart.png';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
}

// Clear attack feed
function clearFeed() {
    if (!confirm('Are you sure you want to clear the attack feed?')) {
        return;
    }
    
    const feedElement = document.getElementById('attack-feed');
    if (feedElement) {
        feedElement.innerHTML = '<div style="text-align: center; color: #64748b; padding: 2rem;">Feed cleared</div>';
    }
}

// Socket.IO event handlers
socket.on('connect', function() {
    console.log('Connected to server');
});

socket.on('disconnect', function() {
    console.log('Disconnected from server');
});

socket.on('new_attack', function(data) {
    console.log('New attack detected:', data);
    
    // Update dashboard if we're on the dashboard section
    if (currentSection === 'dashboard') {
        loadDashboardData();
    }
});

socket.on('stats_update', function(data) {
    console.log('Stats updated:', data);
    
    // Update dashboard stats
    if (currentSection === 'dashboard') {
        updateStatCard('total-packets', data.total_packets || 0);
        updateStatCard('attacks-detected', data.attacks_detected || 0);
        updateStatCard('benign-traffic', data.benign_traffic || 0);
        
        const detectionRate = data.total_packets > 0 
            ? ((data.attacks_detected / data.total_packets) * 100).toFixed(1)
            : '0.0';
        updateStatCard('detection-rate', detectionRate + '%');
        
        updateAttackChart(data);
    }
});

// Table filtering functionality
function setupTableFilter() {
    const searchInput = document.getElementById('table-search');
    if (searchInput) {
        searchInput.addEventListener('input', filterTable);
    }
}

function filterTable() {
    const searchInput = document.getElementById('table-search');
    const table = document.getElementById('results-table');
    const tbody = table?.querySelector('tbody');
    
    if (!searchInput || !tbody) return;
    
    const searchTerm = searchInput.value.toLowerCase();
    const rows = tbody.querySelectorAll('tr');
    
    rows.forEach(row => {
        const cells = row.querySelectorAll('td');
        let found = false;
        
        cells.forEach(cell => {
            if (cell.textContent.toLowerCase().includes(searchTerm)) {
                found = true;
            }
        });
        
        row.style.display = found ? '' : 'none';
    });
    
    // Update results count
    const visibleRows = Array.from(rows).filter(row => row.style.display !== 'none');
    const titleElement = document.querySelector('#query-results .control-title');
    if (titleElement) {
        const originalText = titleElement.textContent.split(' (')[0];
        if (searchTerm) {
            titleElement.textContent = `${originalText} (${visibleRows.length} of ${rows.length} shown)`;
        } else {
            titleElement.textContent = `${originalText} (${rows.length} records)`;
        }
    }
}

function clearTableFilter() {
    const searchInput = document.getElementById('table-search');
    if (searchInput) {
        searchInput.value = '';
        filterTable();
    }
}

// Loading indicator functions
function showLoadingIndicator() {
    const resultsSection = document.getElementById('query-results');
    const resultsBody = document.getElementById('results-body');
    
    if (resultsSection && resultsBody) {
        resultsSection.style.display = 'block';
        resultsBody.innerHTML = '<tr><td colspan="7" style="text-align: center; color: #3b82f6;"><i class="fas fa-spinner fa-spin"></i> Loading database entries...</td></tr>';
    }
}

function hideLoadingIndicator() {
    // Loading indicator will be replaced by actual results
    // This function is called after data is loaded
}

// Analytics functionality
async function loadExistingAnalytics() {
    try {
        // Check if analytics charts already exist
        const response = await fetch('/api/analytics/charts');
        const data = await response.json();
        
        if (data.charts && data.charts.length > 0) {
            displayAnalyticsCharts(data.charts);
            loadAnalyticsStats();
        }
    } catch (error) {
        console.error('Error loading existing analytics:', error);
    }
}

async function generateAnalytics() {
    const days = document.getElementById('analytics-days').value;
    
    // Show loading indicator
    document.getElementById('analytics-loading').style.display = 'block';
    document.getElementById('analytics-charts').style.display = 'none';
    
    try {
        const response = await fetch(`/api/analytics/generate?days=${days}`);
        const result = await response.json();
        
        if (result.success) {
            // Load the generated charts
            await loadAnalyticsCharts();
            await loadAnalyticsStats();
            
            // Show success message
            updateAnalyticsStats(`
                <div style="color: #059669; margin-bottom: 1rem;">
                    <i class="fas fa-check-circle"></i>
                    Analytics generated successfully!
                </div>
                <p><strong>Analysis Period:</strong> ${result.report.data_period}</p>
                <p><strong>Records Analyzed:</strong> ${result.report.total_records}</p>
                <p><strong>Generated:</strong> ${new Date(result.report.generated_at).toLocaleString()}</p>
            `);
        } else {
            updateAnalyticsStats(`
                <div style="color: #dc2626;">
                    <i class="fas fa-exclamation-triangle"></i>
                    ${result.message}
                </div>
            `);
        }
    } catch (error) {
        console.error('Error generating analytics:', error);
        updateAnalyticsStats(`
            <div style="color: #dc2626;">
                <i class="fas fa-exclamation-triangle"></i>
                Error generating analytics. Please try again.
            </div>
        `);
    } finally {
        // Hide loading indicator
        document.getElementById('analytics-loading').style.display = 'none';
    }
}

async function loadAnalyticsCharts() {
    try {
        const response = await fetch('/api/analytics/charts');
        const data = await response.json();
        
        if (data.charts && data.charts.length > 0) {
            displayAnalyticsCharts(data.charts);
        }
    } catch (error) {
        console.error('Error loading analytics charts:', error);
    }
}

function displayAnalyticsCharts(charts) {
    const chartsContainer = document.getElementById('analytics-charts');
    chartsContainer.style.display = 'grid';
    
    // Map chart filenames to their display elements
    const chartMapping = {
        'attack_trends.png': 'trends-chart',
        'attack_types_analysis.png': 'types-chart',
        'network_analysis.png': 'network-chart',
        'advanced_analytics.png': 'advanced-chart'
    };
    
    charts.forEach(chart => {
        const elementId = chartMapping[chart.filename];
        if (elementId) {
            const imgElement = document.getElementById(elementId);
            if (imgElement) {
                imgElement.src = chart.url + '?t=' + Date.now(); // Cache busting
                imgElement.alt = chart.name;
            }
        }
    });
}

async function loadAnalyticsStats() {
    try {
        const response = await fetch('/api/analytics/statistics');
        const stats = await response.json();
        
        if (stats && !stats.message) {
            const statsHtml = `
                <div style="display: grid; gap: 0.75rem;">
                    <div><strong>Total Attacks:</strong> ${stats.total_attacks || 0}</div>
                    <div><strong>Unique Sources:</strong> ${stats.unique_sources || 0}</div>
                    <div><strong>Attack Types:</strong> ${stats.attack_types || 0}</div>
                    <div><strong>Most Common Attack:</strong> ${stats.most_common_attack || 'N/A'}</div>
                    <div><strong>Most Active Hour:</strong> ${stats.most_active_hour || 'N/A'}:00</div>
                    <div><strong>Most Active Day:</strong> ${stats.most_active_day || 'N/A'}</div>
                    <div><strong>Average Confidence:</strong> ${stats.avg_confidence ? (stats.avg_confidence * 100).toFixed(1) + '%' : 'N/A'}</div>
                </div>
            `;
            updateAnalyticsStats(statsHtml);
        }
    } catch (error) {
        console.error('Error loading analytics statistics:', error);
    }
}

function updateAnalyticsStats(html) {
    const statsElement = document.getElementById('analytics-stats');
    if (statsElement) {
        statsElement.innerHTML = html;
    }
}

async function refreshAnalytics() {
    await loadExistingAnalytics();
}

function downloadAnalytics() {
    // Create a simple report download
    const charts = document.querySelectorAll('#analytics-charts img');
    if (charts.length === 0) {
        alert('No analytics charts available. Generate analytics first.');
        return;
    }
    
    // For now, just show a message about downloading
    alert('Analytics download feature: In a production environment, this would generate a PDF report with all charts and statistics.');
    
    // In a real implementation, you could:
    // 1. Create a PDF with all charts and statistics
    // 2. Download individual chart images
    // 3. Export data as CSV/JSON
}

// PDF Report Generation Functions
async function generatePDFReport() {
    const days = document.getElementById('report-days').value;
    const reportType = document.getElementById('report-type').value;
    
    // Show loading indicator
    document.getElementById('report-loading').style.display = 'block';
    document.getElementById('report-status').innerHTML = '<p style="color: #3b82f6;">Generating PDF report...</p>';
    
    // Animate progress bar
    animateReportProgress();
    
    try {
        const response = await fetch(`/api/reports/generate?days=${days}&type=${reportType}`);
        const data = await response.json();
        
        // Hide loading indicator
        document.getElementById('report-loading').style.display = 'none';
        
        if (data.success) {
            document.getElementById('report-status').innerHTML = `
                <div style="color: #059669; margin-bottom: 1rem;">
                    <i class="fas fa-check-circle"></i>
                    <strong>Report Generated Successfully!</strong>
                </div>
                <div style="margin-bottom: 1rem;">
                    <strong>Report:</strong> ${data.report.filename}<br/>
                    <strong>Size:</strong> ${formatFileSize(data.report.file_size)}<br/>
                    <strong>Attacks Analyzed:</strong> ${data.report.total_attacks.toLocaleString()}
                </div>
                <a href="${data.download_url}" class="btn btn-success" download>
                    <i class="fas fa-download"></i>
                    Download PDF Report
                </a>
            `;
            
            // Refresh the reports list
            refreshReportsList();
            
        } else {
            document.getElementById('report-status').innerHTML = `
                <div style="color: #dc2626;">
                    <i class="fas fa-exclamation-triangle"></i>
                    <strong>Error:</strong> ${data.message}
                </div>
            `;
        }
        
    } catch (error) {
        console.error('Error generating PDF report:', error);
        document.getElementById('report-loading').style.display = 'none';
        document.getElementById('report-status').innerHTML = `
            <div style="color: #dc2626;">
                <i class="fas fa-exclamation-triangle"></i>
                <strong>Error:</strong> Failed to generate PDF report
            </div>
        `;
    }
}

async function refreshReportsList() {
    try {
        const response = await fetch('/api/reports/list');
        const data = await response.json();
        
        const reportsListDiv = document.getElementById('reports-list');
        
        if (data.reports && data.reports.length > 0) {
            let reportsHtml = '<div style="display: grid; gap: 0.75rem;">';
            
            data.reports.forEach(report => {
                const createdDate = new Date(report.created).toLocaleString();
                reportsHtml += `
                    <div style="border: 1px solid #e2e8f0; border-radius: 8px; padding: 1rem; background: white;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem;">
                            <strong style="color: #1e293b;">${report.filename}</strong>
                            <span style="color: #64748b; font-size: 0.875rem;">${formatFileSize(report.size)}</span>
                        </div>
                        <div style="color: #64748b; font-size: 0.875rem; margin-bottom: 0.75rem;">
                            Created: ${createdDate}
                        </div>
                        <a href="${report.download_url}" class="btn btn-sm btn-primary" download>
                            <i class="fas fa-download"></i>
                            Download
                        </a>
                    </div>
                `;
            });
            
            reportsHtml += '</div>';
            reportsListDiv.innerHTML = reportsHtml;
            
        } else {
            reportsListDiv.innerHTML = '<p style="color: #64748b; text-align: center; padding: 2rem;">No reports available. Generate your first report above.</p>';
        }
        
    } catch (error) {
        console.error('Error loading reports list:', error);
        document.getElementById('reports-list').innerHTML = '<p style="color: #dc2626;">Error loading reports list</p>';
    }
}

function animateReportProgress() {
    const progressBar = document.getElementById('report-progress');
    let width = 0;
    
    const interval = setInterval(() => {
        width += Math.random() * 15;
        if (width >= 90) {
            width = 90;
            clearInterval(interval);
        }
        progressBar.style.width = width + '%';
    }, 200);
    
    // Complete progress when report is done
    setTimeout(() => {
        clearInterval(interval);
        progressBar.style.width = '100%';
    }, 3000);
}

function formatFileSize(bytes) {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

// Initialize reports list when page loads
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
        // Load reports list when reports tab is accessed
        const reportsTab = document.querySelector('[onclick="showSection(\'reports\')"]');
        if (reportsTab) {
            reportsTab.addEventListener('click', () => {
                setTimeout(refreshReportsList, 100);
            });
        }
        
        // Load blockchain when blockchain tab is accessed
        const blockchainTab = document.querySelector('[onclick="showSection(\'blockchain\')"]');
        if (blockchainTab) {
            blockchainTab.addEventListener('click', () => {
                setTimeout(loadBlockchain, 100);
            });
        }
    });
} else {
    // Load reports list when reports tab is accessed
    const reportsTab = document.querySelector('[onclick="showSection(\'reports\')"]');
    if (reportsTab) {
        reportsTab.addEventListener('click', () => {
            setTimeout(refreshReportsList, 100);
        });
    }
    
    // Load blockchain when blockchain tab is accessed
    const blockchainTab = document.querySelector('[onclick="showSection(\'blockchain\')"]');
    if (blockchainTab) {
        blockchainTab.addEventListener('click', () => {
            setTimeout(loadBlockchain, 100);
        });
    }
}

// Blockchain Functions
let blockchainData = [];
let blockchainStatsInterval = null;

async function loadBlockchain() {
    try {
        // Show loading
        document.getElementById('blockchain-loading').style.display = 'block';
        document.getElementById('blockchain-blocks').style.display = 'none';
        
        // Fetch blockchain data
        await Promise.all([fetchBlockchainBlocks(), fetchBlockchainStats()]);
        
        // Hide loading
        document.getElementById('blockchain-loading').style.display = 'none';
        document.getElementById('blockchain-blocks').style.display = 'flex';
        
        // Start periodic stats updates
        if (blockchainStatsInterval) {
            clearInterval(blockchainStatsInterval);
        }
        blockchainStatsInterval = setInterval(fetchBlockchainStats, 5000);
        
    } catch (error) {
        console.error('Error loading blockchain:', error);
        document.getElementById('blockchain-loading').style.display = 'none';
        document.getElementById('blockchain-blocks').innerHTML = '<p style="text-align: center; color: #dc2626; padding: 2rem;">Error loading blockchain data</p>';
    }
}

async function fetchBlockchainBlocks() {
    try {
        const response = await fetch('/api/blockchain/blocks');
        const data = await response.json();
        blockchainData = data.blocks || [];
        displayBlockchainBlocks();
    } catch (error) {
        console.error('Error fetching blockchain blocks:', error);
        throw error;
    }
}

async function fetchBlockchainStats() {
    try {
        const response = await fetch('/api/blockchain/stats');
        const stats = await response.json();
        
        // Update stats display
        document.getElementById('blockchain-total-blocks').textContent = stats.totalBlocks || 0;
        document.getElementById('blockchain-verified-blocks').textContent = stats.verifiedBlocks || 0;
        document.getElementById('blockchain-transactions').textContent = stats.totalTransactions || 0;
        document.getElementById('blockchain-hash-rate').textContent = stats.hashRate || '0 H/s';
        document.getElementById('blockchain-block-time').textContent = stats.avgBlockTime || '0s';
        document.getElementById('blockchain-difficulty').textContent = stats.difficulty || 1;
        document.getElementById('blockchain-integrity').textContent = `${(stats.chainIntegrity || 100).toFixed(1)}%`;
        document.getElementById('blockchain-pending').textContent = stats.pendingTransactions || 0;
        
    } catch (error) {
        console.error('Error fetching blockchain stats:', error);
    }
}

function displayBlockchainBlocks() {
    const container = document.getElementById('blockchain-blocks');
    
    if (!blockchainData || blockchainData.length === 0) {
        container.innerHTML = '<p style="text-align: center; color: #64748b; padding: 2rem;">No blockchain blocks available</p>';
        return;
    }
    
    let blocksHtml = '';
    
    blockchainData.forEach((block, index) => {
        const severityColor = getSeverityColor(block.data.severity);
        const isVerified = block.data.verified;
        
        blocksHtml += `
            <div style="display: flex; align-items: center; gap: 1rem;">
                <!-- Block -->
                <div 
                    style="
                        border: 2px solid #3b82f6;
                        border-radius: 8px;
                        padding: 1rem;
                        background-color: white;
                        cursor: pointer;
                        min-width: 350px;
                        transition: all 0.3s ease;
                    "
                    onclick="showBlockDetails(${index})"
                    onmouseover="this.style.backgroundColor='#eff6ff'"
                    onmouseout="this.style.backgroundColor='white'"
                >
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem;">
                        <strong style="color: #1e293b;">Block #${block.id}</strong>
                        <span 
                            style="
                                padding: 0.25rem 0.5rem;
                                border-radius: 4px;
                                font-size: 0.75rem;
                                background-color: ${severityColor};
                                color: white;
                            "
                        >
                            ${block.data.severity}
                        </span>
                    </div>
                    <div style="font-size: 0.875rem; color: #64748b;">
                        <div><strong>Hash:</strong> ${block.hash}</div>
                        <div><strong>Attack:</strong> ${block.data.attackType}</div>
                        <div><strong>Source:</strong> ${block.data.sourceIp} → ${block.data.destinationIp}</div>
                        <div><strong>Protocol:</strong> ${block.data.protocol} | <strong>Size:</strong> ${block.data.packetSize}B</div>
                        <div><strong>Confidence:</strong> ${(block.data.confidence * 100).toFixed(1)}%</div>
                        <div><strong>Time:</strong> ${formatTimestamp(block.timestamp)}</div>
                    </div>
                    ${isVerified ? `
                        <div style="margin-top: 0.5rem; color: #059669; font-size: 0.875rem;">
                            <i class="fas fa-check-circle"></i> Verified
                        </div>
                    ` : ''}
                </div>
                
                <!-- Connection Arrow -->
                ${index < blockchainData.length - 1 ? `
                    <div style="display: flex; align-items: center; color: #3b82f6;">
                        <i class="fas fa-arrow-down" style="font-size: 1.5rem;"></i>
                    </div>
                ` : ''}
            </div>
        `;
    });
    
    container.innerHTML = blocksHtml;
}

function getSeverityColor(severity) {
    switch (severity.toLowerCase()) {
        case 'critical': return '#dc2626';
        case 'high': return '#ea580c';
        case 'medium': return '#d97706';
        case 'low': return '#059669';
        default: return '#64748b';
    }
}

function showBlockDetails(blockIndex) {
    const block = blockchainData[blockIndex];
    if (!block) return;
    
    const modal = document.getElementById('block-modal');
    const title = document.getElementById('modal-title');
    const content = document.getElementById('modal-content');
    
    title.textContent = `Block #${block.id} Details`;
    
    content.innerHTML = `
        <div style="display: grid; gap: 1rem;">
            <div>
                <strong>Block Hash:</strong>
                <div style="font-family: monospace; background-color: #f8fafc; padding: 0.5rem; border-radius: 4px; margin-top: 0.25rem; word-break: break-all;">
                    ${block.hash}
                </div>
            </div>
            
            <div>
                <strong>Previous Hash:</strong>
                <div style="font-family: monospace; background-color: #f8fafc; padding: 0.5rem; border-radius: 4px; margin-top: 0.25rem; word-break: break-all;">
                    ${block.previousHash}
                </div>
            </div>
            
            <div>
                <strong>Merkle Root:</strong>
                <div style="font-family: monospace; background-color: #f8fafc; padding: 0.5rem; border-radius: 4px; margin-top: 0.25rem; word-break: break-all;">
                    ${block.merkleRoot || 'N/A'}
                </div>
            </div>
            
            <div>
                <strong>Timestamp:</strong>
                <div style="margin-top: 0.25rem;">${formatTimestamp(block.timestamp)}</div>
            </div>
            
            <div>
                <strong>Nonce:</strong>
                <div style="margin-top: 0.25rem;">${block.nonce}</div>
            </div>
            
            <div>
                <strong>Difficulty:</strong>
                <div style="margin-top: 0.25rem;">${block.difficulty || 1}</div>
            </div>
            
            <div>
                <strong>Block Size:</strong>
                <div style="margin-top: 0.25rem;">${block.size || 'N/A'} bytes</div>
            </div>
            
            <div>
                <strong>Attack Data:</strong>
                <div style="background-color: #f8fafc; padding: 1rem; border-radius: 4px; margin-top: 0.25rem;">
                    <div><strong>Attack ID:</strong> ${block.data.attackId}</div>
                    <div><strong>Source IP:</strong> ${block.data.sourceIp}</div>
                    <div><strong>Destination IP:</strong> ${block.data.destinationIp}</div>
                    <div><strong>Attack Type:</strong> ${block.data.attackType}</div>
                    <div><strong>Protocol:</strong> ${block.data.protocol}</div>
                    <div><strong>Packet Size:</strong> ${block.data.packetSize} bytes</div>
                    <div><strong>Severity:</strong> 
                        <span style="
                            margin-left: 0.5rem;
                            padding: 0.25rem 0.5rem;
                            border-radius: 4px;
                            font-size: 0.875rem;
                            background-color: ${getSeverityColor(block.data.severity)};
                            color: white;
                        ">
                            ${block.data.severity}
                        </span>
                    </div>
                    <div><strong>Confidence:</strong> ${(block.data.confidence * 100).toFixed(1)}%</div>
                    <div><strong>Verified:</strong> 
                        ${block.data.verified ? `
                            <span style="color: #059669; margin-left: 0.5rem;">
                                <i class="fas fa-check-circle"></i> Yes
                            </span>
                        ` : `
                            <span style="color: #dc2626; margin-left: 0.5rem;">
                                <i class="fas fa-times-circle"></i> No
                            </span>
                        `}
                    </div>
                </div>
            </div>
        </div>
    `;
    
    modal.style.display = 'flex';
}

function closeBlockModal() {
    document.getElementById('block-modal').style.display = 'none';
}

function refreshBlockchain() {
    loadBlockchain();
}

function formatTimestamp(timestamp) {
    return new Date(timestamp).toLocaleString();
}

// Clean up blockchain interval when leaving the page
window.addEventListener('beforeunload', () => {
    if (blockchainStatsInterval) {
        clearInterval(blockchainStatsInterval);
    }
    if (monitoringInterval) {
        clearInterval(monitoringInterval);
    }
});

// Threat Monitoring Functions
let threatsData = [];
let filteredThreats = [];
let currentThreatsPage = 1;
let threatsPerPage = 25;
let monitoringInterval = null;
let selectedThreat = null;

// Initialize monitoring when section is loaded
function initializeMonitoring() {
    loadThreatData();
    loadMonitoringStats();
    
    // Set up real-time monitoring
    if (monitoringInterval) {
        clearInterval(monitoringInterval);
    }
    monitoringInterval = setInterval(() => {
        loadThreatData();
        loadMonitoringStats();
    }, 3000); // Update every 3 seconds
    
    // Set up search functionality
    const searchInput = document.getElementById('threat-search');
    if (searchInput) {
        searchInput.addEventListener('input', filterThreats);
    }
}

// Load threat data from API
async function loadThreatData() {
    try {
        const response = await fetch('/api/history?limit=100');
        const data = await response.json();
        
        if (data.success) {
            threatsData = data.attacks.map(attack => ({
                id: attack.id || Math.random().toString(36).substr(2, 9),
                timestamp: attack.timestamp,
                mlPrediction: attack.attack_type,
                confidence: attack.confidence,
                severity: attack.severity,
                sourceIp: attack.source_ip,
                destIp: attack.destination_ip,
                protocol: attack.protocol,
                port: extractPort(attack.destination_ip) || getRandomPort(),
                packetSize: attack.packet_size || (64 + Math.floor(Math.random() * 1400)),
                status: getAttackStatus(attack.confidence, attack.severity),
                blocked: attack.confidence > 0.8 && attack.severity !== 'Low'
            }));
            
            applyCurrentFilters();
        }
    } catch (error) {
        console.error('Error loading threat data:', error);
    }
}

// Load monitoring statistics
async function loadMonitoringStats() {
    try {
        const response = await fetch('/api/stats');
        const data = await response.json();
        
        if (data.success) {
            const totalThreats = data.stats.attacks_detected || 0;
            const activeThreats = Math.floor(totalThreats * 0.1); // Simulate active threats
            const blockedThreats = Math.floor(totalThreats * 0.7); // Simulate blocked threats
            const threatScore = calculateThreatScore(data.stats);
            
            updateStatCard('total-threats', totalThreats);
            updateStatCard('active-threats', activeThreats);
            updateStatCard('blocked-threats', blockedThreats);
            updateStatCard('threat-score', threatScore);
        }
    } catch (error) {
        console.error('Error loading monitoring stats:', error);
    }
}

// Apply monitoring filters
function applyMonitoringFilters() {
    const ipFilter = document.getElementById('ip-filter').value.trim();
    const attackTypeFilter = document.getElementById('attack-type-filter').value;
    const protocolFilter = document.getElementById('protocol-filter').value;
    const severityFilter = document.getElementById('severity-filter').value;
    
    filteredThreats = threatsData.filter(threat => {
        if (ipFilter && !threat.sourceIp.includes(ipFilter) && !threat.destIp.includes(ipFilter)) {
            return false;
        }
        if (attackTypeFilter && threat.mlPrediction !== attackTypeFilter) {
            return false;
        }
        if (protocolFilter && threat.protocol !== protocolFilter) {
            return false;
        }
        if (severityFilter && threat.severity !== severityFilter) {
            return false;
        }
        return true;
    });
    
    currentThreatsPage = 1;
    displayThreats();
}

// Clear monitoring filters
function clearMonitoringFilters() {
    document.getElementById('ip-filter').value = '';
    document.getElementById('attack-type-filter').value = '';
    document.getElementById('protocol-filter').value = '';
    document.getElementById('severity-filter').value = '';
    
    applyCurrentFilters();
}

// Apply current filters (used internally)
function applyCurrentFilters() {
    filteredThreats = [...threatsData];
    displayThreats();
}

// Filter threats based on search
function filterThreats() {
    const searchTerm = document.getElementById('threat-search').value.toLowerCase();
    
    if (!searchTerm) {
        applyCurrentFilters();
        return;
    }
    
    filteredThreats = threatsData.filter(threat => 
        threat.sourceIp.toLowerCase().includes(searchTerm) ||
        threat.destIp.toLowerCase().includes(searchTerm) ||
        threat.mlPrediction.toLowerCase().includes(searchTerm) ||
        threat.protocol.toLowerCase().includes(searchTerm) ||
        threat.severity.toLowerCase().includes(searchTerm)
    );
    
    currentThreatsPage = 1;
    displayThreats();
}

// Display threats in table
function displayThreats() {
    const tbody = document.getElementById('threats-tbody');
    const startIndex = (currentThreatsPage - 1) * threatsPerPage;
    const endIndex = startIndex + threatsPerPage;
    const pageThreats = filteredThreats.slice(startIndex, endIndex);
    
    if (pageThreats.length === 0) {
        tbody.innerHTML = `
            <tr>
                <td colspan="11" style="text-align: center; padding: 2rem; color: #64748b;">
                    <i class="fas fa-shield-alt" style="font-size: 2rem; margin-bottom: 0.5rem;"></i>
                    <br>No threats found
                </td>
            </tr>
        `;
        return;
    }
    
    let html = '';
    pageThreats.forEach(threat => {
        const severityColor = getSeverityColor(threat.severity);
        const statusColor = getStatusColor(threat.status);
        
        html += `
            <tr style="cursor: pointer;" onclick="showThreatDetails('${threat.id}')">
                <td>${formatTimestamp(threat.timestamp)}</td>
                <td>
                    <span style="
                        padding: 0.25rem 0.5rem;
                        border-radius: 4px;
                        font-size: 0.875rem;
                        background-color: ${getAttackTypeColor(threat.mlPrediction)};
                        color: white;
                    ">
                        ${threat.mlPrediction}
                    </span>
                </td>
                <td>
                    <div style="display: flex; align-items: center; gap: 0.5rem;">
                        <div style="
                            width: 60px;
                            height: 8px;
                            background-color: #e5e7eb;
                            border-radius: 4px;
                            overflow: hidden;
                        ">
                            <div style="
                                width: ${threat.confidence * 100}%;
                                height: 100%;
                                background-color: ${getConfidenceColor(threat.confidence)};
                            "></div>
                        </div>
                        <span style="font-size: 0.875rem;">${(threat.confidence * 100).toFixed(1)}%</span>
                    </div>
                </td>
                <td>
                    <span style="
                        padding: 0.25rem 0.5rem;
                        border-radius: 4px;
                        font-size: 0.875rem;
                        background-color: ${severityColor};
                        color: white;
                    ">
                        ${threat.severity}
                    </span>
                </td>
                <td style="font-family: monospace;">${threat.sourceIp}</td>
                <td style="font-family: monospace;">${threat.destIp}</td>
                <td>${threat.protocol}</td>
                <td>${threat.port}</td>
                <td>${threat.packetSize} B</td>
                <td>
                    <span style="
                        padding: 0.25rem 0.5rem;
                        border-radius: 4px;
                        font-size: 0.875rem;
                        background-color: ${statusColor};
                        color: white;
                    ">
                        ${threat.status}
                    </span>
                </td>
                <td>
                    <div style="display: flex; gap: 0.25rem;">
                        <button class="btn btn-sm btn-danger" onclick="event.stopPropagation(); blockIP('${threat.sourceIp}')" title="Block IP">
                            <i class="fas fa-ban"></i>
                        </button>
                        <button class="btn btn-sm btn-warning" onclick="event.stopPropagation(); quarantineIP('${threat.sourceIp}')" title="Quarantine">
                            <i class="fas fa-shield-alt"></i>
                        </button>
                    </div>
                </td>
            </tr>
        `;
    });
    
    tbody.innerHTML = html;
    updateThreatsPagination();
}

// Show threat details modal
function showThreatDetails(threatId) {
    selectedThreat = filteredThreats.find(t => t.id === threatId);
    if (!selectedThreat) return;
    
    const modal = document.getElementById('threat-details-modal');
    const content = document.getElementById('threat-details-content');
    
    content.innerHTML = `
        <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1rem;">
            <div>
                <h4>Threat Information</h4>
                <div style="background-color: #f8fafc; padding: 1rem; border-radius: 8px;">
                    <div><strong>ML Prediction:</strong> ${selectedThreat.mlPrediction}</div>
                    <div><strong>Confidence:</strong> ${(selectedThreat.confidence * 100).toFixed(1)}%</div>
                    <div><strong>Severity:</strong> ${selectedThreat.severity}</div>
                    <div><strong>Status:</strong> ${selectedThreat.status}</div>
                    <div><strong>Timestamp:</strong> ${formatTimestamp(selectedThreat.timestamp)}</div>
                </div>
            </div>
            
            <div>
                <h4>Network Details</h4>
                <div style="background-color: #f8fafc; padding: 1rem; border-radius: 8px;">
                    <div><strong>Source IP:</strong> ${selectedThreat.sourceIp}</div>
                    <div><strong>Destination IP:</strong> ${selectedThreat.destIp}</div>
                    <div><strong>Protocol:</strong> ${selectedThreat.protocol}</div>
                    <div><strong>Port:</strong> ${selectedThreat.port}</div>
                    <div><strong>Packet Size:</strong> ${selectedThreat.packetSize} bytes</div>
                </div>
            </div>
        </div>
        
        <div style="margin-top: 1rem;">
            <h4>Risk Assessment</h4>
            <div style="background-color: #f8fafc; padding: 1rem; border-radius: 8px;">
                <div><strong>Risk Level:</strong> ${getRiskLevel(selectedThreat)}</div>
                <div><strong>Recommended Action:</strong> ${getRecommendedAction(selectedThreat)}</div>
                <div><strong>Blocked:</strong> ${selectedThreat.blocked ? 'Yes' : 'No'}</div>
            </div>
        </div>
    `;
    
    modal.style.display = 'flex';
}

// Close threat details modal
function closeThreatDetails() {
    document.getElementById('threat-details-modal').style.display = 'none';
    selectedThreat = null;
}

// Block threat IP
function blockThreat() {
    if (selectedThreat) {
        blockIP(selectedThreat.sourceIp);
        closeThreatDetails();
    }
}

// Quarantine threat
function quarantineThreat() {
    if (selectedThreat) {
        quarantineIP(selectedThreat.sourceIp);
        closeThreatDetails();
    }
}

// Block IP address
function blockIP(ip) {
    // Simulate blocking IP
    alert(`IP ${ip} has been blocked`);
    // Update threat status
    const threat = threatsData.find(t => t.sourceIp === ip);
    if (threat) {
        threat.status = 'Blocked';
        threat.blocked = true;
        displayThreats();
    }
}

// Quarantine IP address
function quarantineIP(ip) {
    // Simulate quarantining IP
    alert(`IP ${ip} has been quarantined`);
    // Update threat status
    const threat = threatsData.find(t => t.sourceIp === ip);
    if (threat) {
        threat.status = 'Quarantined';
        displayThreats();
    }
}

// Refresh monitoring data
function refreshMonitoring() {
    loadThreatData();
    loadMonitoringStats();
}

// Export monitoring data
function exportMonitoringData() {
    const csvContent = generateThreatsCSV();
    downloadCSV(csvContent, 'threat_monitoring_data.csv');
}

// Pagination functions
function previousThreatsPage() {
    if (currentThreatsPage > 1) {
        currentThreatsPage--;
        displayThreats();
    }
}

function nextThreatsPage() {
    const totalPages = Math.ceil(filteredThreats.length / threatsPerPage);
    if (currentThreatsPage < totalPages) {
        currentThreatsPage++;
        displayThreats();
    }
}

function changeThreatsPerPage() {
    threatsPerPage = parseInt(document.getElementById('threats-per-page').value);
    currentThreatsPage = 1;
    displayThreats();
}

function updateThreatsPagination() {
    const totalPages = Math.ceil(filteredThreats.length / threatsPerPage);
    const pageInfo = document.getElementById('threats-page-info');
    const prevBtn = document.querySelector('#threats-pagination button:first-child');
    const nextBtn = document.querySelector('#threats-pagination button:last-child');
    
    pageInfo.textContent = `Page ${currentThreatsPage} of ${totalPages}`;
    prevBtn.disabled = currentThreatsPage === 1;
    nextBtn.disabled = currentThreatsPage === totalPages || totalPages === 0;
}

// Helper functions
function extractPort(ip) {
    // Simple port extraction from IP:PORT format
    const parts = ip.split(':');
    return parts.length > 1 ? parts[1] : null;
}

function getRandomPort() {
    const commonPorts = [80, 443, 22, 21, 25, 53, 110, 143, 993, 995, 8080, 8443];
    return commonPorts[Math.floor(Math.random() * commonPorts.length)];
}

function getAttackStatus(confidence, severity) {
    if (confidence > 0.9) return 'Blocked';
    if (confidence > 0.7) return 'Detected';
    if (confidence > 0.5) return 'Suspicious';
    return 'Monitoring';
}

function calculateThreatScore(stats) {
    const total = stats.total_packets || 1;
    const attacks = stats.attacks_detected || 0;
    return Math.min(100, Math.round((attacks / total) * 100 * 1.5));
}

function getAttackTypeColor(type) {
    const colors = {
        'DDoS': '#ef4444',
        'PortScan': '#f59e0b',
        'Malware': '#8b5cf6',
        'BruteForce': '#ec4899',
        'Intrusion': '#06b6d4',
        'BenignTraffic': '#10b981'
    };
    return colors[type] || '#6b7280';
}

function getStatusColor(status) {
    const colors = {
        'Blocked': '#ef4444',
        'Detected': '#f59e0b',
        'Suspicious': '#eab308',
        'Monitoring': '#10b981',
        'Quarantined': '#8b5cf6'
    };
    return colors[status] || '#6b7280';
}

function getConfidenceColor(confidence) {
    if (confidence > 0.8) return '#ef4444';
    if (confidence > 0.6) return '#f59e0b';
    if (confidence > 0.4) return '#eab308';
    return '#10b981';
}

function getRiskLevel(threat) {
    if (threat.confidence > 0.8 && threat.severity === 'Critical') return 'Very High';
    if (threat.confidence > 0.6 && (threat.severity === 'High' || threat.severity === 'Critical')) return 'High';
    if (threat.confidence > 0.4) return 'Medium';
    return 'Low';
}

function getRecommendedAction(threat) {
    const risk = getRiskLevel(threat);
    switch (risk) {
        case 'Very High': return 'Immediate blocking and investigation required';
        case 'High': return 'Block IP and monitor closely';
        case 'Medium': return 'Quarantine and analyze further';
        default: return 'Continue monitoring';
    }
}

function generateThreatsCSV() {
    const headers = ['Timestamp', 'ML Prediction', 'Confidence', 'Severity', 'Source IP', 'Dest IP', 'Protocol', 'Port', 'Packet Size', 'Status'];
    let csv = headers.join(',') + '\n';
    
    filteredThreats.forEach(threat => {
        const row = [
            threat.timestamp,
            threat.mlPrediction,
            threat.confidence,
            threat.severity,
            threat.sourceIp,
            threat.destIp,
            threat.protocol,
            threat.port,
            threat.packetSize,
            threat.status
        ];
        csv += row.join(',') + '\n';
    });
    
    return csv;
}

// Update navigation to initialize monitoring
const originalInitializeNavigation = initializeNavigation;
initializeNavigation = function() {
    originalInitializeNavigation();
    
    // Add monitoring initialization
    const navTabs = document.querySelectorAll('.nav-tab');
    navTabs.forEach(tab => {
        tab.addEventListener('click', () => {
            const targetSection = tab.dataset.section;
            if (targetSection === 'monitoring') {
                setTimeout(initializeMonitoring, 100);
            }
        });
    });
};
