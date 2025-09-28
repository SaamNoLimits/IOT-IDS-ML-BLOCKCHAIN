# IoT IDS Database Integration

This document describes the database functionality that has been integrated into the IoT Intrusion Detection System.

## Overview

The system now saves all detected attacks to a SQLite database (`iot_attacks.db`) for persistent storage and analysis. This allows for:

- **Persistent Storage**: All attack data is saved permanently
- **Historical Analysis**: Query attacks by date ranges
- **Statistics**: Get comprehensive attack statistics
- **Data Export**: Export data for external analysis

## Database Schema

### `attacks` Table
- `id`: Primary key (auto-increment)
- `timestamp`: Attack detection timestamp
- `attack_type`: Type of attack detected
- `confidence`: ML model confidence score
- `severity`: Attack severity (Critical, High, Medium, Low)
- `source_ip`: Source IP address
- `destination_ip`: Destination IP address
- `protocol`: Network protocol (TCP, UDP, ICMP)
- `packet_data`: JSON-encoded packet features
- `created_at`: Database insertion timestamp

### `attack_stats` Table
- `id`: Primary key (auto-increment)
- `date`: Date (YYYY-MM-DD)
- `hour`: Hour (0-23)
- `attack_type`: Type of attack
- `count`: Number of attacks in that hour

## API Endpoints

### Database Statistics
```bash
GET /api/database/stats
```
Returns comprehensive database statistics including total packets, attack counts, and attack type breakdown.

### Attack History with Pagination
```bash
GET /api/history?limit=50
```
Returns recent attacks from database (default limit: 50).

### Attacks by Date Range
```bash
GET /api/attacks/date-range?start_date=2025-09-19&end_date=2025-09-20
```
Returns attacks within specified date range.

### Clear Old Records
```bash
GET /api/database/clear-old?days=30
```
Removes records older than specified number of days (default: 30).

## Database Management Script

Use the `db_manager.py` script for database operations:

### Show Statistics
```bash
python db_manager.py stats
```

### Show Recent Attacks
```bash
python db_manager.py recent --limit 20
```

### Show Attacks by Date Range
```bash
python db_manager.py date-range 2025-09-19 2025-09-20
```

### Export to CSV
```bash
python db_manager.py export attacks_report.csv --days 7
```

### Cleanup Old Records
```bash
python db_manager.py cleanup --days 30
```

## Features

### Automatic Data Conversion
- Handles numpy data types automatically
- Converts int64, float64 to native Python types
- Ensures JSON serialization compatibility

### Performance Optimizations
- Database indexes on timestamp, attack_type, and severity
- Efficient queries for statistics and date ranges
- Automatic cleanup of old records

### Real-time Updates
- All attacks are saved to database immediately
- Web dashboard shows real-time data from database
- WebSocket updates include database statistics

## Database File Location

The database file `iot_attacks.db` is created in the project root directory. It uses SQLite format and can be opened with any SQLite browser tool.

## Example Usage

### Python Code
```python
from database import AttackDatabase

# Initialize database
db = AttackDatabase()

# Get statistics
stats = db.get_attack_statistics()
print(f"Total attacks: {stats['attacks_detected']}")

# Get recent attacks
recent = db.get_recent_attacks(10)
for attack in recent:
    print(f"{attack['timestamp']}: {attack['attack_type']}")

# Get attacks by date
attacks = db.get_attacks_by_date_range('2025-09-19', '2025-09-20')
```

### cURL Examples
```bash
# Get database stats
curl http://localhost:5000/api/database/stats

# Get recent 10 attacks
curl "http://localhost:5000/api/history?limit=10"

# Get attacks from specific date range
curl "http://localhost:5000/api/attacks/date-range?start_date=2025-09-19&end_date=2025-09-20"
```

## Maintenance

### Regular Cleanup
Set up a cron job to regularly clean old records:
```bash
# Clean records older than 30 days, run daily at 2 AM
0 2 * * * cd /path/to/project && python db_manager.py cleanup --days 30
```

### Backup
Regular backup of the database file:
```bash
# Backup database daily
cp iot_attacks.db backups/iot_attacks_$(date +%Y%m%d).db
```

## Troubleshooting

### Database Locked Error
If you get "database is locked" errors:
1. Ensure only one instance of the application is running
2. Check for any hanging database connections
3. Restart the application

### Large Database Size
If the database grows too large:
1. Use the cleanup functionality to remove old records
2. Export important data before cleanup
3. Consider implementing automatic rotation

### Performance Issues
If queries become slow:
1. Check database size
2. Run cleanup to remove old data
3. Consider adding more indexes if needed
