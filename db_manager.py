#!/usr/bin/env python3
"""
Database Management Script for IoT IDS
This script provides utilities to manage the attack database
"""

import argparse
import sys
from datetime import datetime, timedelta
from database import AttackDatabase

def show_stats(db):
    """Show database statistics"""
    stats = db.get_attack_statistics()
    print("\n=== Database Statistics ===")
    print(f"Total Packets: {stats['total_packets']}")
    print(f"Attacks Detected: {stats['attacks_detected']}")
    print(f"Benign Traffic: {stats['benign_traffic']}")
    print(f"Recent 24h: {stats['recent_24h']}")
    
    print("\n=== Attack Types ===")
    for attack_type, count in stats['attack_types'].items():
        print(f"  {attack_type}: {count}")

def show_recent_attacks(db, limit=10):
    """Show recent attacks"""
    attacks = db.get_recent_attacks(limit)
    print(f"\n=== Recent {len(attacks)} Attacks ===")
    for attack in attacks:
        print(f"{attack['timestamp']} | {attack['attack_type']} | "
              f"{attack['severity']} | {attack['source_ip']} -> {attack['destination_ip']} | "
              f"Confidence: {attack['confidence']:.2f}")

def show_attacks_by_date(db, start_date, end_date):
    """Show attacks within date range"""
    attacks = db.get_attacks_by_date_range(start_date, end_date)
    print(f"\n=== Attacks from {start_date} to {end_date} ===")
    print(f"Found {len(attacks)} attacks")
    
    for attack in attacks:
        print(f"{attack['timestamp']} | {attack['attack_type']} | "
              f"{attack['severity']} | {attack['source_ip']} -> {attack['destination_ip']}")

def clear_old_records(db, days):
    """Clear old records"""
    deleted = db.clear_old_records(days)
    print(f"\n=== Cleanup Complete ===")
    print(f"Deleted {deleted} records older than {days} days")

def export_to_csv(db, filename, days=7):
    """Export recent attacks to CSV"""
    import csv
    
    end_date = datetime.now().strftime('%Y-%m-%d')
    start_date = (datetime.now() - timedelta(days=days)).strftime('%Y-%m-%d')
    
    attacks = db.get_attacks_by_date_range(start_date, end_date)
    
    with open(filename, 'w', newline='') as csvfile:
        fieldnames = ['timestamp', 'attack_type', 'confidence', 'severity', 
                     'source_ip', 'destination_ip', 'protocol']
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        
        writer.writeheader()
        for attack in attacks:
            writer.writerow(attack)
    
    print(f"\n=== Export Complete ===")
    print(f"Exported {len(attacks)} attacks from last {days} days to {filename}")

def main():
    parser = argparse.ArgumentParser(description='IoT IDS Database Manager')
    parser.add_argument('--db-path', default='iot_attacks.db', 
                       help='Path to database file (default: iot_attacks.db)')
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # Stats command
    subparsers.add_parser('stats', help='Show database statistics')
    
    # Recent attacks command
    recent_parser = subparsers.add_parser('recent', help='Show recent attacks')
    recent_parser.add_argument('--limit', type=int, default=10, 
                              help='Number of recent attacks to show (default: 10)')
    
    # Date range command
    date_parser = subparsers.add_parser('date-range', help='Show attacks in date range')
    date_parser.add_argument('start_date', help='Start date (YYYY-MM-DD)')
    date_parser.add_argument('end_date', help='End date (YYYY-MM-DD)')
    
    # Cleanup command
    cleanup_parser = subparsers.add_parser('cleanup', help='Clear old records')
    cleanup_parser.add_argument('--days', type=int, default=30,
                               help='Keep records newer than N days (default: 30)')
    
    # Export command
    export_parser = subparsers.add_parser('export', help='Export to CSV')
    export_parser.add_argument('filename', help='Output CSV filename')
    export_parser.add_argument('--days', type=int, default=7,
                              help='Export last N days (default: 7)')
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return
    
    # Initialize database
    db = AttackDatabase(args.db_path)
    
    # Execute command
    if args.command == 'stats':
        show_stats(db)
    elif args.command == 'recent':
        show_recent_attacks(db, args.limit)
    elif args.command == 'date-range':
        show_attacks_by_date(db, args.start_date, args.end_date)
    elif args.command == 'cleanup':
        clear_old_records(db, args.days)
    elif args.command == 'export':
        export_to_csv(db, args.filename, args.days)

if __name__ == '__main__':
    main()
