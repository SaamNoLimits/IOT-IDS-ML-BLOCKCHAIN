"""
IoT IDS PDF Report Generator
Generates comprehensive PDF security reports with charts, statistics, and analysis
"""

import os
import sqlite3
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import json
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.colors import HexColor, black, white, red, green, blue, orange
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Image, Table, TableStyle, PageBreak
from reportlab.platypus.flowables import HRFlowable
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics import renderPDF
from analytics import IDSAnalytics

class PDFReportGenerator:
    def __init__(self, db_path='iot_attacks.db'):
        self.db_path = db_path
        self.output_dir = 'static/reports'
        self.analytics_dir = 'static/analytics'
        self.ensure_output_directory()
        
        # Define colors
        self.colors = {
            'primary': HexColor('#3b82f6'),
            'secondary': HexColor('#64748b'),
            'success': HexColor('#059669'),
            'warning': HexColor('#d97706'),
            'danger': HexColor('#dc2626'),
            'dark': HexColor('#1e293b'),
            'light': HexColor('#f8fafc')
        }
        
        # Setup styles
        self.setup_styles()
        
    def ensure_output_directory(self):
        """Ensure the reports output directory exists"""
        os.makedirs(self.output_dir, exist_ok=True)
        
    def setup_styles(self):
        """Setup custom styles for the PDF report"""
        self.styles = getSampleStyleSheet()
        
        # Custom title style
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Title'],
            fontSize=24,
            spaceAfter=30,
            textColor=self.colors['dark'],
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        ))
        
        # Custom heading style
        self.styles.add(ParagraphStyle(
            name='CustomHeading',
            parent=self.styles['Heading1'],
            fontSize=16,
            spaceAfter=12,
            spaceBefore=20,
            textColor=self.colors['primary'],
            fontName='Helvetica-Bold'
        ))
        
        # Custom subheading style
        self.styles.add(ParagraphStyle(
            name='CustomSubHeading',
            parent=self.styles['Heading2'],
            fontSize=14,
            spaceAfter=10,
            spaceBefore=15,
            textColor=self.colors['secondary'],
            fontName='Helvetica-Bold'
        ))
        
        # Custom body style
        self.styles.add(ParagraphStyle(
            name='CustomBody',
            parent=self.styles['Normal'],
            fontSize=11,
            spaceAfter=8,
            textColor=black,
            alignment=TA_JUSTIFY,
            fontName='Helvetica'
        ))
        
        # Alert styles
        self.styles.add(ParagraphStyle(
            name='CriticalAlert',
            parent=self.styles['Normal'],
            fontSize=12,
            spaceAfter=10,
            textColor=white,
            backColor=self.colors['danger'],
            borderPadding=10,
            fontName='Helvetica-Bold'
        ))
        
        self.styles.add(ParagraphStyle(
            name='WarningAlert',
            parent=self.styles['Normal'],
            fontSize=12,
            spaceAfter=10,
            textColor=black,
            backColor=self.colors['warning'],
            borderPadding=10,
            fontName='Helvetica-Bold'
        ))
        
        self.styles.add(ParagraphStyle(
            name='InfoAlert',
            parent=self.styles['Normal'],
            fontSize=12,
            spaceAfter=10,
            textColor=white,
            backColor=self.colors['primary'],
            borderPadding=10,
            fontName='Helvetica'
        ))
    
    def get_report_data(self, days_back=30):
        """Get data for the report"""
        try:
            conn = sqlite3.connect(self.db_path)
            
            # Calculate date range
            end_date = datetime.now()
            start_date = end_date - timedelta(days=days_back)
            
            query = """
            SELECT * FROM attacks 
            WHERE timestamp >= ? 
            ORDER BY timestamp DESC
            """
            
            df = pd.read_sql_query(query, conn, params=[start_date.isoformat()])
            conn.close()
            
            if not df.empty:
                df['timestamp'] = pd.to_datetime(df['timestamp'])
                df['hour'] = df['timestamp'].dt.hour
                df['day_of_week'] = df['timestamp'].dt.day_name()
                df['date'] = df['timestamp'].dt.date
                
            return df
            
        except Exception as e:
            print(f'Error fetching report data: {e}')
            return pd.DataFrame()
    
    def create_cover_page(self, story, report_title, period, total_attacks):
        """Create the cover page"""
        # Title
        story.append(Spacer(1, 2*inch))
        story.append(Paragraph("🛡️ CyberGuard IoT IDS", self.styles['CustomTitle']))
        story.append(Spacer(1, 0.5*inch))
        
        # Subtitle
        story.append(Paragraph(report_title, self.styles['CustomHeading']))
        story.append(Spacer(1, 0.3*inch))
        
        # Report info
        report_info = f"""
        <b>Report Period:</b> {period}<br/>
        <b>Total Attacks Analyzed:</b> {total_attacks:,}<br/>
        <b>Generated:</b> {datetime.now().strftime('%B %d, %Y at %I:%M %p')}<br/>
        <b>System:</b> IoT Intrusion Detection System<br/>
        """
        story.append(Paragraph(report_info, self.styles['CustomBody']))
        story.append(Spacer(1, 1*inch))
        
        # Executive summary box
        summary_text = """
        <b>EXECUTIVE SUMMARY</b><br/><br/>
        This report provides a comprehensive analysis of IoT network security threats detected 
        by the CyberGuard Intrusion Detection System. The analysis includes attack patterns, 
        threat classifications, network behavior analysis, and security recommendations based 
        on machine learning insights.
        """
        story.append(Paragraph(summary_text, self.styles['InfoAlert']))
        
        story.append(PageBreak())
    
    def create_statistics_section(self, story, stats):
        """Create the statistics section"""
        story.append(Paragraph("📊 Security Statistics Overview", self.styles['CustomHeading']))
        story.append(Spacer(1, 12))
        
        # Create statistics table
        stats_data = [
            ['Metric', 'Value', 'Status'],
            ['Total Attacks Detected', f"{stats.get('total_attacks', 0):,}", 'Monitored'],
            ['Unique Source IPs', f"{stats.get('unique_sources', 0):,}", 'Tracked'],
            ['Unique Destination IPs', f"{stats.get('unique_destinations', 0):,}", 'Protected'],
            ['Attack Types Identified', f"{stats.get('attack_types', 0)}", 'Classified'],
            ['Most Common Attack', stats.get('most_common_attack', 'N/A'), 'Critical'],
            ['Peak Activity Hour', f"{stats.get('most_active_hour', 'N/A')}:00", 'Monitored'],
            ['Most Active Day', stats.get('most_active_day', 'N/A'), 'Tracked'],
            ['Average Detection Confidence', f"{stats.get('avg_confidence', 0)*100:.1f}%" if stats.get('avg_confidence') else 'N/A', 'High']
        ]
        
        stats_table = Table(stats_data, colWidths=[3*inch, 1.5*inch, 1*inch])
        stats_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.colors['primary']),
            ('TEXTCOLOR', (0, 0), (-1, 0), white),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), self.colors['light']),
            ('GRID', (0, 0), (-1, -1), 1, black),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 1), (-1, -1), 10),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [white, self.colors['light']])
        ]))
        
        story.append(stats_table)
        story.append(Spacer(1, 20))
        
        # Severity breakdown
        if 'severity_breakdown' in stats:
            story.append(Paragraph("🚨 Attack Severity Distribution", self.styles['CustomSubHeading']))
            severity_data = [['Severity Level', 'Count', 'Percentage']]
            total_severity = sum(stats['severity_breakdown'].values())
            
            for severity, count in stats['severity_breakdown'].items():
                percentage = (count / total_severity * 100) if total_severity > 0 else 0
                severity_data.append([severity.title(), str(count), f"{percentage:.1f}%"])
            
            severity_table = Table(severity_data, colWidths=[2*inch, 1*inch, 1*inch])
            severity_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), self.colors['danger']),
                ('TEXTCOLOR', (0, 0), (-1, 0), white),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, 0), 11),
                ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                ('BACKGROUND', (0, 1), (-1, -1), white),
                ('GRID', (0, 0), (-1, -1), 1, black),
                ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
                ('FONTSIZE', (0, 1), (-1, -1), 10)
            ]))
            
            story.append(severity_table)
            story.append(Spacer(1, 20))
    
    def add_analytics_charts(self, story):
        """Add analytics charts to the report"""
        story.append(Paragraph("📈 Visual Analytics", self.styles['CustomHeading']))
        story.append(Spacer(1, 12))
        
        # Chart files to include
        chart_files = [
            ('attack_trends.png', 'Attack Trends Analysis'),
            ('attack_types_analysis.png', 'Attack Types & Severity Analysis'),
            ('network_analysis.png', 'Network Analysis'),
            ('advanced_analytics.png', 'Advanced Analytics & ML Insights')
        ]
        
        for chart_file, chart_title in chart_files:
            chart_path = os.path.join(self.analytics_dir, chart_file)
            if os.path.exists(chart_path):
                story.append(Paragraph(chart_title, self.styles['CustomSubHeading']))
                
                # Add chart image
                img = Image(chart_path, width=6*inch, height=4*inch)
                story.append(img)
                story.append(Spacer(1, 20))
            else:
                story.append(Paragraph(f"{chart_title} - Chart not available", self.styles['CustomBody']))
                story.append(Spacer(1, 10))
    
    def create_threat_analysis(self, story, df):
        """Create threat analysis section"""
        story.append(PageBreak())
        story.append(Paragraph("🎯 Threat Analysis", self.styles['CustomHeading']))
        story.append(Spacer(1, 12))
        
        if df.empty:
            story.append(Paragraph("No threat data available for analysis.", self.styles['CustomBody']))
            return
        
        # Top threats
        story.append(Paragraph("Top Security Threats", self.styles['CustomSubHeading']))
        
        top_attacks = df['attack_type'].value_counts().head(10)
        threat_data = [['Rank', 'Attack Type', 'Occurrences', 'Threat Level']]
        
        for i, (attack_type, count) in enumerate(top_attacks.items(), 1):
            if count > 100:
                threat_level = "Critical"
            elif count > 50:
                threat_level = "High"
            elif count > 20:
                threat_level = "Medium"
            else:
                threat_level = "Low"
                
            threat_data.append([str(i), attack_type, str(count), threat_level])
        
        threat_table = Table(threat_data, colWidths=[0.5*inch, 2.5*inch, 1*inch, 1*inch])
        threat_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.colors['danger']),
            ('TEXTCOLOR', (0, 0), (-1, 0), white),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 11),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), white),
            ('GRID', (0, 0), (-1, -1), 1, black),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 1), (-1, -1), 10),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [white, self.colors['light']])
        ]))
        
        story.append(threat_table)
        story.append(Spacer(1, 20))
        
        # Top source IPs
        story.append(Paragraph("Top Attacking Source IPs", self.styles['CustomSubHeading']))
        
        top_sources = df['source_ip'].value_counts().head(10)
        source_data = [['Rank', 'Source IP', 'Attack Count', 'Risk Level']]
        
        for i, (source_ip, count) in enumerate(top_sources.items(), 1):
            if count > 50:
                risk_level = "High Risk"
            elif count > 20:
                risk_level = "Medium Risk"
            else:
                risk_level = "Low Risk"
                
            source_data.append([str(i), source_ip, str(count), risk_level])
        
        source_table = Table(source_data, colWidths=[0.5*inch, 2*inch, 1*inch, 1.5*inch])
        source_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), self.colors['warning']),
            ('TEXTCOLOR', (0, 0), (-1, 0), black),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 11),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), white),
            ('GRID', (0, 0), (-1, -1), 1, black),
            ('FONTNAME', (0, 1), (-1, -1), 'Helvetica'),
            ('FONTSIZE', (0, 1), (-1, -1), 10),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [white, self.colors['light']])
        ]))
        
        story.append(source_table)
        story.append(Spacer(1, 20))
    
    def create_recommendations(self, story, stats):
        """Create security recommendations section"""
        story.append(PageBreak())
        story.append(Paragraph("🔒 Security Recommendations", self.styles['CustomHeading']))
        story.append(Spacer(1, 12))
        
        # Critical recommendations
        critical_text = """
        <b>CRITICAL ACTIONS REQUIRED</b><br/><br/>
        Based on the analysis, immediate attention is required for the following security concerns:
        """
        story.append(Paragraph(critical_text, self.styles['CriticalAlert']))
        story.append(Spacer(1, 10))
        
        recommendations = [
            "1. <b>Implement IP Blocking:</b> Block the top attacking source IPs identified in the threat analysis.",
            "2. <b>Update Security Rules:</b> Create specific detection rules for the most common attack types.",
            "3. <b>Network Segmentation:</b> Isolate IoT devices in separate network segments to limit attack spread.",
            "4. <b>Patch Management:</b> Ensure all IoT devices have the latest security patches installed.",
            "5. <b>Monitor Peak Hours:</b> Increase monitoring during identified peak attack hours.",
            "6. <b>Incident Response:</b> Develop automated response procedures for critical severity attacks."
        ]
        
        for rec in recommendations:
            story.append(Paragraph(rec, self.styles['CustomBody']))
            story.append(Spacer(1, 8))
        
        story.append(Spacer(1, 20))
        
        # Best practices
        story.append(Paragraph("Best Practices for IoT Security", self.styles['CustomSubHeading']))
        
        best_practices = [
            "• Regular security audits and vulnerability assessments",
            "• Implementation of strong authentication mechanisms",
            "• Encryption of all IoT device communications",
            "• Regular backup and recovery testing procedures",
            "• Employee security awareness training programs",
            "• Continuous monitoring and threat intelligence integration"
        ]
        
        for practice in best_practices:
            story.append(Paragraph(practice, self.styles['CustomBody']))
            story.append(Spacer(1, 6))
    
    def create_appendix(self, story):
        """Create appendix with technical details"""
        story.append(PageBreak())
        story.append(Paragraph("📋 Technical Appendix", self.styles['CustomHeading']))
        story.append(Spacer(1, 12))
        
        # System information
        story.append(Paragraph("System Information", self.styles['CustomSubHeading']))
        
        system_info = """
        <b>Detection System:</b> CyberGuard IoT IDS v2.0<br/>
        <b>Machine Learning Model:</b> LightGBM Classifier<br/>
        <b>Database:</b> SQLite with real-time analytics<br/>
        <b>Monitoring Protocol:</b> Continuous 24/7 surveillance<br/>
        <b>Update Frequency:</b> Real-time threat detection<br/>
        <b>Report Generation:</b> Automated PDF reporting system<br/>
        """
        story.append(Paragraph(system_info, self.styles['CustomBody']))
        story.append(Spacer(1, 20))
        
        # Methodology
        story.append(Paragraph("Detection Methodology", self.styles['CustomSubHeading']))
        
        methodology = """
        The CyberGuard IoT IDS employs advanced machine learning algorithms to detect and classify 
        network threats in real-time. The system analyzes network traffic patterns, packet 
        characteristics, and behavioral anomalies to identify potential security threats.
        
        Key detection features include:
        • Network flow analysis and pattern recognition
        • Statistical anomaly detection algorithms  
        • Machine learning-based threat classification
        • Real-time alert generation and response
        • Comprehensive logging and forensic capabilities
        """
        story.append(Paragraph(methodology, self.styles['CustomBody']))
        story.append(Spacer(1, 20))
        
        # Footer
        footer_text = """
        <i>This report was generated automatically by the CyberGuard IoT IDS system. 
        For questions or additional analysis, please contact your security administrator.</i>
        """
        story.append(Paragraph(footer_text, self.styles['CustomBody']))
    
    def generate_comprehensive_report(self, days_back=30, report_type="security"):
        """Generate a comprehensive PDF security report"""
        print(f"Generating {report_type} report for last {days_back} days...")
        
        # Get data
        df = self.get_report_data(days_back)
        
        # Generate analytics first to ensure charts are available
        analytics = IDSAnalytics(self.db_path)
        analytics_report = analytics.generate_comprehensive_report(days_back)
        
        if analytics_report is None:
            print("No data available for report generation")
            return None
        
        stats = analytics_report['statistics']
        
        # Create PDF filename
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{report_type}_report_{timestamp}.pdf"
        filepath = os.path.join(self.output_dir, filename)
        
        # Create PDF document
        doc = SimpleDocTemplate(filepath, pagesize=A4, 
                              rightMargin=72, leftMargin=72,
                              topMargin=72, bottomMargin=18)
        
        # Build story
        story = []
        
        # Cover page
        period_text = f"Last {days_back} days"
        self.create_cover_page(story, "Security Analysis Report", period_text, stats.get('total_attacks', 0))
        
        # Statistics section
        self.create_statistics_section(story, stats)
        
        # Analytics charts
        self.add_analytics_charts(story)
        
        # Threat analysis
        self.create_threat_analysis(story, df)
        
        # Recommendations
        self.create_recommendations(story, stats)
        
        # Appendix
        self.create_appendix(story)
        
        # Build PDF
        doc.build(story)
        
        report_info = {
            'filename': filename,
            'filepath': filepath,
            'generated_at': datetime.now().isoformat(),
            'report_type': report_type,
            'period': period_text,
            'total_attacks': stats.get('total_attacks', 0),
            'file_size': os.path.getsize(filepath) if os.path.exists(filepath) else 0
        }
        
        print(f"Report generated successfully: {filename}")
        return report_info

def main():
    """Main function for testing"""
    generator = PDFReportGenerator()
    report = generator.generate_comprehensive_report(days_back=30)
    
    if report:
        print(f"\nReport Summary:")
        print(f"- Filename: {report['filename']}")
        print(f"- File size: {report['file_size']} bytes")
        print(f"- Total attacks: {report['total_attacks']}")
        print(f"- Report saved to: {report['filepath']}")

if __name__ == "__main__":
    main()
