"""
Report Generator Module
Generates PDF reports for security incidents
"""

import os
import io
from datetime import datetime, timedelta
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    Image, PageBreak, ListFlowable, ListItem
)
from reportlab.graphics.shapes import Drawing
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.charts.barcharts import VerticalBarChart

import matplotlib
matplotlib.use('Agg')  # Non-interactive backend
import matplotlib.pyplot as plt

from config import get_config
from database.db import get_attacks, get_attack_stats, get_blocked_ips, log_report

config = get_config()


class ReportGenerator:
    """
    Generates PDF security reports
    """

    def __init__(self):
        self.reports_dir = config.REPORTS_DIR

        # Ensure reports directory exists
        if not os.path.exists(self.reports_dir):
            os.makedirs(self.reports_dir)

        # Styles
        self.styles = getSampleStyleSheet()
        self._create_custom_styles()

    def _create_custom_styles(self):
        """Create custom paragraph styles"""
        self.styles.add(ParagraphStyle(
            name='CustomTitle',
            parent=self.styles['Heading1'],
            fontSize=24,
            spaceAfter=30,
            textColor=colors.HexColor('#2c3e50')
        ))

        self.styles.add(ParagraphStyle(
            name='SectionHeader',
            parent=self.styles['Heading2'],
            fontSize=16,
            spaceBefore=20,
            spaceAfter=10,
            textColor=colors.HexColor('#34495e')
        ))

        self.styles.add(ParagraphStyle(
            name='CustomBody',
            parent=self.styles['Normal'],
            fontSize=11,
            spaceAfter=12,
            leading=14
        ))

    def generate_report(self, report_type='summary', start_date=None, end_date=None,
                        include_sections=None):
        """
        Generate a PDF report

        Args:
            report_type: 'summary', 'detailed', or 'executive'
            start_date: Start date for report period
            end_date: End date for report period
            include_sections: List of sections to include

        Returns:
            Dictionary with report info
        """
        # Set default dates
        if not end_date:
            end_date = datetime.now()
        if not start_date:
            start_date = end_date - timedelta(days=7)

        # Default sections
        if not include_sections:
            include_sections = [
                'summary', 'attack_distribution', 'timeline',
                'top_attackers', 'blocked_ips', 'recommendations'
            ]

        # Generate filename
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"security_report_{report_type}_{timestamp}.pdf"
        filepath = os.path.join(self.reports_dir, filename)

        # Get data
        stats = get_attack_stats(hours=168)  # Last 7 days
        attacks = get_attacks(limit=500, start_date=start_date.isoformat(),
                             end_date=end_date.isoformat())
        blocked = get_blocked_ips()

        # Create PDF
        doc = SimpleDocTemplate(
            filepath,
            pagesize=A4,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=72
        )

        # Build content
        story = []

        # Cover page
        story.extend(self._create_cover_page(report_type, start_date, end_date))
        story.append(PageBreak())

        # Executive Summary
        if 'summary' in include_sections:
            story.extend(self._create_executive_summary(stats, attacks, blocked))

        # Attack Distribution
        if 'attack_distribution' in include_sections:
            story.extend(self._create_attack_distribution(stats))

        # Timeline Analysis
        if 'timeline' in include_sections:
            story.extend(self._create_timeline_section(stats))

        # Top Attackers
        if 'top_attackers' in include_sections:
            story.extend(self._create_top_attackers_section(stats))

        # Blocked IPs
        if 'blocked_ips' in include_sections:
            story.extend(self._create_blocked_ips_section(blocked))

        # Recommendations
        if 'recommendations' in include_sections:
            story.extend(self._create_recommendations_section(stats))

        # Build PDF
        doc.build(story)

        # Get file size
        file_size = os.path.getsize(filepath)

        # Log to database
        log_report(
            report_name=filename,
            report_type=report_type,
            date_from=start_date.date(),
            date_to=end_date.date(),
            file_path=filepath,
            file_size=file_size
        )

        return {
            'success': True,
            'filename': filename,
            'filepath': filepath,
            'file_size': file_size,
            'generated_at': datetime.now().isoformat()
        }

    def _create_cover_page(self, report_type, start_date, end_date):
        """Create cover page"""
        elements = []

        elements.append(Spacer(1, 2*inch))

        elements.append(Paragraph(
            "🛡️ Cyber Threat Intelligence Report",
            self.styles['CustomTitle']
        ))

        elements.append(Spacer(1, 0.5*inch))

        elements.append(Paragraph(
            f"Report Type: {report_type.title()}",
            self.styles['Heading3']
        ))

        elements.append(Paragraph(
            f"Period: {start_date.strftime('%B %d, %Y')} - {end_date.strftime('%B %d, %Y')}",
            self.styles['CustomBody']
        ))

        elements.append(Paragraph(
            f"Generated: {datetime.now().strftime('%B %d, %Y at %H:%M')}",
            self.styles['CustomBody']
        ))

        elements.append(Spacer(1, 2*inch))

        elements.append(Paragraph(
            "Network Intrusion Detection System",
            self.styles['Heading3']
        ))

        elements.append(Paragraph(
            "Powered by Machine Learning (Random Forest + XGBoost)",
            self.styles['CustomBody']
        ))

        return elements

    def _create_executive_summary(self, stats, attacks, blocked):
        """Create executive summary section"""
        elements = []

        elements.append(Paragraph("Executive Summary", self.styles['SectionHeader']))

        totals = stats.get('totals', {})
        total_attacks = totals.get('attack_count', 0) or 0
        blocked_count = len(blocked)

        summary_text = f"""
        During the reporting period, the Intrusion Detection System analyzed network traffic
        and detected <b>{total_attacks}</b> potential security threats. A total of
        <b>{blocked_count}</b> IP addresses were blocked due to malicious activity.
        """

        elements.append(Paragraph(summary_text, self.styles['CustomBody']))

        # Key metrics table
        category_counts = stats.get('category_counts', {})

        data = [
            ['Metric', 'Value'],
            ['Total Events Analyzed', str(totals.get('total_attacks', 0) or 0)],
            ['DOS Attacks', str(category_counts.get('DOS', 0))],
            ['Probe Attacks', str(category_counts.get('Probe', 0))],
            ['R2L Attacks', str(category_counts.get('R2L', 0))],
            ['U2R Attacks', str(category_counts.get('U2R', 0))],
            ['IPs Blocked', str(blocked_count)],
        ]

        table = Table(data, colWidths=[3*inch, 2*inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#3498db')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#ecf0f1')),
            ('GRID', (0, 0), (-1, -1), 1, colors.white),
            ('FONTSIZE', (0, 1), (-1, -1), 11),
            ('TOPPADDING', (0, 1), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 1), (-1, -1), 8),
        ]))

        elements.append(Spacer(1, 0.3*inch))
        elements.append(table)
        elements.append(Spacer(1, 0.5*inch))

        return elements

    def _create_attack_distribution(self, stats):
        """Create attack distribution section with pie chart"""
        elements = []

        elements.append(Paragraph("Attack Distribution", self.styles['SectionHeader']))

        category_counts = stats.get('category_counts', {})

        # Filter out Normal and zero values
        attack_counts = {k: v for k, v in category_counts.items()
                        if k != 'Normal' and v > 0}

        if attack_counts:
            # Create pie chart using matplotlib
            fig, ax = plt.subplots(figsize=(6, 4))

            labels = list(attack_counts.keys())
            sizes = list(attack_counts.values())
            colors_list = ['#e74c3c', '#3498db', '#f39c12', '#9b59b6']

            ax.pie(sizes, labels=labels, colors=colors_list[:len(labels)],
                  autopct='%1.1f%%', startangle=90)
            ax.axis('equal')
            ax.set_title('Attack Type Distribution')

            # Save to bytes
            img_buffer = io.BytesIO()
            plt.savefig(img_buffer, format='png', dpi=150, bbox_inches='tight')
            img_buffer.seek(0)
            plt.close()

            # Add to PDF
            img = Image(img_buffer, width=4*inch, height=3*inch)
            elements.append(img)
        else:
            elements.append(Paragraph(
                "No attacks detected during this period.",
                self.styles['CustomBody']
            ))

        elements.append(Spacer(1, 0.5*inch))

        return elements

    def _create_timeline_section(self, stats):
        """Create timeline analysis section"""
        elements = []

        elements.append(Paragraph("Attack Timeline", self.styles['SectionHeader']))

        hourly = stats.get('hourly_distribution', [])

        if hourly:
            # Create line chart
            fig, ax = plt.subplots(figsize=(8, 3))

            hours = [h['hour'][-8:-3] for h in hourly[-24:]]  # Last 24 hours
            counts = [h['count'] for h in hourly[-24:]]

            ax.plot(hours, counts, marker='o', color='#e74c3c', linewidth=2)
            ax.fill_between(range(len(hours)), counts, alpha=0.3, color='#e74c3c')
            ax.set_xlabel('Time')
            ax.set_ylabel('Attacks')
            ax.set_title('Attacks Over Time (Last 24 Hours)')
            plt.xticks(rotation=45)
            plt.tight_layout()

            img_buffer = io.BytesIO()
            plt.savefig(img_buffer, format='png', dpi=150, bbox_inches='tight')
            img_buffer.seek(0)
            plt.close()

            img = Image(img_buffer, width=6*inch, height=2.5*inch)
            elements.append(img)
        else:
            elements.append(Paragraph(
                "No timeline data available.",
                self.styles['CustomBody']
            ))

        elements.append(Spacer(1, 0.5*inch))

        return elements

    def _create_top_attackers_section(self, stats):
        """Create top attackers section"""
        elements = []

        elements.append(Paragraph("Top Attacker IPs", self.styles['SectionHeader']))

        top_attackers = stats.get('top_attackers', [])

        if top_attackers:
            data = [['Rank', 'IP Address', 'Attacks', 'Max Confidence', 'Attack Types']]

            for i, attacker in enumerate(top_attackers[:10], 1):
                data.append([
                    str(i),
                    attacker.get('source_ip', 'Unknown'),
                    str(attacker.get('attack_count', 0)),
                    f"{attacker.get('max_confidence', 0)*100:.1f}%",
                    attacker.get('attack_types', 'Unknown')
                ])

            table = Table(data, colWidths=[0.5*inch, 1.5*inch, 1*inch, 1*inch, 1.5*inch])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#e74c3c')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 10),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#bdc3c7')),
                ('TOPPADDING', (0, 0), (-1, -1), 6),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f9f9f9')]),
            ]))

            elements.append(table)
        else:
            elements.append(Paragraph(
                "No attacker data available.",
                self.styles['CustomBody']
            ))

        elements.append(Spacer(1, 0.5*inch))

        return elements

    def _create_blocked_ips_section(self, blocked):
        """Create blocked IPs section"""
        elements = []

        elements.append(Paragraph("Blocked IP Addresses", self.styles['SectionHeader']))

        elements.append(Paragraph(
            f"Total blocked IPs: <b>{len(blocked)}</b>",
            self.styles['CustomBody']
        ))

        if blocked:
            data = [['IP Address', 'Reason', 'Blocked At', 'Status']]

            for ip in blocked[:15]:  # Show top 15
                data.append([
                    ip.get('ip_address', 'Unknown'),
                    ip.get('reason', 'Unknown')[:30],
                    ip.get('blocked_at', 'Unknown')[:16] if ip.get('blocked_at') else 'Unknown',
                    ip.get('status', 'Unknown')
                ])

            table = Table(data, colWidths=[1.3*inch, 2*inch, 1.3*inch, 0.8*inch])
            table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#2c3e50')),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
                ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#bdc3c7')),
                ('TOPPADDING', (0, 0), (-1, -1), 5),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 5),
            ]))

            elements.append(table)

        elements.append(Spacer(1, 0.5*inch))

        return elements

    def _create_recommendations_section(self, stats):
        """Create recommendations section"""
        elements = []

        elements.append(Paragraph("Security Recommendations", self.styles['SectionHeader']))

        category_counts = stats.get('category_counts', {})

        recommendations = []

        # DOS recommendations
        if category_counts.get('DOS', 0) > 0:
            recommendations.append(
                "Implement rate limiting on all public-facing services to mitigate DOS attacks."
            )
            recommendations.append(
                "Consider deploying a DDoS protection service or hardware appliance."
            )
            recommendations.append(
                "Enable SYN cookies to protect against SYN flood attacks."
            )

        # Probe recommendations
        if category_counts.get('Probe', 0) > 0:
            recommendations.append(
                "Review firewall rules to ensure only necessary ports are exposed."
            )
            recommendations.append(
                "Implement port knocking or single packet authorization for sensitive services."
            )

        # R2L recommendations
        if category_counts.get('R2L', 0) > 0:
            recommendations.append(
                "Enforce strong password policies and implement multi-factor authentication."
            )
            recommendations.append(
                "Implement account lockout policies after failed login attempts."
            )

        # U2R recommendations
        if category_counts.get('U2R', 0) > 0:
            recommendations.append(
                "Apply the principle of least privilege to all user accounts."
            )
            recommendations.append(
                "Regularly patch and update all systems to prevent privilege escalation."
            )

        # General recommendations
        recommendations.extend([
            "Regularly review and update IDS rules and signatures.",
            "Conduct periodic security audits and penetration testing.",
            "Maintain up-to-date backups and test restoration procedures.",
            "Provide security awareness training to all employees."
        ])

        # Create bullet list
        list_items = [ListItem(Paragraph(rec, self.styles['CustomBody']))
                     for rec in recommendations]

        bullet_list = ListFlowable(
            list_items,
            bulletType='bullet',
            start='•',
            leftIndent=20
        )

        elements.append(bullet_list)
        elements.append(Spacer(1, 0.5*inch))

        return elements


# Singleton instance
_generator_instance = None


def get_report_generator():
    """Get or create report generator instance"""
    global _generator_instance
    if _generator_instance is None:
        _generator_instance = ReportGenerator()
    return _generator_instance
