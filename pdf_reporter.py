# pdf_reporter.py - Generate PDF reports for scans
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from datetime import datetime
import os
import json

class PDFReporter:
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self.create_custom_styles()
    
    def create_custom_styles(self):
        """Create custom styles for PDF reports"""
        # Check if style already exists before adding
        style_names = [style.name for style in self.styles.byName.values()]
        
        if 'CustomTitle' not in style_names:
            self.styles.add(ParagraphStyle(
                name='CustomTitle',
                parent=self.styles['Heading1'],
                fontSize=24,
                alignment=TA_CENTER,
                spaceAfter=30,
                textColor=colors.HexColor('#667eea')
            ))
        
        if 'CustomHeading' not in style_names:
            self.styles.add(ParagraphStyle(
                name='CustomHeading',
                parent=self.styles['Heading2'],
                fontSize=16,
                spaceAfter=12,
                textColor=colors.HexColor('#4a5568')
            ))
        
        if 'ResultPhishing' not in style_names:
            self.styles.add(ParagraphStyle(
                name='ResultPhishing',
                parent=self.styles['Normal'],
                fontSize=14,
                textColor=colors.red,
                alignment=TA_CENTER,
                backColor=colors.HexColor('#ffe5e5'),
                spaceAfter=20,
                spaceBefore=20,
                borderWidth=1,
                borderColor=colors.red,
                borderPadding=10
            ))
        
        if 'ResultSafe' not in style_names:
            self.styles.add(ParagraphStyle(
                name='ResultSafe',
                parent=self.styles['Normal'],
                fontSize=14,
                textColor=colors.green,
                alignment=TA_CENTER,
                backColor=colors.HexColor('#e5ffe5'),
                spaceAfter=20,
                spaceBefore=20,
                borderWidth=1,
                borderColor=colors.green,
                borderPadding=10
            ))
    
    def generate_scan_report(self, scan_data, output_path=None):
        """Generate PDF report for a single scan"""
        if not output_path:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            os.makedirs('reports', exist_ok=True)
            output_path = f"reports/scan_report_{timestamp}.pdf"
        
        # Create reports directory if it doesn't exist
        os.makedirs('reports', exist_ok=True)
        
        # Create the PDF document
        doc = SimpleDocTemplate(output_path, pagesize=A4)
        story = []
        
        # Title
        title = Paragraph("Phishing Detection Report", self.styles['CustomTitle'])
        story.append(title)
        
        # Date
        date_str = datetime.now().strftime("%B %d, %Y at %H:%M:%S")
        date = Paragraph(f"Generated: {date_str}", self.styles['Normal'])
        story.append(date)
        story.append(Spacer(1, 0.3 * inch))
        
        # Scan Result
        result = scan_data.get('result', 'Unknown')
        if result == 'Phishing':
            result_text = "⚠️ PHISHING DETECTED!"
            result_style = self.styles['ResultPhishing']
        else:
            result_text = "✅ LEGITIMATE - SAFE"
            result_style = self.styles['ResultSafe']
        
        result_para = Paragraph(result_text, result_style)
        story.append(result_para)
        story.append(Spacer(1, 0.2 * inch))
        
        # Scan Details Table
        story.append(Paragraph("Scan Details", self.styles['CustomHeading']))
        
        details_data = [
            ["Field", "Value"],
            ["Scan ID", str(scan_data.get('id', 'N/A'))],
            ["Scan Type", scan_data.get('scan_type', 'N/A').upper()],
            ["Detector", scan_data.get('detector_type', 'N/A')],
            ["Confidence", f"{scan_data.get('confidence', 0) * 100:.1f}%" if scan_data.get('confidence') else "N/A"],
            ["Timestamp", scan_data.get('timestamp', date_str)]
        ]
        
        details_table = Table(details_data, colWidths=[2*inch, 4*inch])
        details_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#667eea')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f8f9fa')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#dee2e6'))
        ]))
        story.append(details_table)
        story.append(Spacer(1, 0.3 * inch))
        
        # Input Content
        story.append(Paragraph("Analyzed Content", self.styles['CustomHeading']))
        content = scan_data.get('input_content', 'N/A')
        content_para = Paragraph(content, self.styles['Normal'])
        story.append(content_para)
        story.append(Spacer(1, 0.3 * inch))
        
        # Features Analyzed
        if 'details' in scan_data and scan_data['details']:
            details = scan_data['details']
            
            if isinstance(details, str):
                try:
                    details = json.loads(details)
                except:
                    details = {'raw': details}
            
            if isinstance(details, dict) and 'features' in details:
                story.append(Paragraph("Features Analyzed", self.styles['CustomHeading']))
                features = details['features']
                
                feature_data = [["Feature", "Value"]]
                for key, value in list(features.items())[:15]:  # Limit to 15 features
                    feature_data.append([key.replace('_', ' ').title(), str(value)])
                
                if len(feature_data) > 1:
                    feature_table = Table(feature_data, colWidths=[2.5*inch, 2.5*inch])
                    feature_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#48bb78')),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, 0), 11),
                        ('BACKGROUND', (0, 1), (-1, -1), colors.HexColor('#f8f9fa')),
                        ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#dee2e6'))
                    ]))
                    story.append(feature_table)
        
        # Safety Recommendations
        story.append(Spacer(1, 0.3 * inch))
        story.append(Paragraph("Safety Recommendations", self.styles['CustomHeading']))
        
        if result == 'Phishing':
            recommendations = [
                "• DO NOT click any links in this message",
                "• DO NOT reply or provide any personal information",
                "• Delete this message immediately",
                "• If you already clicked, change your passwords immediately",
                "• Report this phishing attempt to your email provider",
                "• Enable two-factor authentication on all accounts"
            ]
        else:
            recommendations = [
                "• Always verify sender email addresses carefully",
                "• Check for HTTPS and padlock icon on websites",
                "• Enable two-factor authentication where possible",
                "• Keep your software and antivirus updated",
                "• Be cautious of unsolicited attachments",
                "• When in doubt, verify through official channels"
            ]
        
        for rec in recommendations:
            story.append(Paragraph(rec, self.styles['Normal']))
            story.append(Spacer(1, 0.1 * inch))
        
        # Footer
        story.append(Spacer(1, 0.5 * inch))
        footer = Paragraph(
            "Generated by Phishing Detector Web Application - Educational Project",
            ParagraphStyle('Footer', parent=self.styles['Normal'], fontSize=8, 
                          textColor=colors.grey, alignment=TA_CENTER)
        )
        story.append(footer)
        
        # Build PDF
        doc.build(story)
        return output_path
    
    def generate_history_report(self, scans, output_path=None):
        """Generate PDF report of scan history"""
        if not output_path:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            os.makedirs('reports', exist_ok=True)
            output_path = f"reports/history_report_{timestamp}.pdf"
        
        doc = SimpleDocTemplate(output_path, pagesize=A4, leftMargin=0.5*inch, rightMargin=0.5*inch)
        story = []
        
        # Title
        title = Paragraph("Scan History Report", self.styles['CustomTitle'])
        story.append(title)
        
        # Date
        date_str = datetime.now().strftime("%B %d, %Y at %H:%M:%S")
        date = Paragraph(f"Generated: {date_str}", self.styles['Normal'])
        story.append(date)
        story.append(Spacer(1, 0.3 * inch))
        
        # Summary Statistics
        story.append(Paragraph("Summary Statistics", self.styles['CustomHeading']))
        
        total = len(scans)
        phishing = sum(1 for s in scans if s.get('result') == 'Phishing')
        legitimate = sum(1 for s in scans if s.get('result') == 'Legitimate')
        
        stats_data = [
            ["Metric", "Value"],
            ["Total Scans", str(total)],
            ["Phishing Detected", str(phishing)],
            ["Legitimate", str(legitimate)],
            ["Accuracy", f"{(legitimate/total*100 if total > 0 else 0):.1f}%"],
        ]
        
        stats_table = Table(stats_data, colWidths=[2*inch, 2*inch])
        stats_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#667eea')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#dee2e6'))
        ]))
        story.append(stats_table)
        story.append(Spacer(1, 0.3 * inch))
        
        # Recent Scans
        story.append(Paragraph("Recent Scans", self.styles['CustomHeading']))
        
        recent_scans_data = [["Time", "Type", "Result", "Confidence"]]
        for scan in scans[:20]:  # Limit to 20 most recent
            timestamp = scan.get('timestamp', '')
            if timestamp and len(timestamp) > 16:
                timestamp = timestamp[:16].replace('T', ' ')
            
            recent_scans_data.append([
                timestamp,
                scan.get('scan_type', '').upper(),
                scan.get('result', ''),
                f"{scan.get('confidence', 0)*100:.1f}%" if scan.get('confidence') else "N/A"
            ])
        
        recent_table = Table(recent_scans_data, colWidths=[1.5*inch, 1*inch, 1.5*inch, 1.2*inch])
        recent_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#48bb78')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#dee2e6'))
        ]))
        story.append(recent_table)
        
        # Build PDF
        doc.build(story)
        return output_path

# Create global instance
pdf_reporter = PDFReporter()