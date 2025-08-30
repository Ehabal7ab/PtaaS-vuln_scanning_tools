import argparse
import json
import requests
import os
from datetime import datetime
import re
import logging
import sys
from fpdf import FPDF, HTMLMixin
from PIL import Image
import tempfile
import textwrap
import io
import base64
import hashlib

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s: %(message)s',
    handlers=[
        logging.FileHandler("ai_analyzer.log"),
        logging.StreamHandler(sys.stdout)
    ]
)

# Custom FPDF class with HTML support
class PDF(FPDF, HTMLMixin):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.add_font('Roboto', '', 'Roboto-Regular.ttf', uni=True)
        self.add_font('Roboto', 'B', 'Roboto-Bold.ttf', uni=True)
        self.add_font('Roboto', 'I', 'Roboto-Italic.ttf', uni=True)
        self.add_font('Roboto', 'BI', 'Roboto-BoldItalic.ttf', uni=True)
        self.set_font('Roboto', '', 10)
        
    def footer(self):
        self.set_y(-15)
        self.set_font('Roboto', 'I', 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f'Page {self.page_no()}/{{nb}}', 0, 0, 'C')

def download_fonts():
    """Download Roboto fonts if not present"""
    font_urls = {
        'Roboto-Regular.ttf': 'https://github.com/google/fonts/raw/main/apache/roboto/Roboto-Regular.ttf',
        'Roboto-Bold.ttf': 'https://github.com/google/fonts/raw/main/apache/roboto/Roboto-Bold.ttf',
        'Roboto-Italic.ttf': 'https://github.com/google/fonts/raw/main/apache/roboto/Roboto-Italic.ttf',
        'Roboto-BoldItalic.ttf': 'https://github.com/google/fonts/raw/main/apache/roboto/Roboto-BoldItalic.ttf'
    }
    
    for font_file, url in font_urls.items():
        if not os.path.exists(font_file):
            try:
                logging.info(f"Downloading font: {font_file}")
                response = requests.get(url)
                with open(font_file, 'wb') as f:
                    f.write(response.content)
            except Exception as e:
                logging.error(f"Failed to download font {font_file}: {e}")

def clean_ai_response(ai_response_text):
    """
    Remove Markdown code fences and trim whitespace from AI responses.
    """
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", ai_response_text.strip(), flags=re.IGNORECASE | re.MULTILINE)
    cleaned = cleaned.strip()
    return cleaned

def analyze_vulns(vulns, model, logf, ollama_url, headers):
    enhanced_vulns = []
    # Filter out info severity vulnerabilities
    filtered_vulns = [v for v in vulns if v.get('severity', '').lower() != 'info']
    
    for vuln in filtered_vulns:
        prompt = f"""
You are a professional penetration tester. Analyze the following vulnerability scan results.

**Vulnerability Data:**
{json.dumps(vuln, indent=2)}

**Your Task:**
For each finding, provide a structured JSON object with the following keys:
- "vulnerability_name": Short name/summary of the issue.
- "ai_risk_assessment": One of ["Critical", "High", "Medium", "Low"].
- "ai_exploitability": Describe if the vulnerability is known to be exploitable (include CVEs, public exploits, or note if none are known).
- "ai_attack_scenario": Brief example of how an attacker could exploit this.
- "ai_impact": The potential impact if exploited.
- "ai_remediation_step": The most effective remediation or mitigation.

**Important Rules:**
- Respond ONLY with valid JSON. Do NOT include markdown, code fences, or any extra text.
- Output an array of objects if multiple vulnerabilities are present.
- Do NOT include explanations or text outside the JSON.
"""
        data = {
            "model": model,
            "prompt": prompt,
            "stream": False
        }

        try:
            logf.write(f"[{datetime.now()}] Analyzing vulnerability: {vuln.get('name', vuln.get('vulnerability', 'Unknown'))}...\n")
            response = requests.post(ollama_url, json=data, headers=headers, timeout=120)
            response.raise_for_status()
            result = response.json()
            ai_response_text = result.get('response', '').strip()

            ai_response_text = clean_ai_response(ai_response_text)

            try:
                ai_analysis = json.loads(ai_response_text)
                if isinstance(ai_analysis, list):
                    enhanced_vuln = {**vuln, "ai_analysis": ai_analysis}
                else:
                    enhanced_vuln = {**vuln, **ai_analysis}
            except json.JSONDecodeError:
                logf.write(f"[{datetime.now()}] AI response was not valid JSON for vuln {vuln.get('name', vuln.get('vulnerability', 'Unknown'))}. Saving raw response only.\n")
                enhanced_vuln = {**vuln, "ai_raw_response": ai_response_text}

            enhanced_vulns.append(enhanced_vuln)
        except requests.exceptions.RequestException as e:
            logf.write(f"[{datetime.now()}] Request to Ollama failed for vuln {vuln.get('name', vuln.get('vulnerability', 'Unknown'))}: {e}\n")
            enhanced_vulns.append(vuln)
    return enhanced_vulns

def create_severity_chart(stats):
    """Create a simple severity distribution pie chart image"""
    try:
        import matplotlib.pyplot as plt
        
        # Define severity colors
        colors = {
            'critical': '#ff0000',  # Red
            'high': '#ff6600',      # Orange
            'medium': '#ffcc00',    # Yellow
            'low': '#00cc00'        # Green
        }
        
        # Extract data
        labels = []
        sizes = []
        chart_colors = []
        
        for sev, count in stats.items():
            if count > 0:
                labels.append(sev.upper())
                sizes.append(count)
                chart_colors.append(colors.get(sev.lower(), '#cccccc'))
        
        if not sizes:
            return None
            
        # Create pie chart
        plt.figure(figsize=(5, 3))
        plt.pie(sizes, labels=labels, colors=chart_colors, autopct='%1.1f%%', startangle=90)
        plt.axis('equal')
        plt.title('Vulnerability Severity Distribution')
        
        # Save to buffer
        buf = io.BytesIO()
        plt.savefig(buf, format='png', dpi=300, bbox_inches='tight')
        plt.close()
        buf.seek(0)
        
        # Save to temporary file
        temp_file = f"severity_chart_{hashlib.md5(str(stats).encode()).hexdigest()}.png"
        with open(temp_file, 'wb') as f:
            f.write(buf.getvalue())
        
        return temp_file
    except Exception as e:
        logging.error(f"Failed to create chart: {e}")
        return None

def generate_pdf_report(report_data, output_file):
    """
    Generate a professional-looking PDF report from vulnerability data
    with modern design and comprehensive information.
    """
    try:
        # Download fonts first
        download_fonts()
        
        # Initialize PDF
        pdf = PDF(orientation='P', unit='mm', format='A4')
        pdf.set_author('Security Scanner with AI Analysis')
        pdf.set_title('Vulnerability Assessment Report')
        pdf.set_creation_date(datetime.now())
        pdf.alias_nb_pages()
        pdf.set_auto_page_break(True, margin=15)
        
        # Cover page
        pdf.add_page()
        
        # Company/Logo placeholder
        pdf.set_fill_color(30, 30, 30)
        pdf.rect(0, 0, 210, 297, 'F')
        
        # Title
        pdf.set_y(60)
        pdf.set_font('Roboto', 'B', 28)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(0, 20, 'VULNERABILITY', 0, 1, 'C')
        pdf.cell(0, 20, 'ASSESSMENT REPORT', 0, 1, 'C')
        
        # Date
        pdf.set_y(120)
        pdf.set_font('Roboto', '', 14)
        pdf.set_text_color(200, 200, 200)
        pdf.cell(0, 10, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 0, 1, 'C')
        
        # Executive Summary section
        pdf.add_page()
        pdf.set_text_color(0, 0, 0)
        pdf.set_fill_color(41, 128, 185)  # Blue header
        pdf.rect(0, 0, 210, 20, 'F')
        pdf.set_y(5)
        pdf.set_font('Roboto', 'B', 16)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(0, 10, 'EXECUTIVE SUMMARY', 0, 1, 'C')
        
        # Reset text color
        pdf.set_text_color(0, 0, 0)
        pdf.set_y(25)
        
        # Total vulnerabilities
        total_vulns = len([v for v in report_data.get("vulnerabilities", []) 
                          if v.get('severity', '').lower() != 'info'])
        
        pdf.set_font('Roboto', 'B', 12)
        pdf.cell(0, 10, f"Total Vulnerabilities Detected: {total_vulns}", 0, 1)
        
        # Add severity statistics
        summary = report_data.get("vulnerability_summary", {}).get("by_severity", {})
        
        # Try to create a chart
        chart_file = create_severity_chart(summary)
        if chart_file and os.path.exists(chart_file):
            pdf.ln(5)
            pdf.cell(0, 10, "Vulnerability Severity Distribution:", 0, 1)
            pdf.image(chart_file, x=55, y=None, w=100)
            pdf.ln(5)
            try:
                os.remove(chart_file)
            except:
                pass
        
        # Draw severity bars with colors
        severities = [
            ("critical", (255, 0, 0)),  # Red
            ("high", (255, 102, 0)),    # Orange
            ("medium", (255, 204, 0)),  # Yellow
            ("low", (0, 204, 0))        # Green
        ]
        
        pdf.ln(5)
        pdf.set_font('Roboto', 'B', 12)
        pdf.cell(0, 10, "Vulnerability Breakdown:", 0, 1)
        
        for severity, color in severities:
            count = summary.get(severity, 0)
            if count > 0:
                pdf.set_font('Roboto', 'B', 11)
                pdf.set_text_color(*color)
                pdf.cell(30, 8, severity.upper(), 0, 0)
                pdf.set_text_color(0, 0, 0)
                pdf.set_font('Roboto', '', 11)
                pdf.cell(0, 8, f": {count}", 0, 1)
                
                # Add severity bar
                bar_length = min(150, count * 15)  # Scale bar length
                pdf.set_fill_color(*color)
                pdf.rect(30, pdf.get_y(), bar_length, 5, 'F')
                pdf.ln(8)
        
        # Reset text color
        pdf.set_text_color(0, 0, 0)
        
        # Add tool statistics
        tool_summary = report_data.get("vulnerability_summary", {}).get("by_tool", {})
        pdf.ln(5)
        pdf.set_font('Roboto', 'B', 12)
        pdf.cell(0, 10, "Vulnerabilities by Tool:", 0, 1)
        
        for tool, count in tool_summary.items():
            pdf.set_font('Roboto', '', 11)
            pdf.cell(40, 8, f"{tool.upper()}", 0, 0)
            pdf.cell(0, 8, f": {count}", 0, 1)
        
        # Table of Contents
        pdf.add_page()
        pdf.set_fill_color(41, 128, 185)  # Blue header
        pdf.rect(0, 0, 210, 20, 'F')
        pdf.set_y(5)
        pdf.set_font('Roboto', 'B', 16)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(0, 10, 'TABLE OF CONTENTS', 0, 1, 'C')
        pdf.set_text_color(0, 0, 0)
        pdf.set_y(25)
        
        pdf.set_font('Roboto', '', 12)
        pdf.cell(0, 10, "1. Executive Summary", 0, 1)
        pdf.cell(0, 10, "2. Detailed Findings", 0, 1)
        pdf.cell(0, 10, "3. Recommendations", 0, 1)
        pdf.cell(0, 10, "4. Appendix: Methodology", 0, 1)
        
        # Detailed findings section
        pdf.add_page()
        pdf.set_fill_color(41, 128, 185)  # Blue header
        pdf.rect(0, 0, 210, 20, 'F')
        pdf.set_y(5)
        pdf.set_font('Roboto', 'B', 16)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(0, 10, 'DETAILED FINDINGS', 0, 1, 'C')
        pdf.set_text_color(0, 0, 0)
        pdf.set_y(25)
        
        for i, vuln in enumerate(report_data.get("vulnerabilities", []), 1):
            if vuln.get('severity', '').lower() == 'info':
                continue  # Skip info severity vulnerabilities
                
            severity = vuln.get('severity', 'Unknown').upper()
            name = vuln.get('vulnerability', 'Unknown Vulnerability')
            tool = vuln.get('tool', 'Unknown Tool')
            
            # Set color based on severity
            if severity.lower() == 'critical':
                header_color = (255, 0, 0)
            elif severity.lower() == 'high':
                header_color = (255, 102, 0)
            elif severity.lower() == 'medium':
                header_color = (255, 204, 0)
            elif severity.lower() == 'low':
                header_color = (0, 204, 0)
            else:
                header_color = (100, 100, 100)
            
            # Check if we need a new page
            if pdf.get_y() > 240:
                pdf.add_page()
                pdf.set_y(25)
            
            # Vulnerability section header with colored background
            pdf.set_fill_color(*header_color)
            pdf.rect(10, pdf.get_y(), 190, 12, 'F')
            pdf.set_text_color(255, 255, 255)
            pdf.set_font('Roboto', 'B', 12)
            pdf.set_xy(12, pdf.get_y() + 2)
            pdf.cell(186, 8, f"{i}. {name[:70]}", 0, 1)
            pdf.set_text_color(0, 0, 0)
            pdf.ln(2)
            
            # Create a metadata box
            pdf.set_fill_color(240, 240, 240)  # Light gray background
            start_y = pdf.get_y()
            pdf.rect(15, start_y, 180, 20, 'F')
            
            # Severity and tool info
            pdf.set_xy(20, start_y + 2)
            pdf.set_font('Roboto', 'B', 10)
            pdf.cell(20, 8, 'Severity:', 0, 0)
            
            # Severity label with color
            pdf.set_font('Roboto', 'B', 10)
            pdf.set_text_color(*header_color)
            pdf.cell(30, 8, severity, 0, 0)
            pdf.set_text_color(0, 0, 0)
            
            pdf.set_font('Roboto', 'B', 10)
            pdf.cell(15, 8, 'Tool:', 0, 0)
            pdf.set_font('Roboto', '', 10)
            pdf.cell(40, 8, tool.upper(), 0, 0)
            
            # Add a reference ID if available
            details_obj = None
            if 'details' in vuln and isinstance(vuln['details'], str):
                try:
                    details_obj = json.loads(vuln['details'])
                except:
                    details_obj = None
            
            if details_obj and ('osvdb_id' in details_obj or 'id' in details_obj):
                ref_id = details_obj.get('osvdb_id') or details_obj.get('id')
                if ref_id:
                    pdf.set_font('Roboto', 'B', 10)
                    pdf.cell(20, 8, 'Ref ID:', 0, 0)
                    pdf.set_font('Roboto', '', 10)
                    pdf.cell(0, 8, str(ref_id), 0, 0)
            
            pdf.ln(12)
            
            # AI Analysis section
            if 'ai_analysis' in vuln or any(key.startswith('ai_') for key in vuln.keys()):
                ai_data = None
                
                # Determine which AI analysis data to use
                if 'ai_analysis' in vuln and isinstance(vuln['ai_analysis'], list) and len(vuln['ai_analysis']) > 0:
                    ai_data = vuln['ai_analysis'][0]
                elif any(key.startswith('ai_') for key in vuln.keys()):
                    ai_data = vuln
                
                if ai_data:
                    # AI Analysis header
                    pdf.set_fill_color(70, 130, 180)  # Steel Blue
                    pdf.rect(15, pdf.get_y(), 180, 10, 'F')
                    pdf.set_font('Roboto', 'B', 11)
                    pdf.set_text_color(255, 255, 255)
                    pdf.set_xy(20, pdf.get_y() + 2)
                    pdf.cell(0, 6, 'AI ANALYSIS', 0, 1)
                    pdf.set_text_color(0, 0, 0)
                    pdf.ln(2)
                    
                    # Process AI data fields
                    fields = [
                        ('AI Risk Assessment', 'ai_risk_assessment'),
                        ('Exploitability', 'ai_exploitability'),
                        ('Attack Scenario', 'ai_attack_scenario'),
                        ('Impact', 'ai_impact'),
                        ('Remediation', 'ai_remediation_step'),
                        ('Vulnerability Name', 'vulnerability_name')
                    ]
                    
                    for label, key in fields:
                        if key in ai_data:
                            value = str(ai_data[key])
                            
                            pdf.set_font('Roboto', 'B', 10)
                            pdf.set_x(20)
                            pdf.cell(40, 6, f"{label}:", 0, 0)
                            
                            # Format text
                            pdf.set_font('Roboto', '', 10)
                            
                            # Use multi_cell for longer text
                            if len(value) > 70:
                                pdf.ln()
                                pdf.set_x(25)
                                wrapped_text = textwrap.fill(value, width=80)
                                pdf.multi_cell(165, 6, wrapped_text)
                            else:
                                pdf.cell(0, 6, value, 0, 1)
                            
                            pdf.ln(2)
                
                # Raw AI response for debugging
                if 'ai_raw_response' in vuln:
                    pdf.set_font('Roboto', 'I', 8)
                    pdf.set_x(20)
                    pdf.multi_cell(165, 4, f"AI Raw Response: {vuln['ai_raw_response'][:200]}...")
                    pdf.ln(2)
            
            # Technical Details
            if 'details' in vuln:
                try:
                    details = vuln['details']
                    if isinstance(details, str):
                        details_obj = json.loads(details)
                        
                        # Technical Details header
                        pdf.set_fill_color(100, 100, 100)  # Gray
                        pdf.rect(15, pdf.get_y(), 180, 10, 'F')
                        pdf.set_font('Roboto', 'B', 11)
                        pdf.set_text_color(255, 255, 255)
                        pdf.set_xy(20, pdf.get_y() + 2)
                        pdf.cell(0, 6, 'TECHNICAL DETAILS', 0, 1)
                        pdf.set_text_color(0, 0, 0)
                        pdf.ln(2)
                        
                        # Parse details object
                        detail_fields = [
                            ('Description', 'description'),
                            ('URL/Path', 'url_path'),
                            ('Port', 'port'),
                            ('Service', 'service'),
                            ('Output', 'output'),
                            ('Target', 'target')
                        ]
                        
                        for label, key in detail_fields:
                            if key in details_obj and details_obj[key]:
                                value = str(details_obj[key])
                                
                                pdf.set_font('Roboto', 'B', 10)
                                pdf.set_x(20)
                                pdf.cell(40, 6, f"{label}:", 0, 0)
                                
                                # Format text
                                pdf.set_font('Roboto', '', 10)
                                
                                # Use multi_cell for longer text
                                if len(value) > 70:
                                    pdf.ln()
                                    pdf.set_x(25)
                                    wrapped_text = textwrap.fill(value, width=80)
                                    pdf.multi_cell(165, 6, wrapped_text)
                                else:
                                    pdf.cell(0, 6, value, 0, 1)
                                
                                pdf.ln(2)
                        
                        # Additional info if present
                        if 'additional_info' in details_obj and isinstance(details_obj['additional_info'], list):
                            pdf.set_font('Roboto', 'B', 10)
                            pdf.set_x(20)
                            pdf.cell(0, 6, "Additional Information:", 0, 1)
                            
                            pdf.set_font('Roboto', '', 9)
                            for info in details_obj['additional_info']:
                                pdf.set_x(25)
                                pdf.multi_cell(165, 5, f"• {info}")
                
                except (json.JSONDecodeError, TypeError) as e:
                    # If details parsing fails, show raw details
                    pdf.set_font('Roboto', 'I', 9)
                    pdf.set_x(20)
                    pdf.multi_cell(165, 5, f"Raw details: {str(vuln['details'])[:200]}...")
            
            # Add a separator line between vulnerabilities
            pdf.ln(5)
            pdf.set_draw_color(200, 200, 200)
            pdf.line(15, pdf.get_y(), 195, pdf.get_y())
            pdf.ln(8)
        
        # Recommendations section
        pdf.add_page()
        pdf.set_fill_color(41, 128, 185)  # Blue header
        pdf.rect(0, 0, 210, 20, 'F')
        pdf.set_y(5)
        pdf.set_font('Roboto', 'B', 16)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(0, 10, 'RECOMMENDATIONS', 0, 1, 'C')
        pdf.set_text_color(0, 0, 0)
        pdf.set_y(25)
        
        # Find all unique remediation steps from AI analysis
        remediation_steps = set()
        for vuln in report_data.get("vulnerabilities", []):
            ai_data = None
            if 'ai_analysis' in vuln and isinstance(vuln['ai_analysis'], list) and vuln['ai_analysis']:
                ai_data = vuln['ai_analysis'][0]
            elif 'ai_remediation_step' in vuln:
                ai_data = vuln
                
            if ai_data and 'ai_remediation_step' in ai_data:
                remediation_steps.add(ai_data['ai_remediation_step'])
        
        # Display AI-generated remediation steps first
        if remediation_steps:
            pdf.set_font('Roboto', 'B', 12)
            pdf.cell(0, 10, "AI-Generated Remediation Steps:", 0, 1)
            
            pdf.set_font('Roboto', '', 11)
            for i, step in enumerate(remediation_steps, 1):
                pdf.set_x(15)
                pdf.cell(10, 8, f"{i}.", 0, 0)
                
                wrapped_text = textwrap.fill(step, width=80)
                pdf.multi_cell(165, 6, wrapped_text)
                pdf.ln(2)
        
        # Add general recommendations
        pdf.ln(5)
        pdf.set_font('Roboto', 'B', 12)
        pdf.cell(0, 10, "General Security Recommendations:", 0, 1)
        
        recommendations = [
            "Apply all security patches and updates to address known vulnerabilities.",
            "Implement proper input validation to prevent injection attacks.",
            "Review and secure authentication mechanisms and session management.",
            "Ensure proper access controls are in place for all sensitive resources.",
            "Enable HTTPS across all web applications and implement proper TLS configuration.",
            "Disable unnecessary services and ports to minimize attack surface.",
            "Regularly back up critical data and test restoration procedures.",
            "Implement a comprehensive security monitoring solution.",
            "Conduct regular security awareness training for all staff.",
            "Perform periodic penetration testing and vulnerability assessments."
        ]
        
        pdf.set_font('Roboto', '', 11)
        for i, rec in enumerate(recommendations, 1):
            pdf.set_x(15)
            pdf.cell(10, 8, f"{i}.", 0, 0)
            
            wrapped_text = textwrap.fill(rec, width=80)
            pdf.multi_cell(165, 6, wrapped_text)
            pdf.ln(2)
        
        # Methodology appendix
        pdf.add_page()
        pdf.set_fill_color(41, 128, 185)  # Blue header
        pdf.rect(0, 0, 210, 20, 'F')
        pdf.set_y(5)
        pdf.set_font('Roboto', 'B', 16)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(0, 10, 'APPENDIX: METHODOLOGY', 0, 1, 'C')
        pdf.set_text_color(0, 0, 0)
        pdf.set_y(25)
        
        pdf.set_font('Roboto', 'B', 12)
        pdf.cell(0, 10, "Assessment Methodology", 0, 1)
        
        pdf.set_font('Roboto', '', 11)
        pdf.multi_cell(0, 6, "This vulnerability assessment was conducted using a combination of industry-standard security tools and AI-based analysis. The following methodology was employed:")
        pdf.ln(2)
        
        methodologies = [
            "Automated scanning with multiple tools including NMAP, Nikto, and OWASP ZAP",
            "Identification of potential security vulnerabilities in web applications and infrastructure",
            "AI-powered analysis to evaluate the severity, exploitability, and impact of each finding",
            "Generation of custom remediation steps based on the specific vulnerabilities detected",
            "Prioritization of findings based on risk to help focus remediation efforts"
        ]
        
        for i, method in enumerate(methodologies, 1):
            pdf.set_x(15)
            pdf.cell(10, 8, f"{i}.", 0, 0)
            pdf.multi_cell(165, 6, method)
            pdf.ln(2)
        
        pdf.ln(5)
        pdf.set_font('Roboto', 'B', 12)
        pdf.cell(0, 10, "Tools Used", 0, 1)
        
        tools = [
            {"name": "NMAP", "description": "Network exploration and security auditing tool used to discover hosts and services on a network."},
            {"name": "Nikto", "description": "Web server scanner that performs comprehensive tests against web servers for multiple items including dangerous files and outdated versions."},
            {"name": "OWASP ZAP", "description": "Integrated penetration testing tool for finding vulnerabilities in web applications."},
            {"name": "AI Analysis", "description": f"Advanced AI model ({report_data.get('ai_analysis', {}).get('ai_model', 'AI model')}) used to analyze and contextualize findings."}
        ]
        
        for tool in tools:
            pdf.set_font('Roboto', 'B', 11)
            pdf.cell(0, 8, tool["name"], 0, 1)
            
            pdf.set_font('Roboto', '', 10)
            pdf.set_x(15)
            pdf.multi_cell(175, 6, tool["description"])
            pdf.ln(2)
        
        # Save the PDF
        try:
            pdf.output(output_file)
            logging.info(f"PDF report successfully generated: {output_file}")
            return output_file
        except Exception as e:
            logging.error(f"Error creating PDF: {e}")
            # Try a simpler PDF with basic font if the custom one fails
            return create_fallback_pdf(report_data, output_file)
    except Exception as e:
        logging.error(f"Error in PDF generation: {e}")
        return create_fallback_pdf(report_data, output_file)

def create_fallback_pdf(report_data, output_file):
    """Create a simpler PDF report when the main function fails"""
    try:
        pdf = FPDF()
        pdf.add_page()
        pdf.set_font('Arial', 'B', 16)
        pdf.cell(0, 10, 'Vulnerability Assessment Report', 0, 1, 'C')
        
        # Add basic info
        pdf.set_font('Arial', '', 12)
        total_vulns = len([v for v in report_data.get("vulnerabilities", []) 
                          if v.get('severity', '').lower() != 'info'])
        pdf.cell(0, 10, f"Total vulnerabilities: {total_vulns}", 0, 1)
        
        # Add findings
        pdf.set_font('Arial', 'B', 14)
        pdf.cell(0, 10, "Vulnerabilities:", 0, 1)
        
        for i, vuln in enumerate(report_data.get("vulnerabilities", []), 1):
            if vuln.get('severity', '').lower() == 'info':
                continue
                
            pdf.set_font('Arial', 'B', 12)
            pdf.cell(0, 8, f"{i}. {vuln.get('vulnerability', 'Unknown')}", 0, 1)
            
            pdf.set_font('Arial', '', 10)
            pdf.cell(30, 6, f"Severity: {vuln.get('severity', 'Unknown')}", 0, 1)
            pdf.cell(30, 6, f"Tool: {vuln.get('tool', 'Unknown')}", 0, 1)
            
            # Add AI analysis if available
            if 'ai_analysis' in vuln and isinstance(vuln['ai_analysis'], list) and vuln['ai_analysis']:
                ai_data = vuln['ai_analysis'][0]
                pdf.set_font('Arial', 'I', 10)
                pdf.cell(0, 6, "AI Analysis:", 0, 1)
                
                if 'ai_remediation_step' in ai_data:
                    pdf.multi_cell(0, 6, f"Remediation: {ai_data['ai_remediation_step']}")
            
            pdf.ln(5)
        
        pdf.output(output_file)
        logging.info(f"Fallback PDF report generated: {output_file}")
        return output_file
    except Exception as e:
        logging.error(f"Failed to create fallback PDF: {e}")
        return None

def main():
    parser = argparse.ArgumentParser(description='Analyze vulnerability report(s) with AI using Ollama.')
    parser.add_argument('--input-report', nargs='+', required=True, help='Path(s) to the JSON vulnerability/ZAP reports.')
    parser.add_argument('--output-report', required=True, help='Path to save the AI-enhanced JSON report.')
    parser.add_argument('--model', required=False, default=os.environ.get('AI_MODEL', 'llama3.1:8b'), help='Ollama model name')
    parser.add_argument('--pdf-output', required=False, help='Path to save the PDF report (default: report.pdf)')
    parser.add_argument('--max-vulns-to-analyze', type=int, default=10, help='Maximum number of vulnerabilities to analyze with AI to improve performance')
    args = parser.parse_args()

    ollama_url = "http://localhost:11434/api/generate"
    headers = {'Content-Type': 'application/json'}

    enhanced_results = []
    with open('ai_analyzer.log', 'a', encoding='utf-8') as logf:
        for rep in args.input_report:
            try:
                with open(rep, 'r') as f:
                    report_data = json.load(f)
            except FileNotFoundError:
                logf.write(f"[{datetime.now()}] Error: Input file {rep} not found.\n")
                continue
            except json.JSONDecodeError:
                logf.write(f"[{datetime.now()}] Error: Could not decode JSON from {rep}.\n")
                continue

            vulns = []
            for key in ['vulnerabilities', 'findings', 'alerts']:
                if key in report_data and isinstance(report_data[key], list):
                    vulns = report_data[key]
                    break

            if not vulns:
                logf.write(f"[{datetime.now()}] Warning: No vulnerabilities/findings/alerts found in {rep}.\n")
                continue

            # Filter out info severity findings and limit the number to analyze
            vulns = [v for v in vulns if v.get('severity', '').lower() != 'info']
            
            # Analyze a limited number of vulnerabilities
            vulns_to_analyze = vulns[:args.max_vulns_to_analyze]
            logf.write(f"[{datetime.now()}] Analyzing {len(vulns_to_analyze)} out of {len(vulns)} vulnerabilities to improve performance\n")
            
            enhanced_vulns = analyze_vulns(vulns_to_analyze, args.model, logf, ollama_url, headers)
            
            # Add remaining vulnerabilities without analysis
            remaining_vulns = vulns[args.max_vulns_to_analyze:]
            enhanced_vulns.extend(remaining_vulns)

            enhanced_result = dict(report_data)
            enhanced_result['ai_analysis'] = {
                'ai_analyzed': True,
                'ai_model': args.model,
                'source_file': rep
            }
            key = next((k for k in ['vulnerabilities', 'findings', 'alerts'] if k in report_data), 'vulnerabilities')
            enhanced_result[key] = enhanced_vulns
            enhanced_results.append(enhanced_result)

        if len(enhanced_results) == 1:
            final = enhanced_results[0]
        else:
            final = {'reports': enhanced_results}

        with open(args.output_report, 'w', encoding='utf-8') as outf:
            json.dump(final, outf, indent=4, ensure_ascii=False)

        logf.write(f"[{datetime.now()}] AI analysis complete. Enhanced report saved to {args.output_report}\n")
        
        # Generate PDF report
        pdf_output = args.pdf_output or "vulnerability_report.pdf"
        generate_pdf_report(final, pdf_output)
        logf.write(f"[{datetime.now()}] PDF report generated: {pdf_output}\n")

if __name__ == '__main__':
    main()