import argparse
import json
import requests
import os
from datetime import datetime
import re
import logging
import sys
from fpdf import FPDF
import textwrap

# تكوين السجلات
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s: %(message)s',
    handlers=[
        logging.FileHandler("ai_analyzer.log"),
        logging.StreamHandler(sys.stdout)
    ]
)

class ProfessionalPDF(FPDF):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.set_auto_page_break(True, margin=15)
        # تتبع عناوين الأقسام لجدول المحتويات
        self.sections = []
        self.subsections = []
        
    def footer(self):
        self.set_y(-15)
        self.set_font('Arial', 'I', 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f'Page {self.page_no()}/{{nb}}', 0, 0, 'C')
        
    def create_cover_page(self, title, date):
        self.add_page()
        # صفحة غلاف بسيطة
        self.set_font('Arial', 'B', 24)
        self.set_text_color(0, 0, 0)
        self.set_y(80)
        
        for line in textwrap.wrap(title, width=35):
            self.cell(0, 12, line, 0, 1, 'C')
        
        self.set_y(160)
        self.set_font('Arial', '', 12)
        self.cell(0, 10, f"Generated: {date}", 0, 1, 'C')
    
    def add_section(self, title, bookmark=True):
        if bookmark:
            self.sections.append((title, self.page_no()))
        
        self.set_font('Arial', 'B', 14)
        self.set_text_color(0, 0, 0)
        self.cell(0, 10, title, 0, 1, 'L')
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(5)
    
    def add_subsection(self, title, bookmark=True):
        if bookmark:
            self.subsections.append((title, self.page_no()))
        
        self.set_font('Arial', 'B', 12)
        self.set_text_color(0, 0, 0)
        self.cell(0, 8, title, 0, 1, 'L')
        self.ln(2)
    
    def create_table_of_contents(self):
        self.add_page()
        self.set_font('Arial', 'B', 14)
        self.cell(0, 10, "TABLE OF CONTENTS", 0, 1, 'L')
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(5)
        
        self.set_font('Arial', 'B', 11)
        for i, (title, page) in enumerate(self.sections, 1):
            if title != "TABLE OF CONTENTS":
                self.set_font('Arial', 'B', 11)
                self.cell(0, 8, f"{i-1}. {title}", 0, 1)
                
                # Add subsections if applicable
                subsection_count = 0
                for subtitle, subpage in self.subsections:
                    if subpage >= page and (i == len(self.sections) or subpage < self.sections[i][1]):
                        self.set_font('Arial', '', 10)
                        self.cell(10, 6, "", 0, 0)
                        self.cell(0, 6, f"{i-1}.{subsection_count+1}. {subtitle} (page {subpage})", 0, 1)
                        subsection_count += 1
    
    def create_severity_chart(self, summary):
        if not summary:
            return
            
        severities = [
            ("critical", (180, 0, 0)),
            ("high", (220, 80, 0)),
            ("medium", (220, 180, 0)),
            ("low", (0, 160, 0))
        ]
        
        self.set_font('Arial', 'B', 11)
        self.cell(0, 8, "Vulnerability Severity Breakdown:", 0, 1)
        
        for severity, color in severities:
            count = summary.get(severity, 0)
            if count > 0:
                self.set_font('Arial', '', 10)
                self.cell(20, 6, severity.capitalize() + ":", 0, 0)
                
                # Only set color for the number count
                self.set_text_color(*color)
                self.set_font('Arial', 'B', 10)
                self.cell(10, 6, f"{count}", 0, 1)
                self.set_text_color(0, 0, 0)
    
    def create_tool_chart(self, tool_summary):
        if not tool_summary:
            return
            
        self.set_font('Arial', 'B', 11)
        self.cell(0, 8, "Vulnerabilities by Tool:", 0, 1)
        
        self.set_font('Arial', '', 10)
        for tool, count in tool_summary.items():
            self.cell(0, 6, f"{tool.capitalize()}: {count}", 0, 1)
    
    def format_detailed_finding(self, idx, vuln):
        severity = vuln.get('severity', 'Unknown').lower()
        tool = vuln.get('tool', 'Unknown Tool')
        name = vuln.get('vulnerability', 'Unknown Vulnerability')
        
        # Check if new page needed
        if self.get_y() > 250:
            self.add_page()
        
        # Vulnerability header with numbering
        self.set_font('Arial', 'B', 11)
        
        # Truncate name if too long
        if len(name) > 80:
            name = name[:77] + "..."
            
        self.cell(0, 8, f"{idx}. {name}", 0, 1)
        self.ln(1)
        
        # Metadata box with minimal styling
        self.set_font('Arial', 'B', 10)
        self.cell(25, 6, 'Severity:', 0, 0)
        
        # Use color only for the severity level text
        if severity == 'critical':
            self.set_text_color(180, 0, 0)
        elif severity == 'high':
            self.set_text_color(220, 80, 0)
        elif severity == 'medium':
            self.set_text_color(220, 180, 0)
        elif severity == 'low':
            self.set_text_color(0, 160, 0)
        else:
            self.set_text_color(100, 100, 100)
            
        self.cell(30, 6, severity.upper(), 0, 0)
        self.set_text_color(0, 0, 0)
        
        self.set_font('Arial', 'B', 10)
        self.cell(15, 6, 'Tool:', 0, 0)
        self.set_font('Arial', '', 10)
        self.cell(0, 6, tool.upper(), 0, 1)
        
        # Reference ID if available
        details_obj = None
        if 'details' in vuln and isinstance(vuln['details'], str):
            try:
                details_obj = json.loads(vuln['details'])
            except:
                details_obj = None
        
        if details_obj and ('osvdb_id' in details_obj or 'id' in details_obj):
            ref_id = details_obj.get('osvdb_id') or details_obj.get('id')
            if ref_id:
                self.set_font('Arial', 'B', 10)
                self.cell(20, 6, 'Ref ID:', 0, 0)
                self.set_font('Arial', '', 10)
                self.cell(0, 6, str(ref_id), 0, 1)
        
        self.ln(2)
        
        # AI Analysis section
        ai_data = None
        if 'ai_analysis' in vuln and isinstance(vuln['ai_analysis'], list) and len(vuln['ai_analysis']) > 0:
            ai_data = vuln['ai_analysis'][0]
        elif any(key.startswith('ai_') for key in vuln.keys()):
            ai_data = vuln
        elif 'vulnerabilities' in vuln and isinstance(vuln['vulnerabilities'], list) and len(vuln['vulnerabilities']) > 0:
            ai_data = vuln['vulnerabilities'][0]
            
        if ai_data:
            self.set_font('Arial', 'B', 10)
            self.cell(0, 6, 'AI ANALYSIS', 0, 1)
            self.ln(1)
            
            fields = [
                ('AI Risk Assessment', ['ai_risk_assessment']),
                ('Vulnerability Name', ['vulnerability_name']),
                ('Exploitability', ['ai_exploitability']),
                ('Attack Scenario', ['ai_attack_scenario']),
                ('Impact', ['ai_impact']),
                ('Remediation', ['ai_remediation_step'])
            ]
            
            for label, keys in fields:
                for key in keys:
                    if key in ai_data:
                        value = str(ai_data[key])
                        
                        self.set_font('Arial', 'B', 9)
                        self.set_x(15)
                        self.cell(40, 6, f"{label}:", 0, 0)
                        
                        self.set_font('Arial', '', 9)
                        
                        # Multi-line text handling
                        if len(value) > 70:
                            self.ln()
                            self.set_x(20)
                            
                            wrapped_text = textwrap.wrap(value, width=85)
                            for line in wrapped_text:
                                self.multi_cell(165, 5, line)
                        else:
                            self.cell(0, 6, value, 0, 1)
                        
                        self.ln(1)
        
        # Technical Details section
        if 'details' in vuln:
            try:
                details = vuln['details']
                if isinstance(details, str):
                    details_obj = json.loads(details)
                    
                    self.set_font('Arial', 'B', 10)
                    self.cell(0, 6, 'TECHNICAL DETAILS', 0, 1)
                    self.ln(1)
                    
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
                            
                            self.set_font('Arial', 'B', 9)
                            self.set_x(15)
                            self.cell(30, 5, f"{label}:", 0, 0)
                            
                            self.set_font('Arial', '', 9)
                            
                            if len(value) > 70:
                                self.ln()
                                self.set_x(20)
                                wrapped_text = textwrap.wrap(value, width=85)
                                for line in wrapped_text:
                                    self.multi_cell(165, 5, line)
                            else:
                                self.cell(0, 5, value, 0, 1)
                            
                            self.ln(1)
                    
                    if 'additional_info' in details_obj and isinstance(details_obj['additional_info'], list):
                        self.set_font('Arial', 'B', 9)
                        self.set_x(15)
                        self.cell(0, 5, "Additional Information:", 0, 1)
                        
                        self.set_font('Arial', '', 9)
                        for info in details_obj['additional_info']:
                            self.set_x(20)
                            self.multi_cell(165, 5, f"• {info}")
            except Exception as e:
                pass
        
        # Simple divider between vulnerabilities
        self.ln(3)
        self.set_draw_color(200, 200, 200)
        self.line(15, self.get_y(), 195, self.get_y())
        self.ln(5)
        
        # Return remediation steps if available
        remediation_steps = []
        if ai_data and 'ai_remediation_step' in ai_data and ai_data['ai_remediation_step']:
            remediation_steps.append(ai_data['ai_remediation_step'])
        
        return remediation_steps

def clean_ai_response(ai_response_text):
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", ai_response_text.strip(), flags=re.IGNORECASE | re.MULTILINE)
    cleaned = cleaned.strip()
    return cleaned

def analyze_vulns(vulns, model, logf, ollama_url, headers):
    enhanced_vulns = []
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

def generate_comprehensive_pdf(report_data, output_file):
    try:
        logging.info("Generating comprehensive PDF report from enhanced JSON data...")
        
        # Initialize PDF
        pdf = ProfessionalPDF(orientation='P', unit='mm', format='A4')
        pdf.set_author('Security Scanner with AI Analysis')
        pdf.set_title('Vulnerability Assessment Report')
        pdf.alias_nb_pages()
        
        # Cover page
        pdf.create_cover_page("Vulnerability Assessment Report", datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        
        # Total vulnerabilities count
        total_vulns = len([v for v in report_data.get("vulnerabilities", []) 
                          if v.get('severity', '').lower() != 'info'])
        
        # Executive Summary
        pdf.add_page()
        pdf.add_section("EXECUTIVE SUMMARY")
        
        pdf.set_font('Arial', 'B', 11)
        pdf.cell(0, 8, f"Total Vulnerabilities Detected: {total_vulns}", 0, 1)
        
        # Severity chart
        pdf.ln(3)
        severity_summary = report_data.get("vulnerability_summary", {}).get("by_severity", {})
        pdf.create_severity_chart(severity_summary)
        
        # Tool chart
        pdf.ln(3)
        tool_summary = report_data.get("vulnerability_summary", {}).get("by_tool", {})
        pdf.create_tool_chart(tool_summary)
        
        # Summary text
        pdf.ln(5)
        pdf.set_font('Arial', 'B', 11)
        pdf.cell(0, 8, "Summary of Findings:", 0, 1)
        pdf.set_font('Arial', '', 10)
        summary_text = f"""This security assessment identified {total_vulns} vulnerabilities across the scanned targets. The findings include vulnerabilities of varying severity levels that may potentially impact the security of the systems.

Each vulnerability has been analyzed by both automated security tools and AI-powered assessment to provide comprehensive insights into the potential risks and remediation strategies. Please refer to the detailed findings section for specific information about each vulnerability."""
        
        for line in textwrap.wrap(summary_text, width=95):
            pdf.cell(0, 6, line, 0, 1)
        
        # Table of contents placeholder
        toc_placeholder = pdf.page_no()
        
        # Detailed findings section
        pdf.add_page()
        pdf.add_section("DETAILED FINDINGS")
        
        # Track remediation steps
        ai_remediation_steps = []
        
        # Add details for each vulnerability
        for i, vuln in enumerate(report_data.get("vulnerabilities", []), 1):
            if vuln.get('severity', '').lower() == 'info':
                continue  # Skip info-level findings
                
            remediation = pdf.format_detailed_finding(i, vuln)
            if remediation:
                ai_remediation_steps.extend(remediation)
        
        # Recommendations section
        pdf.add_page()
        pdf.add_section("RECOMMENDATIONS")
        
        # Show AI-generated remediation steps
        if ai_remediation_steps:
            pdf.set_font('Arial', 'B', 11)
            pdf.cell(0, 8, "AI-Generated Remediation Steps:", 0, 1)
            
            # Remove duplicates
            unique_steps = list(set(ai_remediation_steps))
            
            pdf.set_font('Arial', '', 10)
            for i, step in enumerate(unique_steps, 1):
                pdf.set_x(15)
                pdf.cell(8, 6, f"{i}.", 0, 0)
                
                wrapped_text = textwrap.wrap(step, width=85)
                if len(wrapped_text) > 1:
                    pdf.ln()
                    pdf.set_x(25)
                    for line in wrapped_text:
                        pdf.multi_cell(165, 5, line)
                else:
                    pdf.multi_cell(165, 5, step)
                
                pdf.ln(2)
        
        # General recommendations
        pdf.ln(3)
        pdf.set_font('Arial', 'B', 11)
        pdf.cell(0, 8, "General Security Recommendations:", 0, 1)
        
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
        
        pdf.set_font('Arial', '', 10)
        for i, rec in enumerate(recommendations, 1):
            pdf.set_x(15)
            pdf.cell(8, 6, f"{i}.", 0, 0)
            
            wrapped_text = textwrap.wrap(rec, width=85)
            if len(wrapped_text) > 1:
                pdf.ln()
                pdf.set_x(25)
                for line in wrapped_text:
                    pdf.multi_cell(165, 5, line)
            else:
                pdf.multi_cell(165, 5, rec)
            
            pdf.ln(2)
        
        # Methodology section
        pdf.add_page()
        pdf.add_section("APPENDIX: METHODOLOGY")
        
        pdf.set_font('Arial', 'B', 11)
        pdf.cell(0, 8, "Assessment Methodology", 0, 1)
        
        pdf.set_font('Arial', '', 10)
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
            pdf.cell(8, 6, f"{i}.", 0, 0)
            pdf.multi_cell(165, 5, method)
            pdf.ln(1)
        
        pdf.ln(3)
        pdf.set_font('Arial', 'B', 11)
        pdf.cell(0, 8, "Tools Used", 0, 1)
        
        tools = [
            {"name": "NMAP", "description": "Network exploration and security auditing tool used to discover hosts and services on a network."},
            {"name": "Nikto", "description": "Web server scanner that performs comprehensive tests against web servers for multiple items including dangerous files and outdated versions."},
            {"name": "OWASP ZAP", "description": "Integrated penetration testing tool for finding vulnerabilities in web applications."},
            {"name": "AI Analysis", "description": f"Advanced AI model ({report_data.get('ai_analysis', {}).get('ai_model', 'AI model')}) used to analyze and contextualize findings."}
        ]
        
        for i, tool in enumerate(tools, 1):
            pdf.set_font('Arial', 'B', 10)
            pdf.set_x(15)
            pdf.cell(8, 6, f"{i}.", 0, 0)
            pdf.cell(30, 6, tool["name"], 0, 1)
            
            pdf.set_font('Arial', '', 9)
            pdf.set_x(25)
            pdf.multi_cell(165, 5, tool["description"])
            pdf.ln(2)
        
        # Create table of contents after all sections
        pdf.create_table_of_contents()
        
        # Save PDF
        try:
            pdf.output(output_file)
            logging.info(f"Comprehensive PDF report successfully generated: {output_file}")
            return output_file
        except Exception as e:
            logging.error(f"Error creating PDF: {e}")
            return create_fallback_pdf(report_data, output_file)
    except Exception as e:
        logging.error(f"Error in PDF generation: {e}")
        return create_fallback_pdf(report_data, output_file)

def create_fallback_pdf(report_data, output_file):
    """Create a simple PDF report as fallback if the main generation fails"""
    try:
        pdf = FPDF()
        pdf.add_page()
        pdf.set_font('Arial', 'B', 16)
        pdf.cell(0, 10, 'Vulnerability Assessment Report', 0, 1, 'C')
        pdf.ln(5)
        
        pdf.set_font('Arial', '', 12)
        if report_data:
            total_vulns = len(report_data.get("vulnerabilities", []))
            pdf.cell(0, 10, f"Total vulnerabilities: {total_vulns}", 0, 1)
            
            # Severity summary
            summary = report_data.get("vulnerability_summary", {}).get("by_severity", {})
            pdf.set_font('Arial', 'B', 12)
            pdf.cell(0, 10, "Severity Summary:", 0, 1)
            
            pdf.set_font('Arial', '', 11)
            for severity, count in summary.items():
                pdf.cell(0, 8, f"- {severity}: {count}", 0, 1)
                
            # Tool summary
            tool_summary = report_data.get("vulnerability_summary", {}).get("by_tool", {})
            pdf.set_font('Arial', 'B', 12)
            pdf.cell(0, 10, "Tool Summary:", 0, 1)
            
            pdf.set_font('Arial', '', 11)
            for tool, count in tool_summary.items():
                pdf.cell(0, 8, f"- {tool}: {count}", 0, 1)
            
            # Add findings
            pdf.add_page()
            pdf.set_font('Arial', 'B', 14)
            pdf.cell(0, 10, "Vulnerabilities:", 0, 1)
            
            for i, vuln in enumerate(report_data.get("vulnerabilities", []), 1):
                if i > 1 and i % 5 == 0:  # New page every 5 vulns for readability
                    pdf.add_page()
                    
                # Vulnerability title
                pdf.set_font('Arial', 'B', 12)
                name = vuln.get('vulnerability', 'Unknown')
                pdf.cell(0, 8, f"{i}. {name}", 0, 1)
                
                # Basic info
                pdf.set_font('Arial', '', 10)
                pdf.cell(0, 6, f"Severity: {vuln.get('severity', 'Unknown').upper()}", 0, 1)
                pdf.cell(0, 6, f"Tool: {vuln.get('tool', 'Unknown').upper()}", 0, 1)
                
                # Additional details if available
                if 'details' in vuln:
                    try:
                        details_obj = json.loads(vuln['details'])
                        if 'description' in details_obj:
                            pdf.multi_cell(0, 6, f"Description: {details_obj['description']}")
                        if 'target' in details_obj:
                            pdf.cell(0, 6, f"Target: {details_obj['target']}", 0, 1)
                    except:
                        pass
                
                # AI analysis info
                ai_data = None
                if 'ai_analysis' in vuln and isinstance(vuln['ai_analysis'], list) and len(vuln['ai_analysis']) > 0:
                    ai_data = vuln['ai_analysis'][0]
                elif any(key.startswith('ai_') for key in vuln.keys()):
                    ai_data = vuln
                elif 'vulnerabilities' in vuln and isinstance(vuln['vulnerabilities'], list) and len(vuln['vulnerabilities']) > 0:
                    ai_data = vuln['vulnerabilities'][0]
                    
                if ai_data:
                    pdf.set_font('Arial', 'B', 11)
                    pdf.cell(0, 8, "AI Analysis:", 0, 1)
                    pdf.set_font('Arial', '', 10)
                    
                    fields = [
                        ('Risk Assessment', 'ai_risk_assessment'),
                        ('Exploitability', 'ai_exploitability'),
                        ('Attack Scenario', 'ai_attack_scenario'),
                        ('Impact', 'ai_impact'),
                        ('Remediation', 'ai_remediation_step')
                    ]
                    
                    for label, key in fields:
                        if key in ai_data:
                            pdf.multi_cell(0, 6, f"{label}: {ai_data[key]}")
                
                pdf.ln(5)
        else:
            pdf.cell(0, 10, "No vulnerability data available.", 0, 1)
        
        pdf.output(output_file)
        logging.info(f"Fallback PDF report generated: {output_file}")
        return output_file
    except Exception as e:
        logging.error(f"Failed to create fallback PDF: {e}")
        try:
            basic_pdf = FPDF()
            basic_pdf.add_page()
            basic_pdf.set_font('Arial', 'B', 16)
            basic_pdf.cell(0, 10, 'BASIC VULNERABILITY REPORT', 0, 1, 'C')
            basic_pdf.set_font('Arial', '', 12)
            basic_pdf.cell(0, 10, f"Emergency PDF created at: {datetime.now()}", 0, 1)
            basic_pdf.output(output_file)
            logging.info(f"Emergency basic PDF created at: {output_file}")
            return output_file
        except Exception as e2:
            logging.error(f"Even emergency PDF creation failed: {e2}")
            return None

def main():
    parser = argparse.ArgumentParser(description='Analyze vulnerability report(s) with AI using Ollama.')
    parser.add_argument('--input-report', nargs='+', required=True, help='Path(s) to the JSON vulnerability/ZAP reports.')
    parser.add_argument('--output-report', required=True, help='Path to save the AI-enhanced JSON report.')
    parser.add_argument('--model', required=False, default=os.environ.get('AI_MODEL', 'llama3.1:8b'), help='Ollama model name')
    parser.add_argument('--pdf-output', required=False, help='Path to save the PDF report (default: vulnerability_report.pdf)')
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

            vulns = [v for v in vulns if v.get('severity', '').lower() != 'info']
            
            vulns_to_analyze = vulns[:args.max_vulns_to_analyze]
            logf.write(f"[{datetime.now()}] Analyzing {len(vulns_to_analyze)} out of {len(vulns)} vulnerabilities to improve performance\n")
            
            enhanced_vulns = analyze_vulns(vulns_to_analyze, args.model, logf, ollama_url, headers)
            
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
        
        # Generate comprehensive PDF report
        pdf_output = args.pdf_output or "vulnerability_report.pdf"
        logf.write(f"[{datetime.now()}] Generating comprehensive PDF report from enhanced JSON data...\n")
        
        pdf_file_path = generate_comprehensive_pdf(final, pdf_output)
        
        # Check if PDF file exists
        if os.path.exists(pdf_output):
            file_size = os.path.getsize(pdf_output)
            logf.write(f"[{datetime.now()}] PDF file exists with size: {file_size} bytes\n")
            print(f"PDF report successfully created: {pdf_output} ({file_size} bytes)")
        else:
            logf.write(f"[{datetime.now()}] ERROR: PDF file does not exist at expected path: {pdf_output}\n")
            print(f"ERROR: PDF file not found at expected path: {pdf_output}")
            try:
                simple_pdf = FPDF()
                simple_pdf.add_page()
                simple_pdf.set_font('Arial', 'B', 16)
                simple_pdf.cell(0, 10, 'Emergency Fallback PDF', 0, 1, 'C')
                simple_pdf.set_font('Arial', '', 12)
                simple_pdf.cell(0, 10, f"Generated at {datetime.now()}", 0, 1)
                simple_pdf.output(pdf_output)
                logf.write(f"[{datetime.now()}] Created emergency fallback PDF\n")
                print(f"Created emergency fallback PDF: {pdf_output}")
            except Exception as e:
                logf.write(f"[{datetime.now()}] Failed to create emergency PDF: {e}\n")
                print(f"Failed to create emergency PDF: {e}")
        
        # Directory contents for diagnostics
        try:
            dir_contents = os.listdir('.')
            logf.write(f"[{datetime.now()}] Directory contents: {dir_contents}\n")
            print(f"Directory contents: {dir_contents}")
        except Exception as e:
            logf.write(f"[{datetime.now()}] Failed to list directory: {e}\n")
            print(f"Failed to list directory: {e}")

if __name__ == '__main__':
    main()
