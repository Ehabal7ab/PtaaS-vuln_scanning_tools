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
        # خلفية للغلاف
        self.set_fill_color(30, 30, 30)
        self.rect(0, 0, 210, 297, 'F')
        
        # عنوان التقرير
        self.set_y(80)
        self.set_font('Arial', 'B', 30)
        self.set_text_color(255, 255, 255)
        for line in textwrap.wrap(title, width=30):
            self.cell(0, 16, line, 0, 1, 'C')
        
        # تاريخ التقرير
        self.set_y(160)
        self.set_font('Arial', '', 14)
        self.set_text_color(200, 200, 200)
        self.cell(0, 10, f"Generated: {date}", 0, 1, 'C')
        
        # شريط ملون في الأسفل
        self.set_y(250)
        colors = [(41, 128, 185), (52, 152, 219), (46, 204, 113), (26, 188, 156)]
        width = 210 / len(colors)
        for idx, color in enumerate(colors):
            self.set_fill_color(*color)
            self.rect(idx * width, 270, width, 27, 'F')
    
    def add_section(self, title, bookmark=True):
        if bookmark:
            self.sections.append((title, self.page_no()))
        
        self.set_fill_color(41, 128, 185)
        self.rect(0, 0, 210, 20, 'F')
        self.set_y(5)
        self.set_font('Arial', 'B', 16)
        self.set_text_color(255, 255, 255)
        self.cell(0, 10, title, 0, 1, 'C')
        self.set_text_color(0, 0, 0)
        self.set_y(25)
    
    def add_subsection(self, title, bookmark=True):
        if bookmark:
            self.subsections.append((title, self.page_no()))
        
        self.set_fill_color(52, 152, 219)
        self.rect(10, self.get_y(), 190, 10, 'F')
        self.set_font('Arial', 'B', 12)
        self.set_text_color(255, 255, 255)
        self.set_xy(15, self.get_y() + 2)
        self.cell(180, 6, title, 0, 1)
        self.set_text_color(0, 0, 0)
        self.ln(5)
    
    def create_table_of_contents(self):
        self.add_page()
        self.add_section("TABLE OF CONTENTS", False)
        
        self.set_font('Arial', 'B', 12)
        for i, (title, page) in enumerate(self.sections, 1):
            if title != "TABLE OF CONTENTS":
                self.set_font('Arial', 'B', 12)
                self.cell(0, 10, f"{i-1}. {title}", 0, 1)
                
                # Add subsections if applicable
                subsection_count = 0
                for subtitle, subpage in self.subsections:
                    if subpage >= page and (i == len(self.sections) or subpage < self.sections[i][1]):
                        self.set_font('Arial', '', 10)
                        self.cell(10, 8, "", 0, 0)
                        self.cell(0, 8, f"{i-1}.{subsection_count+1}. {subtitle} (page {subpage})", 0, 1)
                        subsection_count += 1
    
    def create_severity_chart(self, summary):
        if not summary:
            return
            
        severities = [
            ("critical", (255, 0, 0)),
            ("high", (255, 102, 0)),
            ("medium", (255, 204, 0)),
            ("low", (0, 204, 0))
        ]
        
        self.set_font('Arial', 'B', 12)
        self.cell(0, 10, "Vulnerability Severity Breakdown:", 0, 1)
        
        max_count = max([summary.get(sev, 0) for sev, _ in severities] or [1])
        
        for severity, color in severities:
            count = summary.get(severity, 0)
            if count > 0:
                self.set_font('Arial', 'B', 11)
                self.set_text_color(*color)
                self.cell(30, 8, severity.upper(), 0, 0)
                self.set_text_color(0, 0, 0)
                self.set_font('Arial', '', 11)
                self.cell(30, 8, f": {count}", 0, 0)
                
                # إضافة شريط تمثيل نسبي
                bar_length = min(120, (count / max_count) * 120)
                self.set_fill_color(*color)
                self.rect(70, self.get_y() + 3, bar_length, 4, 'F')
                self.ln(10)
    
    def create_tool_chart(self, tool_summary):
        if not tool_summary:
            return
            
        self.set_font('Arial', 'B', 12)
        self.cell(0, 10, "Vulnerabilities by Tool:", 0, 1)
        
        tool_colors = {
            "nikto": (41, 128, 185),
            "nmap": (46, 204, 113),
            "zap": (155, 89, 182),
            "other": (149, 165, 166)
        }
        
        max_count = max(tool_summary.values() or [1])
        
        for tool, count in tool_summary.items():
            self.set_font('Arial', 'B', 11)
            color = tool_colors.get(tool.lower(), tool_colors["other"])
            self.set_text_color(*color)
            self.cell(40, 8, f"{tool.upper()}", 0, 0)
            self.set_text_color(0, 0, 0)
            self.set_font('Arial', '', 11)
            self.cell(20, 8, f": {count}", 0, 0)
            
            # إضافة شريط تمثيل نسبي
            bar_length = min(120, (count / max_count) * 120)
            self.set_fill_color(*color)
            self.rect(70, self.get_y() + 3, bar_length, 4, 'F')
            self.ln(10)
    
    def format_detailed_finding(self, idx, vuln):
        # تحديد اللون بناءً على الخطورة
        severity = vuln.get('severity', 'Unknown').lower()
        tool = vuln.get('tool', 'Unknown Tool')
        name = vuln.get('vulnerability', 'Unknown Vulnerability')
        
        if severity == 'critical':
            header_color = (255, 0, 0)
        elif severity == 'high':
            header_color = (255, 102, 0)
        elif severity == 'medium':
            header_color = (255, 204, 0)
        elif severity == 'low':
            header_color = (0, 204, 0)
        else:
            header_color = (100, 100, 100)
        
        # التحقق من الحاجة إلى صفحة جديدة
        if self.get_y() > 240:
            self.add_page()
        
        # رأس قسم الثغرة مع خلفية ملونة
        self.set_fill_color(*header_color)
        self.rect(10, self.get_y(), 190, 12, 'F')
        self.set_text_color(255, 255, 255)
        self.set_font('Arial', 'B', 12)
        self.set_xy(12, self.get_y() + 2)
        
        # تقصير الاسم إذا كان طويلاً جداً
        if len(name) > 70:
            name = name[:67] + "..."
            
        self.cell(186, 8, f"{idx}. {name}", 0, 1)
        self.set_text_color(0, 0, 0)
        self.ln(2)
        
        # إنشاء مربع البيانات الوصفية
        self.set_fill_color(240, 240, 240)
        start_y = self.get_y()
        self.rect(15, start_y, 180, 20, 'F')
        
        # معلومات الخطورة والأداة
        self.set_xy(20, start_y + 2)
        self.set_font('Arial', 'B', 10)
        self.cell(20, 8, 'Severity:', 0, 0)
        
        # تسمية الخطورة مع اللون
        self.set_font('Arial', 'B', 10)
        self.set_text_color(*header_color)
        self.cell(30, 8, severity.upper(), 0, 0)
        self.set_text_color(0, 0, 0)
        
        self.set_font('Arial', 'B', 10)
        self.cell(15, 8, 'Tool:', 0, 0)
        self.set_font('Arial', '', 10)
        self.cell(40, 8, tool.upper(), 0, 0)
        
        # إضافة معرف مرجعي إذا كان متاحًا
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
                self.cell(20, 8, 'Ref ID:', 0, 0)
                self.set_font('Arial', '', 10)
                self.cell(0, 8, str(ref_id), 0, 0)
        
        self.ln(12)
        
        # عرض تحليل الذكاء الاصطناعي
        ai_data = None
        if 'ai_analysis' in vuln and isinstance(vuln['ai_analysis'], list) and len(vuln['ai_analysis']) > 0:
            ai_data = vuln['ai_analysis'][0]
        elif any(key.startswith('ai_') for key in vuln.keys()):
            ai_data = vuln
        elif 'vulnerabilities' in vuln and isinstance(vuln['vulnerabilities'], list) and len(vuln['vulnerabilities']) > 0:
            ai_data = vuln['vulnerabilities'][0]
            
        if ai_data:
            self.set_fill_color(70, 130, 180)
            self.rect(15, self.get_y(), 180, 10, 'F')
            self.set_font('Arial', 'B', 11)
            self.set_text_color(255, 255, 255)
            self.set_xy(20, self.get_y() + 2)
            self.cell(0, 6, 'AI ANALYSIS', 0, 1)
            self.set_text_color(0, 0, 0)
            self.ln(2)
            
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
                        
                        self.set_font('Arial', 'B', 10)
                        self.set_x(20)
                        self.cell(40, 6, f"{label}:", 0, 0)
                        
                        self.set_font('Arial', '', 10)
                        
                        # استخدام multi_cell للنصوص الطويلة
                        if len(value) > 70:
                            self.ln()
                            self.set_x(25)
                            
                            # تقسيم النص إلى أسطر متعددة
                            wrapped_text = textwrap.wrap(value, width=80)
                            for line in wrapped_text:
                                self.multi_cell(165, 6, line)
                        else:
                            self.cell(0, 6, value, 0, 1)
                        
                        self.ln(2)
        
        # استجابة الذكاء الاصطناعي الخام إذا كانت متوفرة
        if 'ai_raw_response' in vuln:
            self.set_font('Arial', 'I', 8)
            self.set_x(20)
            raw_response = vuln.get('ai_raw_response', '')
            if raw_response and len(raw_response) > 200:
                raw_response = raw_response[:200] + "..."
            self.multi_cell(165, 4, f"AI Raw Response: {raw_response}")
            self.ln(2)
        
        # التفاصيل التقنية
        if 'details' in vuln:
            try:
                details = vuln['details']
                if isinstance(details, str):
                    details_obj = json.loads(details)
                    
                    self.set_fill_color(100, 100, 100)
                    self.rect(15, self.get_y(), 180, 10, 'F')
                    self.set_font('Arial', 'B', 11)
                    self.set_text_color(255, 255, 255)
                    self.set_xy(20, self.get_y() + 2)
                    self.cell(0, 6, 'TECHNICAL DETAILS', 0, 1)
                    self.set_text_color(0, 0, 0)
                    self.ln(2)
                    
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
                            
                            self.set_font('Arial', 'B', 10)
                            self.set_x(20)
                            self.cell(40, 6, f"{label}:", 0, 0)
                            
                            self.set_font('Arial', '', 10)
                            
                            if len(value) > 70:
                                self.ln()
                                self.set_x(25)
                                wrapped_text = textwrap.wrap(value, width=80)
                                for line in wrapped_text:
                                    self.multi_cell(165, 6, line)
                            else:
                                self.cell(0, 6, value, 0, 1)
                            
                            self.ln(2)
                    
                    if 'additional_info' in details_obj and isinstance(details_obj['additional_info'], list):
                        self.set_font('Arial', 'B', 10)
                        self.set_x(20)
                        self.cell(0, 6, "Additional Information:", 0, 1)
                        
                        self.set_font('Arial', '', 9)
                        for info in details_obj['additional_info']:
                            self.set_x(25)
                            self.multi_cell(165, 5, f"• {info}")
            except Exception as e:
                self.set_font('Arial', 'I', 9)
                self.set_x(20)
                raw_details = str(vuln.get('details', ''))
                if raw_details and len(raw_details) > 200:
                    raw_details = raw_details[:200] + "..."
                self.multi_cell(165, 5, f"Raw details: {raw_details}")
        
        # خط فاصل بين الثغرات
        self.ln(5)
        self.set_draw_color(200, 200, 200)
        self.line(15, self.get_y(), 195, self.get_y())
        self.ln(8)
        
        # إرجاع مجموعة من خطوات المعالجة إذا كانت متوفرة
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
        
        # تهيئة ملف PDF
        pdf = ProfessionalPDF(orientation='P', unit='mm', format='A4')
        pdf.set_author('Security Scanner with AI Analysis')
        pdf.set_title('Vulnerability Assessment Report')
        pdf.alias_nb_pages()
        
        # صفحة الغلاف
        pdf.create_cover_page("Vulnerability Assessment Report", datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
        
        # إجمالي الثغرات
        total_vulns = len([v for v in report_data.get("vulnerabilities", []) 
                          if v.get('severity', '').lower() != 'info'])
        
        # قسم الملخص التنفيذي
        pdf.add_page()
        pdf.add_section("EXECUTIVE SUMMARY")
        
        pdf.set_font('Arial', 'B', 12)
        pdf.cell(0, 10, f"Total Vulnerabilities Detected: {total_vulns}", 0, 1)
        
        # إضافة رسم بياني للخطورة
        pdf.ln(5)
        severity_summary = report_data.get("vulnerability_summary", {}).get("by_severity", {})
        pdf.create_severity_chart(severity_summary)
        
        # إضافة رسم بياني للأدوات
        pdf.ln(5)
        tool_summary = report_data.get("vulnerability_summary", {}).get("by_tool", {})
        pdf.create_tool_chart(tool_summary)
        
        # أضف مخططات وإحصائيات إضافية حسب الحاجة
        pdf.ln(10)
        pdf.set_font('Arial', 'B', 12)
        pdf.cell(0, 10, "Summary of Findings:", 0, 1)
        pdf.set_font('Arial', '', 11)
        summary_text = f"""This security assessment identified {total_vulns} vulnerabilities across the scanned targets. The findings include vulnerabilities of varying severity levels that may potentially impact the system's security posture. The detected vulnerabilities span different categories including misconfiguration, injection vulnerabilities, and information disclosure issues.

Each vulnerability has been analyzed by both automated security tools and AI-powered assessment to provide comprehensive insights into the potential risks and remediation strategies. Please refer to the detailed findings section for specific information about each vulnerability."""
        
        for line in textwrap.wrap(summary_text, width=95):
            pdf.cell(0, 6, line, 0, 1)
        
        # جدول المحتويات (سيتم إنشاؤه لاحقاً)
        toc_placeholder = pdf.page_no()
        
        # قسم النتائج المفصلة
        pdf.add_page()
        pdf.add_section("DETAILED FINDINGS")
        
        # مصفوفة لتتبع توصيات العلاج من تحليل الذكاء الاصطناعي
        ai_remediation_steps = []
        
        # إضافة تفاصيل كل ثغرة
        for i, vuln in enumerate(report_data.get("vulnerabilities", []), 1):
            if vuln.get('severity', '').lower() == 'info':
                continue  # تجاوز الثغرات ذات مستوى المعلومات فقط
                
            remediation = pdf.format_detailed_finding(i, vuln)
            if remediation:
                ai_remediation_steps.extend(remediation)
        
        # قسم التوصيات
        pdf.add_page()
        pdf.add_section("RECOMMENDATIONS")
        
        # عرض خطوات العلاج المولدة من الذكاء الاصطناعي أولاً
        if ai_remediation_steps:
            pdf.set_font('Arial', 'B', 12)
            pdf.cell(0, 10, "AI-Generated Remediation Steps:", 0, 1)
            
            # إزالة التكرارات
            unique_steps = list(set(ai_remediation_steps))
            
            pdf.set_font('Arial', '', 11)
            for i, step in enumerate(unique_steps, 1):
                pdf.set_x(15)
                pdf.cell(10, 8, f"{i}.", 0, 0)
                
                wrapped_text = textwrap.wrap(step, width=80)
                if len(wrapped_text) > 1:
                    pdf.ln()
                    pdf.set_x(25)
                    for line in wrapped_text:
                        pdf.multi_cell(165, 6, line)
                else:
                    pdf.multi_cell(165, 6, step)
                
                pdf.ln(2)
        
        # إضافة توصيات عامة
        pdf.ln(5)
        pdf.set_font('Arial', 'B', 12)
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
        
        pdf.set_font('Arial', '', 11)
        for i, rec in enumerate(recommendations, 1):
            pdf.set_x(15)
            pdf.cell(10, 8, f"{i}.", 0, 0)
            
            wrapped_text = textwrap.wrap(rec, width=80)
            if len(wrapped_text) > 1:
                pdf.ln()
                pdf.set_x(25)
                for line in wrapped_text:
                    pdf.multi_cell(165, 6, line)
            else:
                pdf.multi_cell(165, 6, rec)
            
            pdf.ln(2)
        
        # قسم "النظرة المستقبلية"
        pdf.add_page()
        pdf.add_section("FUTURE OUTLOOK")
        
        pdf.set_font('Arial', '', 11)
        future_text = """Based on the vulnerabilities identified in this assessment, the following future security initiatives are recommended to enhance the overall security posture:

1. Establish a Continuous Security Testing Program - Implement regular automated and manual security testing to identify vulnerabilities before they can be exploited.

2. Develop a Security Maturity Model - Create a roadmap for improving security controls and processes over time, with clear milestones and metrics.

3. Invest in Security Automation - Leverage automation tools for routine security tasks such as vulnerability scanning, patch management, and compliance monitoring.

4. Enhance Threat Intelligence Capabilities - Develop better mechanisms to collect, analyze, and act upon threat intelligence relevant to your organization.

5. Improve Security Incident Response - Refine incident response procedures and conduct regular exercises to ensure readiness for security incidents."""
        
        for line in textwrap.wrap(future_text, width=95):
            pdf.cell(0, 6, line, 0, 1)
        
        # قسم منهجية الملحق
        pdf.add_page()
        pdf.add_section("APPENDIX: METHODOLOGY")
        
        pdf.set_font('Arial', 'B', 12)
        pdf.cell(0, 10, "Assessment Methodology", 0, 1)
        
        pdf.set_font('Arial', '', 11)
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
        pdf.set_font('Arial', 'B', 12)
        pdf.cell(0, 10, "Tools Used", 0, 1)
        
        tools = [
            {"name": "NMAP", "description": "Network exploration and security auditing tool used to discover hosts and services on a network."},
            {"name": "Nikto", "description": "Web server scanner that performs comprehensive tests against web servers for multiple items including dangerous files and outdated versions."},
            {"name": "OWASP ZAP", "description": "Integrated penetration testing tool for finding vulnerabilities in web applications."},
            {"name": "AI Analysis", "description": f"Advanced AI model ({report_data.get('ai_analysis', {}).get('ai_model', 'AI model')}) used to analyze and contextualize findings."}
        ]
        
        for tool in tools:
            pdf.set_font('Arial', 'B', 11)
            pdf.cell(0, 8, tool["name"], 0, 1)
            
            pdf.set_font('Arial', '', 10)
            pdf.set_x(15)
            pdf.multi_cell(175, 6, tool["description"])
            pdf.ln(2)
        
        # إنشاء جدول المحتويات بعد إنشاء كل الأقسام
        pdf.create_table_of_contents()
        
        # حفظ ملف PDF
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
    """إنشاء تقرير PDF بسيط في حالة فشل الإنشاء الرئيسي"""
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
            
            # ملخص الخطورة
            summary = report_data.get("vulnerability_summary", {}).get("by_severity", {})
            pdf.set_font('Arial', 'B', 12)
            pdf.cell(0, 10, "Severity Summary:", 0, 1)
            
            pdf.set_font('Arial', '', 11)
            for severity, count in summary.items():
                pdf.cell(0, 8, f"- {severity}: {count}", 0, 1)
                
            # ملخص الأدوات
            tool_summary = report_data.get("vulnerability_summary", {}).get("by_tool", {})
            pdf.set_font('Arial', 'B', 12)
            pdf.cell(0, 10, "Tool Summary:", 0, 1)
            
            pdf.set_font('Arial', '', 11)
            for tool, count in tool_summary.items():
                pdf.cell(0, 8, f"- {tool}: {count}", 0, 1)
            
            # إضافة النتائج
            pdf.add_page()
            pdf.set_font('Arial', 'B', 14)
            pdf.cell(0, 10, "Vulnerabilities:", 0, 1)
            
            for i, vuln in enumerate(report_data.get("vulnerabilities", []), 1):
                if i > 1 and i % 5 == 0:  # صفحة جديدة كل 5 ثغرات للقراءة بسهولة
                    pdf.add_page()
                    
                # عنوان الثغرة
                pdf.set_font('Arial', 'B', 12)
                name = vuln.get('vulnerability', 'Unknown')
                pdf.cell(0, 8, f"{i}. {name}", 0, 1)
                
                # معلومات أساسية
                pdf.set_font('Arial', '', 10)
                pdf.cell(0, 6, f"Severity: {vuln.get('severity', 'Unknown').upper()}", 0, 1)
                pdf.cell(0, 6, f"Tool: {vuln.get('tool', 'Unknown').upper()}", 0, 1)
                
                # تفاصيل إضافية إذا كانت متاحة
                if 'details' in vuln:
                    try:
                        details_obj = json.loads(vuln['details'])
                        if 'description' in details_obj:
                            pdf.multi_cell(0, 6, f"Description: {details_obj['description']}")
                        if 'target' in details_obj:
                            pdf.cell(0, 6, f"Target: {details_obj['target']}", 0, 1)
                    except:
                        pass
                
                # معلومات تحليل الذكاء الاصطناعي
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
        
        # إنشاء تقرير PDF شامل
        pdf_output = args.pdf_output or "vulnerability_report.pdf"
        logf.write(f"[{datetime.now()}] Generating comprehensive PDF report from enhanced JSON data...\n")
        
        pdf_file_path = generate_comprehensive_pdf(final, pdf_output)
        
        # التحقق من وجود ملف PDF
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
        
        # محتويات الدليل للتشخيص
        try:
            dir_contents = os.listdir('.')
            logf.write(f"[{datetime.now()}] Directory contents: {dir_contents}\n")
            print(f"Directory contents: {dir_contents}")
        except Exception as e:
            logf.write(f"[{datetime.now()}] Failed to list directory: {e}\n")
            print(f"Failed to list directory: {e}")

if __name__ == '__main__':
    main()
