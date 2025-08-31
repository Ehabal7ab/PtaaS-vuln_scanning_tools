import argparse
import json
import requests
import os
from datetime import datetime
import re
import logging
import sys
from fpdf import FPDF

# تكوين السجلات
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s: %(message)s',
    handlers=[
        logging.FileHandler("ai_analyzer.log"),
        logging.StreamHandler(sys.stdout)
    ]
)

# إنشاء فئة مخصصة للتقرير
class VulnerabilityReportPDF(FPDF):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.set_auto_page_break(True, margin=15)
        
    def footer(self):
        self.set_y(-15)
        self.set_font('Arial', 'I', 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f'Page {self.page_no()}/{{nb}}', 0, 0, 'C')

    def chapter_title(self, title, fill_color=(41, 128, 185)):
        self.set_fill_color(*fill_color)
        self.rect(0, 0, 210, 20, 'F')
        self.set_y(5)
        self.set_font('Arial', 'B', 16)
        self.set_text_color(255, 255, 255)
        self.cell(0, 10, title, 0, 1, 'C')
        self.set_text_color(0, 0, 0)
        self.set_y(25)
        
    def vulnerability_header(self, index, name, severity, fill_color):
        # تأكد من عدم وجود مشاكل في النص
        if isinstance(name, str) and len(name) > 70:
            name = name[:70] + "..."
            
        self.set_fill_color(*fill_color)
        self.rect(10, self.get_y(), 190, 12, 'F')
        self.set_text_color(255, 255, 255)
        self.set_font('Arial', 'B', 12)
        self.set_xy(12, self.get_y() + 2)
        self.cell(186, 8, f"{index}. {name}", 0, 1)
        self.set_text_color(0, 0, 0)
        self.ln(2)

def clean_ai_response(ai_response_text):
    """
    Remove Markdown code fences and trim whitespace from AI responses.
    """
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", ai_response_text.strip(), flags=re.IGNORECASE | re.MULTILINE)
    cleaned = cleaned.strip()
    return cleaned

def analyze_vulns(vulns, model, logf, ollama_url, headers):
    enhanced_vulns = []
    # تصفية الثغرات منخفضة الخطورة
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

def generate_pdf_report(report_data, output_file):
    """
    إنشاء تقرير PDF احترافي ومنسق من بيانات الثغرات الأمنية
    """
    try:
        # تهيئة ملف PDF
        pdf = VulnerabilityReportPDF(orientation='P', unit='mm', format='A4')
        pdf.set_author('Security Scanner with AI Analysis')
        pdf.set_title('Vulnerability Assessment Report')
        # إزالة set_creation_date لتجنب الخطأ
        pdf.alias_nb_pages()
        
        # صفحة الغلاف
        pdf.add_page()
        
        # خلفية سوداء للغلاف
        pdf.set_fill_color(30, 30, 30)
        pdf.rect(0, 0, 210, 297, 'F')
        
        # عنوان التقرير
        pdf.set_y(60)
        pdf.set_font('Arial', 'B', 28)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(0, 20, 'VULNERABILITY', 0, 1, 'C')
        pdf.cell(0, 20, 'ASSESSMENT REPORT', 0, 1, 'C')
        
        # تاريخ إنشاء التقرير
        pdf.set_y(120)
        pdf.set_font('Arial', '', 14)
        pdf.set_text_color(200, 200, 200)
        pdf.cell(0, 10, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 0, 1, 'C')
        
        # قسم الملخص التنفيذي
        pdf.add_page()
        pdf.chapter_title('EXECUTIVE SUMMARY')
        
        # إجمالي الثغرات
        total_vulns = len([v for v in report_data.get("vulnerabilities", []) 
                          if v.get('severity', '').lower() != 'info'])
        
        pdf.set_font('Arial', 'B', 12)
        pdf.cell(0, 10, f"Total Vulnerabilities Detected: {total_vulns}", 0, 1)
        
        # إضافة إحصائيات الخطورة
        summary = report_data.get("vulnerability_summary", {}).get("by_severity", {})
        
        # رسم شرائط الخطورة بالألوان
        severities = [
            ("critical", (255, 0, 0)),  # أحمر
            ("high", (255, 102, 0)),    # برتقالي
            ("medium", (255, 204, 0)),  # أصفر
            ("low", (0, 204, 0))        # أخضر
        ]
        
        pdf.ln(5)
        pdf.set_font('Arial', 'B', 12)
        pdf.cell(0, 10, "Vulnerability Breakdown:", 0, 1)
        
        for severity, color in severities:
            count = summary.get(severity, 0)
            if count > 0:
                pdf.set_font('Arial', 'B', 11)
                pdf.set_text_color(*color)
                pdf.cell(30, 8, severity.upper(), 0, 0)
                pdf.set_text_color(0, 0, 0)
                pdf.set_font('Arial', '', 11)
                pdf.cell(0, 8, f": {count}", 0, 1)
                
                # إضافة شريط الخطورة
                bar_length = min(150, count * 15)
                pdf.set_fill_color(*color)
                pdf.rect(30, pdf.get_y(), bar_length, 5, 'F')
                pdf.ln(8)
        
        # إضافة إحصائيات الأدوات
        tool_summary = report_data.get("vulnerability_summary", {}).get("by_tool", {})
        pdf.ln(5)
        pdf.set_font('Arial', 'B', 12)
        pdf.cell(0, 10, "Vulnerabilities by Tool:", 0, 1)
        
        for tool, count in tool_summary.items():
            pdf.set_font('Arial', '', 11)
            pdf.cell(40, 8, f"{tool.upper()}", 0, 0)
            pdf.cell(0, 8, f": {count}", 0, 1)
        
        # جدول المحتويات
        pdf.add_page()
        pdf.chapter_title('TABLE OF CONTENTS')
        
        pdf.set_font('Arial', '', 12)
        pdf.cell(0, 10, "1. Executive Summary", 0, 1)
        pdf.cell(0, 10, "2. Detailed Findings", 0, 1)
        pdf.cell(0, 10, "3. Recommendations", 0, 1)
        pdf.cell(0, 10, "4. Appendix: Methodology", 0, 1)
        
        # قسم التفاصيل المفصلة
        pdf.add_page()
        pdf.chapter_title('DETAILED FINDINGS')
        
        # مصفوفة لتتبع توصيات العلاج من تحليل الذكاء الاصطناعي
        ai_remediation_steps = []
        
        for i, vuln in enumerate(report_data.get("vulnerabilities", []), 1):
            if vuln.get('severity', '').lower() == 'info':
                continue  # تجاوز الثغرات ذات مستوى المعلومات فقط
                
            severity = vuln.get('severity', 'Unknown').upper()
            name = vuln.get('vulnerability', 'Unknown Vulnerability')
            tool = vuln.get('tool', 'Unknown Tool')
            
            # تحديد اللون بناءً على الخطورة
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
            
            # التحقق من الحاجة إلى صفحة جديدة
            if pdf.get_y() > 240:
                pdf.add_page()
                pdf.set_y(25)
            
            # رأس قسم الثغرة مع خلفية ملونة
            pdf.vulnerability_header(i, name, severity, header_color)
            
            # إنشاء مربع البيانات الوصفية
            pdf.set_fill_color(240, 240, 240)  # خلفية رمادية فاتحة
            start_y = pdf.get_y()
            pdf.rect(15, start_y, 180, 20, 'F')
            
            # معلومات الخطورة والأداة
            pdf.set_xy(20, start_y + 2)
            pdf.set_font('Arial', 'B', 10)
            pdf.cell(20, 8, 'Severity:', 0, 0)
            
            # تسمية الخطورة مع اللون
            pdf.set_font('Arial', 'B', 10)
            pdf.set_text_color(*header_color)
            pdf.cell(30, 8, severity, 0, 0)
            pdf.set_text_color(0, 0, 0)
            
            pdf.set_font('Arial', 'B', 10)
            pdf.cell(15, 8, 'Tool:', 0, 0)
            pdf.set_font('Arial', '', 10)
            pdf.cell(40, 8, tool.upper(), 0, 0)
            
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
                    pdf.set_font('Arial', 'B', 10)
                    pdf.cell(20, 8, 'Ref ID:', 0, 0)
                    pdf.set_font('Arial', '', 10)
                    pdf.cell(0, 8, str(ref_id), 0, 0)
            
            pdf.ln(12)
            
            # قسم تحليل الذكاء الاصطناعي
            ai_data = None
            
            # تحديد أي بيانات تحليل الذكاء الاصطناعي لاستخدامها
            if 'ai_analysis' in vuln and isinstance(vuln['ai_analysis'], list) and len(vuln['ai_analysis']) > 0:
                ai_data = vuln['ai_analysis'][0]
            elif any(key.startswith('ai_') for key in vuln.keys()):
                ai_data = vuln
            elif 'vulnerabilities' in vuln and isinstance(vuln['vulnerabilities'], list) and len(vuln['vulnerabilities']) > 0:
                ai_data = vuln['vulnerabilities'][0]
                
            # عرض تحليل الذكاء الاصطناعي إذا كان متاحًا
            if ai_data:
                # رأس تحليل الذكاء الاصطناعي
                pdf.set_fill_color(70, 130, 180)  # أزرق فولاذي
                pdf.rect(15, pdf.get_y(), 180, 10, 'F')
                pdf.set_font('Arial', 'B', 11)
                pdf.set_text_color(255, 255, 255)
                pdf.set_xy(20, pdf.get_y() + 2)
                pdf.cell(0, 6, 'AI ANALYSIS', 0, 1)
                pdf.set_text_color(0, 0, 0)
                pdf.ln(2)
                
                # حقول بيانات تحليل الذكاء الاصطناعي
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
                            
                            # جمع خطوات العلاج لقسم التوصيات
                            if key == 'ai_remediation_step' and value:
                                ai_remediation_steps.append(value)
                                
                            pdf.set_font('Arial', 'B', 10)
                            pdf.set_x(20)
                            pdf.cell(40, 6, f"{label}:", 0, 0)
                            
                            # تنسيق النص
                            pdf.set_font('Arial', '', 10)
                            
                            # استخدام multi_cell للنصوص الطويلة
                            if len(value) > 70:
                                pdf.ln()
                                pdf.set_x(25)
                                
                                # معالجة النص بشكل آمن للأسطر المتعددة
                                lines = []
                                for i in range(0, len(value), 80):
                                    lines.append(value[i:i+80])
                                
                                for line in lines:
                                    pdf.multi_cell(165, 6, line)
                            else:
                                pdf.cell(0, 6, value, 0, 1)
                            
                            pdf.ln(2)
                
            # استجابة الذكاء الاصطناعي الخام للتصحيح
            if 'ai_raw_response' in vuln:
                pdf.set_font('Arial', 'I', 8)
                pdf.set_x(20)
                raw_response = vuln.get('ai_raw_response', '')
                if raw_response and len(raw_response) > 200:
                    raw_response = raw_response[:200] + "..."
                pdf.multi_cell(165, 4, f"AI Raw Response: {raw_response}")
                pdf.ln(2)
            
            # التفاصيل التقنية
            if 'details' in vuln:
                try:
                    details = vuln['details']
                    if isinstance(details, str):
                        details_obj = json.loads(details)
                        
                        # رأس التفاصيل التقنية
                        pdf.set_fill_color(100, 100, 100)  # رمادي
                        pdf.rect(15, pdf.get_y(), 180, 10, 'F')
                        pdf.set_font('Arial', 'B', 11)
                        pdf.set_text_color(255, 255, 255)
                        pdf.set_xy(20, pdf.get_y() + 2)
                        pdf.cell(0, 6, 'TECHNICAL DETAILS', 0, 1)
                        pdf.set_text_color(0, 0, 0)
                        pdf.ln(2)
                        
                        # تحليل كائن التفاصيل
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
                                
                                pdf.set_font('Arial', 'B', 10)
                                pdf.set_x(20)
                                pdf.cell(40, 6, f"{label}:", 0, 0)
                                
                                # تنسيق النص
                                pdf.set_font('Arial', '', 10)
                                
                                # استخدام multi_cell للنصوص الطويلة
                                if len(value) > 70:
                                    pdf.ln()
                                    pdf.set_x(25)
                                    # معالجة آمنة للنص متعدد الأسطر
                                    lines = []
                                    for j in range(0, len(value), 80):
                                        lines.append(value[j:j+80])
                                    for line in lines:
                                        pdf.multi_cell(165, 6, line)
                                else:
                                    pdf.cell(0, 6, value, 0, 1)
                                
                                pdf.ln(2)
                        
                        # معلومات إضافية إذا كانت موجودة
                        if 'additional_info' in details_obj and isinstance(details_obj['additional_info'], list):
                            pdf.set_font('Arial', 'B', 10)
                            pdf.set_x(20)
                            pdf.cell(0, 6, "Additional Information:", 0, 1)
                            
                            pdf.set_font('Arial', '', 9)
                            for info in details_obj['additional_info']:
                                pdf.set_x(25)
                                pdf.multi_cell(165, 5, f"- {info}")
                except Exception as e:
                    # إذا فشل تحليل التفاصيل، عرض التفاصيل الخام
                    pdf.set_font('Arial', 'I', 9)
                    pdf.set_x(20)
                    raw_details = str(vuln.get('details', ''))
                    if raw_details and len(raw_details) > 200:
                        raw_details = raw_details[:200] + "..."
                    pdf.multi_cell(165, 5, f"Raw details: {raw_details}")
            
            # إضافة خط فاصل بين الثغرات
            pdf.ln(5)
            pdf.set_draw_color(200, 200, 200)
            pdf.line(15, pdf.get_y(), 195, pdf.get_y())
            pdf.ln(8)
        
        # قسم التوصيات
        pdf.add_page()
        pdf.chapter_title('RECOMMENDATIONS')
        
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
                
                # معالجة النص متعدد الأسطر بشكل آمن
                lines = []
                for j in range(0, len(step), 80):
                    lines.append(step[j:j+80])
                
                if len(lines) > 1:
                    pdf.ln()
                    pdf.set_x(25)
                    for line in lines:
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
            
            # معالجة النص متعدد الأسطر بشكل آمن
            lines = []
            for j in range(0, len(rec), 80):
                lines.append(rec[j:j+80])
            
            if len(lines) > 1:
                pdf.ln()
                pdf.set_x(25)
                for line in lines:
                    pdf.multi_cell(165, 6, line)
            else:
                pdf.multi_cell(165, 6, rec)
            
            pdf.ln(2)
        
        # قسم منهجية الملحق
        pdf.add_page()
        pdf.chapter_title('APPENDIX: METHODOLOGY')
        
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
        
        # حفظ ملف PDF
        try:
            pdf.output(output_file)
            logging.info(f"PDF report successfully generated: {output_file}")
            return output_file
        except Exception as e:
            logging.error(f"Error creating PDF: {e}")
            # محاولة إنشاء PDF أبسط في حالة فشل الرئيسي
            return create_fallback_pdf(report_data, output_file)
    except Exception as e:
        logging.error(f"Error in PDF generation: {e}")
        return create_fallback_pdf(report_data, output_file)

def create_fallback_pdf(report_data, output_file):
    """إنشاء تقرير PDF بسيط عندما تفشل الوظيفة الرئيسية"""
    try:
        pdf = FPDF()
        pdf.add_page()
        pdf.set_font('Arial', 'B', 16)
        pdf.cell(0, 10, 'Vulnerability Assessment Report', 0, 1, 'C')
        pdf.ln(5)
        
        # إضافة معلومات أساسية
        pdf.set_font('Arial', '', 12)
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
        
        pdf.output(output_file)
        logging.info(f"Fallback PDF report generated: {output_file}")
        return output_file
    except Exception as e:
        logging.error(f"Failed to create fallback PDF: {e}")
        # محاولة أخيرة جدًا لإنشاء ملف PDF بسيط للغاية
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
    parser.add_argument('--pdf-output', required=False, help='Path to save the PDF report (default: report.pdf)')
    parser.add_argument('--max-vulns-to-analyze', type=int, default=10, help='Maximum number of vulnerabilities to analyze with AI to improve performance')
    args = parser.parse_args()

    ollama_url = "http://localhost:11434/api/generate"
    headers = {'Content-Type': 'application/json'}

    enhanced_results = []
    
    # فتح ملف السجل ضمن كتلة with الرئيسية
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

            # تصفية النتائج وتحديد العدد للتحليل
            vulns = [v for v in vulns if v.get('severity', '').lower() != 'info']
            
            # تحليل عدد محدود من الثغرات
            vulns_to_analyze = vulns[:args.max_vulns_to_analyze]
            logf.write(f"[{datetime.now()}] Analyzing {len(vulns_to_analyze)} out of {len(vulns)} vulnerabilities to improve performance\n")
            
            enhanced_vulns = analyze_vulns(vulns_to_analyze, args.model, logf, ollama_url, headers)
            
            # إضافة باقي الثغرات بدون تحليل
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
        
        # إنشاء تقرير PDF
        pdf_output = args.pdf_output or "vulnerability_report.pdf"
        pdf_file_path = generate_pdf_report(final, pdf_output)
        
        # إضافة تشخيص لتتبع وجود ملف PDF - ضمن كتلة with الرئيسية
        logf.write(f"[{datetime.now()}] PDF generation complete, checking file: {pdf_output}\n")
        if os.path.exists(pdf_output):
            file_size = os.path.getsize(pdf_output)
            logf.write(f"[{datetime.now()}] PDF file exists with size: {file_size} bytes\n")
            print(f"PDF report successfully created: {pdf_output} ({file_size} bytes)")
        else:
            logf.write(f"[{datetime.now()}] ERROR: PDF file does not exist at expected path: {pdf_output}\n")
            print(f"ERROR: PDF file not found at expected path: {pdf_output}")
            # محاولة إنشاء PDF بسيط جدًا للتأكد من أن المسارات تعمل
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
        
        # طباعة محتويات الدليل الحالي للتشخيص
        try:
            dir_contents = os.listdir('.')
            logf.write(f"[{datetime.now()}] Directory contents: {dir_contents}\n")
            print(f"Directory contents: {dir_contents}")
        except Exception as e:
            logf.write(f"[{datetime.now()}] Failed to list directory: {e}\n")
            print(f"Failed to list directory: {e}")

if __name__ == '__main__':
    main()
