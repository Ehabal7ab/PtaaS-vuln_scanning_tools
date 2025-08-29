import argparse
import json
import requests
import os
from datetime import datetime
import re
import logging
from fpdf import FPDF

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

def generate_pdf_report(report_data, output_file):
    """
    Generate a professional-looking PDF report from vulnerability data
    using standard FPDF fonts to avoid encoding issues.
    """
    # تهيئة ملف PDF بالخطوط الافتراضية
    pdf = FPDF()
    pdf.set_auto_page_break(True, margin=15)
    pdf.add_page()
    
    # Add title
    pdf.set_font('Arial', 'B', 16)
    pdf.cell(0, 10, 'Vulnerability Assessment Report', 0, 1, 'C')
    pdf.ln(5)
    
    # Add report generation date
    pdf.set_font('Arial', '', 10)
    pdf.cell(0, 5, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 0, 1, 'R')
    pdf.ln(5)
    
    # Add summary section
    pdf.set_font('Arial', 'B', 14)
    pdf.cell(0, 10, 'Executive Summary', 0, 1)
    
    pdf.set_font('Arial', '', 10)
    total_vulns = len(report_data.get("vulnerabilities", []))
    pdf.multi_cell(0, 5, f"Total vulnerabilities detected: {total_vulns}")
    
    # Add severity statistics
    summary = report_data.get("vulnerability_summary", {}).get("by_severity", {})
    pdf.ln(3)
    pdf.set_font('Arial', 'B', 10)
    pdf.cell(0, 5, "Vulnerability Severity Breakdown:", 0, 1)
    
    # Draw severity bars with colors
    severities = [
        ("critical", (255, 0, 0)),  # Red
        ("high", (255, 102, 0)),    # Orange
        ("medium", (255, 204, 0)),  # Yellow
        ("low", (0, 204, 0))        # Green
    ]
    
    for severity, color in severities:
        count = summary.get(severity, 0)
        if count > 0:
            pdf.set_font('Arial', 'B', 10)
            pdf.set_text_color(*color)
            pdf.cell(20, 6, severity.upper(), 0, 0)
            pdf.set_text_color(0, 0, 0)
            pdf.set_font('Arial', '', 10)
            pdf.cell(0, 6, f": {count}", 0, 1)
    
    # Reset text color
    pdf.set_text_color(0, 0, 0)
    pdf.ln(5)
    
    # Add tool statistics
    tool_summary = report_data.get("vulnerability_summary", {}).get("by_tool", {})
    pdf.set_font('Arial', 'B', 10)
    pdf.cell(0, 5, "Vulnerabilities by Tool:", 0, 1)
    
    pdf.set_font('Arial', '', 10)
    for tool, count in tool_summary.items():
        pdf.cell(0, 5, f"- {tool}: {count}", 0, 1)
    
    pdf.ln(10)
    
    # Detailed vulnerability list
    pdf.set_font('Arial', 'B', 14)
    pdf.cell(0, 10, 'Detailed Findings', 0, 1)
    
    for i, vuln in enumerate(report_data.get("vulnerabilities", []), 1):
        if vuln.get('severity', '').lower() == 'info':
            continue  # Skip info severity vulnerabilities
            
        severity = vuln.get('severity', 'Unknown').upper()
        name = vuln.get('vulnerability', 'Unknown Vulnerability')
        tool = vuln.get('tool', 'Unknown Tool')
        
        # Set color based on severity
        if severity.lower() == 'critical':
            pdf.set_fill_color(255, 0, 0)
        elif severity.lower() == 'high':
            pdf.set_fill_color(255, 102, 0)
        elif severity.lower() == 'medium':
            pdf.set_fill_color(255, 204, 0)
        elif severity.lower() == 'low':
            pdf.set_fill_color(0, 204, 0)
        else:
            pdf.set_fill_color(200, 200, 200)
        
        # Vulnerability header
        pdf.set_font('Arial', 'B', 12)
        # تقييد طول العنوان لتجنب مشاكل الترميز
        name_safe = str(name)[:60]  # تقييد طول العنوان
        pdf.cell(0, 8, f"{i}. {name_safe}", 0, 1, 'L', 0)
        
        # Severity and tool info
        pdf.set_font('Arial', 'B', 10)
        pdf.cell(20, 6, 'Severity:', 0, 0)
        pdf.set_font('Arial', '', 10)
        pdf.cell(30, 6, severity, 0, 0, 'L', 1)
        pdf.set_font('Arial', 'B', 10)
        pdf.cell(15, 6, 'Tool:', 0, 0)
        pdf.set_font('Arial', '', 10)
        pdf.cell(0, 6, tool, 0, 1)
        
        # AI Analysis if available
        if 'ai_analysis' in vuln or 'ai_risk_assessment' in vuln:
            pdf.ln(2)
            pdf.set_font('Arial', 'B', 10)
            pdf.cell(0, 5, 'AI Analysis:', 0, 1)
            
            ai_data = None
            if 'ai_analysis' in vuln and isinstance(vuln['ai_analysis'], list) and len(vuln['ai_analysis']) > 0:
                ai_data = vuln['ai_analysis'][0]
            elif 'ai_risk_assessment' in vuln:
                ai_data = vuln
                
            if ai_data:
                fields = [
                    ('AI Risk Assessment', 'ai_risk_assessment'),
                    ('Exploitability', 'ai_exploitability'),
                    ('Attack Scenario', 'ai_attack_scenario'),
                    ('Impact', 'ai_impact'),
                    ('Remediation', 'ai_remediation_step')
                ]
                
                for label, key in fields:
                    if key in ai_data:
                        # تقييد طول القيم وإزالة الأحرف غير اللاتينية
                        value = str(ai_data[key])
                        # التأكد من أن النص متوافق مع ترميز Latin-1
                        value_safe = ''.join(c for c in value if ord(c) < 256)[:200]
                        
                        pdf.set_font('Arial', 'B', 9)
                        pdf.cell(30, 5, f"{label}:", 0, 0)
                        pdf.set_font('Arial', '', 9)
                        
                        # Handle multi-line text
                        if len(value_safe) > 70:
                            pdf.ln()
                            pdf.cell(5, 5, '', 0, 0)  # indent
                            pdf.multi_cell(0, 5, value_safe)
                        else:
                            pdf.multi_cell(0, 5, value_safe)
        
        # Details section if needed
        if 'details' in vuln:
            try:
                details = vuln['details']
                if isinstance(details, str):
                    details_obj = json.loads(details)
                    if isinstance(details_obj, dict) and 'description' in details_obj:
                        pdf.ln(1)
                        pdf.set_font('Arial', 'B', 9)
                        pdf.cell(0, 5, 'Description:', 0, 1)
                        pdf.set_font('Arial', '', 9)
                        # تقييد طول وتنظيف الوصف
                        description_safe = ''.join(c for c in str(details_obj['description']) if ord(c) < 256)[:200]
                        pdf.multi_cell(0, 5, description_safe)
            except (json.JSONDecodeError, TypeError):
                pass
        
        # Add separation between vulnerabilities
        pdf.ln(5)
        pdf.cell(0, 0, '', 1, 1)
        pdf.ln(5)
        
        # Check if we need a new page (if we're close to the bottom)
        if pdf.get_y() > 250:
            pdf.add_page()
    
    # Add recommendations section
    pdf.add_page()
    pdf.set_font('Arial', 'B', 14)
    pdf.cell(0, 10, 'Recommendations', 0, 1)
    
    # Generate generic recommendations based on findings
    pdf.set_font('Arial', '', 10)
    pdf.multi_cell(0, 5, "Based on the scan results, we recommend implementing the following security measures:")
    pdf.ln(3)
    
    recommendations = [
        "Apply all security patches and updates to address known vulnerabilities.",
        "Implement proper input validation to prevent injection attacks.",
        "Review and secure authentication mechanisms and session management.",
        "Ensure proper access controls are in place for all sensitive resources.",
        "Enable HTTPS across all web applications and implement proper TLS configuration.",
        "Disable unnecessary services and ports to minimize attack surface.",
        "Regularly back up critical data and test restoration procedures."
    ]
    
    for rec in recommendations:
        # استخدم "-" بدلاً من • لتجنب مشاكل الترميز
        pdf.cell(5, 5, '-', 0, 0)
        pdf.multi_cell(0, 5, rec)
    
    # Save the PDF
    try:
        pdf.output(output_file)
        return output_file
    except Exception as e:
        logging.error(f"Error creating PDF: {e}")
        # محاولة إنشاء PDF أبسط في حالة فشل الأول
        try:
            simple_pdf = FPDF()
            simple_pdf.add_page()
            simple_pdf.set_font('Arial', 'B', 16)
            simple_pdf.cell(0, 10, 'Vulnerability Report', 0, 1, 'C')
            simple_pdf.set_font('Arial', '', 12)
            simple_pdf.cell(0, 10, f"Total vulnerabilities: {total_vulns}", 0, 1)
            simple_pdf.cell(0, 10, "Error creating detailed report. Please check JSON output.", 0, 1)
            simple_pdf.output(output_file)
            return output_file
        except Exception as e2:
            logging.error(f"Failed to create simple PDF as well: {e2}")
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

            # تصفية النتائج لاستثناء info وتقييد العدد
            vulns = [v for v in vulns if v.get('severity', '').lower() != 'info']
            
            # تحليل عدد محدود من الثغرات فقط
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
        
        # Generate PDF report
        pdf_output = args.pdf_output or "vulnerability_report.pdf"
        generate_pdf_report(final, pdf_output)
        logf.write(f"[{datetime.now()}] PDF report generated: {pdf_output}\n")

if __name__ == '__main__':
    main()