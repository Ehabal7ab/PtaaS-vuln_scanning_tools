import argparse
import json
import requests
import os
from datetime import datetime
import re
import logging
import sys
from fpdf import FPDF

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s: %(message)s',
    handlers=[
        logging.FileHandler("ai_analyzer.log"),
        logging.StreamHandler(sys.stdout)
    ]
)

class PDF(FPDF):
    def footer(self):
        self.set_y(-15)
        self.set_font('Arial', 'I', 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f'Page {self.page_no()}/{{nb}}', 0, 0, 'C')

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

def ai_generate_pdf_content(report_data, model, ollama_url, headers):
    """
    استخدام الذكاء الاصطناعي لإنشاء محتوى تقرير PDF كامل
    """
    logging.info("Using AI to generate complete PDF report content...")
    
    # صياغة البرومبت للحصول على محتوى PDF كامل
    prompt = """
Please read the ai_enhanced_report.json file and convert its results into a PDF with a modern, technical layout. The report should be professional and well-organized, avoiding excessive colors, symbols, or oversized, unstructured headings. Ensure clarity in presenting technical information. You may include an executive summary, cover page, and table of contents if needed. Use organized tables and lists where appropriate, and add a recommendations or outlook section if sufficient data is available. Support embedded charts or graphs if present in the results.

The report should have the following sections:
1. Cover Page with title and date
2. Executive Summary 
3. Vulnerability Findings with detailed analysis
4. AI-Enhanced Risk Assessment
5. Technical Recommendations
6. Methodology

Format your response as a structured report with clear section headers. I will convert your response into a PDF.

The JSON data to use is below:
```json
"""
    
    # إضافة بيانات التقرير إلى البرومبت
    prompt += json.dumps(report_data, indent=2) + "\n```\n"
    
    data = {
        "model": model,
        "prompt": prompt,
        "stream": False
    }
    
    try:
        logging.info("Sending request to AI for PDF content generation...")
        response = requests.post(ollama_url, json=data, headers=headers, timeout=300)  # زيادة المهلة لأن هذا برومبت كبير
        response.raise_for_status()
        result = response.json()
        ai_response = result.get('response', '')
        
        if ai_response:
            logging.info("AI successfully generated PDF report content")
            return ai_response
        else:
            logging.warning("AI returned empty response for PDF content")
            return None
    except Exception as e:
        logging.error(f"Error getting AI-generated PDF content: {e}")
        return None

def generate_pdf_from_ai_content(ai_content, output_file):
    """
    تحويل محتوى AI إلى ملف PDF
    """
    try:
        logging.info("Converting AI-generated content to PDF...")
        
        # إنشاء ملف PDF
        pdf = PDF()
        pdf.alias_nb_pages()
        pdf.add_page()
        
        # تقسيم المحتوى إلى أقسام وأسطر
        lines = ai_content.split('\n')
        
        # حالة بدء كل نوع من أنواع النص
        in_heading = False
        in_subheading = False
        in_list = False
        
        for line in lines:
            line = line.strip()
            if not line:
                # مسافة فارغة بين الفقرات
                pdf.ln(5)
                in_heading = False
                in_subheading = False
                in_list = False
                continue
                
            # معالجة العناوين الرئيسية (تبدأ بـ # أو عدة # وربما تحتوي على كلمات مثل "SECTION" أو "CHAPTER")
            if line.startswith('# ') or line.startswith('## ') or re.match(r'^SECTION|^CHAPTER|^[0-9]+\.|^[IVX]+\.', line.upper()):
                if pdf.get_y() > 250:  # إذا كان قريب من نهاية الصفحة
                    pdf.add_page()
                
                # خط فاصل قبل كل قسم جديد
                if not in_heading and pdf.page_no() > 1:
                    pdf.line(10, pdf.get_y() - 2, 200, pdf.get_y() - 2)
                    pdf.ln(5)
                
                # تنسيق العنوان
                pdf.set_font('Arial', 'B', 14)
                pdf.set_text_color(41, 128, 185)  # لون أزرق للعناوين
                
                # إزالة رموز العناوين إذا وجدت
                clean_line = re.sub(r'^#+\s+', '', line)
                
                pdf.multi_cell(0, 10, clean_line)
                pdf.ln(5)
                in_heading = True
                continue
                
            # معالجة العناوين الفرعية
            if line.startswith('### ') or line.startswith('#### ') or re.match(r'^[a-zA-Z0-9]+\)\s+', line):
                pdf.set_font('Arial', 'B', 12)
                pdf.set_text_color(70, 70, 70)
                
                # إزالة رموز العناوين إذا وجدت
                clean_line = re.sub(r'^#+\s+|^[a-zA-Z0-9]+\)\s+', '', line)
                
                pdf.multi_cell(0, 8, clean_line)
                pdf.ln(3)
                in_subheading = True
                continue
                
            # معالجة عناصر القائمة
            if line.startswith('- ') or line.startswith('* ') or re.match(r'^[0-9]+\.\s+', line):
                if not in_list:
                    pdf.ln(2)  # مسافة قبل بدء القائمة
                    in_list = True
                    
                pdf.set_font('Arial', '', 10)
                pdf.set_text_color(0, 0, 0)
                
                # التأكد من وجود مسافة بادئة مناسبة
                pdf.set_x(20)
                
                # إزالة رموز القائمة
                clean_line = re.sub(r'^[0-9]+\.\s+|^-\s+|^\*\s+', '', line)
                
                pdf.multi_cell(170, 6, "• " + clean_line)
                continue
                
            # معالجة النص العادي
            pdf.set_font('Arial', '', 11)
            pdf.set_text_color(0, 0, 0)
            
            # التعامل مع الجداول البسيطة (أسطر تحتوي على أكثر من فاصلة أو فاصل | )
            if '|' in line or line.count(',') > 3:
                pdf.set_font('Arial', '', 9)
                pdf.set_fill_color(240, 240, 240)
                pdf.multi_cell(0, 6, line, 1, 'L', True)
            else:
                pdf.multi_cell(0, 6, line)
        
        # حفظ ملف PDF
        pdf.output(output_file)
        logging.info(f"PDF successfully generated from AI content: {output_file}")
        return output_file
    except Exception as e:
        logging.error(f"Error converting AI content to PDF: {e}")
        return create_fallback_pdf(None, output_file)

def create_fallback_pdf(report_data, output_file):
    """إنشاء تقرير PDF بسيط في حالة فشل الإنشاء الرئيسي"""
    try:
        pdf = FPDF()
        pdf.add_page()
        pdf.set_font('Arial', 'B', 16)
        pdf.cell(0, 10, 'Vulnerability Assessment Report', 0, 1, 'C')
        pdf.ln(5)
        
        pdf.set_font('Arial', '', 12)
        pdf.cell(0, 10, f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", 0, 1)
        
        if report_data:
            # إضافة معلومات أساسية
            total_vulns = len(report_data.get("vulnerabilities", []))
            pdf.cell(0, 10, f"Total vulnerabilities: {total_vulns}", 0, 1)
            
            # ملخص الخطورة
            summary = report_data.get("vulnerability_summary", {}).get("by_severity", {})
            pdf.set_font('Arial', 'B', 12)
            pdf.cell(0, 10, "Severity Summary:", 0, 1)
            
            pdf.set_font('Arial', '', 11)
            for severity, count in summary.items():
                pdf.cell(0, 8, f"- {severity}: {count}", 0, 1)
        else:
            pdf.set_font('Arial', '', 12)
            pdf.cell(0, 10, "No vulnerability data available", 0, 1)
        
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
        
        # توليد محتوى PDF بواسطة الذكاء الاصطناعي
        pdf_output = args.pdf_output or "vulnerability_report.pdf"
        logf.write(f"[{datetime.now()}] Using AI to generate complete PDF report content...\n")
        
        ai_content = ai_generate_pdf_content(final, args.model, ollama_url, headers)
        
        if ai_content:
            logf.write(f"[{datetime.now()}] AI successfully generated PDF content. Converting to PDF...\n")
            pdf_file_path = generate_pdf_from_ai_content(ai_content, pdf_output)
        else:
            logf.write(f"[{datetime.now()}] Failed to get AI-generated content. Using fallback PDF generation...\n")
            pdf_file_path = create_fallback_pdf(final, pdf_output)
        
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
