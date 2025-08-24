import argparse
import json
import requests
import os
from datetime import datetime
import re

def clean_ai_response(ai_response_text):
    """
    Remove Markdown code fences and trim whitespace from AI responses.
    """
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", ai_response_text.strip(), flags=re.IGNORECASE | re.MULTILINE)
    cleaned = cleaned.strip()
    return cleaned

def analyze_vulns(vulns, model, logf, ollama_url, headers):
    enhanced_vulns = []
    for vuln in vulns:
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

def main():
    parser = argparse.ArgumentParser(description='Analyze vulnerability report(s) with AI using Ollama.')
    parser.add_argument('--input-report', nargs='+', required=True, help='Path(s) to the JSON vulnerability/ZAP reports.')
    parser.add_argument('--output-report', required=True, help='Path to save the AI-enhanced JSON report.')
    parser.add_argument('--model', required=False, default=os.environ.get('AI_MODEL', 'llama3.1:8b'), help='Ollama model name')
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

            enhanced_vulns = analyze_vulns(vulns, args.model, logf, ollama_url, headers)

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

if __name__ == '__main__':
    main()
