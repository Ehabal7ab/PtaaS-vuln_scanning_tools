import argparse
import json
import requests
import os
from datetime import datetime
import re
import logging
import sys

# ANSI color codes for console output
class Colors:
    RED = '\033[91m'
    ORANGE = '\033[93m'
    YELLOW = '\033[33m'
    GREEN = '\033[92m'
    BLUE = '\033[94m'
    BOLD = '\033[1m'
    RESET = '\033[0m'

# تكوين السجلات
logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s: %(message)s',
    handlers=[
        logging.FileHandler("ai_analyzer.log"),
        logging.StreamHandler(sys.stdout)
    ]
)



def clean_ai_response(ai_response_text):
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", ai_response_text.strip(), flags=re.IGNORECASE | re.MULTILINE)
    cleaned = cleaned.strip()
    return cleaned

def count_vulnerabilities_by_severity(vulns):
    """Count vulnerabilities by severity level"""
    counts = {
        'critical': 0,
        'high': 0,
        'medium': 0,
        'low': 0,
        'info': 0
    }
    for vuln in vulns:
        severity = vuln.get('severity', '').lower()
        if severity in counts:
            counts[severity] += 1
    return counts

def generate_overall_summary(vulns, target, model, ollama_url, headers):
    """Generate overall security assessment summary"""
    counts = count_vulnerabilities_by_severity(vulns)
    total = sum(counts.values())
    
    # Determine overall risk
    if counts['critical'] > 0:
        overall_risk = "Critical"
    elif counts['high'] > 0:
        overall_risk = "High"
    elif counts['medium'] > 0:
        overall_risk = "Medium"
    else:
        overall_risk = "Low"
    
    # Get AI summary
    prompt = f"""Provide a brief security assessment (2-3 sentences) for a target with:
- Critical vulnerabilities: {counts['critical']}
- High vulnerabilities: {counts['high']}
- Medium vulnerabilities: {counts['medium']}
- Low vulnerabilities: {counts['low']}

Respond with plain text only, no JSON."""
    
    data = {
        "model": model,
        "prompt": prompt,
        "stream": False
    }
    
    ai_summary = "Security assessment completed."
    try:
        response = requests.post(ollama_url, json=data, headers=headers, timeout=60)
        response.raise_for_status()
        result = response.json()
        ai_summary = result.get('response', '').strip()
    except Exception as e:
        logging.warning(f"Failed to generate AI summary: {e}")
    
    return {
        "target": target,
        "total_vulnerabilities": total,
        "critical_count": counts['critical'],
        "high_count": counts['high'],
        "medium_count": counts['medium'],
        "low_count": counts['low'],
        "overall_risk": overall_risk,
        "ai_summary": ai_summary
    }

def analyze_vulns(vulns, model, logf, ollama_url, headers):
    """Analyze only Critical and High severity vulnerabilities"""
    enhanced_vulns = []
    # Filter to only Critical and High vulnerabilities
    critical_high_vulns = [v for v in vulns if v.get('severity', '').lower() in ['critical', 'high']]
    
    for vuln in critical_high_vulns:
        # Simplified prompt for faster response
        prompt = f"""Analyze this vulnerability briefly:
{json.dumps(vuln, indent=2)}

Respond with JSON only:
{{
  "name": "vulnerability name",
  "severity": "Critical/High",
  "impact": "brief impact description",
  "quick_fix": "main remediation step"
}}"""
        
        data = {
            "model": model,
            "prompt": prompt,
            "stream": False
        }

        try:
            vuln_name = vuln.get('name', vuln.get('vulnerability', 'Unknown'))
            logf.write(f"[{datetime.now()}] Analyzing vulnerability: {vuln_name}...\n")
            response = requests.post(ollama_url, json=data, headers=headers, timeout=90)
            response.raise_for_status()
            result = response.json()
            ai_response_text = result.get('response', '').strip()

            ai_response_text = clean_ai_response(ai_response_text)

            try:
                ai_analysis = json.loads(ai_response_text)
                enhanced_vuln = {
                    "name": ai_analysis.get("name", vuln_name),
                    "severity": vuln.get('severity', 'Unknown'),
                    "tool": vuln.get('tool', 'Unknown'),
                    "impact": ai_analysis.get("impact", ""),
                    "quick_fix": ai_analysis.get("quick_fix", "")
                }
            except json.JSONDecodeError:
                logf.write(f"[{datetime.now()}] AI response was not valid JSON for vuln {vuln_name}.\n")
                enhanced_vuln = {
                    "name": vuln_name,
                    "severity": vuln.get('severity', 'Unknown'),
                    "tool": vuln.get('tool', 'Unknown'),
                    "impact": "Analysis pending",
                    "quick_fix": "Manual review required"
                }

            enhanced_vulns.append(enhanced_vuln)
        except requests.exceptions.RequestException as e:
            vuln_name = vuln.get('name', vuln.get('vulnerability', 'Unknown'))
            logf.write(f"[{datetime.now()}] Request to Ollama failed for vuln {vuln_name}: {e}\n")
            enhanced_vulns.append({
                "name": vuln_name,
                "severity": vuln.get('severity', 'Unknown'),
                "tool": vuln.get('tool', 'Unknown'),
                "impact": "Analysis failed",
                "quick_fix": "Manual review required"
            })
    
    return enhanced_vulns

def print_console_summary(summary, critical_high_vulns):
    """Print colorful console summary"""
    print(f"\n{Colors.BOLD}{'='*50}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.BLUE}    SECURITY SCAN SUMMARY{Colors.RESET}")
    print(f"{Colors.BOLD}{'='*50}{Colors.RESET}")
    print(f"Target: {Colors.BOLD}{summary['target']}{Colors.RESET}")
    print(f"Total Vulnerabilities: {Colors.BOLD}{summary['total_vulnerabilities']}{Colors.RESET}")
    print(f"├─ Critical: {Colors.RED}{summary['critical_count']} 🔴{Colors.RESET}")
    print(f"├─ High: {Colors.ORANGE}{summary['high_count']} 🟠{Colors.RESET}")
    print(f"├─ Medium: {Colors.YELLOW}{summary['medium_count']} 🟡{Colors.RESET}")
    print(f"└─ Low: {Colors.GREEN}{summary['low_count']} 🟢{Colors.RESET}")
    print()
    
    # Overall risk with color
    risk = summary['overall_risk'].upper()
    if risk == "CRITICAL":
        risk_color = Colors.RED
    elif risk == "HIGH":
        risk_color = Colors.ORANGE
    elif risk == "MEDIUM":
        risk_color = Colors.YELLOW
    else:
        risk_color = Colors.GREEN
    
    print(f"Overall Risk: {Colors.BOLD}{risk_color}{risk}{Colors.RESET}")
    print()
    print(f"{Colors.BOLD}AI Assessment:{Colors.RESET}")
    print(summary['ai_summary'])
    print()
    
    if critical_high_vulns:
        print(f"{Colors.BOLD}{'='*50}{Colors.RESET}")
        print(f"{Colors.BOLD}{Colors.BLUE}    CRITICAL & HIGH VULNERABILITIES{Colors.RESET}")
        print(f"{Colors.BOLD}{'='*50}{Colors.RESET}")
        print()
        
        for i, vuln in enumerate(critical_high_vulns, 1):
            severity = vuln['severity'].upper()
            if severity == 'CRITICAL':
                sev_color = f"{Colors.RED}{severity} 🔴{Colors.RESET}"
            else:
                sev_color = f"{Colors.ORANGE}{severity} 🟠{Colors.RESET}"
            
            print(f"{Colors.BOLD}[{i}] {vuln['name']}{Colors.RESET} - {sev_color}")
            print(f"Tool: {vuln['tool']}")
            print(f"Impact: {vuln['impact']}")
            print(f"Fix: {vuln['quick_fix']}")
            print()
    
    print(f"{Colors.BOLD}{'='*50}{Colors.RESET}\n")

def main():
    parser = argparse.ArgumentParser(description='Analyze vulnerability report(s) with AI using Ollama - Simplified version focusing on Critical/High vulnerabilities.')
    parser.add_argument('--input-report', nargs='+', required=True, help='Path(s) to the JSON vulnerability/ZAP reports.')
    parser.add_argument('--output-report', required=True, help='Path to save the simplified JSON report.')
    parser.add_argument('--model', required=False, default=os.environ.get('AI_MODEL', 'llama3.1:8b'), help='Ollama model name')
    args = parser.parse_args()

    ollama_url = "http://localhost:11434/api/generate"
    headers = {'Content-Type': 'application/json'}

    all_summaries = []
    all_critical_high_vulns = []
    
    with open('ai_analyzer.log', 'a', encoding='utf-8') as logf:
        for rep in args.input_report:
            try:
                with open(rep, 'r') as f:
                    report_data = json.load(f)
            except FileNotFoundError:
                logf.write(f"[{datetime.now()}] Error: Input file {rep} not found.\n")
                logging.error(f"Input file {rep} not found.")
                continue
            except json.JSONDecodeError:
                logf.write(f"[{datetime.now()}] Error: Could not decode JSON from {rep}.\n")
                logging.error(f"Could not decode JSON from {rep}.")
                continue

            # Extract vulnerabilities
            vulns = []
            for key in ['vulnerabilities', 'findings', 'alerts']:
                if key in report_data and isinstance(report_data[key], list):
                    vulns = report_data[key]
                    break

            if not vulns:
                logf.write(f"[{datetime.now()}] Warning: No vulnerabilities/findings/alerts found in {rep}.\n")
                logging.warning(f"No vulnerabilities found in {rep}.")
                continue

            # Filter out info-level vulnerabilities
            vulns = [v for v in vulns if v.get('severity', '').lower() != 'info']
            
            # Extract target
            target = report_data.get('target', rep)
            
            logf.write(f"[{datetime.now()}] Generating overall summary for {target}...\n")
            logging.info(f"Generating overall summary for {target}...")
            
            # Generate overall summary
            summary = generate_overall_summary(vulns, target, args.model, ollama_url, headers)
            all_summaries.append(summary)
            
            logf.write(f"[{datetime.now()}] Analyzing Critical and High vulnerabilities only...\n")
            logging.info(f"Analyzing Critical and High vulnerabilities...")
            
            # Analyze only Critical/High vulnerabilities
            enhanced_vulns = analyze_vulns(vulns, args.model, logf, ollama_url, headers)
            all_critical_high_vulns.extend(enhanced_vulns)

        # Create simplified JSON output
        if len(all_summaries) == 1:
            output_data = {
                "scan_summary": all_summaries[0],
                "critical_high_vulnerabilities": all_critical_high_vulns
            }
        else:
            # Multiple targets
            output_data = {
                "scan_summaries": all_summaries,
                "critical_high_vulnerabilities": all_critical_high_vulns
            }

        # Save JSON report
        with open(args.output_report, 'w', encoding='utf-8') as outf:
            json.dump(output_data, outf, indent=2, ensure_ascii=False)

        logf.write(f"[{datetime.now()}] Analysis complete. Simplified report saved to {args.output_report}\n")
        logging.info(f"Simplified report saved to {args.output_report}")
        
        # Print console summary
        if len(all_summaries) == 1:
            print_console_summary(all_summaries[0], all_critical_high_vulns)
        else:
            for summary in all_summaries:
                print_console_summary(summary, [v for v in all_critical_high_vulns if v.get('tool')])
        
        print(f"\n{Colors.GREEN}✓ Report saved to: {args.output_report}{Colors.RESET}\n")

if __name__ == '__main__':
    main()
