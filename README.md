# PtaaS Vulnerability Scanning Tools

This repository contains tools for vulnerability scanning and AI-powered analysis.

## Tools

### 1. vuln_scanning.py
Main vulnerability scanning tool that integrates multiple security scanners (NMAP, Nikto, ZAP).

### 2. ai_analyzer.py (Simplified Version)
AI-powered vulnerability analysis tool that focuses on Critical and High severity vulnerabilities.

#### Features
- 🎯 Focuses on Critical and High severity vulnerabilities only
- 📊 Generates overall security assessment
- 🎨 Colored console output for easy reading
- 📄 Simplified JSON output format
- ⚡ Faster analysis with simplified AI prompts
- ❌ No PDF generation (removed for simplicity)

#### Usage

```bash
python ai_analyzer.py \
  --input-report scan_results.json \
  --output-report summary.json \
  --model llama3.1:8b
```

#### Arguments
- `--input-report`: Path(s) to JSON vulnerability reports (required)
- `--output-report`: Path to save the simplified JSON report (required)
- `--model`: Ollama model name (default: llama3.1:8b)

#### Input Format
The script accepts JSON files with the following structure:

```json
{
  "target": "example.com",
  "vulnerabilities": [
    {
      "name": "Vulnerability Name",
      "vulnerability": "Description",
      "severity": "critical|high|medium|low",
      "tool": "Tool Name"
    }
  ]
}
```

#### Output Format

```json
{
  "scan_summary": {
    "target": "example.com",
    "total_vulnerabilities": 25,
    "critical_count": 3,
    "high_count": 7,
    "medium_count": 10,
    "low_count": 5,
    "overall_risk": "Critical",
    "ai_summary": "Brief security assessment..."
  },
  "critical_high_vulnerabilities": [
    {
      "name": "SQL Injection",
      "severity": "Critical",
      "tool": "ZAP",
      "impact": "Complete database compromise possible",
      "quick_fix": "Implement parameterized queries"
    }
  ]
}
```

#### Console Output
The script displays a colorful summary in the console:

```
==================================================
    SECURITY SCAN SUMMARY
==================================================
Target: example.com
Total Vulnerabilities: 25
├─ Critical: 3 🔴
├─ High: 7 🟠
├─ Medium: 10 🟡
└─ Low: 5 🟢

Overall Risk: CRITICAL

AI Assessment:
The target shows multiple critical security issues...

==================================================
    CRITICAL & HIGH VULNERABILITIES
==================================================

[1] SQL Injection - CRITICAL 🔴
Tool: ZAP
Impact: Complete database compromise possible
Fix: Implement parameterized queries
```

## Requirements

### For vuln_scanning.py
- Python 3.6+
- NMAP
- Nikto
- OWASP ZAP (optional)
- python-owasp-zap-v2.4 (optional)

### For ai_analyzer.py
- Python 3.6+
- requests
- Ollama running locally (default: http://localhost:11434)

## Installation

```bash
# Install Python dependencies
pip install requests

# For ZAP support
pip install python-owasp-zap-v2.4

# Install Ollama
# Follow instructions at https://ollama.ai
```

## Testing

Run the test script to verify the simplified analyzer:

```bash
python test_simplified_analyzer.py
```

## Changes from Original

The simplified `ai_analyzer.py` has these key changes:

### Removed Features
- ❌ PDF generation (removed FPDF dependency)
- ❌ Detailed vulnerability analysis for Medium/Low severities
- ❌ Complex multi-section reporting
- ❌ Table of contents generation

### New Features
- ✅ Colored console output
- ✅ Focus on Critical/High vulnerabilities only
- ✅ Simplified JSON output
- ✅ Faster AI analysis with shorter prompts
- ✅ Overall risk assessment

### Performance Improvements
- Reduced AI calls (only for Critical/High vulnerabilities)
- Shorter prompts for faster responses
- No PDF rendering overhead

## License

MIT License
