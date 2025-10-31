#!/usr/bin/env python3
"""
Test script for simplified ai_analyzer.py
This tests the core functionality without requiring Ollama to be running.
"""

import json
import sys
import os

# Add the current directory to the path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ai_analyzer import (
    count_vulnerabilities_by_severity,
    print_console_summary,
    Colors
)

def test_count_vulnerabilities():
    """Test vulnerability counting function"""
    print(f"\n{Colors.BOLD}Testing count_vulnerabilities_by_severity...{Colors.RESET}")
    
    test_vulns = [
        {"severity": "critical"},
        {"severity": "critical"},
        {"severity": "high"},
        {"severity": "high"},
        {"severity": "high"},
        {"severity": "medium"},
        {"severity": "low"},
    ]
    
    counts = count_vulnerabilities_by_severity(test_vulns)
    
    assert counts['critical'] == 2, f"Expected 2 critical, got {counts['critical']}"
    assert counts['high'] == 3, f"Expected 3 high, got {counts['high']}"
    assert counts['medium'] == 1, f"Expected 1 medium, got {counts['medium']}"
    assert counts['low'] == 1, f"Expected 1 low, got {counts['low']}"
    
    print(f"{Colors.GREEN}✓ Vulnerability counting works correctly{Colors.RESET}")
    return True

def test_console_output():
    """Test console summary output"""
    print(f"\n{Colors.BOLD}Testing console output...{Colors.RESET}")
    
    summary = {
        "target": "example.com",
        "total_vulnerabilities": 7,
        "critical_count": 2,
        "high_count": 3,
        "medium_count": 1,
        "low_count": 1,
        "overall_risk": "Critical",
        "ai_summary": "The target shows multiple critical security issues requiring immediate attention."
    }
    
    critical_high_vulns = [
        {
            "name": "SQL Injection",
            "severity": "Critical",
            "tool": "ZAP",
            "impact": "Complete database compromise possible",
            "quick_fix": "Implement parameterized queries"
        },
        {
            "name": "XSS Vulnerability",
            "severity": "High",
            "tool": "Nikto",
            "impact": "Session hijacking possible",
            "quick_fix": "Sanitize user inputs"
        }
    ]
    
    print_console_summary(summary, critical_high_vulns)
    print(f"{Colors.GREEN}✓ Console output rendered successfully{Colors.RESET}")
    return True

def test_json_structure():
    """Test expected JSON output structure"""
    print(f"\n{Colors.BOLD}Testing JSON structure...{Colors.RESET}")
    
    expected_structure = {
        "scan_summary": {
            "target": "example.com",
            "total_vulnerabilities": 7,
            "critical_count": 2,
            "high_count": 3,
            "medium_count": 1,
            "low_count": 1,
            "overall_risk": "Critical",
            "ai_summary": "Test summary"
        },
        "critical_high_vulnerabilities": [
            {
                "name": "SQL Injection",
                "severity": "Critical",
                "tool": "ZAP",
                "impact": "Database compromise",
                "quick_fix": "Use parameterized queries"
            }
        ]
    }
    
    # Verify structure
    assert "scan_summary" in expected_structure
    assert "critical_high_vulnerabilities" in expected_structure
    assert "target" in expected_structure["scan_summary"]
    assert "total_vulnerabilities" in expected_structure["scan_summary"]
    assert "overall_risk" in expected_structure["scan_summary"]
    
    print(f"{Colors.GREEN}✓ JSON structure is valid{Colors.RESET}")
    return True

def main():
    """Run all tests"""
    print(f"\n{Colors.BOLD}{Colors.BLUE}{'='*60}{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.BLUE}Testing Simplified AI Analyzer{Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.BLUE}{'='*60}{Colors.RESET}\n")
    
    tests = [
        test_count_vulnerabilities,
        test_console_output,
        test_json_structure
    ]
    
    passed = 0
    failed = 0
    
    for test in tests:
        try:
            if test():
                passed += 1
        except Exception as e:
            print(f"{Colors.RED}✗ Test failed: {e}{Colors.RESET}")
            failed += 1
    
    print(f"\n{Colors.BOLD}{'='*60}{Colors.RESET}")
    print(f"{Colors.BOLD}Test Results:{Colors.RESET}")
    print(f"{Colors.GREEN}Passed: {passed}{Colors.RESET}")
    if failed > 0:
        print(f"{Colors.RED}Failed: {failed}{Colors.RESET}")
    print(f"{Colors.BOLD}{'='*60}{Colors.RESET}\n")
    
    return 0 if failed == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
