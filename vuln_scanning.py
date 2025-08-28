import argparse
import json
import subprocess
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import os
import re
import logging
import tempfile
import time
import sys
from urllib.parse import urlparse
from typing import List, Optional, Dict, Any
import shutil

try:
    from zapv2 import ZAPv2
except Exception:
    ZAPv2 = None

LOG_FORMAT = '[%(asctime)s] %(levelname)s: %(message)s'
logging.basicConfig(level=logging.INFO, format=LOG_FORMAT)

class AdvancedVulnerabilityScanner:
    def __init__(
        self,
        nikto_cmd: str = "nikto",
        nikto_timeout: int = 1800,
        nmap_timeout: int = 1800,
        zap_proxy: str = "http://127.0.0.1:8080",
        max_workers: int = 3,
    ):
        self.nikto_cmd = nikto_cmd
        self.nikto_timeout = nikto_timeout
        self.nmap_timeout = nmap_timeout
        self.max_workers = max_workers

        self.zap = None
        if ZAPv2:
            try:
                self.zap = ZAPv2(proxies={'http': zap_proxy, 'https': zap_proxy})
                logging.info("ZAP client initialized (will attempt scans if ZAP daemon is reachable).")
            except Exception as e:
                logging.warning(f"Failed to initialize ZAP client: {e}")
                self.zap = None
        else:
            logging.warning("python-owasp-zap-v2.4 not installed; ZAP scans will be skipped.")

        logging.info(f"Scanner initialized: nikto_cmd={self.nikto_cmd}, workers={self.max_workers}")

    @staticmethod
    def safe_json_parse(json_str: str) -> Optional[Any]:
        if not json_str:
            return None
        try:
            s = json_str.strip()
            s = re.sub(r"(?<!\\)'", '"', s)
            s = re.sub(r'\\"', '"', s)
            return json.loads(s)
        except Exception:
            return None

    @staticmethod
    def get_targets_from_env_or_list(cli_targets: Optional[str]) -> List[str]:
        src = cli_targets or os.getenv("TARGETS") or ""
        parts = re.split(r'[\s,]+', src.strip())
        return [t.strip() for t in parts if t.strip()]

    @staticmethod
    def is_tool_available(cmd: str) -> bool:
        if shutil.which(cmd):
            return True
        try:
            subprocess.run([cmd, "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False, timeout=10)
            return True
        except Exception:
            return False

    @staticmethod
    def get_severity(output: Optional[str]) -> str:
        text = (output or "").lower()
        if "critical" in text or "exploit" in text or "sql injection" in text:
            return "critical"
        if "high" in text or "authentication" in text or "admin" in text or "backdoor" in text:
            return "high"
        if "medium" in text or "info disclosure" in text or "directory" in text or "file" in text:
            return "medium"
        if "low" in text or "banner" in text or "version" in text:
            return "low"
        # Default severity based on OSVDB ID or vulnerability type
        if re.search(r'osvdb[:\-\s]*\d+', text) or "vulnerability" in text:
            return "medium"
        return "low"

    @staticmethod
    def ensure_url_scheme(url: str) -> str:
        url = url.strip()
        if not url.lower().startswith(("http://", "https://")):
            return "https://" + url
        return url

    def _normalize_target_for_nmap(self, target: str) -> Optional[str]:
        if not target:
            return None
        try:
            parsed = urlparse(target)
            host = parsed.netloc if parsed.netloc else parsed.path
            if "@" in host:
                host = host.split("@", 1)[1]
            host = host.split("/", 1)[0]
            if ":" in host:
                if host.startswith("[") and "]" in host:
                    host = host.split("]", 1)[0].lstrip("[")
                else:
                    if host.count(":") == 1 and "/" not in host:
                        host = host.split(":", 1)[0]
            host = host.strip()
            return host or None
        except Exception as e:
            logging.debug(f"normalize target failed for {target}: {e}")
            return None

    def parse_nikto_txt_to_json(self, content: str, target: str) -> List[Dict[str, Any]]:
        """Convert Nikto text output to structured JSON format"""
        findings = []
        lines = content.split('\n')
        
        current_finding = {}
        in_finding = False
        
        for line in lines:
            line = line.strip()
            if not line:
                continue
                
            # Skip headers and informational lines
            if line.startswith('-----------') or line.startswith('+ Target') or line.startswith('+ Start Time'):
                continue
                
            # Skip server info line
            if line.startswith('+ Server:'):
                server_info = line.replace('+ Server: ', '')
                findings.append({
                    "vulnerability": "server-banner",
                    "severity": "info",
                    "details": json.dumps({
                        "type": "server_information",
                        "server": server_info,
                        "target": target
                    }, ensure_ascii=False)
                })
                continue
                
            # Main vulnerability findings start with '+'
            if line.startswith('+ '):
                if current_finding:
                    findings.append(current_finding)
                    
                vulnerability_text = line[2:]  # Remove '+ '
                
                # Extract OSVDB reference if present
                osvdb_match = re.search(r'OSVDB[:\-\s]*(\d+)', vulnerability_text, re.IGNORECASE)
                osvdb_id = osvdb_match.group(1) if osvdb_match else None
                
                # Extract URL/path if present
                url_match = re.search(r'(https?://[^\s]+|/[^\s]*)', vulnerability_text)
                url_path = url_match.group(1) if url_match else None
                
                # Determine vulnerability type and severity
                vuln_type = self._classify_nikto_finding(vulnerability_text)
                severity = self.get_severity(vulnerability_text)
                
                current_finding = {
                    "vulnerability": vuln_type,
                    "severity": severity,
                    "details": json.dumps({
                        "description": vulnerability_text,
                        "target": target,
                        "osvdb_id": osvdb_id,
                        "url_path": url_path,
                        "raw_line": line
                    }, ensure_ascii=False)
                }
                in_finding = True
                
            # Additional details for current finding
            elif in_finding and line and not line.startswith('+'):
                if current_finding:
                    details = json.loads(current_finding["details"])
                    if "additional_info" not in details:
                        details["additional_info"] = []
                    details["additional_info"].append(line)
                    current_finding["details"] = json.dumps(details, ensure_ascii=False)
        
        # Add the last finding
        if current_finding:
            findings.append(current_finding)
            
        # If no findings, create a summary entry
        if not findings:
            findings.append({
                "vulnerability": "nikto-scan-completed",
                "severity": "info",
                "details": json.dumps({
                    "message": "Nikto scan completed with no vulnerabilities found",
                    "target": target,
                    "raw_output": content[:1000]  # First 1000 chars for debugging
                }, ensure_ascii=False)
            })
            
        # Filter out 'info' severity findings
        findings = [f for f in findings if f.get('severity', '').lower() != 'info']
            
        return findings

    def _classify_nikto_finding(self, text: str) -> str:
        """Classify Nikto finding based on content"""
        text_lower = text.lower()
        
        # High priority vulnerabilities
        if any(keyword in text_lower for keyword in ['sql injection', 'xss', 'script injection']):
            return "injection-vulnerability"
        elif any(keyword in text_lower for keyword in ['admin', 'administrator', 'management']):
            return "admin-interface-exposed"
        elif any(keyword in text_lower for keyword in ['backup', 'config', 'configuration']):
            return "sensitive-file-exposure"
        elif any(keyword in text_lower for keyword in ['directory listing', 'directory browsing']):
            return "directory-listing"
        elif any(keyword in text_lower for keyword in ['authentication', 'login', 'password']):
            return "authentication-issue"
        elif any(keyword in text_lower for keyword in ['version', 'server', 'banner']):
            return "information-disclosure"
        elif any(keyword in text_lower for keyword in ['cgi', 'script', 'php']):
            return "script-vulnerability"
        elif any(keyword in text_lower for keyword in ['ssl', 'tls', 'certificate']):
            return "ssl-tls-issue"
        else:
            return "generic-vulnerability"

    def run_nikto_scan(self, target: str) -> List[Dict[str, Any]]:
        target = self.ensure_url_scheme(target)
        if not self.is_tool_available(self.nikto_cmd):
            logging.warning(f"nikto not available ({self.nikto_cmd}), skipping nikto scan for {target}")
            return []

        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as tmp:
            out_file = tmp.name

        # Try JSON format first
        cmd_json = [self.nikto_cmd, "-h", target, "-Format", "json", "-o", out_file]
        logging.info(f"Running nikto (attempting JSON format) for target: {target}")
        
        json_success = False
        try:
            proc = subprocess.run(cmd_json, capture_output=True, text=True, timeout=self.nikto_timeout)
            stderr = (proc.stderr or "").lower()
            
            if not ("invalid output format" in stderr or "unsupported output format" in stderr):
                # Check if JSON output was successful
                if os.path.exists(out_file) and os.path.getsize(out_file) > 0:
                    try:
                        with open(out_file, "r", encoding="utf-8", errors="ignore") as f:
                            content = f.read()
                        parsed = self.safe_json_parse(content)
                        if parsed:
                            json_success = True
                            findings = self._process_nikto_json(parsed, target)
                            # Filter out info severity findings
                            findings = [f for f in findings if f.get('severity', '').lower() != 'info']
                            if findings:
                                logging.info(f"nikto JSON format successful, found {len(findings)} items for {target}")
                                try:
                                    os.remove(out_file)
                                except Exception:
                                    pass
                                return findings
                    except Exception as e:
                        logging.debug(f"Failed to parse JSON output: {e}")
                        
        except subprocess.TimeoutExpired:
            logging.error(f"Nikto scan timed out for {target}")
            try:
                os.remove(out_file)
            except Exception:
                pass
            return []
        except Exception as e:
            logging.error(f"Nikto execution failed for {target}: {e}")
            try:
                os.remove(out_file)
            except Exception:
                pass
            return []

        # If JSON failed, fall back to text format
        if not json_success:
            try:
                os.remove(out_file)
            except Exception:
                pass
                
            logging.info(f"JSON format not supported, using text format for {target}")
            cmd_txt = [self.nikto_cmd, "-h", target, "-o", out_file]
            
            try:
                proc = subprocess.run(cmd_txt, capture_output=True, text=True, timeout=self.nikto_timeout)
                
                content = ""
                if os.path.exists(out_file) and os.path.getsize(out_file) > 0:
                    try:
                        with open(out_file, "r", encoding="utf-8", errors="ignore") as f:
                            content = f.read()
                    except Exception:
                        content = ""
                        
                # If file is empty, try stdout
                if not content:
                    content = proc.stdout or ""
                    
                if content:
                    findings = self.parse_nikto_txt_to_json(content, target)
                    # Filter out info severity findings
                    findings = [f for f in findings if f.get('severity', '').lower() != 'info']
                    logging.info(f"nikto text format processed, found {len(findings)} items for {target}")
                    try:
                        os.remove(out_file)
                    except Exception:
                        pass
                    return findings
                else:
                    # No output at all - don't include info level vulnerabilities
                    try:
                        os.remove(out_file)
                    except Exception:
                        pass
                    return []
                    
            except subprocess.TimeoutExpired:
                logging.error(f"Nikto text format scan timed out for {target}")
                try:
                    os.remove(out_file)
                except Exception:
                    pass
                return []
            except Exception as e:
                logging.error(f"Nikto text format execution failed for {target}: {e}")
                try:
                    os.remove(out_file)
                except Exception:
                    pass
                return []

        # This shouldn't be reached, but just in case
        try:
            os.remove(out_file)
        except Exception:
            pass
        return []

    def _process_nikto_json(self, parsed: Any, target: str) -> List[Dict[str, Any]]:
        """Process JSON output from nikto"""
        findings = []
        
        if isinstance(parsed, dict):
            # Look for vulnerabilities in various possible keys
            entries = []
            for key in ("vulnerabilities", "items", "results", "scans", "issues", "plugins", "checks"):
                v = parsed.get(key)
                if isinstance(v, list):
                    entries = v
                    break
            
            if not entries:
                # If no array found, look for any array values
                for v in parsed.values():
                    if isinstance(v, list):
                        entries = v
                        break
                        
            if entries:
                for item in entries:
                    if isinstance(item, dict):
                        title = (item.get("message") or 
                               item.get("name") or 
                               item.get("id") or 
                               item.get("plugin") or 
                               item.get("title") or 
                               "nikto-finding")
                        
                        severity = (item.get("severity") or 
                                  item.get("risk") or 
                                  item.get("level") or 
                                  "low")
                        
                        # Skip info severity
                        if str(severity).lower() == "info":
                            continue
                            
                        findings.append({
                            "vulnerability": self._classify_nikto_finding(str(title)),
                            "severity": self.get_severity(str(severity)),
                            "details": json.dumps({
                                "target": target,
                                "raw_data": item
                            }, ensure_ascii=False)
                        })
            else:
                # Single result object
                findings.append({
                    "vulnerability": "nikto-scan-result",
                    "severity": "medium",
                    "details": json.dumps({
                        "target": target,
                        "raw_data": parsed
                    }, ensure_ascii=False)
                })
                
        elif isinstance(parsed, list):
            # Direct array of findings
            for item in parsed:
                if isinstance(item, dict):
                    title = (item.get("message") or 
                           item.get("name") or 
                           "nikto-finding")
                    
                    severity = (item.get("severity") or 
                              item.get("risk") or 
                              "medium")
                    
                    # Skip info severity
                    if str(severity).lower() == "info":
                        continue
                        
                    findings.append({
                        "vulnerability": self._classify_nikto_finding(str(title)),
                        "severity": self.get_severity(str(severity)),
                        "details": json.dumps({
                            "target": target,
                            "raw_data": item
                        }, ensure_ascii=False)
                    })
                    
        return findings

    def run_nmap_scan(self, target: str) -> List[Dict[str, Any]]:
        if not self.is_tool_available("nmap"):
            logging.warning("nmap not available, skipping nmap scans")
            return []
        nmap_target = self._normalize_target_for_nmap(target)
        if not nmap_target:
            logging.warning(f"Skipping nmap for '{target}': could not normalize to a host/IP")
            return []
        with tempfile.NamedTemporaryFile(suffix=".xml", delete=False) as tmp:
            output_file = tmp.name
        try:
            cmd = ["nmap", "-sT", "-Pn", "-sV", "--script", "vuln", "-oX", output_file, nmap_target]
            logging.info(f"Running nmap for host: {nmap_target}")
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=self.nmap_timeout)
            if result.stderr:
                logging.debug(f"nmap stderr: {result.stderr[:1000]}")
            if not os.path.exists(output_file):
                logging.warning("nmap did not produce output file")
                return []
            tree = ET.parse(output_file)
            vulns: List[Dict[str, Any]] = []
            for host in tree.findall("host"):
                for port in host.findall("ports/port"):
                    port_id = port.get("portid")
                    service = port.find("service")
                    for script in port.findall("script"):
                        # Determine severity based on script output
                        severity = self.get_severity(script.get("output", ""))
                        
                        # Skip info severity
                        if severity.lower() == "info":
                            continue
                            
                        vulns.append({
                            "vulnerability": script.get("id", "unknown"),
                            "severity": severity,
                            "details": json.dumps({
                                "port": port_id,
                                "service": service.get("name") if service is not None else None,
                                "output": script.get("output"),
                                "target": target
                            }, ensure_ascii=False)
                        })
            logging.info(f"nmap found {len(vulns)} items for {target}")
            return vulns
        except Exception as e:
            logging.error(f"Nmap scan failed for {target}: {e}")
            return []
        finally:
            try:
                os.remove(output_file)
            except Exception:
                pass

    def run_zap_scan(self, target: str) -> List[Dict[str, Any]]:
        if not self.zap:
            logging.warning("ZAP client not available or not initialized; skipping ZAP scan")
            return []
        try:
            target = self.ensure_url_scheme(target)
            logging.info(f"Starting ZAP scan for: {target}")
            self.zap.urlopen(target)
            time.sleep(3)

            scan_id = self.zap.spider.scan(target)
            time.sleep(2)
            while int(self.zap.spider.status(scan_id)) < 100:
                logging.info(f"Spider progress: {self.zap.spider.status(scan_id)}%")
                time.sleep(5)

            ascan_id = self.zap.ascan.scan(target)
            time.sleep(2)
            while int(self.zap.ascan.status(ascan_id)) < 100:
                logging.info(f"Active scan progress: {self.zap.ascan.status(ascan_id)}%")
                time.sleep(15)

            alerts = self.zap.core.alerts(baseurl=target)
            logging.info(f"ZAP alerts for {target}: {len(alerts)} found")
            vulns: List[Dict[str, Any]] = []
            for a in alerts:
                # Skip info severity
                if str(a.get("risk", "")).lower() == "info":
                    continue
                    
                vulns.append({
                    "tool": "zap",
                    "vulnerability": a.get("name", "unknown"),
                    "severity": a.get("risk", "medium").lower(),
                    "details": json.dumps(a, ensure_ascii=False)
                })
            
            return vulns
        except Exception as e:
            error_message = str(e)
            logging.error(f"ZAP scan failed for {target}: {error_message}")
            if "No scheme supplied" in error_message or "Invalid URL" in error_message:
                return []
            return [{
                "tool": "zap",
                "vulnerability": "ZAP scan error",
                "severity": "error",
                "details": json.dumps({"error": error_message}, ensure_ascii=False)
            }]

    def scan_target(self, target: str, enable_nikto: bool = True, enable_nmap: bool = True, enable_zap: bool = True) -> List[Dict[str, Any]]:
        logging.info(f"Scanning target: {target}")
        results: List[Dict[str, Any]] = []
        if enable_nikto:
            results += [{"tool": "nikto", **v} for v in self.run_nikto_scan(target)]
        if enable_nmap:
            results += [{"tool": "nmap", **v} for v in self.run_nmap_scan(target)]
        if enable_zap:
            zap_results = self.run_zap_scan(target)
            zap_results = [r for r in zap_results if not (
                r.get("vulnerability", "").lower() == "zap scan error" and
                "scheme" in r.get("details", "") and "no scheme supplied" in r.get("details", "").lower()
            )]
            results += zap_results
        # Final filter to ensure no 'info' severity vulnerabilities
        results = [r for r in results if r.get('severity', '').lower() != 'info']
        return results

    def scan_all(self, targets: List[str], enable_nikto: bool = True, enable_nmap: bool = True, enable_zap: bool = True) -> List[Dict[str, Any]]:
        if not targets:
            logging.warning("No targets provided to scan_all")
            return []
        all_results: List[Dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = executor.map(lambda t: self.scan_target(t, enable_nikto, enable_nmap, enable_zap), targets)
            for r in futures:
                all_results.extend(r)
        return all_results

    @staticmethod
    def generate_report(results: List[Dict[str, Any]], filename: str = "vulnerability_report.json") -> None:
        # Filter out info severity vulnerabilities
        filtered_results = [r for r in results if r.get('severity', '').lower() != 'info']
        
        report = {
            "generated_at": datetime.now().isoformat(),
            "total_vulnerabilities": len(filtered_results),
            "vulnerability_summary": {},
            "vulnerabilities": filtered_results
        }
        
        # Create summary statistics
        by_tool = {}
        by_severity = {}
        by_type = {}
        
        for vuln in filtered_results:
            tool = vuln.get("tool", "unknown")
            severity = vuln.get("severity", "unknown")
            vuln_type = vuln.get("vulnerability", "unknown")
            
            by_tool[tool] = by_tool.get(tool, 0) + 1
            by_severity[severity] = by_severity.get(severity, 0) + 1
            by_type[vuln_type] = by_type.get(vuln_type, 0) + 1
        
        report["vulnerability_summary"] = {
            "by_tool": by_tool,
            "by_severity": by_severity,
            "by_type": by_type
        }
        
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        logging.info(f"Report generated: {filename}")

def _print_summary(results: List[Dict[str, Any]]) -> None:
    # Filter out info severity
    filtered_results = [r for r in results if r.get('severity', '').lower() != 'info']
    total = len(filtered_results)
    by_tool: Dict[str, int] = {}
    by_severity: Dict[str, int] = {}
    for r in filtered_results:
        t = r.get("tool", "unknown")
        by_tool[t] = by_tool.get(t, 0) + 1
        sev = (r.get("severity") or "low").lower()
        by_severity[sev] = by_severity.get(sev, 0) + 1

    logging.info(f"Total vulnerabilities found: {total}")
    for t, c in by_tool.items():
        logging.info(f" - {t}: {c}")
    for s, c in by_severity.items():
        logging.info(f" - severity {s}: {c}")

def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Advanced vulnerability scanner (nikto, nmap, ZAP)")
    parser.add_argument("--output", "-o", default="vulnerability_report.json", help="Output JSON report filename (default: vulnerability_report.json)")
    parser.add_argument("--fail-on-vulns", action="store_true", help="Exit with code 1 if any vulnerabilities are found")
    parser.add_argument("--targets", "-t", default=None, help="Comma/space/line separated targets (overrides TARGETS env)")
    parser.add_argument("--workers", type=int, default=3, help="Max concurrent targets to scan")
    parser.add_argument("--nikto-cmd", default="nikto", help="nikto command name/path (default: nikto)")
    parser.add_argument("--no-nikto", action="store_true", help="Do not run nikto scans")
    parser.add_argument("--no-nmap", action="store_true", help="Do not run nmap scans")
    parser.add_argument("--no-zap", action="store_true", help="Do not run ZAP scans")
    parser.add_argument("--nikto-timeout", type=int, default=1800, help="Timeout seconds for nikto (default 1800)")
    parser.add_argument("--nmap-timeout", type=int, default=1800, help="Timeout seconds for nmap (default 1800)")
    parser.add_argument("--debug", action="store_true", help="Enable debug logging")
    args = parser.parse_args(argv)

    if args.debug:
        logging.getLogger().setLevel(logging.DEBUG)

    targets = AdvancedVulnerabilityScanner.get_targets_from_env_or_list(args.targets)
    if not targets:
        logging.warning("No targets supplied (via --targets or TARGETS env). Exiting.")
        sys.exit(0)

    scanner = AdvancedVulnerabilityScanner(
        nikto_cmd=args.nikto_cmd,
        nikto_timeout=args.nikto_timeout,
        nmap_timeout=args.nmap_timeout,
        max_workers=args.workers,
    )

    try:
        results = scanner.scan_all(
            targets,
            enable_nikto=not args.no_nikto,
            enable_nmap=not args.no_nmap,
            enable_zap=not args.no_zap,
        )
        scanner.generate_report(results, filename=args.output)
        _print_summary(results)

        if args.fail_on_vulns and results:
            logging.error("Exiting with code 1 because --fail-on-vulns was set and vulnerabilities were found.")
            sys.exit(1)
        sys.exit(0)
    except Exception as e:
        logging.exception(f"Unhandled exception during scan: {e}")
        sys.exit(2)

if __name__ == "__main__":
    main()