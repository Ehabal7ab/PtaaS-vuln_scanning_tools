#!/usr/bin/env python3
"""
vulnerability scanner (nikto + nmap + ZAP) - compatible with GitHub Actions workflow.

Key features:
- Default report filename: vulnerability_report.json (matches CI artifact upload)
- Robust nikto handling with JSON attempt and plain-text fallback
- Nmap XML parsing for vuln scripts
- ZAP scanning with JSON findings if zapv2 is installed and ZAP daemon is reachable
- Timeouts, concurrency, debug logging, and controlled exit codes for CI
"""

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

# Optional import of ZAP client; if missing, ZAP scans will be skipped.
try:
    from zapv2 import ZAPv2  # type: ignore
except Exception:
    ZAPv2 = None  # type: ignore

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
                # Initialize ZAP client (will succeed even if ZAP daemon is not responding immediately)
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
        if "critical" in text:
            return "critical"
        if "high" in text:
            return "high"
        if "medium" in text:
            return "medium"
        return "low"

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

    def run_nikto_scan(self, target: str) -> List[Dict[str, Any]]:
        if not self.is_tool_available(self.nikto_cmd):
            logging.warning(f"nikto not available ({self.nikto_cmd}), skipping nikto scan for {target}")
            return []

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            out_file = tmp.name

        cmd_json = [self.nikto_cmd, "-h", target, "-Format", "json", "-o", out_file]
        logging.info(f"Running nikto (json attempt) for target: {target}")
        try:
            proc = subprocess.run(cmd_json, capture_output=True, text=True, timeout=self.nikto_timeout)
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

        stderr = (proc.stderr or "").lower()
        findings: List[Dict[str, Any]] = []

        if "invalid output format" in stderr or "unsupported output format" in stderr:
            logging.warning("nikto: JSON format not supported by this nikto binary; falling back to plain output.")
            try:
                if os.path.exists(out_file):
                    os.remove(out_file)
            except Exception:
                pass

            cmd_plain = [self.nikto_cmd, "-h", target, "-o", out_file]
            try:
                proc2 = subprocess.run(cmd_plain, capture_output=True, text=True, timeout=self.nikto_timeout)
            except subprocess.TimeoutExpired:
                logging.error(f"Nikto (fallback) timed out for {target}")
                try:
                    if os.path.exists(out_file):
                        os.remove(out_file)
                except Exception:
                    pass
                return []
            except Exception as e:
                logging.error(f"Nikto (fallback) execution failed for {target}: {e}")
                try:
                    if os.path.exists(out_file):
                        os.remove(out_file)
                except Exception:
                    pass
                return []

            content = ""
            if os.path.exists(out_file) and os.path.getsize(out_file) > 0:
                try:
                    with open(out_file, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                except Exception:
                    content = ""
            if not content:
                content = proc2.stdout or proc2.stderr or ""

            if content:
                findings.append({
                    "vulnerability": "nikto-raw-output",
                    "severity": "low",
                    "details": json.dumps({"raw": content[:10000]}, ensure_ascii=False)
                })
            else:
                findings.append({
                    "vulnerability": "nikto-no-output",
                    "severity": "low",
                    "details": json.dumps({"note": "nikto produced no output on fallback"}, ensure_ascii=False)
                })
            try:
                if os.path.exists(out_file):
                    os.remove(out_file)
            except Exception:
                pass

            logging.info(f"nikto fallback finished for {target}, produced {len(findings)} finding(s)")
            return findings

        try:
            if os.path.exists(out_file) and os.path.getsize(out_file) > 0:
                with open(out_file, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                parsed = self.safe_json_parse(content)
                if parsed:
                    entries = []
                    if isinstance(parsed, dict):
                        for key in ("vulnerabilities", "items", "results", "scans", "issues", "plugins"):
                            v = parsed.get(key)
                            if isinstance(v, list):
                                entries = v
                                break
                        if not entries:
                            for v in parsed.values():
                                if isinstance(v, list):
                                    entries = v
                                    break
                    elif isinstance(parsed, list):
                        entries = parsed

                    if entries:
                        for it in entries:
                            if isinstance(it, dict):
                                title = it.get("message") or it.get("name") or it.get("id") or it.get("plugin") or it.get("title") or "nikto-finding"
                                severity = it.get("severity") or it.get("risk") or it.get("level") or "low"
                                findings.append({
                                    "vulnerability": title,
                                    "severity": self.get_severity(str(severity)),
                                    "details": json.dumps(it, ensure_ascii=False)
                                })
                    else:
                        findings.append({
                            "vulnerability": "nikto-scan",
                            "severity": "medium",
                            "details": json.dumps(parsed, ensure_ascii=False)
                        })
                else:
                    out_lines = (proc.stdout or "").splitlines()
                    if out_lines:
                        for ln in out_lines:
                            ln = ln.strip()
                            if not ln:
                                continue
                            findings.append({
                                "vulnerability": "nikto-output-line",
                                "severity": self.get_severity(ln),
                                "details": json.dumps({"line": ln}, ensure_ascii=False)
                            })
                    elif proc.stderr:
                        findings.append({
                            "vulnerability": "nikto-error",
                            "severity": "low",
                            "details": json.dumps({"stderr": proc.stderr}, ensure_ascii=False)
                        })
            else:
                parsed_stdout = self.safe_json_parse(proc.stdout or "")
                if parsed_stdout:
                    if isinstance(parsed_stdout, list):
                        for it in parsed_stdout:
                            findings.append({
                                "vulnerability": it.get("message") if isinstance(it, dict) else "nikto-finding",
                                "severity": self.get_severity(str(it.get("severity") if isinstance(it, dict) else "")),
                                "details": json.dumps(it, ensure_ascii=False) if isinstance(it, dict) else json.dumps({"line": str(it)}, ensure_ascii=False)
                            })
                    else:
                        findings.append({
                            "vulnerability": "nikto-scan",
                            "severity": "medium",
                            "details": json.dumps(parsed_stdout, ensure_ascii=False)
                        })
                else:
                    out_lines = (proc.stdout or "").splitlines()
                    if out_lines:
                        for ln in out_lines:
                            ln = ln.strip()
                            if not ln:
                                continue
                            findings.append({
                                "vulnerability": "nikto-output-line",
                                "severity": self.get_severity(ln),
                                "details": json.dumps({"line": ln}, ensure_ascii=False)
                            })
                    elif proc.stderr:
                        findings.append({
                            "vulnerability": "nikto-error",
                            "severity": "low",
                            "details": json.dumps({"stderr": proc.stderr}, ensure_ascii=False)
                        })
        except Exception as e:
            logging.error(f"Failed to parse nikto output for {target}: {e}")
        finally:
            try:
                if os.path.exists(out_file):
                    os.remove(out_file)
            except Exception:
                pass

        if proc.stderr:
            logging.debug(f"nikto stderr for {target}: {proc.stderr[:1000]}")

        logging.info(f"nikto found {len(findings)} items for {target}")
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
                        vulns.append({
                            "vulnerability": script.get("id", "unknown"),
                            "severity": self.get_severity(script.get("output", "")),
                            "details": json.dumps({
                                "port": port_id,
                                "service": service.get("name") if service is not None else None,
                                "output": script.get("output")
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
                vulns.append({
                    "tool": "zap",
                    "vulnerability": a.get("name", "unknown"),
                    "severity": a.get("risk", "medium").lower(),
                    "details": json.dumps(a, ensure_ascii=False)
                })
            if not vulns:
                vulns.append({
                    "tool": "zap",
                    "vulnerability": "No ZAP alerts",
                    "severity": "info",
                    "details": json.dumps({"note": "ZAP did not find any alerts on this target."}, ensure_ascii=False)
                })
            return vulns
        except Exception as e:
            logging.error(f"ZAP scan failed for {target}: {e}")
            return [{
                "tool": "zap",
                "vulnerability": "ZAP scan error",
                "severity": "error",
                "details": json.dumps({"error": str(e)}, ensure_ascii=False)
            }]

    def scan_target(self, target: str, enable_nikto: bool = True, enable_nmap: bool = True, enable_zap: bool = True) -> List[Dict[str, Any]]:
        logging.info(f"Scanning target: {target}")
        results: List[Dict[str, Any]] = []
        if enable_nikto:
            results += [{"tool": "nikto", **v} for v in self.run_nikto_scan(target)]
        if enable_nmap:
            results += [{"tool": "nmap", **v} for v in self.run_nmap_scan(target)]
        if enable_zap:
            results += self.run_zap_scan(target)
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
        report = {
            "generated_at": datetime.now().isoformat(),
            "vulnerabilities": results
        }
        with open(filename, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        logging.info(f"Report generated: {filename}")

def _print_summary(results: List[Dict[str, Any]]) -> None:
    total = len(results)
    by_tool: Dict[str, int] = {}
    by_severity: Dict[str, int] = {}
    for r in results:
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