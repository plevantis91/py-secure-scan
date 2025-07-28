#!/usr/bin/env python3
"""
PySecureScan - A Python Security Scanner
Scans for common security issues like weak passwords, open ports, and outdated software.
"""

import os
import sys
import socket
import subprocess
import platform
import json
import hashlib
import re
from datetime import datetime
from typing import List, Dict, Any, Optional
import argparse


class SecurityScanner:
    """Main security scanner class that performs various security checks."""
    
    def __init__(self):
        self.results = {
            'timestamp': datetime.now().isoformat(),
            'system_info': self._get_system_info(),
            'security_issues': [],
            'recommendations': []
        }
    
    def _get_system_info(self) -> Dict[str, str]:
        """Get basic system information."""
        return {
            'platform': platform.platform(),
            'python_version': platform.python_version(),
            'hostname': platform.node(),
            'architecture': platform.architecture()[0]
        }
    
    def scan_weak_passwords(self) -> None:
        """Scan for weak passwords in common locations."""
        print("🔍 Scanning for weak passwords...")
        
        # Check for common weak passwords in shadow file (Linux/Unix)
        if os.path.exists('/etc/shadow'):
            try:
                with open('/etc/shadow', 'r') as f:
                    shadow_content = f.read()
                    weak_passwords = self._check_password_strength(shadow_content)
                    if weak_passwords:
                        self.results['security_issues'].append({
                            'type': 'weak_passwords',
                            'severity': 'high',
                            'description': f'Found {len(weak_passwords)} weak passwords',
                            'details': weak_passwords
                        })
            except PermissionError:
                self.results['security_issues'].append({
                    'type': 'permission_error',
                    'severity': 'medium',
                    'description': 'Cannot access /etc/shadow (insufficient permissions)',
                    'details': 'Run with elevated privileges to check password strength'
                })
        
        # Check for default/weak passwords in common services
        self._check_common_weak_passwords()
    
    def _check_password_strength(self, shadow_content: str) -> List[str]:
        """Check password strength in shadow file."""
        weak_passwords = []
        common_weak = ['123456', 'password', 'admin', 'root', 'user', 'guest']
        
        for line in shadow_content.split('\n'):
            if ':' in line:
                parts = line.split(':')
                if len(parts) >= 2:
                    username = parts[0]
                    password_hash = parts[1]
                    
                    # Check for empty password
                    if password_hash == '':
                        weak_passwords.append(f"User '{username}' has empty password")
                    # Check for weak password patterns
                    elif password_hash in ['*', '!', '!!']:
                        weak_passwords.append(f"User '{username}' has locked/disabled account")
        
        return weak_passwords
    
    def _check_common_weak_passwords(self) -> None:
        """Check for common weak passwords in system files."""
        weak_patterns = [
            r'password\s*=\s*["\']?123456["\']?',
            r'password\s*=\s*["\']?password["\']?',
            r'password\s*=\s*["\']?admin["\']?',
            r'password\s*=\s*["\']?root["\']?'
        ]
        
        config_files = [
            '/etc/mysql/my.cnf',
            '/etc/postgresql/postgresql.conf',
            '/etc/ssh/sshd_config'
        ]
        
        for config_file in config_files:
            if os.path.exists(config_file):
                try:
                    with open(config_file, 'r') as f:
                        content = f.read()
                        for pattern in weak_patterns:
                            if re.search(pattern, content, re.IGNORECASE):
                                self.results['security_issues'].append({
                                    'type': 'weak_config_password',
                                    'severity': 'high',
                                    'description': f'Weak password found in {config_file}',
                                    'details': f'Pattern matched: {pattern}'
                                })
                except PermissionError:
                    continue
    
    def scan_open_ports(self, host: str = 'localhost', port_range: tuple = (1, 1000)) -> None:
        """Scan for open ports on the specified host."""
        print(f"🔍 Scanning open ports on {host}...")
        
        open_ports = []
        common_ports = {
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            993: 'IMAPS',
            995: 'POP3S',
            3389: 'RDP',
            5432: 'PostgreSQL',
            3306: 'MySQL',
            6379: 'Redis',
            27017: 'MongoDB'
        }
        
        for port in range(port_range[0], min(port_range[1] + 1, 65536)):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.1)
                result = sock.connect_ex((host, port))
                if result == 0:
                    service = common_ports.get(port, 'Unknown')
                    open_ports.append({'port': port, 'service': service})
                sock.close()
            except:
                continue
        
        if open_ports:
            self.results['security_issues'].append({
                'type': 'open_ports',
                'severity': 'medium',
                'description': f'Found {len(open_ports)} open ports',
                'details': open_ports
            })
    
    def scan_outdated_software(self) -> None:
        """Scan for outdated software packages."""
        print("🔍 Checking for outdated software...")
        
        outdated_packages = []
        
        # Check Python packages
        try:
            result = subprocess.run([sys.executable, '-m', 'pip', 'list', '--outdated'], 
                                  capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')[2:]  # Skip header lines
                for line in lines:
                    if line.strip():
                        parts = line.split()
                        if len(parts) >= 3:
                            package = parts[0]
                            current = parts[1]
                            latest = parts[2]
                            outdated_packages.append({
                                'package': package,
                                'current_version': current,
                                'latest_version': latest,
                                'type': 'python'
                            })
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
        
        # Check system packages (Linux)
        if platform.system() == 'Linux':
            self._check_system_packages(outdated_packages)
        
        if outdated_packages:
            self.results['security_issues'].append({
                'type': 'outdated_software',
                'severity': 'medium',
                'description': f'Found {len(outdated_packages)} outdated packages',
                'details': outdated_packages
            })
    
    def _check_system_packages(self, outdated_packages: List[Dict]) -> None:
        """Check for outdated system packages on Linux."""
        try:
            # Check apt packages (Debian/Ubuntu)
            result = subprocess.run(['apt', 'list', '--upgradable'], 
                                  capture_output=True, text=True, timeout=30)
            if result.returncode == 0:
                lines = result.stdout.strip().split('\n')[1:]  # Skip header
                for line in lines:
                    if '/' in line and 'upgradable' in line:
                        parts = line.split()
                        if len(parts) >= 2:
                            package = parts[0].split('/')[0]
                            version_info = parts[1]
                            outdated_packages.append({
                                'package': package,
                                'current_version': version_info,
                                'latest_version': 'Available',
                                'type': 'system'
                            })
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass
    
    def check_file_permissions(self) -> None:
        """Check for files with overly permissive permissions."""
        print("🔍 Checking file permissions...")
        
        sensitive_files = [
            '/etc/passwd',
            '/etc/shadow',
            '/etc/hosts',
            '/etc/ssh/sshd_config',
            '/etc/sudoers'
        ]
        
        permission_issues = []
        
        for file_path in sensitive_files:
            if os.path.exists(file_path):
                try:
                    stat_info = os.stat(file_path)
                    mode = stat_info.st_mode
                    
                    # Check if file is world-readable when it shouldn't be
                    if file_path in ['/etc/shadow', '/etc/sudoers'] and mode & 0o004:
                        permission_issues.append({
                            'file': file_path,
                            'issue': 'World-readable sensitive file',
                            'permissions': oct(mode)[-3:]
                        })
                    
                    # Check if file is world-writable
                    if mode & 0o002:
                        permission_issues.append({
                            'file': file_path,
                            'issue': 'World-writable file',
                            'permissions': oct(mode)[-3:]
                        })
                        
                except PermissionError:
                    continue
        
        if permission_issues:
            self.results['security_issues'].append({
                'type': 'file_permissions',
                'severity': 'high',
                'description': f'Found {len(permission_issues)} permission issues',
                'details': permission_issues
            })
    
    def generate_recommendations(self) -> None:
        """Generate security recommendations based on findings."""
        recommendations = []
        
        for issue in self.results['security_issues']:
            if issue['type'] == 'weak_passwords':
                recommendations.append({
                    'priority': 'high',
                    'category': 'Password Security',
                    'recommendation': 'Change all weak passwords to strong, unique passwords',
                    'action': 'Use password manager and enable 2FA where possible'
                })
            elif issue['type'] == 'open_ports':
                recommendations.append({
                    'priority': 'medium',
                    'category': 'Network Security',
                    'recommendation': 'Close unnecessary open ports',
                    'action': 'Use firewall to restrict access to required services only'
                })
            elif issue['type'] == 'outdated_software':
                recommendations.append({
                    'priority': 'medium',
                    'category': 'Software Updates',
                    'recommendation': 'Update all outdated software packages',
                    'action': 'Run system updates and keep software current'
                })
            elif issue['type'] == 'file_permissions':
                recommendations.append({
                    'priority': 'high',
                    'category': 'File Security',
                    'recommendation': 'Fix file permission issues',
                    'action': 'Set appropriate permissions for sensitive files'
                })
        
        self.results['recommendations'] = recommendations
    
    def run_full_scan(self, host: str = 'localhost', port_range: tuple = (1, 1000)) -> Dict[str, Any]:
        """Run a complete security scan."""
        print("🚀 Starting PySecureScan...")
        print("=" * 50)
        
        # Run all security checks
        self.scan_weak_passwords()
        self.scan_open_ports(host, port_range)
        self.scan_outdated_software()
        self.check_file_permissions()
        
        # Generate recommendations
        self.generate_recommendations()
        
        return self.results
    
    def print_report(self) -> None:
        """Print a formatted security report."""
        print("\n" + "=" * 60)
        print("🔒 PySecureScan Security Report")
        print("=" * 60)
        
        print(f"\n📊 System Information:")
        for key, value in self.results['system_info'].items():
            print(f"  {key.title()}: {value}")
        
        print(f"\n⚠️  Security Issues Found: {len(self.results['security_issues'])}")
        
        if self.results['security_issues']:
            for i, issue in enumerate(self.results['security_issues'], 1):
                severity_icon = "🔴" if issue['severity'] == 'high' else "🟡" if issue['severity'] == 'medium' else "🟢"
                print(f"\n  {i}. {severity_icon} {issue['description']}")
                print(f"     Type: {issue['type'].replace('_', ' ').title()}")
                if 'details' in issue and issue['details']:
                    if isinstance(issue['details'], list) and len(issue['details']) > 0:
                        print(f"     Details: {len(issue['details'])} items found")
                    else:
                        print(f"     Details: {issue['details']}")
        else:
            print("  ✅ No security issues detected!")
        
        print(f"\n💡 Recommendations: {len(self.results['recommendations'])}")
        for i, rec in enumerate(self.results['recommendations'], 1):
            priority_icon = "🔴" if rec['priority'] == 'high' else "🟡" if rec['priority'] == 'medium' else "🟢"
            print(f"\n  {i}. {priority_icon} {rec['category']}")
            print(f"     {rec['recommendation']}")
            print(f"     Action: {rec['action']}")
        
        print(f"\n📅 Scan completed at: {self.results['timestamp']}")
        print("=" * 60)
    
    def save_report(self, filename: str = None) -> str:
        """Save the security report to a JSON file."""
        if filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"security_report_{timestamp}.json"
        
        with open(filename, 'w') as f:
            json.dump(self.results, f, indent=2)
        
        return filename


def main():
    """Main entry point for the security scanner."""
    parser = argparse.ArgumentParser(description='PySecureScan - Python Security Scanner')
    parser.add_argument('--host', default='localhost', help='Host to scan for open ports')
    parser.add_argument('--port-start', type=int, default=1, help='Starting port for port scan')
    parser.add_argument('--port-end', type=int, default=1000, help='Ending port for port scan')
    parser.add_argument('--output', help='Output file for JSON report')
    parser.add_argument('--quiet', action='store_true', help='Suppress progress output')
    
    args = parser.parse_args()
    
    # Create scanner instance
    scanner = SecurityScanner()
    
    # Run the scan
    results = scanner.run_full_scan(
        host=args.host,
        port_range=(args.port_start, args.port_end)
    )
    
    # Print report
    if not args.quiet:
        scanner.print_report()
    
    # Save report if requested
    if args.output:
        filename = scanner.save_report(args.output)
        print(f"\n📄 Report saved to: {filename}")
    
    # Exit with appropriate code
    high_severity_issues = sum(1 for issue in results['security_issues'] if issue['severity'] == 'high')
    if high_severity_issues > 0:
        sys.exit(1)  # Exit with error if high severity issues found
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
