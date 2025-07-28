#!/usr/bin/env python3
"""
Example usage of PySecureScan
Demonstrates how to use the security scanner programmatically.
"""

from security_scanner import SecurityScanner
import json


def main():
    """Example of using the security scanner programmatically."""
    print("🔒 PySecureScan Example Usage")
    print("=" * 40)
    
    # Create a scanner instance
    scanner = SecurityScanner()
    
    # Run a focused scan (smaller port range for demo)
    print("Running security scan...")
    results = scanner.run_full_scan(
        host='localhost',
        port_range=(1, 100)  # Scan ports 1-100 for demo
    )
    
    # Print the report
    scanner.print_report()
    
    # Save detailed report
    report_file = scanner.save_report("example_security_report.json")
    print(f"\n📄 Detailed report saved to: {report_file}")
    
    # Show some specific information
    print(f"\n📊 Scan Summary:")
    print(f"  Total issues found: {len(results['security_issues'])}")
    print(f"  Recommendations: {len(results['recommendations'])}")
    
    # Show high severity issues
    high_severity = [issue for issue in results['security_issues'] if issue['severity'] == 'high']
    if high_severity:
        print(f"  High severity issues: {len(high_severity)}")
        for issue in high_severity:
            print(f"    - {issue['description']}")
    else:
        print("  ✅ No high severity issues found!")
    
    print("\n🎓 This example demonstrates:")
    print("  - Creating a SecurityScanner instance")
    print("  - Running a full security scan")
    print("  - Accessing scan results programmatically")
    print("  - Saving reports to JSON files")
    print("  - Filtering results by severity")


if __name__ == "__main__":
    main()
