#!/usr/bin/env python3
"""
Quick runner script for PySecureScan
Provides an easy way to run common scan configurations.
"""

import sys
import os
from security_scanner import SecurityScanner


def quick_scan():
    """Run a quick security scan with common settings."""
    print("🚀 PySecureScan - Quick Security Check")
    print("=" * 50)
    
    scanner = SecurityScanner()
    
    # Run scan with default settings
    results = scanner.run_full_scan()
    
    # Print report
    scanner.print_report()
    
    # Check if we should save report
    save_report = input("\n💾 Save detailed report to file? (y/n): ").lower().strip()
    if save_report in ['y', 'yes']:
        filename = scanner.save_report()
        print(f"📄 Report saved to: {filename}")
    
    return results


def custom_scan():
    """Run a custom security scan with user input."""
    print("🔒 PySecureScan - Custom Security Scan")
    print("=" * 50)
    
    # Get user preferences
    host = input("Enter host to scan (default: localhost): ").strip() or "localhost"
    
    try:
        port_start = int(input("Enter starting port (default: 1): ") or "1")
        port_end = int(input("Enter ending port (default: 1000): ") or "1000")
    except ValueError:
        print("Invalid port numbers, using defaults...")
        port_start, port_end = 1, 1000
    
    scanner = SecurityScanner()
    results = scanner.run_full_scan(host, (port_start, port_end))
    scanner.print_report()
    
    return results


def main():
    """Main menu for the security scanner."""
    print("🔒 PySecureScan - Python Security Scanner")
    print("=" * 50)
    print("Choose scan type:")
    print("1. Quick scan (default settings)")
    print("2. Custom scan (configure options)")
    print("3. Exit")
    
    while True:
        choice = input("\nEnter your choice (1-3): ").strip()
        
        if choice == "1":
            quick_scan()
            break
        elif choice == "2":
            custom_scan()
            break
        elif choice == "3":
            print("👋 Goodbye!")
            sys.exit(0)
        else:
            print("❌ Invalid choice. Please enter 1, 2, or 3.")


if __name__ == "__main__":
    main()
