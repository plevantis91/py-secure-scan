# PySecureScan 🔒

A Python security scanner that helps identify common security issues on your system. This tool is designed to help you learn about cybersecurity and improve your Python skills.

## Features

- **Password Security**: Scans for weak passwords and empty password fields
- **Port Scanning**: Identifies open ports and associated services
- **Software Updates**: Checks for outdated Python packages and system software
- **File Permissions**: Analyzes file permission issues on sensitive system files
- **Security Report**: Generates detailed reports with recommendations

## Installation

1. Clone or download this repository
2. No external dependencies required (uses Python standard library only)

```bash
# Optional: Create a virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# No pip install needed - uses standard library only!
```

## Usage

### Basic Scan
```bash
python security_scanner.py
```

### Advanced Options
```bash
# Scan specific host and port range
python security_scanner.py --host 192.168.1.1 --port-start 1 --port-end 1000

# Save report to file
python security_scanner.py --output my_security_report.json

# Quiet mode (suppress progress output)
python security_scanner.py --quiet
```

### Command Line Options
- `--host`: Host to scan for open ports (default: localhost)
- `--port-start`: Starting port for port scan (default: 1)
- `--port-end`: Ending port for port scan (default: 1000)
- `--output`: Output file for JSON report
- `--quiet`: Suppress progress output

## What It Checks

### 1. Password Security
- Checks `/etc/shadow` for empty or weak passwords (Linux/Unix)
- Scans configuration files for hardcoded weak passwords
- Identifies accounts with disabled/locked passwords

### 2. Open Ports
- Scans common ports (1-1000 by default)
- Identifies services running on open ports
- Highlights potentially risky open services

### 3. Outdated Software
- Checks Python packages for updates
- Scans system packages (apt on Debian/Ubuntu)
- Identifies security vulnerabilities from outdated software

### 4. File Permissions
- Analyzes sensitive system files
- Checks for overly permissive permissions
- Identifies world-readable/writable sensitive files

## Sample Output

```
🚀 Starting PySecureScan...
==================================================
🔍 Scanning for weak passwords...
🔍 Scanning open ports on localhost...
🔍 Checking for outdated software...
🔍 Checking file permissions...

============================================================
🔒 PySecureScan Security Report
============================================================

📊 System Information:
  Platform: macOS-13.0-arm64-arm-64bit
  Python Version: 3.11.0
  Hostname: MyComputer
  Architecture: 64bit

⚠️  Security Issues Found: 2

  1. 🟡 Found 3 open ports
     Type: Open Ports
     Details: 3 items found

  2. 🟡 Found 5 outdated packages
     Type: Outdated Software
     Details: 5 items found

💡 Recommendations: 2

  1. 🟡 Network Security
     Close unnecessary open ports
     Action: Use firewall to restrict access to required services only

  2. 🟡 Software Updates
     Update all outdated software packages
     Action: Run system updates and keep software current

📅 Scan completed at: 2024-01-15T10:30:45.123456
============================================================
```

## Security Considerations

⚠️ **Important**: This tool is for educational purposes and should be used responsibly:

- Only scan systems you own or have explicit permission to test
- Some checks require elevated privileges (sudo/administrator access)
- The tool may trigger security alerts on monitored systems
- Use in isolated environments for learning purposes

## Learning Objectives

This project helps you learn:

- **Python Programming**: File I/O, subprocess management, JSON handling
- **System Administration**: Understanding file permissions, system files
- **Network Security**: Port scanning, service identification
- **Security Concepts**: Password policies, software updates, access controls
- **CLI Development**: Argument parsing, user interfaces

## Extending the Scanner

You can extend this scanner by adding:

- Web vulnerability scanning
- Database security checks
- SSL/TLS certificate validation
- Log file analysis
- Custom security policies

## License

This project is for educational purposes. Use responsibly and in accordance with applicable laws and regulations.

## Contributing

Feel free to submit issues, feature requests, or pull requests to improve this educational tool!
