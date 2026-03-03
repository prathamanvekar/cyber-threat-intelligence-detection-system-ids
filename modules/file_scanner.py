"""
File Scanner Module
Scans files for malware using YARA rules and heuristics
"""

import os
import hashlib
import json
import yara
from datetime import datetime
from config import get_config
from database.db import log_file_scan

config = get_config()


class FileScanner:
    """
    File scanner using YARA rules for malware detection
    """

    def __init__(self):
        self.yara_rules = None
        self.rules_loaded = False

        # Load YARA rules
        self._load_rules()

    def _load_rules(self):
        """Load YARA rules from rules directory"""
        rules_dir = config.YARA_RULES_DIR

        if not os.path.exists(rules_dir):
            os.makedirs(rules_dir)
            self._create_default_rules(rules_dir)

        try:
            rule_files = {}
            for filename in os.listdir(rules_dir):
                if filename.endswith('.yar') or filename.endswith('.yara'):
                    filepath = os.path.join(rules_dir, filename)
                    rule_files[filename] = filepath

            if rule_files:
                self.yara_rules = yara.compile(filepaths=rule_files)
                self.rules_loaded = True
                print(f"✓ Loaded {len(rule_files)} YARA rule files")
            else:
                print("✗ No YARA rules found")
                self.rules_loaded = False

        except Exception as e:
            print(f"✗ Error loading YARA rules: {e}")
            self.rules_loaded = False

    def _create_default_rules(self, rules_dir):
        """Create default YARA rules"""
        default_rules = '''
rule Suspicious_Executable
{
    meta:
        description = "Detects suspicious executable patterns"
        severity = "medium"

    strings:
        $mz = { 4D 5A }  // MZ header
        $cmd1 = "cmd.exe" nocase
        $cmd2 = "powershell" nocase
        $cmd3 = "wscript" nocase
        $sus1 = "CreateRemoteThread" nocase
        $sus2 = "VirtualAllocEx" nocase
        $sus3 = "WriteProcessMemory" nocase

    condition:
        $mz at 0 and (any of ($cmd*) or any of ($sus*))
}

rule Suspicious_Script
{
    meta:
        description = "Detects suspicious script patterns"
        severity = "medium"

    strings:
        $ps1 = "Invoke-Expression" nocase
        $ps2 = "DownloadString" nocase
        $ps3 = "FromBase64String" nocase
        $ps4 = "-enc" nocase
        $ps5 = "bypass" nocase
        $js1 = "eval(" nocase
        $js2 = "WScript.Shell" nocase
        $js3 = "ActiveXObject" nocase

    condition:
        2 of them
}

rule Ransomware_Indicators
{
    meta:
        description = "Detects ransomware indicators"
        severity = "high"

    strings:
        $r1 = "your files have been encrypted" nocase
        $r2 = "bitcoin" nocase
        $r3 = "pay ransom" nocase
        $r4 = "decrypt" nocase
        $r5 = ".onion" nocase
        $r6 = "wallet" nocase
        $ext1 = ".encrypted"
        $ext2 = ".locked"
        $ext3 = ".crypted"

    condition:
        3 of them
}

rule Trojan_Indicators
{
    meta:
        description = "Detects trojan indicators"
        severity = "high"

    strings:
        $t1 = "keylog" nocase
        $t2 = "screenshot" nocase
        $t3 = "webcam" nocase
        $t4 = "password" nocase
        $t5 = "credential" nocase
        $t6 = "browser" nocase
        $t7 = "steal" nocase

    condition:
        3 of them
}

rule Webshell_Indicators
{
    meta:
        description = "Detects webshell patterns"
        severity = "high"

    strings:
        $php1 = "<?php" nocase
        $php2 = "eval($_" nocase
        $php3 = "base64_decode" nocase
        $php4 = "shell_exec" nocase
        $php5 = "system(" nocase
        $php6 = "passthru" nocase
        $asp1 = "<%@ " nocase
        $asp2 = "Request(" nocase

    condition:
        $php1 and 2 of ($php2, $php3, $php4, $php5, $php6) or
        $asp1 and $asp2
}

rule Suspicious_PDF
{
    meta:
        description = "Detects suspicious PDF patterns"
        severity = "medium"

    strings:
        $pdf = "%PDF"
        $js = "/JavaScript" nocase
        $launch = "/Launch" nocase
        $openaction = "/OpenAction" nocase
        $aa = "/AA" nocase
        $embed = "/EmbeddedFile" nocase

    condition:
        $pdf at 0 and 2 of ($js, $launch, $openaction, $aa, $embed)
}
'''

        rules_path = os.path.join(rules_dir, 'malware_rules.yar')
        with open(rules_path, 'w') as f:
            f.write(default_rules)
        print(f"✓ Created default YARA rules at {rules_path}")

    def scan_file(self, filepath):
        """
        Scan a file for malware

        Args:
            filepath: Path to file to scan

        Returns:
            Dictionary with scan results
        """
        if not os.path.exists(filepath):
            return {
                'success': False,
                'error': 'File not found',
                'is_malicious': False
            }

        try:
            # Get file info
            filename = os.path.basename(filepath)
            file_size = os.path.getsize(filepath)

            # Calculate hashes
            md5_hash = self._calculate_hash(filepath, 'md5')
            sha256_hash = self._calculate_hash(filepath, 'sha256')

            # YARA scan
            matches = []
            threat_type = None
            is_malicious = False
            confidence = 0.0

            if self.rules_loaded and self.yara_rules:
                yara_matches = self.yara_rules.match(filepath)

                for match in yara_matches:
                    is_malicious = True
                    matches.append({
                        'rule': match.rule,
                        'meta': match.meta,
                        'strings': [str(s) for s in match.strings[:5]]  # First 5 strings
                    })

                    # Determine threat type and confidence
                    if 'Ransomware' in match.rule:
                        threat_type = 'Ransomware'
                        confidence = max(confidence, 0.9)
                    elif 'Trojan' in match.rule:
                        threat_type = 'Trojan'
                        confidence = max(confidence, 0.85)
                    elif 'Webshell' in match.rule:
                        threat_type = 'Webshell'
                        confidence = max(confidence, 0.85)
                    elif 'Suspicious' in match.rule:
                        threat_type = threat_type or 'Suspicious'
                        confidence = max(confidence, 0.6)

            # Additional heuristic checks
            heuristic_results = self._heuristic_scan(filepath)
            if heuristic_results['suspicious']:
                is_malicious = is_malicious or heuristic_results['confidence'] > 0.7
                confidence = max(confidence, heuristic_results['confidence'])
                if not threat_type:
                    threat_type = heuristic_results.get('threat_type', 'Suspicious')

            # Prepare result
            result = {
                'success': True,
                'filename': filename,
                'file_path': filepath,
                'file_size': file_size,
                'md5': md5_hash,
                'sha256': sha256_hash,
                'is_malicious': is_malicious,
                'confidence': confidence,
                'threat_type': threat_type,
                'matched_rules': matches,
                'heuristics': heuristic_results,
                'scan_time': datetime.now().isoformat()
            }

            # Log to database
            log_file_scan(
                filename=filename,
                file_hash_sha256=sha256_hash,
                is_malicious=is_malicious,
                confidence=confidence,
                threat_type=threat_type,
                matched_rules=matches,
                file_path=filepath,
                file_size=file_size,
                file_hash_md5=md5_hash
            )

            return result

        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'is_malicious': False
            }

    def scan_bytes(self, data, filename="unknown"):
        """
        Scan bytes data for malware

        Args:
            data: Bytes to scan
            filename: Original filename

        Returns:
            Dictionary with scan results
        """
        # Save to temp file and scan
        import tempfile

        try:
            with tempfile.NamedTemporaryFile(delete=False) as tmp:
                tmp.write(data)
                tmp_path = tmp.name

            result = self.scan_file(tmp_path)
            result['filename'] = filename

            # Cleanup
            os.unlink(tmp_path)

            return result

        except Exception as e:
            return {
                'success': False,
                'error': str(e),
                'is_malicious': False
            }

    def _calculate_hash(self, filepath, algorithm='sha256'):
        """Calculate file hash"""
        hash_func = hashlib.md5() if algorithm == 'md5' else hashlib.sha256()

        with open(filepath, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                hash_func.update(chunk)

        return hash_func.hexdigest()

    def _heuristic_scan(self, filepath):
        """Perform heuristic analysis"""
        result = {
            'suspicious': False,
            'confidence': 0.0,
            'indicators': []
        }

        try:
            with open(filepath, 'rb') as f:
                content = f.read(10000)  # First 10KB
                content_str = content.decode('utf-8', errors='ignore').lower()

            # Check for suspicious patterns
            suspicious_patterns = [
                ('powershell', 0.3),
                ('invoke-expression', 0.4),
                ('downloadstring', 0.4),
                ('base64', 0.2),
                ('shellcode', 0.5),
                ('mimikatz', 0.6),
                ('metasploit', 0.5),
                ('reverse shell', 0.5),
                ('bind shell', 0.5),
            ]

            for pattern, weight in suspicious_patterns:
                if pattern in content_str:
                    result['suspicious'] = True
                    result['confidence'] += weight
                    result['indicators'].append(pattern)

            result['confidence'] = min(result['confidence'], 1.0)

        except Exception:
            pass

        return result


# Singleton instance
_scanner_instance = None


def get_scanner():
    """Get or create scanner instance"""
    global _scanner_instance
    if _scanner_instance is None:
        _scanner_instance = FileScanner()
    return _scanner_instance
