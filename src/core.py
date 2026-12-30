import os
import re
import magic

class ArtifactScanner:
    def __init__(self, root_path, config):
        self.root_path = root_path
        self.config = config
        self.findings = []

    def run_all(self):
        if self.config['scanners']['zyxel_creds']['enabled']:
            self._scan_zyxel_creds()
        if self.config['scanners']['zoho_webshell']['enabled']:
            self._scan_zoho_webshells()
        return self.findings

    def _scan_zyxel_creds(self):
        conf = self.config['scanners']['zyxel_creds']
        for target in conf['target_files']:
            full_path = os.path.join(self.root_path, target)
            if os.path.exists(full_path):
                with open(full_path, 'r', errors='ignore') as f:
                    content = f.read()
                    for account in conf['known_accounts']:
                        if account in content:
                            self.findings.append({
                                "type": "HARD_CODED_CREDENTIAL",
                                "severity": "CRITICAL",
                                "file": target,
                                "detail": f"Found unauthorized account: {account} (CVE-2020-29583 matching)"
                            })

    def _scan_zoho_webshells(self):
        conf = self.config['scanners']['zoho_webshell']
        keywords = conf['suspicious_keywords']
        
        for upload_dir in conf['upload_dirs']:
            search_path = os.path.join(self.root_path, upload_dir)
            if not os.path.isdir(search_path):
                continue
                
            for root, _, files in os.walk(search_path):
                for file in files:
                    if any(file.endswith(ext) for ext in conf['extensions']):
                        file_path = os.path.join(root, file)
                        self._analyze_file(file_path, keywords)

    def _analyze_file(self, path, keywords):
        try:
            with open(path, 'r', errors='ignore') as f:
                content = f.read()
                hits = [k for k in keywords if k in content]
                if hits:
                    self.findings.append({
                        "type": "SUSPICIOUS_WEBSHELL",
                        "severity": "HIGH",
                        "file": path.replace(self.root_path, ""),
                        "detail": f"File contains suspicious Java patterns: {', '.join(hits)}"
                    })
        except Exception:
            pass