import pytest
from unittest.mock import MagicMock
from src.core import ArtifactScanner

def test_scanner_initialization():
    config = {
        'scanners': {
            'zyxel_creds': {'enabled': True, 'target_files': [], 'known_accounts': []},
            'zoho_webshell': {'enabled': False}
        }
    }
    scanner = ArtifactScanner("/tmp", config)
    assert scanner.root_path == "/tmp"
    assert len(scanner.findings) == 0

def test_zyxel_logic_no_file():
    config = {
        'scanners': {
            'zyxel_creds': {'enabled': True, 'target_files': ['nonexistent.txt'], 'known_accounts': ['zyfwp']}
        }
    }
    scanner = ArtifactScanner("/tmp", config)
    findings = scanner.run_all()
    assert len(findings) == 0