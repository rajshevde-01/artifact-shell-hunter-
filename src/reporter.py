import json

class ReportGenerator:
    def __init__(self, findings):
        self.findings = findings

    def save(self, output_path):
        report = {
            "summary": {
                "total_findings": len(self.findings),
                "critical": len([f for f in self.findings if f['severity'] == 'CRITICAL']),
                "high": len([f for f in self.findings if f['severity'] == 'HIGH'])
            },
            "findings": self.findings
        }
        
        with open(output_path, 'w') as f:
            json.dump(report, f, indent=4)