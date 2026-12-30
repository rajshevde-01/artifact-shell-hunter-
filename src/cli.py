import argparse
import sys
import yaml
import json
from rich.console import Console
from src.core import ArtifactScanner
from src.reporter import ReportGenerator

console = Console()

def main():
    parser = argparse.ArgumentParser(description="ASH: Artifact & Shell Hunter")
    parser.add_argument("--path", required=True, help="Path to the forensic rootfs or mount point")
    parser.add_argument("--config", default="config.example.yaml", help="Path to config file")
    parser.add_argument("--output", default="report.json", help="Output file path")
    
    args = parser.parse_args()

    try:
        with open(args.config, 'r') as f:
            config = yaml.safe_load(f)
    except Exception as e:
        console.print(f"[bold red]Error loading config:[/bold red] {e}")
        sys.exit(1)

    console.print("[bold blue]Starting ASH Forensic Triage...[/bold blue]")
    
    scanner = ArtifactScanner(args.path, config)
    findings = scanner.run_all()
    
    reporter = ReportGenerator(findings)
    reporter.save(args.output)
    
    console.print(f"[bold green]Scan complete.[/bold green] Findings saved to {args.output}")

if __name__ == "__main__":
    main()