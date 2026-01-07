import sys
import os
import argparse
import logging
from src.parser import LogIngestor
from src.detection import DetectionEngine
from src.report import ReportGenerator

# Setup Logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger("SOC_Triage_Core")

# Configuration
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LOG_FILE = os.path.join(BASE_DIR, "logs", "auth_logs.json")
DEFAULT_OUTPUT_FILE = os.path.join(BASE_DIR, "output", "incidents.json")

def main():
    parser = argparse.ArgumentParser(description="SOC Alert Triage & Threat Detection Engine")
    parser.add_argument("--logs", type=str, default=DEFAULT_LOG_FILE, help="Path to input log file")
    parser.add_argument("--output", type=str, default=DEFAULT_OUTPUT_FILE, help="Path to output JSON report")
    args = parser.parse_args()

    logger.info("Initializing SOC Triage Engine...")
    
    # 1. Ingestion
    logger.info(f"Ingesting logs from: {args.logs}")
    ingestor = LogIngestor(args.logs)
    logs = ingestor.ingest()
    
    if not logs:
        logger.critical("No valid logs found. Aborting.")
        sys.exit(1)
    
    logger.info(f"Ingestion successful. Processing {len(logs)} entries.")

    # 2. Detection
    logger.info("Running Heuristic Analysis...")
    detector = DetectionEngine(logs)
    alerts = detector.run_detection()
    logger.info(f"Analysis complete. {len(alerts)} anomalies detected.")

    # 3. Reporting
    reporter = ReportGenerator(alerts)
    reporter.print_console_report()
    reporter.export_json(args.output)
    logger.info(f"Report exported to {args.output}")

if __name__ == "__main__":
    main()
