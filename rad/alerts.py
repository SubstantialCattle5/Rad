"""Alerting system for RAM Anomaly Detector."""

import json
import logging
from typing import List, Optional
from pathlib import Path
from datetime import datetime
from colorama import Fore, Style, init

from rad.detector import Anomaly

# Initialize colorama for cross-platform colored output
init(autoreset=True)


class AlertManager:
    """Manage alert generation and output."""
    
    SEVERITY_COLORS = {
        'critical': Fore.RED + Style.BRIGHT,
        'high': Fore.RED,
        'medium': Fore.YELLOW,
        'low': Fore.CYAN,
    }
    
    def __init__(self, config, alert_file: Optional[str] = None):
        """Initialize alert manager."""
        self.config = config
        self.alert_file = alert_file or config.alert_file
        
        # Setup logging
        self.logger = self._setup_logger()
        
        # Alert statistics
        self.alert_count = 0
        self.severity_counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0}
    
    def _setup_logger(self) -> logging.Logger:
        """Setup logging configuration."""
        logger = logging.getLogger('rad.alerts')
        logger.setLevel(getattr(logging, self.config.log_level.upper(), logging.INFO))
        
        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        console_formatter = logging.Formatter('%(message)s')
        console_handler.setFormatter(console_formatter)
        logger.addHandler(console_handler)
        
        # File handler if configured
        if self.config.log_file:
            file_handler = logging.FileHandler(self.config.log_file)
            file_handler.setLevel(logging.DEBUG)
            file_formatter = logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            )
            file_handler.setFormatter(file_formatter)
            logger.addHandler(file_handler)
        
        return logger
    
    def alert(self, anomalies: List[Anomaly]):
        """Process and output alerts for detected anomalies."""
        if not anomalies:
            return
        
        for anomaly in anomalies:
            self._process_alert(anomaly)
            self.alert_count += 1
            self.severity_counts[anomaly.severity] += 1
    
    def _process_alert(self, anomaly: Anomaly):
        """Process a single alert."""
        # Console output with colors
        self._console_alert(anomaly)
        
        # File output (JSON)
        if self.alert_file:
            self._file_alert(anomaly)
        
        # Log output
        self._log_alert(anomaly)
    
    def _console_alert(self, anomaly: Anomaly):
        """Output alert to console with colors."""
        color = self.SEVERITY_COLORS.get(anomaly.severity, '')
        reset = Style.RESET_ALL
        
        timestamp = datetime.fromtimestamp(anomaly.timestamp).strftime('%Y-%m-%d %H:%M:%S')
        
        print(f"\n{color}╔═══════════════════════════════════════════════════════════════╗{reset}")
        print(f"{color}║ ALERT: {anomaly.anomaly_type.upper():<47} ║{reset}")
        print(f"{color}╠═══════════════════════════════════════════════════════════════╣{reset}")
        print(f"{color}║ Severity: {anomaly.severity.upper():<45} ║{reset}")
        print(f"{color}║ Time:     {timestamp:<45} ║{reset}")
        print(f"{color}║ Process:  {anomaly.process_name} (PID: {anomaly.pid}){' ' * (33 - len(anomaly.process_name) - len(str(anomaly.pid)))}║{reset}")
        print(f"{color}║ {anomaly.description:<57} ║{reset}")
        print(f"{color}║ Deviation: {anomaly.deviation:.2f}σ (baseline: {anomaly.baseline_value:.2f}, current: {anomaly.current_value:.2f}){' ' * (20 - len(f'{anomaly.deviation:.2f}') - len(f'{anomaly.baseline_value:.2f}') - len(f'{anomaly.current_value:.2f}'))}║{reset}")
        if anomaly.metadata:
            for key, value in list(anomaly.metadata.items())[:2]:  # Show first 2 metadata items
                meta_str = f"{key}: {value}"
                if len(meta_str) > 55:
                    meta_str = meta_str[:52] + "..."
                print(f"{color}║ {meta_str:<57} ║{reset}")
        print(f"{color}╚═══════════════════════════════════════════════════════════════╝{reset}\n")
    
    def _file_alert(self, anomaly: Anomaly):
        """Write alert to JSON file."""
        alert_data = anomaly.to_dict()
        
        # Append to file (one JSON object per line for easy parsing)
        with open(self.alert_file, 'a') as f:
            f.write(json.dumps(alert_data) + '\n')
    
    def _log_alert(self, anomaly: Anomaly):
        """Log alert using Python logging."""
        log_msg = (
            f"[{anomaly.severity.upper()}] {anomaly.anomaly_type} - "
            f"{anomaly.process_name} (PID: {anomaly.pid}) - "
            f"{anomaly.description} (deviation: {anomaly.deviation:.2f}σ)"
        )
        
        if anomaly.severity == 'critical':
            self.logger.critical(log_msg)
        elif anomaly.severity == 'high':
            self.logger.error(log_msg)
        elif anomaly.severity == 'medium':
            self.logger.warning(log_msg)
        else:
            self.logger.info(log_msg)
    
    def get_statistics(self) -> dict:
        """Get alert statistics."""
        return {
            'total_alerts': self.alert_count,
            'by_severity': self.severity_counts.copy(),
        }
    
    def print_statistics(self):
        """Print alert statistics."""
        stats = self.get_statistics()
        print(f"\n{Fore.CYAN}Alert Statistics:{Style.RESET_ALL}")
        print(f"  Total alerts: {stats['total_alerts']}")
        print(f"  Critical: {stats['by_severity']['critical']}")
        print(f"  High:     {stats['by_severity']['high']}")
        print(f"  Medium:   {stats['by_severity']['medium']}")
        print(f"  Low:      {stats['by_severity']['low']}")

