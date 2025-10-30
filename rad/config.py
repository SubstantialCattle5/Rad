"""Configuration management for RAM Anomaly Detector."""

import json
import os
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List, Optional


@dataclass
class Config:
    """Configuration parameters for RAM Anomaly Detector."""
    
    # Sampling configuration
    sampling_interval: float = 1.0  # seconds
    
    # Baseline profiling
    baseline_duration: int = 300  # seconds (5 minutes)
    baseline_file: str = "baseline.json"
    
    # Detection thresholds
    sigma_threshold: float = 2.5  # standard deviations for anomaly detection
    frequency_spike_threshold: float = 3.0  # multiplier for frequency spikes
    periodic_pattern_threshold: float = 0.8  # correlation threshold for periodic patterns
    
    # Process filtering
    process_whitelist: List[str] = None
    process_blacklist: List[str] = None
    
    # Logging
    log_level: str = "INFO"
    log_file: Optional[str] = None
    alert_file: Optional[str] = None
    
    # Monitoring
    max_processes: int = 100  # limit number of processes to monitor
    
    def __post_init__(self):
        """Initialize default values for optional fields."""
        if self.process_whitelist is None:
            self.process_whitelist = []
        if self.process_blacklist is None:
            self.process_blacklist = []
    
    def to_dict(self) -> dict:
        """Convert config to dictionary."""
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: dict) -> 'Config':
        """Create config from dictionary."""
        return cls(**data)
    
    def save(self, filepath: str):
        """Save configuration to JSON file."""
        with open(filepath, 'w') as f:
            json.dump(self.to_dict(), f, indent=2)
    
    @classmethod
    def load(cls, filepath: str) -> 'Config':
        """Load configuration from JSON file."""
        if os.path.exists(filepath):
            with open(filepath, 'r') as f:
                data = json.load(f)
            return cls.from_dict(data)
        return cls()
    
    def should_monitor_process(self, process_name: str) -> bool:
        """Check if a process should be monitored."""
        if self.process_blacklist and process_name in self.process_blacklist:
            return False
        if self.process_whitelist and process_name not in self.process_whitelist:
            return False
        return True

