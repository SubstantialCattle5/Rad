"""Baseline profiling module for RAM Anomaly Detector."""

import json
import numpy as np
from typing import Dict, List, Tuple, Optional
from pathlib import Path
from collections import defaultdict

from rad.monitor import MemoryMonitor, MemorySnapshot, SystemSnapshot
from rad.config import Config


class BaselineProfiler:
    """Profile normal memory operation to establish baseline metrics."""
    
    def __init__(self, config: Config, monitor: MemoryMonitor):
        """Initialize baseline profiler."""
        self.config = config
        self.monitor = monitor
        self.baseline_data: Dict = {}
    
    def profile(self, duration: Optional[int] = None) -> Dict:
        """Collect baseline data over specified duration."""
        if duration is None:
            duration = self.config.baseline_duration
        
        print(f"Collecting baseline data for {duration} seconds...")
        print("Please ensure system is in normal operational state.")
        
        samples = self.monitor.collect_samples(duration)
        
        print(f"Collected {len(samples)} samples. Analyzing...")
        
        # Process samples to extract metrics
        baseline = self._analyze_samples(samples)
        
        self.baseline_data = baseline
        return baseline
    
    def _analyze_samples(self, samples: List[Tuple[SystemSnapshot, List[MemorySnapshot]]]) -> Dict:
        """Analyze collected samples to compute baseline statistics."""
        # Collect metrics per process
        process_metrics = defaultdict(lambda: {
            'memory_mb': [],
            'memory_percent': [],
            'memory_deltas': [],
            'memory_rates': [],
            'timestamps': [],
        })
        
        # System-wide metrics
        system_metrics = {
            'total_mb': [],
            'used_mb': [],
            'percent': [],
            'timestamps': [],
        }
        
        previous_snapshots: Dict[int, MemorySnapshot] = {}
        
        for system_snap, process_snaps in samples:
            # System metrics
            system_metrics['total_mb'].append(system_snap.total_mb)
            system_metrics['used_mb'].append(system_snap.used_mb)
            system_metrics['percent'].append(system_snap.percent)
            system_metrics['timestamps'].append(system_snap.timestamp)
            
            # Process metrics
            current_snapshots = {}
            for snap in process_snaps:
                current_snapshots[snap.pid] = snap
                
                prev_snap = previous_snapshots.get(snap.pid)
                delta = self.monitor.calculate_memory_delta(snap, prev_snap)
                
                process_metrics[snap.pid]['memory_mb'].append(snap.memory_mb)
                process_metrics[snap.pid]['memory_percent'].append(snap.memory_percent)
                process_metrics[snap.pid]['memory_deltas'].append(abs(delta['memory_delta_mb']))
                process_metrics[snap.pid]['memory_rates'].append(abs(delta['memory_rate_mb_per_sec']))
                process_metrics[snap.pid]['timestamps'].append(snap.timestamp)
            
            previous_snapshots = current_snapshots
        
        # Compute statistics
        baseline = {
            'system': self._compute_statistics(system_metrics),
            'processes': {},
            'metadata': {
                'sample_count': len(samples),
                'duration': samples[-1][0].timestamp - samples[0][0].timestamp if samples else 0,
            }
        }
        
        # Compute per-process statistics
        for pid, metrics in process_metrics.items():
            if len(metrics['memory_mb']) < 2:
                continue
            
            # Get process name from first sample
            process_name = None
            for _, process_snaps in samples:
                for snap in process_snaps:
                    if snap.pid == pid:
                        process_name = snap.process_name
                        break
                if process_name:
                    break
            
            if not process_name:
                continue
            
            stats = self._compute_statistics(metrics)
            stats['process_name'] = process_name
            
            # Calculate periodicity metrics (for detecting RAMBO patterns)
            if len(metrics['memory_rates']) > 10:
                stats['periodicity'] = self._detect_periodicity(metrics['memory_rates'])
            
            baseline['processes'][str(pid)] = stats
        
        return baseline
    
    def _compute_statistics(self, metrics: Dict[str, List]) -> Dict:
        """Compute statistical measures for a set of metrics."""
        stats = {}
        
        for key, values in metrics.items():
            if key == 'timestamps':
                continue
            
            if not values:
                continue
            
            arr = np.array(values)
            stats[key] = {
                'mean': float(np.mean(arr)),
                'std': float(np.std(arr)),
                'min': float(np.min(arr)),
                'max': float(np.max(arr)),
                'median': float(np.median(arr)),
                'q25': float(np.percentile(arr, 25)),
                'q75': float(np.percentile(arr, 75)),
            }
        
        return stats
    
    def _detect_periodicity(self, values: List[float], max_period: int = 50) -> Dict:
        """Detect periodic patterns in memory access rates."""
        if len(values) < max_period * 2:
            return {'detected': False, 'period': None, 'strength': 0.0}
        
        arr = np.array(values)
        
        # Normalize
        arr = (arr - np.mean(arr)) / (np.std(arr) + 1e-10)
        
        # Autocorrelation to detect periodicity
        best_period = None
        best_correlation = 0.0
        
        for period in range(2, min(max_period, len(arr) // 2)):
            if period >= len(arr):
                break
            
            # Compare sequence with shifted version
            shifted = np.roll(arr, period)
            correlation = np.corrcoef(arr[:len(arr)-period], shifted[:len(arr)-period])[0, 1]
            
            if not np.isnan(correlation) and correlation > best_correlation:
                best_correlation = correlation
                best_period = period
        
        return {
            'detected': best_correlation > 0.6,
            'period': int(best_period) if best_period else None,
            'strength': float(best_correlation),
        }
    
    def save(self, filepath: Optional[str] = None):
        """Save baseline data to JSON file."""
        if filepath is None:
            filepath = self.config.baseline_file
        
        # Convert numpy types to native Python types for JSON serialization
        baseline_json = self._to_json_serializable(self.baseline_data)
        
        with open(filepath, 'w') as f:
            json.dump(baseline_json, f, indent=2)
        
        print(f"Baseline saved to {filepath}")
    
    def load(self, filepath: Optional[str] = None) -> Dict:
        """Load baseline data from JSON file."""
        if filepath is None:
            filepath = self.config.baseline_file
        
        if not Path(filepath).exists():
            raise FileNotFoundError(f"Baseline file not found: {filepath}")
        
        with open(filepath, 'r') as f:
            self.baseline_data = json.load(f)
        
        return self.baseline_data
    
    def _to_json_serializable(self, obj):
        """Convert numpy types to native Python types."""
        if isinstance(obj, dict):
            return {k: self._to_json_serializable(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [self._to_json_serializable(item) for item in obj]
        elif isinstance(obj, (np.integer, np.int64, np.int32)):
            return int(obj)
        elif isinstance(obj, (np.floating, np.float64, np.float32)):
            return float(obj)
        elif isinstance(obj, np.ndarray):
            return obj.tolist()
        else:
            return obj

