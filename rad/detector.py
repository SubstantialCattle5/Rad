"""Anomaly detection module for RAM Anomaly Detector."""

import time
import numpy as np
from typing import Dict, List, Optional, Tuple
from datetime import datetime
from collections import defaultdict

from rad.monitor import MemorySnapshot, SystemSnapshot
from rad.config import Config


class Anomaly:
    """Represents a detected anomaly."""
    
    def __init__(self, anomaly_type: str, severity: str, process_name: str, pid: int,
                 description: str, deviation: float, baseline_value: float, current_value: float,
                 timestamp: float, metadata: Optional[Dict] = None):
        """Initialize anomaly."""
        self.anomaly_type = anomaly_type
        self.severity = severity  # 'low', 'medium', 'high', 'critical'
        self.process_name = process_name
        self.pid = pid
        self.description = description
        self.deviation = deviation
        self.baseline_value = baseline_value
        self.current_value = current_value
        self.timestamp = timestamp
        self.metadata = metadata or {}
    
    def to_dict(self) -> Dict:
        """Convert anomaly to dictionary."""
        return {
            'anomaly_type': self.anomaly_type,
            'severity': self.severity,
            'process_name': self.process_name,
            'pid': self.pid,
            'description': self.description,
            'deviation': self.deviation,
            'baseline_value': self.baseline_value,
            'current_value': self.current_value,
            'timestamp': self.timestamp,
            'datetime': datetime.fromtimestamp(self.timestamp).isoformat(),
            'metadata': self.metadata,
        }


class AnomalyDetector:
    """Detect anomalies in memory patterns compared to baseline."""
    
    def __init__(self, config: Config, baseline: Dict):
        """Initialize anomaly detector with config and baseline."""
        self.config = config
        self.baseline = baseline
        self.process_history: Dict[int, List[float]] = defaultdict(list)
        self.max_history_length = 100
    
    def detect(self, system_snap: SystemSnapshot, process_snaps: List[MemorySnapshot]) -> List[Anomaly]:
        """Detect anomalies in current memory snapshots."""
        anomalies = []
        
        # Detect system-wide anomalies
        system_anomalies = self._detect_system_anomalies(system_snap)
        anomalies.extend(system_anomalies)
        
        # Detect process-level anomalies
        for snap in process_snaps:
            process_anomalies = self._detect_process_anomalies(snap)
            anomalies.extend(process_anomalies)
            
            # Update history for pattern detection
            self._update_history(snap)
        
        # Detect periodic patterns (RAMBO signature)
        periodic_anomalies = self._detect_periodic_patterns()
        anomalies.extend(periodic_anomalies)
        
        return anomalies
    
    def _detect_system_anomalies(self, system_snap: SystemSnapshot) -> List[Anomaly]:
        """Detect system-wide memory anomalies."""
        anomalies = []
        
        if 'system' not in self.baseline:
            return anomalies
        
        baseline_sys = self.baseline['system']
        
        # Check memory usage percentage
        if 'percent' in baseline_sys:
            baseline_percent = baseline_sys['percent']
            current_percent = system_snap.percent
            
            deviation = self._calculate_deviation(current_percent, baseline_percent)
            if deviation > self.config.sigma_threshold:
                severity = self._determine_severity(deviation)
                anomalies.append(Anomaly(
                    anomaly_type='system_memory_spike',
                    severity=severity,
                    process_name='system',
                    pid=0,
                    description=f"System memory usage spike: {current_percent:.1f}% (baseline: {baseline_percent['mean']:.1f}%)",
                    deviation=deviation,
                    baseline_value=baseline_percent['mean'],
                    current_value=current_percent,
                    timestamp=system_snap.timestamp,
                ))
        
        return anomalies
    
    def _detect_process_anomalies(self, snap: MemorySnapshot) -> List[Anomaly]:
        """Detect anomalies for a specific process."""
        anomalies = []
        
        pid_str = str(snap.pid)
        if pid_str not in self.baseline.get('processes', {}):
            return anomalies
        
        baseline_proc = self.baseline['processes'][pid_str]
        
        # Check memory usage spike
        if 'memory_percent' in baseline_proc:
            baseline_mem = baseline_proc['memory_percent']
            current_mem = snap.memory_percent
            
            deviation = self._calculate_deviation(current_mem, baseline_mem)
            if deviation > self.config.sigma_threshold:
                severity = self._determine_severity(deviation)
                anomalies.append(Anomaly(
                    anomaly_type='memory_spike',
                    severity=severity,
                    process_name=snap.process_name,
                    pid=snap.pid,
                    description=f"Memory usage spike: {current_mem:.1f}% (baseline: {baseline_mem['mean']:.1f}%)",
                    deviation=deviation,
                    baseline_value=baseline_mem['mean'],
                    current_value=current_mem,
                    timestamp=snap.timestamp,
                ))
        
        # Check memory rate (allocation/deallocation speed)
        if 'memory_rates' in baseline_proc:
            baseline_rate = baseline_proc['memory_rates']
            # Calculate current rate from history (memory deltas)
            if snap.pid in self.process_history and len(self.process_history[snap.pid]) > 1:
                history = self.process_history[snap.pid]
                # Calculate rates from consecutive memory values
                # Assuming ~1 second intervals (configurable)
                if len(history) >= 2:
                    recent_history = history[-10:] if len(history) >= 10 else history
                    deltas = [abs(recent_history[i] - recent_history[i-1]) 
                             for i in range(1, len(recent_history))]
                    current_rate = np.mean(deltas) if deltas else 0  # MB per sample interval
                    
                    deviation = self._calculate_deviation(current_rate, baseline_rate)
                    if deviation > self.config.frequency_spike_threshold:
                        severity = self._determine_severity(deviation)
                        anomalies.append(Anomaly(
                            anomaly_type='memory_rate_spike',
                            severity=severity,
                            process_name=snap.process_name,
                            pid=snap.pid,
                            description=f"High memory access rate: {current_rate:.2f} MB/interval (baseline: {baseline_rate['mean']:.2f} MB/interval)",
                            deviation=deviation,
                            baseline_value=baseline_rate['mean'],
                            current_value=current_rate,
                            timestamp=snap.timestamp,
                            metadata={'recent_deltas': deltas[-5:] if len(deltas) >= 5 else deltas},
                        ))
        
        return anomalies
    
    def _detect_periodic_patterns(self) -> List[Anomaly]:
        """Detect periodic memory access patterns (potential RAMBO signature)."""
        anomalies = []
        
        for pid, history in self.process_history.items():
            if len(history) < 20:
                continue
            
            # Check if process has baseline with periodicity info
            pid_str = str(pid)
            if pid_str not in self.baseline.get('processes', {}):
                continue
            
            baseline_proc = self.baseline['processes'][pid_str]
            
            # Get baseline periodicity
            baseline_periodicity = baseline_proc.get('periodicity', {})
            baseline_period = baseline_periodicity.get('period')
            baseline_strength = baseline_periodicity.get('strength', 0.0)
            
            # Detect periodicity in current history
            current_periodicity = self._detect_periodicity_in_history(history)
            
            # If baseline had no periodicity but current does, that's suspicious
            if not baseline_periodicity.get('detected', False) and current_periodicity['detected']:
                process_name = baseline_proc.get('process_name', 'unknown')
                anomalies.append(Anomaly(
                    anomaly_type='periodic_pattern',
                    severity='high',
                    process_name=process_name,
                    pid=pid,
                    description=f"New periodic memory access pattern detected (period: {current_periodicity['period']}, strength: {current_periodicity['strength']:.2f})",
                    deviation=current_periodicity['strength'],
                    baseline_value=baseline_strength,
                    current_value=current_periodicity['strength'],
                    timestamp=time.time(),
                    metadata={
                        'period': current_periodicity['period'],
                        'strength': current_periodicity['strength'],
                    },
                ))
            
            # If periodicity strength increased significantly
            elif baseline_periodicity.get('detected', False) and current_periodicity['detected']:
                strength_increase = current_periodicity['strength'] - baseline_strength
                if strength_increase > 0.3:  # Significant increase
                    process_name = baseline_proc.get('process_name', 'unknown')
                    anomalies.append(Anomaly(
                        anomaly_type='periodic_pattern_amplified',
                        severity='high',
                        process_name=process_name,
                        pid=pid,
                        description=f"Periodic pattern strength increased (baseline: {baseline_strength:.2f}, current: {current_periodicity['strength']:.2f})",
                        deviation=strength_increase,
                        baseline_value=baseline_strength,
                        current_value=current_periodicity['strength'],
                        timestamp=time.time(),
                        metadata={
                            'period': current_periodicity['period'],
                            'strength': current_periodicity['strength'],
                        },
                    ))
        
        return anomalies
    
    def _detect_periodicity_in_history(self, history: List[float], max_period: int = 50) -> Dict:
        """Detect periodic patterns in memory rate history."""
        if len(history) < max_period * 2:
            return {'detected': False, 'period': None, 'strength': 0.0}
        
        arr = np.array(history)
        
        # Normalize
        if np.std(arr) < 1e-10:
            return {'detected': False, 'period': None, 'strength': 0.0}
        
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
            
            if not np.isnan(correlation) and abs(correlation) > abs(best_correlation):
                best_correlation = correlation
                best_period = period
        
        return {
            'detected': abs(best_correlation) > self.config.periodic_pattern_threshold,
            'period': int(best_period) if best_period else None,
            'strength': float(abs(best_correlation)),
        }
    
    def _calculate_deviation(self, value: float, baseline_stat: Dict) -> float:
        """Calculate deviation in standard deviations."""
        mean = baseline_stat.get('mean', 0)
        std = baseline_stat.get('std', 1)
        
        if std < 1e-10:
            return 0.0
        
        return abs(value - mean) / std
    
    def _determine_severity(self, deviation: float) -> str:
        """Determine anomaly severity based on deviation."""
        if deviation >= 4.0:
            return 'critical'
        elif deviation >= 3.0:
            return 'high'
        elif deviation >= 2.5:
            return 'medium'
        else:
            return 'low'
    
    def _update_history(self, snap: MemorySnapshot):
        """Update process history for pattern detection."""
        # For now, store memory rate changes
        # In a full implementation, we'd track more detailed metrics
        if snap.pid not in self.process_history:
            self.process_history[snap.pid] = []
        
        # Store memory usage as proxy for access rate
        self.process_history[snap.pid].append(snap.memory_mb)
        
        # Limit history length
        if len(self.process_history[snap.pid]) > self.max_history_length:
            self.process_history[snap.pid] = self.process_history[snap.pid][-self.max_history_length:]

