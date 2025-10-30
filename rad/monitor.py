"""Memory monitoring module for RAM Anomaly Detector."""

import time
import psutil
from typing import Dict, List, Optional
from dataclasses import dataclass
from datetime import datetime


@dataclass
class MemorySnapshot:
    """Snapshot of memory metrics at a point in time."""
    timestamp: float
    process_name: str
    pid: int
    memory_mb: float
    memory_percent: float
    rss_mb: float  # Resident Set Size
    vms_mb: float  # Virtual Memory Size
    page_faults: Optional[int] = None
    memory_info: Optional[dict] = None


@dataclass
class SystemSnapshot:
    """System-wide memory snapshot."""
    timestamp: float
    total_mb: float
    available_mb: float
    used_mb: float
    percent: float
    active_mb: float
    inactive_mb: float
    buffers_mb: float
    cached_mb: float


class MemoryMonitor:
    """Monitor memory access patterns and system metrics."""
    
    def __init__(self, config):
        """Initialize memory monitor with configuration."""
        self.config = config
        self.previous_snapshots: Dict[int, MemorySnapshot] = {}
        self._last_sample_time = None
    
    def get_system_snapshot(self) -> SystemSnapshot:
        """Collect system-wide memory metrics."""
        mem = psutil.virtual_memory()
        return SystemSnapshot(
            timestamp=time.time(),
            total_mb=mem.total / (1024 * 1024),
            available_mb=mem.available / (1024 * 1024),
            used_mb=mem.used / (1024 * 1024),
            percent=mem.percent,
            active_mb=getattr(mem, 'active', 0) / (1024 * 1024),
            inactive_mb=getattr(mem, 'inactive', 0) / (1024 * 1024),
            buffers_mb=getattr(mem, 'buffers', 0) / (1024 * 1024),
            cached_mb=getattr(mem, 'cached', 0) / (1024 * 1024),
        )
    
    def get_process_snapshots(self) -> List[MemorySnapshot]:
        """Collect memory metrics for all processes."""
        snapshots = []
        processes = []
        
        # Collect process information
        for proc in psutil.process_iter(['pid', 'name', 'memory_info', 'memory_percent']):
            try:
                pinfo = proc.info
                process_name = pinfo['name'] or 'unknown'
                
                # Apply process filtering
                if not self.config.should_monitor_process(process_name):
                    continue
                
                processes.append({
                    'pid': pinfo['pid'],
                    'name': process_name,
                    'memory_info': pinfo['memory_info'],
                    'memory_percent': pinfo['memory_percent'] or 0.0,
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        
        # Sort by memory usage and limit
        processes.sort(key=lambda x: x['memory_percent'], reverse=True)
        processes = processes[:self.config.max_processes]
        
        # Create snapshots
        for proc_info in processes:
            try:
                proc = psutil.Process(proc_info['pid'])
                mem_info = proc_info['memory_info']
                
                # Get page faults if available (Linux)
                page_faults = None
                try:
                    if hasattr(proc, 'memory_info'):
                        # Try to get page fault info from proc.status() on Linux
                        if hasattr(proc, 'status'):
                            status = proc.status()
                            # Note: psutil doesn't directly expose page faults in all versions
                            # This is a placeholder for future enhancement
                            pass
                except (AttributeError, psutil.AccessDenied):
                    pass
                
                snapshot = MemorySnapshot(
                    timestamp=time.time(),
                    process_name=proc_info['name'],
                    pid=proc_info['pid'],
                    memory_mb=(mem_info.rss or 0) / (1024 * 1024),
                    memory_percent=proc_info['memory_percent'],
                    rss_mb=(mem_info.rss or 0) / (1024 * 1024),
                    vms_mb=(mem_info.vms or 0) / (1024 * 1024),
                    page_faults=page_faults,
                    memory_info={
                        'rss': mem_info.rss,
                        'vms': mem_info.vms,
                        'shared': getattr(mem_info, 'shared', 0),
                        'text': getattr(mem_info, 'text', 0),
                        'data': getattr(mem_info, 'data', 0),
                    }
                )
                snapshots.append(snapshot)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        
        return snapshots
    
    def calculate_memory_delta(self, current: MemorySnapshot, previous: Optional[MemorySnapshot]) -> Dict[str, float]:
        """Calculate memory change metrics between snapshots."""
        if previous is None:
            return {
                'memory_delta_mb': 0.0,
                'memory_delta_percent': 0.0,
                'time_delta': 0.0,
            }
        
        time_delta = current.timestamp - previous.timestamp
        
        return {
            'memory_delta_mb': current.memory_mb - previous.memory_mb,
            'memory_delta_percent': current.memory_percent - previous.memory_percent,
            'time_delta': time_delta,
            'memory_rate_mb_per_sec': (current.memory_mb - previous.memory_mb) / time_delta if time_delta > 0 else 0.0,
        }
    
    def sample(self) -> tuple[SystemSnapshot, List[MemorySnapshot]]:
        """Collect a single sample of memory metrics."""
        system_snapshot = self.get_system_snapshot()
        process_snapshots = self.get_process_snapshots()
        
        # Update previous snapshots for delta calculations
        current_snapshots = {s.pid: s for s in process_snapshots}
        self.previous_snapshots = current_snapshots
        
        self._last_sample_time = time.time()
        return system_snapshot, process_snapshots
    
    def collect_samples(self, duration: float, interval: Optional[float] = None) -> List[tuple[SystemSnapshot, List[MemorySnapshot]]]:
        """Collect multiple samples over a duration."""
        if interval is None:
            interval = self.config.sampling_interval
        
        samples = []
        start_time = time.time()
        end_time = start_time + duration
        
        while time.time() < end_time:
            sample = self.sample()
            samples.append(sample)
            
            # Sleep until next interval
            elapsed = time.time() - start_time
            next_sample_time = elapsed + interval
            sleep_time = max(0, next_sample_time - (time.time() - start_time))
            if sleep_time > 0:
                time.sleep(sleep_time)
        
        return samples

