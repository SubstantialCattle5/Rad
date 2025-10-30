"""Command-line interface for RAM Anomaly Detector."""

import sys
import time
import click
from pathlib import Path

from rad.config import Config
from rad.monitor import MemoryMonitor
from rad.baseline import BaselineProfiler
from rad.detector import AnomalyDetector
from rad.alerts import AlertManager


@click.group()
@click.option('--config', '-c', type=click.Path(exists=True), help='Configuration file path')
@click.option('--baseline-file', '-b', type=str, help='Baseline file path')
@click.option('--alert-file', '-a', type=str, help='Alert log file path')
@click.pass_context
def cli(ctx, config, baseline_file, alert_file):
    """RAM Anomaly Detector - Detect potential RAMBO attack indicators."""
    # Load configuration
    if config:
        cfg = Config.load(config)
    else:
        cfg = Config()
    
    # Override with CLI options
    if baseline_file:
        cfg.baseline_file = baseline_file
    if alert_file:
        cfg.alert_file = alert_file
    
    ctx.ensure_object(dict)
    ctx.obj['config'] = cfg


@cli.command()
@click.option('--duration', '-d', type=int, help='Profiling duration in seconds')
@click.option('--output', '-o', type=str, help='Output baseline file path')
@click.pass_context
def profile(ctx, duration, output):
    """Run baseline profiling to establish normal operation patterns."""
    config = ctx.obj['config']
    
    if output:
        config.baseline_file = output
    
    click.echo("Starting baseline profiling...")
    click.echo(f"Configuration:")
    click.echo(f"  Sampling interval: {config.sampling_interval}s")
    click.echo(f"  Duration: {duration or config.baseline_duration}s")
    click.echo(f"  Output file: {config.baseline_file}")
    
    # Initialize components
    monitor = MemoryMonitor(config)
    profiler = BaselineProfiler(config, monitor)
    
    try:
        # Run profiling
        baseline = profiler.profile(duration)
        
        # Save baseline
        profiler.save()
        
        click.echo("\n✓ Baseline profiling completed successfully!")
        click.echo(f"  Processes profiled: {len(baseline.get('processes', {}))}")
        click.echo(f"  Samples collected: {baseline.get('metadata', {}).get('sample_count', 0)}")
        click.echo(f"  Duration: {baseline.get('metadata', {}).get('duration', 0):.1f}s")
        
    except KeyboardInterrupt:
        click.echo("\n\nProfiling interrupted by user.")
        sys.exit(1)
    except Exception as e:
        click.echo(f"\n✗ Error during profiling: {e}", err=True)
        sys.exit(1)


@cli.command()
@click.option('--baseline', '-b', type=click.Path(exists=True), help='Baseline file path')
@click.option('--interval', '-i', type=float, help='Sampling interval in seconds')
@click.option('--threshold', '-t', type=float, help='Anomaly detection threshold (sigma)')
@click.pass_context
def monitor(ctx, baseline, interval, threshold):
    """Start real-time monitoring and anomaly detection."""
    config = ctx.obj['config']
    
    # Override config with CLI options
    if interval:
        config.sampling_interval = interval
    if threshold:
        config.sigma_threshold = threshold
    
    # Load baseline
    baseline_file = baseline or config.baseline_file
    if not Path(baseline_file).exists():
        click.echo(f"✗ Baseline file not found: {baseline_file}", err=True)
        click.echo("  Run 'rad profile' first to create a baseline.", err=True)
        sys.exit(1)
    
    click.echo("Starting real-time monitoring...")
    click.echo(f"Configuration:")
    click.echo(f"  Baseline file: {baseline_file}")
    click.echo(f"  Sampling interval: {config.sampling_interval}s")
    click.echo(f"  Detection threshold: {config.sigma_threshold}σ")
    click.echo(f"  Alert file: {config.alert_file or 'console only'}")
    click.echo("\nPress Ctrl+C to stop monitoring.\n")
    
    # Initialize components
    monitor = MemoryMonitor(config)
    profiler = BaselineProfiler(config, monitor)
    baseline_data = profiler.load(baseline_file)
    detector = AnomalyDetector(config, baseline_data)
    alert_manager = AlertManager(config)
    
    try:
        sample_count = 0
        start_time = time.time()
        
        while True:
            # Collect sample
            system_snap, process_snaps = monitor.sample()
            sample_count += 1
            
            # Detect anomalies
            anomalies = detector.detect(system_snap, process_snaps)
            
            # Process alerts
            if anomalies:
                alert_manager.alert(anomalies)
            
            # Status update every 10 samples
            if sample_count % 10 == 0:
                elapsed = time.time() - start_time
                click.echo(f"[{elapsed:.0f}s] Sample {sample_count} - "
                          f"Processes: {len(process_snaps)}, "
                          f"System memory: {system_snap.percent:.1f}%", 
                          nl=False)
                stats = alert_manager.get_statistics()
                if stats['total_alerts'] > 0:
                    click.echo(f" - Alerts: {stats['total_alerts']} "
                              f"({stats['by_severity']['critical']} critical)")
                else:
                    click.echo(" - No anomalies detected")
            
            # Sleep until next interval
            time.sleep(config.sampling_interval)
    
    except KeyboardInterrupt:
        click.echo("\n\nMonitoring stopped by user.")
        alert_manager.print_statistics()
        sys.exit(0)
    except Exception as e:
        click.echo(f"\n✗ Error during monitoring: {e}", err=True)
        import traceback
        traceback.print_exc()
        sys.exit(1)


@cli.command()
@click.option('--baseline', '-b', type=click.Path(exists=True), help='Baseline file path')
@click.pass_context
def status(ctx, baseline):
    """Show current system status and baseline information."""
    config = ctx.obj['config']
    
    baseline_file = baseline or config.baseline_file
    
    # Show current system status
    click.echo("Current System Status:")
    click.echo("=" * 60)
    
    monitor = MemoryMonitor(config)
    system_snap, process_snaps = monitor.sample()
    
    click.echo(f"System Memory:")
    click.echo(f"  Total:    {system_snap.total_mb:.0f} MB")
    click.echo(f"  Used:     {system_snap.used_mb:.0f} MB ({system_snap.percent:.1f}%)")
    click.echo(f"  Available: {system_snap.available_mb:.0f} MB")
    
    click.echo(f"\nTop Processes by Memory Usage:")
    click.echo(f"{'PID':<8} {'Name':<30} {'Memory %':<12} {'Memory (MB)':<15}")
    click.echo("-" * 65)
    
    # Sort by memory usage
    sorted_processes = sorted(process_snaps, key=lambda x: x.memory_percent, reverse=True)
    for proc in sorted_processes[:10]:
        click.echo(f"{proc.pid:<8} {proc.process_name[:28]:<30} "
                  f"{proc.memory_percent:>6.2f}%     {proc.memory_mb:>10.2f} MB")
    
    # Show baseline info if available
    if Path(baseline_file).exists():
        click.echo(f"\nBaseline Information:")
        click.echo("=" * 60)
        try:
            profiler = BaselineProfiler(config, monitor)
            baseline_data = profiler.load(baseline_file)
            
            metadata = baseline_data.get('metadata', {})
            click.echo(f"  File: {baseline_file}")
            click.echo(f"  Samples: {metadata.get('sample_count', 0)}")
            click.echo(f"  Duration: {metadata.get('duration', 0):.1f}s")
            click.echo(f"  Processes profiled: {len(baseline_data.get('processes', {}))}")
            
            # Show baseline system stats
            if 'system' in baseline_data:
                sys_baseline = baseline_data['system']
                if 'percent' in sys_baseline:
                    mean = sys_baseline['percent']['mean']
                    std = sys_baseline['percent']['std']
                    click.echo(f"\n  System Memory Baseline:")
                    click.echo(f"    Mean: {mean:.1f}%")
                    click.echo(f"    Std Dev: {std:.1f}%")
                    click.echo(f"    Range: {sys_baseline['percent']['min']:.1f}% - "
                              f"{sys_baseline['percent']['max']:.1f}%")
        except Exception as e:
            click.echo(f"  Error loading baseline: {e}", err=True)
    else:
        click.echo(f"\nNo baseline file found at: {baseline_file}")
        click.echo("  Run 'rad profile' to create a baseline.")


def main():
    """Main entry point."""
    cli(obj={})


if __name__ == '__main__':
    main()

