# RAM Anomaly Detector (RAD)

A lightweight Python tool to monitor memory patterns and detect potential RAMBO attack indicators on air-gapped systems.

## Overview

RAMBO (RAM-Based Operations) attacks are sophisticated side-channel exploits that use electromagnetic emissions from RAM operations to exfiltrate data from air-gapped computers. Malware patterns memory access to broadcast information wirelessly.

This tool monitors RAM access patterns, establishes baselines of normal operation, and detects anomalies that may indicate RAMBO attack activity.

## Features

- **Baseline Profiling**: Establish normal memory operation patterns
- **Real-time Monitoring**: Continuous monitoring of memory access patterns
- **Anomaly Detection**: Statistical detection of deviations from baseline
- **Periodic Pattern Detection**: Identify potential RAMBO modulation signatures
- **Alert System**: Color-coded console alerts and JSON logging
- **Process Filtering**: Whitelist/blacklist processes for monitoring

## Installation

### Requirements

- Python 3.8+
- Linux (primary target; may work on other Unix-like systems)

### Install Dependencies

```bash
pip install -r requirements.txt
```

Or install individually:

```bash
pip install psutil numpy click colorama
```

## Usage

### 1. Baseline Profiling

First, establish a baseline of normal system operation. Ensure your system is in a typical operational state, then run:

```bash
python -m rad.cli profile
```

Or using the package:

```bash
rad profile
```

Options:
- `--duration, -d`: Profiling duration in seconds (default: 300 seconds / 5 minutes)
- `--output, -o`: Output baseline file path (default: `baseline.json`)

Example:
```bash
rad profile --duration 600 --output my_baseline.json
```

### 2. Real-time Monitoring

After creating a baseline, start monitoring:

```bash
rad monitor
```

Options:
- `--baseline, -b`: Baseline file path (default: `baseline.json`)
- `--interval, -i`: Sampling interval in seconds (default: 1.0)
- `--threshold, -t`: Anomaly detection threshold in standard deviations (default: 2.5)

Example:
```bash
rad monitor --baseline my_baseline.json --interval 0.5 --threshold 3.0
```

### 3. System Status

Check current system status and baseline information:

```bash
rad status
```

Options:
- `--baseline, -b`: Baseline file path to display

## Configuration

Configuration can be provided via:

1. **Default values** (hardcoded in `Config` class)
2. **Configuration file** (JSON format)
3. **Command-line options**

### Configuration Parameters

- `sampling_interval`: Memory sampling interval in seconds (default: 1.0)
- `baseline_duration`: Baseline profiling duration in seconds (default: 300)
- `sigma_threshold`: Standard deviation threshold for anomaly detection (default: 2.5)
- `frequency_spike_threshold`: Multiplier for frequency spike detection (default: 3.0)
- `periodic_pattern_threshold`: Correlation threshold for periodic patterns (default: 0.8)
- `process_whitelist`: List of process names to monitor (empty = all)
- `process_blacklist`: List of process names to exclude
- `log_level`: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
- `log_file`: Path to log file (optional)
- `alert_file`: Path to alert JSON file (optional)

### Example Configuration File

Create `config.json`:

```json
{
  "sampling_interval": 1.0,
  "baseline_duration": 300,
  "sigma_threshold": 2.5,
  "frequency_spike_threshold": 3.0,
  "periodic_pattern_threshold": 0.8,
  "process_whitelist": [],
  "process_blacklist": ["kernel", "systemd"],
  "log_level": "INFO",
  "log_file": "rad.log",
  "alert_file": "alerts.json"
}
```

Use with:
```bash
rad --config config.json monitor
```

## Detection Capabilities

The tool detects several types of anomalies:

1. **Memory Usage Spikes**: Unusual increases in memory usage for processes or system-wide
2. **Memory Rate Spikes**: Abnormal memory allocation/deallocation rates
3. **Periodic Patterns**: Repetitive memory access patterns that may indicate RAMBO modulation
4. **Process Anomalies**: Unexpected processes with high memory activity

### Alert Severity Levels

- **Critical**: Deviation ≥ 4.0σ
- **High**: Deviation ≥ 3.0σ
- **Medium**: Deviation ≥ 2.5σ
- **Low**: Deviation < 2.5σ

## Output Formats

### Console Output

Real-time color-coded alerts displayed in the console with:
- Severity indicators
- Process information (name, PID)
- Deviation metrics
- Timestamps

### Alert File (JSON)

If `alert_file` is configured, alerts are written as JSON objects (one per line):

```json
{
  "anomaly_type": "memory_spike",
  "severity": "high",
  "process_name": "suspicious_process",
  "pid": 12345,
  "description": "Memory usage spike: 45.2% (baseline: 12.5%)",
  "deviation": 3.2,
  "baseline_value": 12.5,
  "current_value": 45.2,
  "timestamp": 1704067200.0,
  "datetime": "2024-01-01T12:00:00",
  "metadata": {}
}
```

## Limitations

This MVP has the following limitations:

- **Linux-focused**: Optimized for Linux; may have limited functionality on other OSes
- **CLI only**: No GUI interface
- **Basic detection**: Statistical thresholds only; no machine learning models
- **File-based storage**: No database integration
- **Limited page fault tracking**: Platform-dependent memory metrics

## How It Works

1. **Baseline Profiling**: During profiling, the tool collects memory metrics over a period of normal operation, computing statistical baselines (mean, standard deviation, ranges) for each process and system-wide metrics.

2. **Real-time Monitoring**: During monitoring, the tool continuously samples memory metrics and compares them against the baseline.

3. **Anomaly Detection**: Statistical analysis identifies deviations exceeding configured thresholds. The tool also analyzes memory access patterns for periodicity, which may indicate RAMBO attack modulation.

4. **Alerting**: Detected anomalies are immediately reported through console alerts and optional log files.

## Project Structure

```
rad/
├── __init__.py       # Package initialization
├── cli.py            # Command-line interface
├── monitor.py        # Memory monitoring
├── baseline.py       # Baseline profiling
├── detector.py       # Anomaly detection
├── alerts.py         # Alert generation
└── config.py         # Configuration management
```

## License

MIT License - See LICENSE file for details.

## References

- RAMBO Attack Paper: https://arxiv.org/abs/2409.02292
- RAMBO: Leaking Secrets from Air-Gap Computers by Spelling Covert Information in Memory Access Patterns

## Contributing

This is an MVP implementation. Contributions and improvements are welcome!

## Disclaimer

This tool is designed for security research and detection purposes. It cannot guarantee complete protection against RAMBO attacks or other memory-based side-channel attacks. Use as part of a comprehensive security strategy.

