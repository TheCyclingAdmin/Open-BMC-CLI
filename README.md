# OBMC

OBMC is a single-file Python command-line helper for OpenBMC and Redfish bulk operations. It is aimed at datacenter and lab workflows where you need to query, validate, reboot, update, or troubleshoot many BMCs without living inside browser tabs.

The runnable entrypoint is `obmc.py`. All runtime code is directly in that file. It does not unpack, generate, or execute another script at runtime.

## Features

- Redfish service, manager, power, boot, BMC, log, firmware, and hardware commands
- Firmware inventory, summary, compare, preflight, update progress, checkpoints, resume, and compatibility cache
- Hardware checks for DIMMs, drives, fans, PSUs, temperatures, and combined health
- `rf health` reporting with optional saved bundle output
- Identify / locator LED probing and fallback methods
- Serial-over-LAN probe, attach, capture, send, watch, and replay
- KVM endpoint discovery
- SSH command runs across hosts
- Background jobs, stop files, and resumable batch operation
- Configurable table views and columns
- Offline self-tests using bundled fixtures

## Requirements

- Python 3.9 or newer recommended
- Python packages listed in `requirements.txt`
- Optional external tools depending on what you run:
  - `ssh` for Serial-over-LAN and SSH workflows
  - `ipmitool` for IPMI helper workflows

Install Python dependencies:

```bash
python3 -m pip install -r requirements.txt
```

## Quick start

Check local dependencies:

```bash
./obmc.py doctor
```

Create a starter config:

```bash
./obmc.py init-config
```

Run offline self-tests:

```bash
./obmc.py self-test
```

Query a BMC:

```bash
./obmc.py -H bmc01.example.net rf info --view compact
```

Run a health check across hosts:

```bash
./obmc.py --hosts-file examples/bmcs.txt -p 20 rf health
```

Write a health bundle:

```bash
./obmc.py --hosts-file examples/bmcs.txt -p 20 rf health --output-dir health-bundle
```

## Configuration

Create a config file:

```bash
./obmc.py init-config
```

Default config path:

```text
~/.obmc_api.ini
```

Inspect config and view mappings:

```bash
./obmc.py config show
./obmc.py config validate
./obmc.py config views
./obmc.py config action-key rf hardware --mode dimms --view compact
```

## Output

Default output is a table. Empty table columns are hidden automatically. JSON and CSV keep stable fields for scripting.

```bash
./obmc.py -H bmc01 rf firmware summary --format json
./obmc.py --hosts-file examples/bmcs.txt rf hardware --mode dimms --format csv --output dimms.csv
```

Useful output options:

```text
--format table|csv|json
--json
--columns COL1,COL2,...
--view compact
--show-empty-columns
--output FILE
--background
```

## Firmware examples

Preflight a BIOS update without flashing:

```bash
./obmc.py -H bmc01 rf firmware preflight \
  --file ./firmware-image.tar.gz \
  --component bios \
  --check-sol
```

Run a firmware update with task watching:

```bash
./obmc.py -H bmc01 rf firmware update \
  --file ./firmware-image.tar.gz \
  --component bios \
  --confirm \
  --wait-task \
  --target-format auto
```

## Hardware examples

DIMM table:

```bash
./obmc.py --hosts-file examples/bmcs.txt rf hardware --mode dimms --view compact
```

Hardware health check with thresholds:

```bash
./obmc.py --hosts-file examples/bmcs.txt -p 20 rf hardware --mode health-check \
  --expect-fans 6 \
  --fan-min-rpm 1200 \
  --expect-psus 2 \
  --temp-max-c 75
```

## Console examples

Probe Serial-over-LAN:

```bash
./obmc.py -H bmc01 console sol-probe
```

Capture console output:

```bash
./obmc.py -H bmc01 console sol-capture --seconds 120 --output-dir sol-logs
```

Watch for boot errors:

```bash
./obmc.py -H bmc01 console sol-watch \
  --pattern 'panic|fatal|Machine Check|boot failed' \
  --seconds 300 \
  --print-matches
```

Discover KVM endpoints:

```bash
./obmc.py -H bmc01 console kvm-info
```

## Development smoke test

Before committing changes:

```bash
python3 -m py_compile obmc.py
./obmc.py --version
./obmc.py self-test
```
