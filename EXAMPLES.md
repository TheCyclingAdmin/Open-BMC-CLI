# OBMC Examples

These examples use placeholder hosts from `examples/bmcs.txt`. Replace them with your BMC names or IP addresses.

## Health and inventory

Compact BMC info:

```bash
./obmc.py -H bmc01.example.net rf info --view compact
```

Health check across a host file:

```bash
./obmc.py --hosts-file examples/bmcs.txt -p 20 rf health
```

Health bundle with saved reports:

```bash
./obmc.py --hosts-file examples/bmcs.txt -p 20 rf health --output-dir health-bundle
```

DIMM table:

```bash
./obmc.py --hosts-file examples/bmcs.txt rf hardware --mode dimms --view compact
```

Hardware health checks with thresholds:

```bash
./obmc.py --hosts-file examples/bmcs.txt -p 20 rf hardware --mode health-check \
  --expect-fans 6 \
  --fan-min-rpm 1200 \
  --expect-psus 2 \
  --temp-max-c 75
```

## Firmware

Firmware summary:

```bash
./obmc.py --hosts-file examples/bmcs.txt -p 20 rf firmware summary
```

Firmware compare across hosts:

```bash
./obmc.py --hosts-file examples/bmcs.txt -p 20 rf firmware compare --component bios
```

Firmware update preflight:

```bash
./obmc.py -H bmc01.example.net rf firmware preflight \
  --file ./firmware-image.tar.gz \
  --component bios \
  --check-sol
```

Firmware update with progress and task watching:

```bash
./obmc.py -H bmc01.example.net rf firmware update \
  --file ./firmware-image.tar.gz \
  --component bios \
  --confirm \
  --wait-task \
  --watch-latest-task \
  --target-format auto
```

Firmware update with SOL watching:

```bash
./obmc.py -H bmc01.example.net rf firmware update \
  --file ./firmware-image.tar.gz \
  --component bios \
  --confirm \
  --wait-task \
  --watch-sol \
  --fail-on-sol-pattern 'panic|fatal|Machine Check|boot failed'
```

## Console

Probe Serial-over-LAN:

```bash
./obmc.py -H bmc01.example.net console sol-probe
```

Interactive SOL attach:

```bash
./obmc.py -H bmc01.example.net console sol
```

Capture SOL output:

```bash
./obmc.py -H bmc01.example.net console sol-capture --seconds 120 --output-dir sol-logs
```

Send a boot menu key:

```bash
./obmc.py -H bmc01.example.net console sol-send --send-key f11 --seconds 10 --output-dir sol-logs
```

Watch SOL for error patterns:

```bash
./obmc.py -H bmc01.example.net console sol-watch \
  --pattern 'panic|fatal|Machine Check|boot failed' \
  --seconds 300 \
  --print-matches
```

Replay a captured SOL log:

```bash
./obmc.py console sol-replay sol-logs/bmc01.sol.log --speed 2
```

Discover KVM endpoints:

```bash
./obmc.py -H bmc01.example.net console kvm-info
```

## SSH commands

Run a command across hosts:

```bash
./obmc.py --hosts-file examples/bmcs.txt -p 20 cmd run --cmd 'hostname && uptime'
```

JSON output:

```bash
./obmc.py --hosts-file examples/bmcs.txt -p 20 cmd run --cmd 'uptime' --json
```

## Background jobs

Run in the background and write output:

```bash
./obmc.py --hosts-file examples/bmcs.txt -p 20 \
  --format csv \
  --output firmware-summary.csv \
  --background \
  --job-name firmware-summary \
  rf firmware summary
```
