#!/usr/bin/env python3
# obmc.py - OpenBMC helper CLI
#
# This is the true single-file source distribution. All runtime code is in this
# file directly. It does not unpack modules, execute packed payloads, or generate
# another script at runtime.

from __future__ import annotations

# Standard library imports used across the bundled source sections.
import argparse
import base64
import configparser
import csv
import datetime as dt
import hashlib
import http.client
import io
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from argparse import RawTextHelpFormatter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, as_completed, wait
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


# =============================================================================
# Section: Help text
# =============================================================================

import os
from typing import Dict, List, Optional, Tuple


# Formats hdr without leaking extra details to callers.
def _hdr(title: str) -> str:
    return f"{title}\n{'=' * len(title)}\n"


# Builds fmt without leaking extra details to callers.
def _fmt(prog: str, text: str) -> str:
    return text.replace("%(prog)s", os.path.basename(prog or "obmc.py"))


HELP: Dict[str, str] = {
    "quickstart": r"""
NAME
  obmc - OpenBMC / Redfish helper for bulk BMC operations

SYNOPSIS
  %(prog)s [GLOBAL OPTIONS] <ACTION> [SUBCOMMAND] [OPTIONS]
  %(prog)s help [TOPIC] [--with-examples]
  %(prog)s --help
  %(prog)s --help-all [--with-examples]

GLOBAL OPTIONS
  Targeting:
    -H, --host HOST              BMC hostname/IP. Repeat for multiple hosts.
    --hosts-file FILE            File with one BMC per line; optional ,serial=VALUE.
    -p, --parallel N             Max concurrent hosts. Default: 8.
    --timeout N                  Generic timeout in seconds. Default: 120.

  Config and credentials:
    --config FILE                INI config path. Default: ~/.obmc_api.ini.
    --profile NAME               Apply [profile:NAME] overlay from the INI file.
    --cache-dir DIR              Cache dir for fetched files.
    --rf-user USER               Redfish username.
    --rf-pass PASS               Redfish password.
    --rf-timeout N               Redfish HTTP timeout in seconds.
    --rf-verify                  Verify HTTPS certificates.
    --ssh-user USER              SSH username for cmd snap.
    --ssh-pass PASS              SSH password for cmd snap.
    --ipmi-user USER             IPMI username for helpers that need ipmitool.
    --ipmi-pass PASS             IPMI password.
    --ipmi-if NAME               ipmitool interface, usually lanplus.
    --ipmi-priv LEVEL            IPMI privilege level, usually OPERATOR.
    --ipmi-cipher ID             IPMI cipher suite, often 17.

  Output:
    --format table|csv|json      Output format. Default: table.
    --json                       Alias for --format json.
    --no-flatten                 Keep nested dicts raw for table/csv output.
    --summary-only               For bulk table/csv output, print the short scan columns.
    --failed-only                For bulk output, show only failed command rows.
    --ok-only                    For bulk output, show only successful command rows.
    --sort FIELD                 Sort aggregated output by a column. Use input for host-file order; use --sort=-FIELD to descend.
    --columns COLS               Comma-separated table/csv columns. Overrides --view.
    --view NAME                  Named table/csv view from config, e.g. full, compact, custom1.

  Files, resume, and jobs:
    --write-artifacts            Write per-host JSON, summaries, and snap output.
    --artifacts-root DIR         Artifact root. Implies --write-artifacts.
    --log-events                 Write events.jsonl/run-events.jsonl. Implies artifacts.
    --batch-checkpoint FILE      Generic resumable host-fanout checkpoint.
    --batch-resume               Skip hosts already completed in the checkpoint.
    --batch-reset-checkpoint     Clear the checkpoint before starting.
    --stop-file FILE             If this file appears, stop scheduling new hosts.
    --output FILE                Write stdout/table/csv/json to a file.
    --error-output FILE          Write stderr/progress to a file.
    --background                 Start the run in the background with logs/checkpoint.
    --background-wait            With --background, keep a small watcher until done.
    --debug                      Extra stderr and stack traces on errors.
    --debug-http                 Print Redfish method/URL/status to stderr.

  Help:
    --help, -h                   Show this overview. No examples here on purpose.
    --help-all                   Print every help topic. Add --with-examples if desired.
    --with-examples              Append examples when used with help or --help-all.
    --version                    Print the tool version and exit.

TOP-LEVEL ACTIONS
  help                           Show help topics. Use help --with-examples for examples.
  doctor                         Check local dependencies; with hosts, sniff Redfish too.
  init-config                    Create or update ~/.obmc_api.ini.
  config                         Inspect and validate config/views/action keys.
  job                            List, status, wait, or request stop for background jobs.
  self-test                      Run offline fixture/regression checks without real BMCs.
  fetch                          Fetch a URL/local file into cache.
  rf                             Redfish actions: info, firmware, logs, hardware, boot, power, BMC, identify.
  console                        Live Serial-over-LAN attach, capture, send, and probe helpers.
  cmd                            Manual SSH helpers: cmd run for stdout, cmd snap for artifacts.
  plan                           Create, validate, render, inspect, and apply JSON plans.

COMMON TOPICS
  %(prog)s rf power help
  %(prog)s rf power bringup help
  %(prog)s rf bmc help
  %(prog)s rf identify help
  %(prog)s plan actions help
  %(prog)s help index
""",

    "help index": r"""
NAME
  help index - list available help topics

TOPICS
  doctor
  init-config
  config
  config show
  config validate
  config views
  config action-key
  job
  job list
  job status
  job wait
  job stop
  self-test
  exit-codes
  fetch
  cmd
  cmd run
  cmd snap
  console
  console sol
  console sol-probe
  console sol-capture
  console sol-send
  console sol-watch
  console sol-replay
  console kvm-info
  rf
  rf info
  rf firmware
  rf firmware targets
  rf firmware summary
  rf firmware compare
  rf firmware update-info
  rf firmware preflight
  rf firmware compat
  rf firmware update
  rf collect
  rf logs
  rf hardware
  rf boot
  rf power
  rf power bringup
  rf bmc
  rf identify
  plan
  plan actions
  plan render
  plan apply

USAGE
  %(prog)s <topic> help
  %(prog)s <topic> help --with-examples
  %(prog)s --help-all
  %(prog)s --help-all --with-examples
""",


    "console": r"""
NAME
  console - live Serial-over-LAN helpers

DESCRIPTION
  Tools for interactive host serial console access and capture. Supports the
  common OpenBMC direct SSH SOL port 2200 path and the BMC shell
  obmc-console-client path over SSH port 22.

SUBCOMMANDS
  sol                            Interactively attach to one host console.
  sol-probe                      Probe SOL transport reachability.
  sol-capture                    Capture console output to per-host logs.
  sol-send                       Send text/keys and capture the response.
  sol-watch                      Capture SOL and detect live patterns.
  sol-replay                     Replay timestamped SOL logs.
  kvm-info                       Discover likely graphical KVM/websocket endpoints.

COMMON OPTIONS
  --sol-method auto|ssh2200|obmc-console-client
  --sol-port N                   Direct SOL SSH port. Default: 2200.
  --sol-ssh-port N               BMC shell SSH port. Default: 22.
  --sol-console-command CMD      Default: obmc-console-client.
  --sol-connect-timeout N        Authentication/attach timeout.
""",

    "console sol": r"""
NAME
  console sol - interactive SOL attach

DESCRIPTION
  Attach your terminal to exactly one host's live serial console. This is for
  hands-on BIOS/POST interaction, not batch reporting.

EXITS
  Use the SSH escape '~.' on a fresh line to disconnect.
""",

    "console sol-probe": r"""
NAME
  console sol-probe - discover usable SOL transport

OPTIONS
  --port-timeout N               TCP probe timeout.
  --try-auth                     Attach briefly to verify credentials and console behavior.
  --auth-seconds N               Seconds to keep auth test attached.
""",

    "console sol-capture": r"""
NAME
  console sol-capture - capture SOL output to logs

OPTIONS
  --seconds N                    Capture duration.
  --idle-timeout N               Stop after N quiet seconds.
  --output-dir DIR               Save logs here.
  --title NAME                   Filename title.
  --send-enter                   Send Enter after attach.
  --send-text TEXT               Send raw text. Repeatable.
  --send-line TEXT               Send text plus Enter. Repeatable.
  --send-key KEY                 Send key: enter, esc, tab, ctrl-c, arrows, f1-f12.
  --timestamp-lines              Prefix captured lines with local timestamps.
  --strip-ansi                   Remove ANSI escape sequences.
  --print-output                 Include captured text in stdout too.
""",

    "console sol-send": r"""
NAME
  console sol-send - send text/keys to SOL

DESCRIPTION
  Opens SOL, sends requested input, captures the immediate response, then exits.
  Useful for poking BIOS menus or sending Enter during boot without camping in
  an interactive terminal like some kind of rack goblin.
""",

    "console sol-watch": r"""
NAME
  console sol-watch - watch SOL for live patterns

DESCRIPTION
  Captures SOL output like sol-capture, but also watches for regex or literal
  patterns such as panic, fail, error, or setup prompts. Logs are still saved.

OPTIONS
  --pattern REGEX                Pattern to detect. Repeatable.
  --fixed-string                 Treat patterns as literal text.
  --case-sensitive               Disable default case-insensitive matching.
  --print-matches                Print matched lines to stderr as they happen.
  --stop-on-match                Stop capture after first match.
  --fail-on-pattern              Return failed status if a pattern matches.
""",

    "console sol-replay": r"""
NAME
  console sol-replay - replay a saved SOL log

DESCRIPTION
  Replays a captured SOL log. If lines were captured with --timestamp-lines,
  replay uses those timestamps for approximate timing. Useful for watching POST
  or firmware-update behavior again without summoning the rack gremlin twice.

OPTIONS
  --speed N                      Replay speed multiplier.
  --max-delay N                  Clamp delay between lines.
  --no-timing                    Print immediately.
  --strip-timestamps             Hide leading ISO timestamps while replaying.
""",

    "config": r"""
NAME
  config - inspect active INI settings and named table views

SUBCOMMANDS
  show                           Print active defaults/profile values with secrets redacted.
  validate                       Check view sections and obvious bad numeric defaults.
  views                          List configured and built-in [view:<action-key>:<name>] entries.
  action-key                     Show the action key a command uses for --view lookup.
""",

    "config show": r"""
NAME
  config show - print active config values

OPTIONS
  --include-secrets              Show password/token values. Default redacts them, because pasting passwords is apparently still frowned upon.
""",

    "config validate": r"""
NAME
  config validate - validate config and view sections

DESCRIPTION
  Checks [view:<action-key>:<view-name>] sections and common integer defaults such as rf_timeout and parallel.
""",

    "config views": r"""
NAME
  config views - list named table/csv views

OPTIONS
  --action-key KEY               Only show views for one action key.
  --configured-only              Hide built-in fallback views.
""",

    "config action-key": r"""
NAME
  config action-key - show view lookup key for a command

EXAMPLES
  %(prog)s config action-key rf hardware --mode dimms --view compact
  %(prog)s config action-key rf firmware preflight --view compact
""",

    "console kvm-info": r"""
NAME
  console kvm-info - discover likely graphical KVM/websocket endpoints

DESCRIPTION
  Probes common OpenBMC/bmcweb KVM, serial websocket, web UI, and VirtualMedia paths. This is discovery only; it does not try to drive graphical KVM input.

OPTIONS
  --full                         Keep extra hint fields in table/csv output.
""",

    "doctor": r"""
NAME
  doctor - dependency and basic connectivity checks

DESCRIPTION
  Runs local preflight checks. If hosts are provided, also does a lightweight
  Redfish connectivity sniff. This is the "is the toolbox awake?" command.

OPTIONS
  Uses global targeting, credential, output, and debug options.
""",

    "init-config": r"""
NAME
  init-config - create or update the default INI config

DESCRIPTION
  Writes common credentials and defaults to ~/.obmc_api.ini so you do not have
  to type the same flags forever.

OPTIONS
  --force                        Overwrite/refresh values instead of only filling blanks.
  --rf-user USER                 Redfish username to write.
  --rf-pass PASS                 Redfish password to write.
  --ssh-user USER                SSH username to write.
  --ssh-pass PASS                SSH password to write.
""",


    "job": r"""
NAME
  job - background job helpers

SUBCOMMANDS
  list                           List known jobs under ~/.obmc_jobs.
  status                         Show one job.json status file.
  wait                           Wait until a job exits and print final status.
  stop                           Touch the job STOP file so no new host work is scheduled.

EXAMPLES
  %(prog)s --hosts-file bmcs.txt --format csv --background --job-name fw-summary rf firmware summary
  %(prog)s job list
  %(prog)s job status --job-dir ~/.obmc_jobs/20260514-151500-rf.firmware.summary
  %(prog)s job wait --job-dir ~/.obmc_jobs/20260514-151500-rf.firmware.summary
  %(prog)s job stop --job-dir ~/.obmc_jobs/20260514-151500-rf.firmware.summary
""",

    "job list": r"""
NAME
  job list - list background jobs

DESCRIPTION
  Reads job.json files from ~/.obmc_jobs by default. Use global --job-dir DIR to
  list a different jobs root.
""",

    "job status": r"""
NAME
  job status - show one background job status

OPTIONS
  --job-dir DIR                  Job directory printed when the job started.
""",

    "job wait": r"""
NAME
  job wait - wait for a background job to finish

OPTIONS
  --job-dir DIR                  Job directory printed when the job started.
  --interval N                   Seconds between status checks. Default: 5.
""",

    "job stop": r"""
NAME
  job stop - request a clean background-job stop

DESCRIPTION
  This touches the job STOP file. In-flight requests are allowed to finish or
  timeout; new hosts are not scheduled after the stop file appears. Resume later
  with --batch-resume and the job checkpoint.
""",

    "self-test": r"""
NAME
  self-test - offline regression checks using fake Redfish/SOL/output fixtures

SYNOPSIS
  %(prog)s self-test [--suite SUITE] [--format table|csv|json]
  %(prog)s self-test --list-suites

DESCRIPTION
  Runs local checks without touching real BMCs. This catches the boring breakage
  that otherwise waits until you are staring at 100 hosts and regretting computers.

SUITES
  all                            Run every suite. Default.
  firmware                       Target format retry helpers and cleaned firmware output.
  hardware                       Fan, PSU, temp, and combined health summaries.
  identify                       Identify status/probe output shape.
  sol                            SOL pattern matching, friendly keys, replay timestamps.
  output                         JSON/table/CSV fields, --columns, and --view behavior.
  jobs                           Exit-code severity helpers.

OPTIONS
  --suite NAME                   Repeatable. Choose all, firmware, hardware, identify, sol, output, jobs.
  --list-suites                  Print available suites and exit.
  --write-fixtures DIR           Write bundled fake fixtures to a directory for review.
  --keep-going                   Continue after a suite-level exception.

EXAMPLES
  %(prog)s self-test
  %(prog)s self-test --suite firmware --suite sol --json
  %(prog)s self-test --write-fixtures ./fixtures-out
""",

    "exit-codes": r"""
NAME
  exit-codes - CLI exit code policy

CODES
  0    Success.
  1    One or more operations failed.
  2    Usage or argument error.
  3    Network error.
  4    Authentication error.
  5    Redfish API error.
  6    SSH error.
  7    IPMI error.
  8    Timeout.
  9    Validation error.
  10   Partial success. Some hosts succeeded and some failed.
  12   Stopped before all hosts were attempted.
  13   Background job launch failure.
  130  Interrupted with Ctrl-C.

NOTES
  For multi-host fanout, the command returns partial success when at least one
  host succeeded and at least one host failed. Background launch returns 0 only
  when the job was started successfully; the job's final exit code is stored in
  job.json and returned by job wait.
""",

    "fetch": r"""
NAME
  fetch - cache a URL or local file

DESCRIPTION
  Fetches firmware or other files into the local cache. Plans can use the same
  fetch plumbing, so manual and automated paths stay aligned.

OPTIONS
  --source URL_OR_PATH           Source URL or local file path.
  --alias NAME                   Cache filename.
  --sha256 HASH                  Optional SHA256 verification.
  --out-dir DIR                  Override output directory.
""",

    "cmd": r"""
NAME
  cmd - manual helper command group

SUBCOMMANDS
  snap                           Run SSH commands and optionally save text/PNG snapshots.
""",

    "cmd run": r"""
NAME
  cmd run - run SSH commands on each host and print per-host results

DESCRIPTION
  Use this when you want the actual stdout/stderr back in the terminal.
  Default output is readable blocks. Use --json, --format csv, or --as-table
  when you want machine-readable rows.

EXAMPLES
  %(prog)s -H bmc01 cmd run --cmd 'hostname'
  %(prog)s -H bmc01 -H bmc02 -p 10 cmd run --cmd 'hexdump -C /sys/bus/i2c/devices/7-0050/eeprom'
  %(prog)s --hosts-file examples/bmcs.txt cmd run --cmd 'uname -a' --json
  %(prog)s --hosts-file examples/bmcs.txt cmd run --cmd 'uptime' --as-table --columns host,command_status,exit_code,stdout,stderr

OPTIONS
  --cmd COMMAND                  Command to run. Repeat for multiple commands.
  --ignore-errors                Return success even when a remote command exits non-zero.
  --single-session               Run repeated --cmd values in one SSH session when possible.
  --no-single-session            Force one SSH session per command.
  --as-table                     Print normal table rows instead of readable blocks.
  --stdout-max-chars N           Trim stdout in table/json/csv output. 0 means no trim.
  --stderr-max-chars N           Trim stderr in table/json/csv output. 0 means no trim.
""",

    "cmd snap": r"""
NAME
  cmd snap - run one or more SSH commands on each host and optionally save artifacts

DESCRIPTION
  Manual version of the plan cmd-snap step. File output only happens when
  --write-artifacts or --artifacts-root is used. For immediate stdout/stderr
  in your terminal, use cmd run.

OPTIONS
  --title NAME                   Name used for snap filenames.
  --cmd COMMAND                  Command to run. Repeat for multiple commands.
  --ignore-errors                Do not fail the whole snap on non-zero command exit.
  --single-session               Run commands in one SSH session when possible.
  --no-single-session            Force one SSH session per command.
""",

    "rf": r"""
NAME
  rf - Redfish command group

SUBCOMMANDS
  info                           ServiceRoot, Manager, and UpdateService info.
  firmware                       Firmware inventory, targets, tasks, and update controls.
  collect                        Multi-collector sweep: info, firmware, logs, hardware.
  health                         One-pass health summary/bundle.
  logs                           BMC logs with client-side filters.
  hardware                       Hardware inventory and count checks.
  boot                           Boot options, order, and one-time boot override.
  power                          Host/server power actions through ComputerSystem.Reset.
  bmc                            BMC/manager actions through Manager.Reset.
  identify                       Locator/identify LED controls.
""",

    "rf info": r"""
NAME
  rf info - Redfish ServiceRoot and Manager summary

DESCRIPTION
  Shows BMC/Manager identity, firmware, ServiceRoot data, and UpdateService
  references where available.
""",




    "rf firmware": r"""
NAME
  rf firmware - firmware inventory and update controls

SUBCOMMANDS
  list                           List firmware inventory summary rows.
  full                           Fetch full JSON bodies for each inventory member.
  summary                        One compact firmware summary row per host.
  compare                        Compare firmware versions across hosts.
  targets                        Show update target aliases like bmc, bios, hpm-fpga, retimer.
  update-info                    Show UpdateService methods exposed by this BMC.
  preflight                      Non-destructive firmware update plan/cache check.
  compat                         List/clear/probe firmware update compatibility cache.
  task                           List/watch Redfish TaskService tasks.
  update                         Upload/start a firmware update.

SAFETY
  update requires --confirm unless --dry-run is used. Firmware updates can reboot
  or temporarily disrupt BMC/host services depending on platform behavior.
""",

    "rf firmware list": r"""
NAME
  rf firmware list - list firmware inventory summary rows
""",

    "rf firmware full": r"""
NAME
  rf firmware full - fetch full firmware inventory JSON bodies
""",

    "rf firmware summary": r"""
NAME
  rf firmware summary - one compact firmware row per host

DESCRIPTION
  Fetches FirmwareInventory and prints one row per host with count, health-ish
  counts, BMC version, BIOS version, and a compact key=version list.

OPTIONS
  --component NAME               Limit to component aliases/Ids/Refs. Repeatable or comma-separated.
""",

    "rf firmware compare": r"""
NAME
  rf firmware compare - compare firmware versions across hosts

DESCRIPTION
  Fetches compact firmware inventory across all selected hosts and compares each
  component against either a baseline host, a baseline JSON file, or the most
  common version discovered in the run. By default, only differences/missing
  components are printed.

OPTIONS
  --component NAME               Limit to component aliases/Ids/Refs. Repeatable or comma-separated.
  --baseline-host HOST           Use this host as the version baseline.
  --baseline-file PATH           Use a JSON file as the version baseline.
  --show-matches                 Also print matching rows.
""",

    "rf firmware targets": r"""
NAME
  rf firmware targets - list update target aliases

DESCRIPTION
  Fetches FirmwareInventory rows and prints friendly aliases that can be used
  with rf firmware update --component. This avoids hardcoding inventory URIs
  when BMC image IDs change between systems.

COMMON ALIASES
  bmc                            BMC/Manager firmware image.
  bios                           Host BIOS image.
  hpm-fpga                       HPM FPGA image when exposed.
  retimer                        Retimer bundle when exposed.

NOTE
  Targets that report Updateable=false are refused by default when selected
  through --component. Use --allow-nonupdateable-target only if vendor docs
  explicitly say to do that.
""",

    "rf firmware update-info": r"""
NAME
  rf firmware update-info - show Redfish firmware update capabilities

DESCRIPTION
  Reads /redfish/v1/UpdateService and reports whether the BMC exposes
  MultipartHttpPushUri, HttpPushUri, SimpleUpdate, and MaxImageSizeBytes. Run
  this before deciding how to flash firmware.

OPTIONS
  --target-path PATH             Override UpdateService path if the BMC is unusual.
""",

    "rf firmware preflight": r"""
NAME
  rf firmware preflight - non-destructive firmware update plan

DESCRIPTION
  Hashes the image, checks UpdateService, resolves --component aliases, applies firmware compatibility cache preferences, and prints the exact method/target-format/Targets plan without POSTing the image.

OPTIONS
  --file FILE                    Local image/zip/tarball to inspect.
  --image-uri URI                Remote URI for SimpleUpdate pull mode.
  --component NAME               Friendly target alias: bmc,bios,hpm-fpga,retimer.
  --method auto|multipart|http-push|simple
  --target-format auto|inventory-uri|related-uri|inventory-id|none
  --check-sol                    Also check SOL reachability for --watch-sol planning.
  --save-compat                  Save selected method/target-format into the firmware compatibility cache.
""",

    "rf firmware compat": r"""
NAME
  rf firmware compat - firmware update compatibility cache

SUBCOMMANDS
  list                           List cached method/target-format records.
  clear                          Clear selected cache records.
  probe                          Run preflight and optionally --save the selected plan.

NOTES
  Successful firmware updates save the working method and target format automatically unless --no-firmware-cache is used.
""",

    "rf firmware compat list": r"""
NAME
  rf firmware compat list - list cached firmware compatibility records
""",

    "rf firmware compat clear": r"""
NAME
  rf firmware compat clear - clear firmware compatibility cache records

OPTIONS
  --all                          Clear the entire cache.
  --host HOST                    Clear records for one host.
  --signature-key KEY            Clear records for one BMC signature.
  --component NAME               Limit clearing to one component key.
""",

    "rf firmware compat probe": r"""
NAME
  rf firmware compat probe - run firmware preflight and optionally cache the plan

OPTIONS
  --save                         Save successful preflight selection into the compatibility cache.
""",

    "rf firmware update": r"""
NAME
  rf firmware update - upload/start firmware update

DESCRIPTION
  Starts a guarded Redfish firmware update. Local file upload uses
  MultipartHttpPushUri when available, otherwise HttpPushUri. For your OpenBMC
  systems, update-info should show multipart and http-push, so --file with
  --method auto is the normal path.

SAFETY
  Requires --confirm unless --dry-run is used. Use --dry-run first. Firmware
  updates can reboot the BMC, disrupt the host, or both depending on image type.

OPTIONS
  --file FILE                    Local image/zip to upload.
  --image-uri URI                Remote URI for SimpleUpdate pull mode.
  --method auto|multipart|http-push|simple
                                 Update method. auto is usually right.
  --component NAME               Friendly target alias: bmc,bios,hpm-fpga,retimer.
  --targets URI                  Raw target resource URI; repeatable or comma-separated.
  --target-format auto|inventory-uri|related-uri|inventory-id|none
                                 Controls UpdateParameters Targets. auto retries alternate forms only
                                 when Redfish rejects Targets formatting.
  --allow-nonupdateable-target   Permit targets where FirmwareInventory says Updateable=false.
  --sha256 HASH                  Verify local file SHA256 before upload.
  --dry-run                      Discover method/target and hash file without POSTing.
  --confirm                      Actually start the update.
  --wait-task                    Poll returned Redfish task/monitor when available.
  --watch-latest-task            If no task URI is returned, watch newest active task.
  --snapshot-before              Capture firmware inventory before upload.
  --snapshot-after               Capture firmware inventory after task/BMC wait.
  --bmc-wait-online              Wait for Redfish to return after BMC-rebooting updates.
  --post-check-version VERSION   Require a matching component to report this version after update.
  --progress                     Print phase progress to stderr.
  --no-progress                  Disable firmware progress output.
  --progress-interval N          Seconds between repeated per-host progress lines.
  --upload-stall-seconds N       Report local upload stall after N seconds without sent bytes.
  --checkpoint-file PATH         JSON checkpoint path for resume/skips.
  --resume                       Skip hosts already marked successful in checkpoint.
  --reset-checkpoint             Clear checkpoint before starting.
  --no-checkpoint                Disable checkpoint writes.
  --watch-sol                    Capture SOL output while the update runs.
  --fail-on-sol-pattern REGEX    Mark update failed if watched SOL matches pattern.
  --sol-log-dir DIR              Directory for firmware SOL logs.
  --sol-method auto|ssh2200|obmc-console-client
                                 Console method for --watch-sol.
  --sol-post-seconds N           Keep capture running N seconds after update returns.

WORKFLOW
  1. rf firmware update-info
  2. rf firmware targets
  3. rf firmware update --file ./image.zip --component bios --dry-run
  4. repeat with --confirm --wait-task --snapshot-before --snapshot-after when the dry-run looks right

TASK WATCHING
  --wait-task is automatic when the update response includes a task/monitor URI.
  If the BMC starts a task but does not return that URI, add --watch-latest-task
  or use rf firmware task list/watch manually.

PROGRESS
  Multi-host update runs print compact phase progress to stderr by default.
  This keeps stdout clean for the final table/csv/json result. Uploads report
  local bytes sent, percent, MiB/s, ETA, and stalled status when possible.
  Phases include preflight, discover, snapshot-before, upload, task-wait,
  bmc-wait, snapshot-after, post-check, sol capture, and complete.

CHECKPOINT / RESUME
  Firmware update runs write a JSON checkpoint by default unless --dry-run or
  --no-checkpoint is used. Add --resume to skip hosts already marked OK. Use
  --reset-checkpoint when starting a fresh batch with the same image/component.
""",

    "rf firmware task": r"""
NAME
  rf firmware task - list or watch Redfish tasks

DESCRIPTION
  Reads TaskService so firmware update progress can be checked even when the
  update POST did not return a clean task URI.

SUBCOMMANDS
  list                           List tasks, newest first.
  watch                          Watch --task-uri or --latest until terminal state.
""",

    "rf firmware task list": r"""
NAME
  rf firmware task list - list Redfish TaskService tasks

OPTIONS
  --active-only                  Hide completed/terminal tasks.
  --limit N                      Maximum tasks to print. Use 0 for all.
  --task-collection URI          Override task collection URI if discovery is wrong.
""",

    "rf firmware task watch": r"""
NAME
  rf firmware task watch - poll a Redfish task until completion

OPTIONS
  --task-uri URI                 Specific task or task monitor URI to poll.
  --latest                       Watch newest active task. Useful when update did not return a task URI.
  --task-timeout N               Max seconds to wait.
  --task-interval N              Seconds between polls.
""",

    "rf collect": r"""
NAME
  rf collect - run multiple Redfish collectors in one pass

DESCRIPTION
  Runs rf info, rf firmware list, rf logs, and rf hardware unless skipped. Useful
  for fleet triage without pretending it is just firmware inventory.

OPTIONS
  --skip-info                    Skip rf info.
  --skip-firmware                Skip firmware inventory collection.
  --skip-logs                    Skip rf logs.
  --skip-hardware                Skip rf hardware.
  --consolidated                 One combined row per host.
  --totals-row                   Add totals row to consolidated output.
  --json-array                   Emit one JSON array instead of JSONL.
  --logs-since VALUE             Filter logs by age/timestamp when supported by command path.
  --logs-last N                  Keep last N log rows.
""",


    "rf health": r"""
NAME
  rf health - one-pass Redfish health summary and report bundle

DESCRIPTION
  Runs a practical health sweep per host: BMC info, power state, firmware
  summary, and hardware health-check. Optional flags can add BMC logs, SOL probe,
  and KVM discovery. Use --output-dir to save summary.csv, summary.json, and
  per-host JSON/text reports.

OPTIONS
  --output-dir DIR               Write health bundle files.
  --expect-fans N                Fail if discovered fan count != N.
  --fan-min-rpm RPM              Fail any fan below this RPM.
  --expect-psus N                Fail if discovered PSU count != N.
  --temp-max-c N                 Fail sensors at/above this Celsius value.
  --hardware-fail-on-warning     Treat Warning/Degraded hardware as failed.
  --include-logs                 Include BMC log count/severity summary.
  --include-console              Include SOL probe status.
  --include-kvm                  Include KVM/websocket discovery status.
  --skip-info                    Skip BMC info.
  --skip-firmware                Skip firmware summary.
  --skip-hardware                Skip hardware health.
  --skip-power                   Skip power state.
""",

    "rf logs": r"""
NAME
  rf logs - Redfish LogServices entries

DESCRIPTION
  Pulls BMC logs from Redfish LogServices. Filtering is client-side because BMC
  query support is all over the map.

OPTIONS
  --since 24h|7d|90m|ISO         Keep entries at or after this time.
  --last N                       Keep only the last N entries after filtering.
  --severity VALUE               Filter severity. Repeat or comma-separate.
  --contains TEXT                Substring filter across message-ish fields. Repeatable.
""",

    "rf hardware": r"""
NAME
  rf hardware - Redfish hardware inventory

DESCRIPTION
  Collects CPU, DIMM, storage, network, thermal, and power details when the BMC
  exposes them.

OPTIONS
  --mode full|counts|summary|cpu|dimms|storage|network|fans|psus|temps|thermal|health-check
                                 Preset shortcuts. summary prints one compact all-hardware row per host.
                                 fans prints a fan health/RPM check table.
                                 psus prints a power-supply health table.
                                 temps prints a temperature-sensor health table.
                                 health-check prints one combined triage table.
  --with-thermal                 Include fan/temp details.
  --with-power                   Include PSU details.
  --all                          Include all major categories.
  --only CATEGORY                Limit categories. Repeat or comma-separate.
  --id ID                        Limit component IDs. Repeat or comma-separate.
  --match TEXT                   Substring match across common identity fields.
  --summary                      Print counts summary.
  --expect cpu=2,dimm=32         Compare expected counts; implies summary.
  --expect-fans N                For --mode fans or health-check, fail if discovered fan count != N.
  --fan-min-rpm RPM              For --mode fans or health-check, fail any fan below this RPM.
  --fan-fail-on-warning          Treat Redfish Warning/Degraded fan health as Failed.
  --fan-summary-only             For --mode fans, print one summary row per host.
  --expect-psus N                For --mode psus or health-check, fail if discovered PSU count != N.
  --psu-fail-on-warning          Treat Redfish Warning/Degraded PSU health as Failed.
  --psu-summary-only             For --mode psus, print one summary row per host.
  --temp-max-c N                 For --mode temps or health-check, fail sensors at/above N Celsius.
  --temp-fail-on-warning         Treat Redfish Warning/Degraded temperature status as Failed.
  --temp-summary-only            For --mode temps, print one summary row per host.
  --hardware-fail-on-warning     For --mode health-check, make any Warning category fail the run.
  --counts-only                  Only print counts/overall summary where supported.
  --full-info                    For DIMMs, show raw/full fields instead of the compact default.

DIMM DEFAULT COLUMNS
  Id, Manufacturer, PartNumber, SerialNumber, MemoryDeviceType, BaseModuleType,
  CapacityGiB, OperatingSpeedMhz, RankCount, BusWidthBits, State, Health.

HEALTH CHECK EXAMPLES
  obmc.py -H bmc01 rf hardware --mode fans --expect-fans 6 --fan-min-rpm 1200
  obmc.py -H bmc01 rf hardware --mode psus --expect-psus 2 --failed-only
  obmc.py -H bmc01 rf hardware --mode temps --temp-max-c 75 --view compact
  obmc.py --hosts-file bmcs.txt -p 10 rf hardware --mode health-check --expect-fans 6 --expect-psus 2 --temp-max-c 75 --failed-only

NOTES
  --mode summary prints counts and memory totals without component detail rows.
  Summary status columns are explicit: command_status is the command result;
  hardware_health is the worst Redfish component health seen in the collected rows.
  DIMM CapacityGiB is converted from Redfish CapacityMiB. Total memory in summaries
  is calculated by summing the DIMM rows so it matches installed sticks.
""",

    "rf boot": r"""
NAME
  rf boot - Redfish boot controls

SUBCOMMANDS
  options                        List BootOptions if the platform exposes them.
  order                          Show or reorder BootOrder.
  once                           Set one-time boot override.

NOTES
  Boot support is vendor/platform dependent. The tool discovers where it can,
  but some BMCs expose only part of the Redfish boot model.
""",

    "rf boot options": r"""
NAME
  rf boot options - list BootOptions when available
""",

    "rf boot order": r"""
NAME
  rf boot order - show or update BootOrder

OPTIONS
  --get                          Show current Boot fields and BootOrder.
  --set-first-match TEXT         Move first matching boot entry to the top.
""",

    "rf boot once": r"""
NAME
  rf boot once - set one-time boot override

OPTIONS
  --target TARGET                BootSourceOverrideTarget, such as Pxe or Hdd.
  --mode MODE                    Optional boot mode, such as UEFI or Legacy.
""",

    "rf power": r"""
NAME
  rf power - host/server power controls

DESCRIPTION
  Controls the server/host side through Redfish ComputerSystem.Reset. This does
  not reboot the BMC itself.

SUBCOMMANDS
  state                          Show current PowerState.
  on                             Power on with ResetType=On.
  off                            GracefulShutdown by default; ForceOff with --force.
  cycle                          ForceRestart.
  reset                          ForceRestart alias.
  graceful-restart               GracefulRestart.
  bringup                        Wait for BMC, power on, wait for PowerState=On.
  wait                           Poll until PowerState is On or Off.
  boot-check                     Poll PowerState plus OS ping/SSH reachability.

SAFETY
  Power-on and bringup do not require --confirm. Disruptive actions like off/cycle/reset/graceful-restart still require --confirm unless --dry-run is used.
""",

    "rf power state": r"""
NAME
  rf power state - show current host/server PowerState

COLUMNS
  command_status                Whether this script command succeeded for that host.
  bmc_status                    Whether the BMC/Redfish endpoint answered.
  host_power_state              Redfish ComputerSystem PowerState, usually On or Off.
  system_health                 Redfish ComputerSystem Status.Health, such as OK/Warning/Critical.
  system_state                  Redfish ComputerSystem Status.State, such as Enabled or Disabled.

BULK OUTPUT OPTIONS
  --summary-only                 Print host/command_status/bmc_status/error/host_power_state/system_health/system_state when available.
  --failed-only                  Show only hosts that failed.
  --ok-only                      Show only hosts that succeeded.
  --sort FIELD                   Sort by a visible column, such as host_power_state, system_health, command_status, or host.
""",

    "rf power on": r"""
NAME
  rf power on - power on the host/server side

OPTIONS
  --confirm                      Optional for plain power-on; required only for disruptive actions.
  --dry-run                      Show reset_action_path/payload without changing anything.
  --wait-bmc                     Wait for /redfish/v1 before POSTing power on.
  --bmc-timeout N                Max seconds to wait for BMC first.
  --wait                         After POSTing, wait until PowerState=On.
  --wait-timeout N               Max seconds to wait for PowerState.
  --boot-check                   After power-on, verify OS ping/SSH.
  --os-host HOST                 OS hostname/IP for single-host boot-check.
  --os-host-map FILE             Map BMC hostnames to OS hostnames.
""",

    "rf power bringup": r"""
NAME
  rf power bringup - bus-bar power-on workflow

DESCRIPTION
  Waits for the BMC/Redfish service to answer, POSTs host power-on, then waits
  for PowerState=On unless --no-wait is used. Add --boot-check to verify the OS.

OPTIONS
  --confirm                      Optional for bringup; not required for plain power-on.
  --dry-run                      Show intended actions without POSTing.
  --bmc-timeout N                Max seconds to wait for BMC/Redfish first.
  --bmc-interval N               Seconds between BMC probes.
  --no-wait                      Skip PowerState=On polling after power-on.
  --wait-timeout N               Max seconds to wait for PowerState=On.
  --boot-check                   Verify OS ping/SSH after PowerState=On.
  --boot-timeout N               Max seconds for OS boot-check.
  --os-host HOST                 OS hostname/IP for a single host.
  --os-host-map FILE             Map BMC hostnames to OS hostnames.

COLUMNS
  command_status                Overall workflow result.
  bmc_wait_status               Whether BMC/Redfish became reachable before power-on.
  power_action_status           Whether ComputerSystem.Reset succeeded.
  power_wait_status             Whether the desired host PowerState was reached.
  boot_check_status             Whether optional OS reachability checks passed.
  host_power_state_before       Redfish PowerState before the action.
  host_power_state_after        Redfish PowerState immediately after the action.
  host_power_state              Redfish PowerState observed during wait/check phases.
  os_ping_status                OS ping check result when boot-check is enabled.
  os_ssh_status                 OS SSH TCP check result when boot-check is enabled.

BULK OUTPUT OPTIONS
  --summary-only                 Keep bringup output to the high-signal status columns.
  --failed-only                  Show only hosts that failed the workflow.
  --ok-only                      Show only hosts that completed the workflow.
  --sort FIELD                   Sort by a visible column, such as command_status, host_power_state, or os_host.
""",

    "rf power off": r"""
NAME
  rf power off - power off the host/server

OPTIONS
  --confirm                      Actually POST the action.
  --dry-run                      Show reset_action_path/payload only.
  --force                        Use ForceOff instead of GracefulShutdown.
""",

    "rf power cycle": r"""
NAME
  rf power cycle - force restart the host/server
""",

    "rf power reset": r"""
NAME
  rf power reset - force restart the host/server
""",

    "rf power graceful-restart": r"""
NAME
  rf power graceful-restart - graceful host/server restart
""",

    "rf power wait": r"""
NAME
  rf power wait - wait for PowerState On or Off

OPTIONS
  --state On|Off                 Desired PowerState. Default: On.
  --timeout N                    Max seconds to wait.
  --interval N                   Seconds between polls.

COLUMNS
  command_status                Whether the wait completed.
  desired_state                 Requested Redfish PowerState.
  host_power_state              Last observed Redfish PowerState.
  wait_attempts                 Number of Redfish poll attempts.
""",

    "rf power boot-check": r"""
NAME
  rf power boot-check - verify host power and OS reachability

OPTIONS
  --timeout N                    Max seconds to wait.
  --interval N                   Seconds between attempts.
  --probe-timeout N              Timeout for each ping/TCP probe.
  --ping                         Require ping. Default is ping + SSH if neither selected.
  --ssh                          Require SSH TCP port. Default is ping + SSH if neither selected.
  --ssh-port N                   SSH TCP port. Default: 22.
  --os-host HOST                 OS hostname/IP for one host.
  --os-host-map FILE             Multi-host mapping: bmc,os-host or bmc=os-host.
  --os-host-prefix TEXT          Prefix applied to BMC host when deriving OS host.
  --os-host-suffix TEXT          Suffix applied to BMC host when deriving OS host.

COLUMNS
  command_status                Whether the OS reachability check completed.
  host_power_state              Last observed Redfish PowerState.
  os_ping_status                Ping result label.
  os_ssh_status                 SSH TCP probe result label.
  boot_attempts                 Number of boot-check attempts.
""",

    "rf bmc": r"""
NAME
  rf bmc - BMC/Manager controls

DESCRIPTION
  BMC-side actions through Redfish Manager.Reset. This is different from host
  power and should stay mentally separated unless you enjoy avoidable chaos.

SUBCOMMANDS
  reboot                         Reboot the BMC/Manager.
  wait-online                    Poll /redfish/v1 until the BMC is reachable.
""",

    "rf bmc reboot": r"""
NAME
  rf bmc reboot - reboot the BMC/Manager

OPTIONS
  --confirm                      Actually POST the reboot.
  --dry-run                      Show action path/payload without POSTing.
  --reset-type TYPE              Manager ResetType. Default: ForceRestart.
  --target-path PATH             Override Manager.Reset target path.
""",

    "rf bmc wait-online": r"""
NAME
  rf bmc wait-online - wait for BMC Redfish to answer

OPTIONS
  --timeout N                    Max seconds to wait.
  --interval N                   Seconds between polls.
  --require-offline              Require it to go offline first, avoiding false positives.
""",

    "rf identify": r"""
NAME
  rf identify - locator/identify LED controls

SUBCOMMANDS
  probe                          Discover/test which locator property works.
  status                         Read current locator state without changing it.
  on                             Turn locator LED on.
  blink                          Blink locator LED when supported.
  off                            Turn locator LED off.

OPTIONS
  --scope chassis|system|both    Resource scope. Default: chassis.
  --identify-method auto|location|indicator|legacy
                                  Choose auto probe/cache, LocationIndicatorActive, IndicatorLED, or OpenBMC legacy Asserted.
  --no-identify-cache            Disable identify compatibility cache for this run.
  --dry-run                      Show resource path/payload without PATCHing.
  --duration N                   Leave on/blink for N seconds, then turn off.

PROBE OPTIONS
  --try-patch                    Test candidate properties with PATCH.
  --include-missing              Test common properties even when GET does not advertise them.
  --no-restore                   Do not restore previous locator state after a successful probe.
  --no-legacy                    Skip the older OpenBMC /xyz LED group check.

NOTES
  Default method is auto. Auto uses the compatibility cache first, then runs a controlled probe and caches what worked.
  LocationIndicatorActive and legacy Asserted are boolean, so blink may become steady-on on platforms that lack IndicatorLED=Blinking.
""",



    "rf identify probe": r"""
NAME
  rf identify probe - discover/test locator LED compatibility

SYNOPSIS
  %(prog)s -H HOST rf identify probe [--scope chassis|system|both] [--try-patch]

OPTIONS
  --scope chassis|system|both    Inspect systems, chassis, or both. Default: both.
  --try-patch                    Actually PATCH candidates to prove what works.
  --include-missing              With --try-patch, test LocationIndicatorActive/IndicatorLED even if absent from GET.
  --no-restore                   Leave successful probe state in place instead of restoring previous value.
  --no-legacy                    Skip the older OpenBMC /xyz LED group check.

NOTES
  Discovery-only mode is safe and reads every Systems/Chassis member.
  --try-patch is the proof mode: it tests candidate payloads and restores the prior
  value unless --no-restore is set.
""",

    "rf identify status": r"""
NAME
  rf identify status - read locator LED state without changing it

SYNOPSIS
  %(prog)s -H HOST rf identify status [--scope chassis|system|both] [--no-legacy]
""",

    "rf identify on": r"""
NAME
  rf identify on - turn locator LED on

OPTIONS
  --identify-method auto|location|indicator|legacy
  --no-identify-cache
""",

    "rf identify blink": r"""
NAME
  rf identify blink - blink locator LED
""",

    "rf identify off": r"""
NAME
  rf identify off - turn locator LED off
""",

    "plan": r"""
NAME
  plan - repeatable workflow command group

SUBCOMMANDS
  create                         Write a starter plan JSON file.
  validate                       Validate plan schema without touching hosts.
  render                         Expand a plan per host and show manual commands.
  actions                        List/show supported plan actions.
  apply                          Apply a plan to one or many hosts.
""",

    "plan create": r"""
NAME
  plan create - create a starter plan file

OPTIONS
  --out FILE                     Output file. Default: examples/plan-new.json.
""",

    "plan validate": r"""
NAME
  plan validate - validate a plan JSON file

OPTIONS
  --plan FILE                    Plan JSON file to validate.
""",

    "plan render": r"""
NAME
  plan render - expand a plan without executing it

DESCRIPTION
  Expands macros per host and shows manual_cmd for each step. This is the clean
  way to see what a plan would do before actually doing it.

OPTIONS
  --plan FILE                    Plan JSON to render.
  --out FILE                     Optional rendered output file.
  --cmd-full                     Do not truncate manual_cmd in table output.
  --cmd-max N                    Max manual_cmd width in table output.
""",

    "plan actions": r"""
NAME
  plan actions - inspect supported plan actions

SUBCOMMANDS
  list                           List action names, required fields, and manual equivalents.
  show                           Show one action in detail.

SUPPORTED ACTIONS
  rf-info                        Redfish ServiceRoot/Manager/UpdateService basics.
  rf-firmware-list               Firmware inventory summary.
  rf-logs                        Redfish log pull with optional filters.
  rf-hardware                    Hardware inventory or compact hardware summary.
  rf-boot-order                  Read or adjust boot order.
  rf-power                       Host/server power state and reset actions.
  rf-power-bringup               Wait for BMC, power on, then wait for PowerState=On.
  rf-power-wait                  Wait for host PowerState On/Off.
  rf-power-boot-check            Verify host power and OS ping/SSH reachability.
  rf-bmc-reboot                  Reboot the BMC/Manager.
  rf-bmc-wait-online             Wait for the BMC Redfish service to answer.
  rf-identify                    Set locator/identify LED state, optionally with duration.
  rf-firmware-update             Guarded firmware update using file upload or image URI.
  cmd-snap                       Run SSH commands and capture snap output.
  fetch                          Cache/download a file for later plan steps.

NOTE
  The live source of truth is: %(prog)s plan actions list
""",

    "plan actions list": r"""
NAME
  plan actions list - list supported plan actions
""",

    "plan actions show": r"""
NAME
  plan actions show - show one plan action schema

OPTIONS
  --action NAME                  Action name to show.
""",

    "plan apply": r"""
NAME
  plan apply - run a plan against target hosts

OPTIONS
  --plan FILE                    Plan JSON file.
  --dry-run                      Validate/render without remote changes.
  --resume                       Resume from recorded checkpoints when artifacts are enabled.
""",
}


EXAMPLES: Dict[str, str] = {
    "quickstart": r"""
EXAMPLES
  First checks:
    %(prog)s --version
    %(prog)s doctor
    %(prog)s --hosts-file examples/bmcs.txt -p 10 doctor

  Run one action across many BMCs:
    %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power state
  %(prog)s --hosts-file examples/bmcs.txt -p 20 rf health --output-dir health-bundle
    %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power state --summary-only --sort host_power_state
    %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power state --failed-only
    %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power bringup
    %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power bringup --summary-only --failed-only
    %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power bringup --boot-check --os-host-map examples/os-host-map.txt

  Console/SOL:
    %(prog)s -H bmc01.example.net console sol-probe
    %(prog)s -H bmc01.example.net console sol-capture --seconds 120 --send-enter --output-dir sol-logs
    %(prog)s -H bmc01.example.net console sol-send --send-key f11 --seconds 10

  Inventory and logs:
    %(prog)s -H bmc01.example.net rf info
    %(prog)s -H bmc01.example.net rf firmware list
    %(prog)s -H bmc01.example.net rf hardware --mode full
    %(prog)s -H bmc01.example.net rf logs --since 24h --last 50

  Plans:
    %(prog)s plan actions list
    %(prog)s plan actions show --action rf-power-bringup
    %(prog)s --hosts-file examples/bmcs.txt plan render --plan examples/plan-power-bringup.json --cmd-full
    %(prog)s --hosts-file examples/bmcs.txt -p 10 plan apply --plan examples/plan-power-bringup.json

  Saved output:
    %(prog)s --write-artifacts --artifacts-root ./runs --hosts-file examples/bmcs.txt rf info
    %(prog)s --log-events --artifacts-root ./debug-runs --hosts-file examples/bmcs.txt rf logs
""",


    "console": r"""
NAME
  console - live Serial-over-LAN helpers

DESCRIPTION
  Tools for interactive host serial console access and capture. Supports the
  common OpenBMC direct SSH SOL port 2200 path and the BMC shell
  obmc-console-client path over SSH port 22.

SUBCOMMANDS
  sol                            Interactively attach to one host console.
  sol-probe                      Probe SOL transport reachability.
  sol-capture                    Capture console output to per-host logs.
  sol-send                       Send text/keys and capture the response.
  sol-watch                      Capture SOL and detect live patterns.
  sol-replay                     Replay timestamped SOL logs.
  kvm-info                       Discover likely graphical KVM/websocket endpoints.

COMMON OPTIONS
  --sol-method auto|ssh2200|obmc-console-client
  --sol-port N                   Direct SOL SSH port. Default: 2200.
  --sol-ssh-port N               BMC shell SSH port. Default: 22.
  --sol-console-command CMD      Default: obmc-console-client.
  --sol-connect-timeout N        Authentication/attach timeout.
""",

    "console sol": r"""
NAME
  console sol - interactive SOL attach

DESCRIPTION
  Attach your terminal to exactly one host's live serial console. This is for
  hands-on BIOS/POST interaction, not batch reporting.

EXITS
  Use the SSH escape '~.' on a fresh line to disconnect.
""",

    "console sol-probe": r"""
NAME
  console sol-probe - discover usable SOL transport

OPTIONS
  --port-timeout N               TCP probe timeout.
  --try-auth                     Attach briefly to verify credentials and console behavior.
  --auth-seconds N               Seconds to keep auth test attached.
""",

    "console sol-capture": r"""
NAME
  console sol-capture - capture SOL output to logs

OPTIONS
  --seconds N                    Capture duration.
  --idle-timeout N               Stop after N quiet seconds.
  --output-dir DIR               Save logs here.
  --title NAME                   Filename title.
  --send-enter                   Send Enter after attach.
  --send-text TEXT               Send raw text. Repeatable.
  --send-line TEXT               Send text plus Enter. Repeatable.
  --send-key KEY                 Send key: enter, esc, tab, ctrl-c, arrows, f1-f12.
  --timestamp-lines              Prefix captured lines with local timestamps.
  --strip-ansi                   Remove ANSI escape sequences.
  --print-output                 Include captured text in stdout too.
""",

    "console sol-send": r"""
NAME
  console sol-send - send text/keys to SOL

DESCRIPTION
  Opens SOL, sends requested input, captures the immediate response, then exits.
  Useful for poking BIOS menus or sending Enter during boot without camping in
  an interactive terminal like some kind of rack goblin.
""",

    "console sol-watch": r"""
NAME
  console sol-watch - watch SOL for live patterns

DESCRIPTION
  Captures SOL output like sol-capture, but also watches for regex or literal
  patterns such as panic, fail, error, or setup prompts. Logs are still saved.

OPTIONS
  --pattern REGEX                Pattern to detect. Repeatable.
  --fixed-string                 Treat patterns as literal text.
  --case-sensitive               Disable default case-insensitive matching.
  --print-matches                Print matched lines to stderr as they happen.
  --stop-on-match                Stop capture after first match.
  --fail-on-pattern              Return failed status if a pattern matches.
""",

    "console sol-replay": r"""
NAME
  console sol-replay - replay a saved SOL log

DESCRIPTION
  Replays a captured SOL log. If lines were captured with --timestamp-lines,
  replay uses those timestamps for approximate timing. Useful for watching POST
  or firmware-update behavior again without summoning the rack gremlin twice.

OPTIONS
  --speed N                      Replay speed multiplier.
  --max-delay N                  Clamp delay between lines.
  --no-timing                    Print immediately.
  --strip-timestamps             Hide leading ISO timestamps while replaying.
""",

    "config": r"""
EXAMPLES
  %(prog)s config show
  %(prog)s config validate
  %(prog)s config views --action-key rf.hardware.dimms
  %(prog)s config action-key rf hardware --mode dimms --view compact
""",

    "console kvm-info": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net console kvm-info
  %(prog)s --hosts-file examples/bmcs.txt -p 10 console kvm-info --format csv --output kvm-info.csv
""",

    "doctor": r"""
EXAMPLES
  %(prog)s doctor
  %(prog)s --hosts-file examples/bmcs.txt -p 10 doctor
""",

    "init-config": r"""
EXAMPLES
  %(prog)s init-config --force --rf-user root --rf-pass '<pass>' --ssh-user root --ssh-pass '<pass>'
""",

    "fetch": r"""
EXAMPLES
  %(prog)s fetch --source https://example.net/fw.bin --alias bmc.bin --sha256 <hash>
  %(prog)s fetch --source ./local/fw.bin --alias bmc.bin
""",

    "cmd": r"""
EXAMPLES
  %(prog)s --hosts-file examples/bmcs.txt -p 10 cmd run --cmd 'whoami'
  %(prog)s --write-artifacts --hosts-file examples/bmcs.txt -p 10 cmd snap --title whoami --cmd 'whoami'
""",

    "cmd snap": r"""
EXAMPLES
  %(prog)s --write-artifacts -H bmc01.example.net cmd snap --title debug --cmd 'uptime' --cmd 'dmesg | tail'
  %(prog)s --write-artifacts --hosts-file examples/bmcs.txt -p 10 cmd snap --title bios --cmd 'dmidecode -t bios'
""",

    "rf": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net rf info
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power state
  %(prog)s --hosts-file examples/bmcs.txt -p 20 rf health --output-dir health-bundle
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power bringup
  %(prog)s -H bmc01.example.net rf identify blink
""",

    "rf info": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net rf info
  %(prog)s -H bmc01.example.net rf info --json
""",


    "rf firmware": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net rf firmware preflight --file ./image.zip --component bios --check-sol
  %(prog)s -H bmc01.example.net rf firmware compat list
  %(prog)s -H bmc01.example.net rf firmware compat probe --file ./image.zip --component bios --save
  %(prog)s -H bmc01.example.net rf firmware list
  %(prog)s -H bmc01.example.net rf firmware targets
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf firmware summary
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf firmware compare --component bios
  %(prog)s -H bmc01.example.net rf firmware update-info
  %(prog)s -H bmc01.example.net rf firmware task list --active-only
  %(prog)s -H bmc01.example.net rf firmware update --file ./image.zip --component bios --dry-run
  %(prog)s -H bmc01.example.net rf firmware update --file ./image.zip --component bios --confirm --wait-task --snapshot-before --snapshot-after
  %(prog)s --hosts-file examples/bmcs.txt -p 6 rf firmware update --file ./image.zip --component bios --confirm --wait-task --progress-interval 10
  %(prog)s -H bmc01.example.net rf firmware update --file ./image.zip --component bios --confirm --wait-task --watch-sol --sol-log-dir sol-logs
  %(prog)s -H bmc01.example.net rf firmware update --file ./image.zip --component bios --confirm --wait-task --watch-sol --fail-on-sol-pattern 'panic|Machine Check|fatal'
  %(prog)s --hosts-file examples/bmcs.txt -p 6 rf firmware update --file ./image.zip --component bios --confirm --wait-task --resume --checkpoint-file bios-wave1.json
""",

    "rf firmware summary": r"""
EXAMPLES
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf firmware summary
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf firmware summary --component bios --component bmc
""",

    "rf firmware compare": r"""
EXAMPLES
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf firmware compare
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf firmware compare --component bios --baseline-host bmc01
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf firmware compare --show-matches --format csv
""",

    "rf firmware update-info": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net rf firmware update-info
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf firmware update-info --summary-only
""",

    "rf firmware targets": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net rf firmware targets
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf firmware targets --summary-only
""",

    "console": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net console sol-probe
  %(prog)s -H bmc01.example.net console sol-probe --try-auth
  %(prog)s -H bmc01.example.net console sol-capture --seconds 120 --send-enter --output-dir sol-logs
  %(prog)s -H bmc01.example.net console sol-send --send-key f11 --seconds 10
  %(prog)s -H bmc01.example.net console sol-watch --pattern 'panic|error|fail' --seconds 300 --print-matches
  %(prog)s -H bmc01.example.net console sol-replay sol-logs/bmc01-firmware-sol-20260516-120000.sol.log --speed 2
  %(prog)s -H bmc01.example.net console sol
""",

    "console sol-capture": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net console sol-capture --seconds 300 --send-enter --timestamp-lines
  %(prog)s --hosts-file examples/bmcs.txt -p 10 console sol-capture --seconds 60 --output-dir sol-logs
""",

    "console sol-send": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net console sol-send --send-key f11 --seconds 10
  %(prog)s -H bmc01.example.net console sol-send --send-line 'boot' --seconds 5 --print-output
""",

    "console sol-watch": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net console sol-watch --pattern 'panic|error|fail' --seconds 300 --print-matches
  %(prog)s --hosts-file examples/bmcs.txt -p 10 console sol-watch --pattern 'Press F11' --fixed-string --stop-on-match
""",

    "console sol-replay": r"""
EXAMPLES
  %(prog)s console sol-replay sol-logs/bmc01-firmware-sol-20260516-120000.sol.log --speed 2
  %(prog)s console sol-replay sol-logs/bmc01-firmware-sol-20260516-120000.sol.log --no-timing --strip-timestamps
""",

    "rf firmware update": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net rf firmware update --file ./image.zip --component bmc --dry-run
  %(prog)s -H bmc01.example.net rf firmware update --file ./image.zip --component bios --confirm --wait-task --snapshot-before --snapshot-after
  %(prog)s --hosts-file examples/bmcs.txt -p 6 rf firmware update --file ./image.zip --component bios --confirm --wait-task --progress-interval 10
  %(prog)s -H bmc01.example.net rf firmware update --file ./image.zip --component bios --confirm --wait-task --watch-sol --sol-log-dir sol-logs
  %(prog)s -H bmc01.example.net rf firmware update --file ./image.zip --component bios --confirm --wait-task --watch-sol --fail-on-sol-pattern 'panic|Machine Check|fatal'
  %(prog)s --hosts-file examples/bmcs.txt -p 6 rf firmware update --file ./image.zip --component bios --confirm --wait-task --resume --checkpoint-file bios-wave1.json
  %(prog)s -H bmc01.example.net rf firmware update --file ./image.zip --component bmc --confirm --wait-task --bmc-wait-online --snapshot-before --snapshot-after
  %(prog)s -H bmc01.example.net rf firmware update --file ./image.zip --component bios --confirm --wait-task --post-check-version WNIV6425
  %(prog)s -H bmc01.example.net rf firmware update --file ./image.zip --method multipart --component hpm-fpga --confirm --wait-task
  %(prog)s -H bmc01.example.net rf firmware update --file ./image.zip --component bios --confirm --target-format related-uri
  %(prog)s -H bmc01.example.net rf firmware update --file ./image.zip --component retimer --sha256 <sha256> --dry-run
""",

    "rf firmware task": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net rf firmware task list
  %(prog)s -H bmc01.example.net rf firmware task list --active-only
  %(prog)s -H bmc01.example.net rf firmware task watch --latest
  %(prog)s -H bmc01.example.net rf firmware task watch --task-uri /redfish/v1/TaskService/Tasks/1
""",

    "rf firmware task list": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net rf firmware task list --limit 10
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf firmware task list --active-only --summary-only
""",

    "rf firmware task watch": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net rf firmware task watch --latest --task-timeout 1800
  %(prog)s -H bmc01.example.net rf firmware task watch --task-uri /redfish/v1/TaskService/Tasks/1
""",


    "rf health": r"""
NAME
  rf health - one-pass Redfish health summary and report bundle

DESCRIPTION
  Runs a practical health sweep per host: BMC info, power state, firmware
  summary, and hardware health-check. Optional flags can add BMC logs, SOL probe,
  and KVM discovery. Use --output-dir to save summary.csv, summary.json, and
  per-host JSON/text reports.

OPTIONS
  --output-dir DIR               Write health bundle files.
  --expect-fans N                Fail if discovered fan count != N.
  --fan-min-rpm RPM              Fail any fan below this RPM.
  --expect-psus N                Fail if discovered PSU count != N.
  --temp-max-c N                 Fail sensors at/above this Celsius value.
  --hardware-fail-on-warning     Treat Warning/Degraded hardware as failed.
  --include-logs                 Include BMC log count/severity summary.
  --include-console              Include SOL probe status.
  --include-kvm                  Include KVM/websocket discovery status.
  --skip-info                    Skip BMC info.
  --skip-firmware                Skip firmware summary.
  --skip-hardware                Skip hardware health.
  --skip-power                   Skip power state.
""",

    "rf logs": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net rf logs --since 24h --last 50
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf logs --severity Critical --format table
""",

    "rf hardware": r"""
EXAMPLES
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf hardware --mode summary
  %(prog)s -H bmc01.example.net rf hardware --mode full
  %(prog)s -H bmc01.example.net rf hardware --mode dimms
  %(prog)s -H bmc01.example.net rf hardware --mode dimms --full-info
  %(prog)s -H bmc01.example.net rf hardware --expect cpu=2,dimm=32
  %(prog)s -H bmc01.example.net rf hardware --only dimm --match 100-0000
""",

    "rf collect": r"""
EXAMPLES
  %(prog)s --hosts-file examples/bmcs.txt -p 12 rf collect --consolidated --format table
  %(prog)s --hosts-file examples/bmcs.txt -p 12 rf collect --skip-logs --format json
""",

    "rf boot": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net rf boot options
  %(prog)s -H bmc01.example.net rf boot order --get
  %(prog)s -H bmc01.example.net rf boot order --set-first-match "M.2"
  %(prog)s -H bmc01.example.net rf boot once --target Pxe --mode UEFI
""",

    "rf power": r"""
EXAMPLES
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power state
  %(prog)s --hosts-file examples/bmcs.txt -p 20 rf health --output-dir health-bundle
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power state --summary-only --sort host_power_state
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power state --failed-only
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power on --dry-run
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power on
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power bringup --boot-check --os-host-map examples/os-host-map.txt
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power wait --state On --timeout 300
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power boot-check --os-host-map examples/os-host-map.txt
""",

    "rf power on": r"""
EXAMPLES
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power on --wait-bmc
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power on --wait-bmc --wait --boot-check --os-host-map examples/os-host-map.txt
""",

    "rf power bringup": r"""
EXAMPLES
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power bringup
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power bringup --summary-only --failed-only
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power bringup --boot-check --os-host-map examples/os-host-map.txt
  %(prog)s -H bmc01.example.net rf power bringup --boot-check --os-host server01.example.net
""",

    "rf power wait": r"""
EXAMPLES
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power wait --state On --timeout 300 --interval 5
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power wait --state Off --timeout 180
""",

    "rf power boot-check": r"""
EXAMPLES
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf power boot-check --os-host-map examples/os-host-map.txt
  %(prog)s -H bmc01.example.net rf power boot-check --os-host server01.example.net --ping --ssh --timeout 600
""",

    "rf bmc": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net rf bmc reboot --dry-run
  %(prog)s -H bmc01.example.net rf bmc reboot --confirm
  %(prog)s -H bmc01.example.net rf bmc wait-online --require-offline --timeout 180
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf bmc wait-online --timeout 180
""",

    "rf identify": r"""
EXAMPLES
  %(prog)s -H bmc01.example.net rf identify probe --json
  %(prog)s -H bmc01.example.net rf identify probe --try-patch --include-missing --json
  %(prog)s -H bmc01.example.net rf identify status --json
  %(prog)s -H bmc01.example.net rf identify on --identify-method auto --json
  %(prog)s -H bmc01.example.net rf identify blink --duration 60
  %(prog)s -H bmc01.example.net rf identify off --scope both
  %(prog)s --hosts-file examples/bmcs.txt -p 10 rf identify blink --dry-run
""",

    "plan": r"""
EXAMPLES
  %(prog)s plan actions list
  %(prog)s plan actions show --action rf-power-bringup
  %(prog)s --hosts-file examples/bmcs.txt plan render --plan examples/plan-power-bringup.json --cmd-full
  %(prog)s --hosts-file examples/bmcs.txt -p 10 plan apply --plan examples/plan-triage.json --resume
""",

    "plan render": r"""
EXAMPLES
  %(prog)s --hosts-file examples/bmcs.txt plan render --plan examples/plan-triage.json --format table
  %(prog)s --hosts-file examples/bmcs.txt plan render --plan examples/plan-power-bringup.json --cmd-full
""",

    "plan actions": r"""
EXAMPLES
  %(prog)s plan actions list
  %(prog)s plan actions show --action rf-power
  %(prog)s plan actions show --action rf-power-bringup
  %(prog)s plan actions show --action rf-firmware-update
  %(prog)s plan actions show --action rf-identify
""",

    "plan apply": r"""
EXAMPLES
  %(prog)s --hosts-file examples/bmcs.txt -p 10 plan apply --plan examples/plan-triage.json --resume
  %(prog)s --hosts-file examples/bmcs.txt -p 10 plan apply --plan examples/plan-power-bringup.json --dry-run
""",
}


# Renders render without leaking extra details to callers.
def render(key: str, prog: str, with_examples: bool = False) -> str:
    txt = HELP.get(key) or HELP.get("quickstart", "No help available.")
    body = _fmt(prog, txt).strip()
    if with_examples:
        ex = EXAMPLES.get(key) or (EXAMPLES.get("quickstart") if key == "quickstart" else "")
        if ex:
            body = body + "\n\n" + _fmt(prog, ex).strip()
    title = "obmc — help" if key == "quickstart" else f"{key} — help"
    return _hdr(title) + body + "\n"


# Applies print cmd help without leaking extra details to callers.
def print_cmd_help(cmd: str, prog: str, with_examples: bool = False) -> None:
    print(render(cmd, prog, with_examples=with_examples), end="")


# Runs print quickstart without leaking extra details to callers.
def print_quickstart(prog: str, with_examples: bool = False) -> None:
    print(render("quickstart", prog, with_examples=with_examples), end="")


# Prepares resolve help key without leaking extra details to callers.
def resolve_help_key(argv: List[str], keys: List[str]) -> Optional[str]:
    """Pick the longest matching help key from argv tokens."""
    toks = [t for t in argv[1:] if t not in ("help", "--with-examples")]
    best: Optional[Tuple[int, int, str]] = None
    key_parts = [(k, k.split()) for k in keys]
    for i in range(len(toks)):
        for k, parts in key_parts:
            if i + len(parts) > len(toks):
                continue
            if toks[i : i + len(parts)] == parts:
                cand = (len(parts), i, k)
                if best is None or cand[0] > best[0]:
                    best = cand
    return best[2] if best else None


# Applies maybe contextual help anywhere without leaking extra details to callers.
def maybe_contextual_help_anywhere(argv: List[str], keys: List[str]) -> bool:
    """Print contextual help when token 'help' appears anywhere."""
    tail = [a.lower() for a in argv[1:]]
    with_examples = "--with-examples" in tail
    if "help" not in tail:
        return False
    key = resolve_help_key([argv[0]] + tail, keys) or resolve_help_key(argv, keys)
    if key:
        print_cmd_help(key, prog=argv[0], with_examples=with_examples)
        return True
    print_quickstart(prog=argv[0], with_examples=with_examples)
    return True


# Runs maybe contextual help without leaking extra details to callers.
def maybe_contextual_help(argv: List[str], keys: List[str]) -> bool:
    return maybe_contextual_help_anywhere(argv, keys)


# Writes print all help without leaking extra details to callers.
def print_all_help(prog: str, keys: List[str], with_examples: bool = False) -> None:
    print_quickstart(prog, with_examples=with_examples)
    print()
    seen = set()
    for k in keys:
        if k in seen or k == "quickstart" or k not in HELP:
            continue
        seen.add(k)
        print_cmd_help(k, prog, with_examples=with_examples)
        print()

# Internal namespace for this section.
helptext = SimpleNamespace(
    EXAMPLES=EXAMPLES,
    HELP=HELP,
    _fmt=_fmt,
    _hdr=_hdr,
    maybe_contextual_help=maybe_contextual_help,
    maybe_contextual_help_anywhere=maybe_contextual_help_anywhere,
    print_all_help=print_all_help,
    print_cmd_help=print_cmd_help,
    print_quickstart=print_quickstart,
    render=render,
    resolve_help_key=resolve_help_key
)

# =============================================================================
# Section: Reporting helpers
# =============================================================================

"""Run + host reporting helpers.

why: you want a quick "what happened today" answer without grepping 50 files.
"""

import csv
import datetime as dt
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence


# Handles now iso without leaking extra details to callers.
def now_iso() -> str:
    return dt.datetime.now().isoformat(timespec="seconds")


# Groups step metric state and behavior behind a small interface.
@dataclass
class StepMetric:
    action: str
    ok: bool
    started: str
    finished: str
    duration_s: float
    error: str = ""


# Groups host report state and behavior behind a small interface.
@dataclass
class HostReport:
    host: str
    serial: str = ""
    ok: bool = True
    exit_code: int = 0
    started: str = ""
    finished: str = ""
    duration_s: float = 0.0
    warnings: List[str] = field(default_factory=list)
    steps: List[StepMetric] = field(default_factory=list)

    # Formats to dict without leaking extra details to callers.
    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "serial": self.serial,
            "ok": self.ok,
            "exit_code": self.exit_code,
            "started": self.started,
            "finished": self.finished,
            "duration_s": round(self.duration_s, 3),
            "warnings": self.warnings,
            "steps": [s.__dict__ for s in self.steps],
        }


# Groups run report state and behavior behind a small interface.
@dataclass
class RunReport:
    run_started: str = field(default_factory=now_iso)
    run_finished: str = ""
    duration_s: float = 0.0
    command: str = ""
    format: str = "table"
    host_reports: List[HostReport] = field(default_factory=list)

    # Maps finalize without leaking extra details to callers.
    def finalize(self) -> None:
        if not self.run_finished:
            self.run_finished = now_iso()
        try:
            s0 = dt.datetime.fromisoformat(self.run_started)
            s1 = dt.datetime.fromisoformat(self.run_finished)
            self.duration_s = (s1 - s0).total_seconds()
        except Exception:
            pass

    # Loads summary rows without leaking extra details to callers.
    def summary_rows(self) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        for hr in self.host_reports:
            rows.append(
                {
                    "host": hr.host,
                    "serial": hr.serial,
                    "ok": hr.ok,
                    "exit_code": hr.exit_code,
                    "duration_s": round(hr.duration_s, 3),
                    "warnings": "; ".join(hr.warnings),
                }
            )
        return rows

    # Renders stats without leaking extra details to callers.
    def stats(self) -> Dict[str, Any]:
        durs = [h.duration_s for h in self.host_reports if h.duration_s is not None]
        ok_cnt = sum(1 for h in self.host_reports if h.ok)
        bad_cnt = len(self.host_reports) - ok_cnt
        out: Dict[str, Any] = {
            "hosts_total": len(self.host_reports),
            "hosts_ok": ok_cnt,
            "hosts_bad": bad_cnt,
            "run_started": self.run_started,
            "run_finished": self.run_finished,
            "run_duration_s": round(self.duration_s, 3),
        }
        if durs:
            d = sorted(durs)
            out.update(
                {
                    "host_duration_avg_s": round(sum(durs) / len(durs), 3),
                    "host_duration_p50_s": round(float(d[len(d) // 2]), 3),
                    "host_duration_max_s": round(max(durs), 3),
                }
            )
        return out

    # Formats to dict without leaking extra details to callers. (RunReport.to_dict)
    def to_dict(self) -> Dict[str, Any]:
        self.finalize()
        return {"stats": self.stats(), "hosts": [h.to_dict() for h in self.host_reports]}


# Writes write json data without making callers handle file plumbing.
def write_json(path: str, obj: Any) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2)


# Writes write csv data without making callers handle file plumbing.
def write_csv(path: str, rows: Sequence[Dict[str, Any]]) -> None:
    rows = list(rows)
    if not rows:
        return
    fieldnames = list(rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in rows:
            w.writerow(r)

# Internal namespace for this section.
rpt = SimpleNamespace(
    HostReport=HostReport,
    RunReport=RunReport,
    StepMetric=StepMetric,
    now_iso=now_iso,
    write_csv=write_csv,
    write_json=write_json
)

# =============================================================================
# Section: Core library helpers
# =============================================================================
"""
Core library helpers for the CLI.

Design goals:
- API-first (Redfish) for compatibility + speed.
- SSH/IPMI only when the API can't do it.
- Per-host artifacts so we can prove what happened later (and blame the right thing).
"""
import argparse
import sys
import io
import base64
import configparser
import csv
import datetime as dt
import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import time
import threading
import urllib.error
import urllib.parse
import urllib.request
import http.client
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Groups arg cell state and behavior behind a small interface.
class _ArgCell:
    """Tiny mutable cell to share CLI toggles across modules.

    why: some helpers (table/csv formatting) need access to a couple CLI toggles.
    """

    # Sets up _ArgCell with the defaults its callers expect.
    def __init__(self, value: object) -> None:
        self.value = value


_ARGS_NO_FLATTEN = _ArgCell(False)
_ARGS_COLUMNS = _ArgCell("")
_ARGS_VIEW = _ArgCell("full")
_ARGS_ACTION_KEY = _ArgCell("global")
_ARGS_VIEW_CONFIG = _ArgCell({})
_ARGS_HIDE_EMPTY_COLUMNS = _ArgCell(True)



try:
    import pexpect
    HAVE_PEXPECT = True
except Exception:
    HAVE_PEXPECT = False

try:
    from PIL import Image, ImageDraw, ImageFont
    HAVE_PIL = True
except Exception:
    HAVE_PIL = False


EC_OK = 0
EC_FAIL = 1
EC_USAGE = 2
EC_NET = 3
EC_AUTH = 4
EC_REDFISH = 5
EC_SSH = 6
EC_IPMI = 7
EC_TIMEOUT = 8
EC_VALID = 9
EC_PARTIAL = 10
EC_STOPPED = 12
EC_BACKGROUND = 13
EC_INT = 130

DEBUG = False
DEBUG_HTTP = False


OBMC_TARBALL = "obmc"
OBMC_VERSION = "44"
OBMC_SEMVER = "1.0.0"

# Toggles regular debug output for noisy troubleshooting runs.
def set_debug(enabled: bool) -> None:
    """Toggle debug output.

    why: sometimes you need receipts (URLs, commands, stack traces) without drowning normal runs.
    """
    global DEBUG
    DEBUG = bool(enabled)


# Prints debug breadcrumbs when debug mode is enabled.
def dbg(msg: str) -> None:
    """Print debug info to stderr and artifacts (if enabled)."""
    if not DEBUG:
        return
    try:
        print(f"[DEBUG] {msg}", file=sys.stderr, flush=True)
    except Exception:
        pass
    if ART:
        try:
            ART.append_run_event({"event": "debug", "msg": msg})
        except Exception:
            pass



EXIT_CODE_MEANINGS = {
    EC_OK: "success",
    EC_FAIL: "one or more operations failed",
    EC_USAGE: "usage / argument error",
    EC_NET: "network error",
    EC_AUTH: "authentication error",
    EC_REDFISH: "Redfish API error",
    EC_SSH: "SSH error",
    EC_IPMI: "IPMI error",
    EC_TIMEOUT: "timeout",
    EC_VALID: "validation error",
    EC_PARTIAL: "partial success",
    EC_STOPPED: "stopped before all hosts were attempted",
    EC_BACKGROUND: "background job launch failure",
    EC_INT: "interrupted",
}

CONFIG_DEFAULT_PATH = os.path.expanduser("~/.obmc_api.ini")


# Toggles Redfish HTTP breadcrumbs without enabling full debug noise.
def set_debug_http(enabled: bool) -> None:
    """Toggle Redfish HTTP debug logging.

    why: sometimes you need to see the exact endpoints + status codes without printing every payload.
    """
    global DEBUG_HTTP
    DEBUG_HTTP = bool(enabled)


# Prints Redfish request breadcrumbs when HTTP debug is enabled.
def dbg_http(msg: str) -> None:
    """HTTP debug breadcrumbs (stderr + run events)."""
    if not DEBUG_HTTP:
        return
    try:
        print(f"[DEBUG-HTTP] {msg}", file=sys.stderr, flush=True)
    except Exception:
        pass
    if ART:
        try:
            ART.append_run_event({"event": "debug-http", "msg": msg})
        except Exception:
            pass

# Reads worst ec without leaking extra details to callers.
def worst_ec(a: int, b: int) -> int:
    """Return the more severe exit code for a batch.

    why: max() mostly works, but explicit ordering keeps partial/stopped cases readable
    and avoids a boring little exit-code goblin later.
    """
    order = {
        EC_OK: 0,
        EC_FAIL: 10,
        EC_USAGE: 20,
        EC_NET: 30,
        EC_AUTH: 40,
        EC_REDFISH: 50,
        EC_SSH: 60,
        EC_IPMI: 70,
        EC_TIMEOUT: 80,
        EC_VALID: 90,
        EC_PARTIAL: 100,
        EC_STOPPED: 110,
        EC_BACKGROUND: 120,
        EC_INT: 130,
    }
    return a if order.get(a, int(a)) >= order.get(b, int(b)) else b


# Formats exit code details for humans and scripts.
def exit_code_meaning(code: int) -> str:
    """Return a stable human-readable meaning for a CLI exit code."""
    return EXIT_CODE_MEANINGS.get(int(code), "unknown exit code")


# Handles have without leaking extra details to callers.
def have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


# Parses sanitize without leaking extra details to callers.
def sanitize(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", s).strip("-") or "unknown"


# Runs today bucket without leaking extra details to callers.
def today_bucket() -> str:
    return dt.datetime.now().strftime("%b-%d")


# Reads to rows without leaking extra details to callers.
def to_rows(data: Any) -> Tuple[List[str], List[Dict[str, Any]]]:
    if isinstance(data, dict):
        return list(data.keys()), [data]
    if isinstance(data, list) and (not data or isinstance(data[0], dict)):
        if not data:
            return ["value"], [{"value": ""}]
        if _looks_like_hw_health_rows(data):
            return _ordered_headers(data, _HW_HEALTH_CSV_PREF), data
        if _looks_like_hw_summary_rows(data):
            return _ordered_headers(data, _HW_SUMMARY_PREF), data
        if _looks_like_fan_rows(data):
            return _ordered_headers(data, _FAN_CSV_PREF), data
        if _looks_like_psu_rows(data):
            return _ordered_headers(data, _PSU_CSV_PREF), data
        if _looks_like_temp_rows(data):
            return _ordered_headers(data, _TEMP_CHECK_CSV_PREF), data
        if _looks_like_dimm_rows(data):
            return _ordered_headers(data, _DIMM_CSV_PREF), data
        if _looks_like_hw_rows(data):
            return _ordered_headers(data, _HW_CSV_PREF), data
        headers = sorted({k for r in data for k in r.keys()})
        return headers, data
    return ["value"], [{"value": str(data)}]


# Maps stringify cell without leaking extra details to callers.
def _stringify_cell(v: Any) -> Any:
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    try:
        return json.dumps(v, ensure_ascii=False)
    except Exception:
        return str(v)


# Maps flatten dict without leaking extra details to callers.
def flatten_dict(d: Dict[str, Any], prefix: str = "", sep: str = ".") -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in (d or {}).items():
        key = f"{prefix}{sep}{k}" if prefix else str(k)
        if isinstance(v, dict):
            out.update(flatten_dict(v, prefix=key, sep=sep))
        else:
            out[key] = _stringify_cell(v)
    return out


# Keeps maybe flatten for tabular without leaking extra details to callers.
def _maybe_flatten_for_tabular(fmt: str, data: Any, no_flatten: bool) -> Any:
    fmt = (fmt or "table").lower()
    if no_flatten:
        return data
    if fmt not in ("table", "csv"):
        return data
    if isinstance(data, dict):
        return flatten_dict(data)
    if isinstance(data, list) and (not data or isinstance(data[0], dict)):
        return [flatten_dict(r) for r in data]
    return data


# Stable view defaults used when a config file does not override a named view.
# These are intentionally boring and editable; init-config writes the same idea out.
BUILTIN_VIEW_COLUMNS = {
    "global:compact": "host,command_status,error",
    "self-test:compact": "suite,test,command_status,detail,error",
    "doctor:compact": "host,command_status,missing,pexpect,manager_fw,error",
    "rf.info:compact": "host,command_status,FirmwareVersion,ManagerFirmwareVersion,UpdateService.ServiceEnabled,PowerState,RedfishVersion,Model,Status.Health,Status.State,error",
    "rf.firmware.list:compact": "host,Id,Version,Updateable,Health,State,Ref,alias,error",
    "rf.firmware.targets:compact": "host,Id,Version,Updateable,Health,State,Ref,alias,error",
    "rf.firmware.update-info:compact": "host,command_status,update_service,service_enabled,simple_update_target,http_push_uri,multipart_http_push_uri,error",
    "rf.firmware.preflight:compact": "host,command_status,preflight_status,component,selected_update_method,selected_target_format,cache_status,file_ok,firmware_file_bytes,firmware_file_sha256,current_version,updateable,planned_targets,planned_target_formats,task_service_status,sol_status,error",
    "rf.firmware.compat.list:compact": "cache_scope,host,signature_key,component,update_method,target_format,source,updated_at,manager_firmware,system_model,error",
    "rf.firmware.compat.probe:compact": "host,command_status,component,selected_update_method,selected_target_format,cache_status,cache_saved,planned_target_formats,error",
    "rf.firmware.compat.clear:compact": "command_status,cache_file,removed_hosts,removed_signatures,removed_records,error",
    "rf.firmware.task.list:compact": "host,command_status,task_path,id,task_state,task_status,percent_complete,error",
    "rf.firmware.task.watch:compact": "host,command_status,task_path,id,task_state,task_status,percent_complete,error",
    "rf.firmware.update:compact": "host,command_status,update_method,http_status,task_path,bmc_wait_status,post_check_status,sol_command_status,sol_match_count,sol_matched_patterns,sol_first_match,sol_log_file,error",
    "rf.logs:compact": "host,Created,Severity,Message,Name,Id,error",
    "rf.hardware.summary:compact": "host,command_status,hardware_health,cpu_count,dimm_count,total_memory_gib,drive_count,nic_count,psu_count,fan_count,temp_count,error",
    "rf.hardware.dimms:compact": "Hostname,Id,Manufacturer,PartNumber,SerialNumber,CapacityGiB,OperatingSpeedMhz,State,Health,error",
    "rf.hardware.fans:compact": "Hostname,command_status,fan_check_status,Id,Name,fan_rpm,reading_units,fan_health,fan_state,reason,error",
    "rf.hardware.psus:compact": "Hostname,command_status,psu_check_status,Id,Name,psu_capacity_w,psu_output_w,psu_health,psu_state,reason,error",
    "rf.hardware.temps:compact": "Hostname,command_status,temp_check_status,Id,Name,celsius,temp_max_c,upper_nc,upper_cr,thermal_health,thermal_state,reason,error",
    "rf.hardware.thermal:compact": "Hostname,category,Id,Name,fan_rpm,celsius,fan_health,thermal_health,fan_state,thermal_state,error",
    "rf.hardware.health-check:compact": "Hostname,command_status,hardware_check_status,check_category,component_count,failed_count,warning_count,reason,error",
    "rf.hardware.full:compact": "Hostname,category,Id,Manufacturer,Name,SerialNumber,Model,PartNumber,Status,error",
    "rf.hardware:compact": "Hostname,category,Id,Manufacturer,Name,SerialNumber,Model,PartNumber,Status,error",
    "rf.firmware.summary:compact": "host,command_status,firmware_count,updateable_count,failed_count,warning_count,bmc_version,bios_version,error",
    "rf.firmware.compare:compact": "host,command_status,component_key,compare_status,version,baseline_version,baseline_source,error",
    "rf.collect:compact": "host,command_status,info_ok,firmware_ok,firmware_items,logs_ok,log_items,hardware_ok,cpu,dimm,total_memory_gib,error",
    "rf.health:compact": "host,command_status,health_status,bmc_status,manager_fw,bios_version,bmc_version,host_power_state,hardware_check_status,failed_count,warning_count,cpu_count,dimm_count,total_memory_gib,drive_count,nic_count,fan_count,psu_count,temp_count,sol_status,kvm_status,error",
    "rf.power.state:compact": "host,command_status,bmc_status,host_power_state,system_health,system_state,error",
    "rf.power.wait:compact": "host,command_status,power_wait_status,host_power_state,desired_state,elapsed_s,error",
    "rf.power.boot-check:compact": "host,command_status,boot_check_status,host_power_state,os_host,os_ping_status,os_ssh_status,error",
    "rf.power.bringup:compact": "host,command_status,bmc_wait_status,power_action_status,power_wait_status,boot_check_status,host_power_state,error",
    "rf.power.action:compact": "host,command_status,action,reset_type,http_status,host_power_state_after,error",
    "rf.bmc.reboot:compact": "host,command_status,bmc_status,reset_type,reset_action_path,http_status,error",
    "rf.bmc.wait-online:compact": "host,command_status,bmc_status,http_status,attempts,saw_offline,timeout_s,error",
    "rf.identify:compact": "host,command_status,redfish_path,identify_state,identify_method,identify_property,http_status,source,error",
    "rf.identify.status:compact": "host,command_status,identify_status,resource_scope,redfish_path,identify_property,current_location_indicator_active,current_indicator_led,legacy_asserted,recommended_method,error",
    "rf.identify.probe:compact": "host,command_status,resource_scope,redfish_path,odata_type,patch_allowed,has_location_indicator_active,has_indicator_led,legacy_asserted,recommended_method,tested_property,probe_status,message_ids,reason,error",
    "rf.boot.options:compact": "host,Id,Name,DisplayName,BootOptionEnabled,error",
    "rf.boot.order:compact": "host,command_status,redfish_path,http_status,old,new,error",
    "rf.boot.once:compact": "host,command_status,redfish_path,http_status,error",
    "cmd.snap:compact": "host,command_status,cmd_count,title,error",
    "cmd.run:compact": "host,command_status,command_index,exit_code,command,stdout,stderr,error",
    "console.sol-probe:compact": "host,command_status,sol_ssh2200_status,bmc_ssh_status,recommended_method,auth_test_status,error",
    "console.sol-capture:compact": "host,command_status,sol_method,sol_port,elapsed_s,bytes,lines,log_file,error",
    "console.sol-send:compact": "host,command_status,sol_method,sol_port,sent_count,elapsed_s,bytes,lines,log_file,error",
    "console.sol-watch:compact": "host,command_status,pattern_match_status,match_count,matched_patterns,first_match,log_file,error",
    "console.sol-replay:compact": "command_status,source_file,lines,replay_elapsed_s,timing_mode,error",
    "console.kvm-info:compact": "host,command_status,kvm_status,category,redfish_path,http_status,probe_status,url,note,error",
    "console.sol:compact": "host,command_status,sol_method,sol_port,error",
    "fetch:compact": "command_status,alias,path,bytes,origin,error",
    "config.show:compact": "section,key,value,source,error",
    "config.validate:compact": "command_status,section,key,issue,severity,error",
    "config.views:compact": "action_key,view_name,columns,source,error",
    "config.action-key:compact": "command_status,action_key,view_name,columns,error",
    "plan.render:compact": "host,step,action,valid,manual_cmd,error",
    "plan.actions.list:compact": "action,desc,required,optional,manual",
    "plan.actions.show:compact": "action,desc,required,optional,manual,example_step",
}


# Parses comma/newline column lists while preserving case and order.
def _parse_columns_spec(spec: Any) -> List[str]:
    """Parse --columns/config column strings into an ordered list."""
    if spec in (None, ""):
        return []
    if isinstance(spec, (list, tuple)):
        values = spec
    else:
        values = str(spec).replace("\n", ",").split(",")
    out: List[str] = []
    seen = set()
    for item in values:
        col = str(item).strip()
        if not col or col in seen:
            continue
        seen.add(col)
        out.append(col)
    return out


# Chooses the output action key used by config-driven named views.
def infer_action_key(args: argparse.Namespace) -> str:
    """Return a stable dotted key for the command's primary output table."""
    cmd = str(getattr(args, "cmd", "") or "").replace("_", "-")
    if not cmd:
        return "global"
    if cmd == "rf":
        rf_cmd = str(getattr(args, "rf_cmd", "") or "").replace("_", "-")
        if rf_cmd == "hardware":
            mode = str(getattr(args, "mode", "") or "").replace("_", "-")
            if mode:
                return f"rf.hardware.{mode}"
            if bool(getattr(args, "hardware_summary", False)):
                return "rf.hardware.summary"
            return "rf.hardware"
        if rf_cmd == "firmware":
            fw_cmd = str(getattr(args, "fw_cmd", "") or "list").replace("_", "-")
            if fw_cmd == "task":
                task_cmd = str(getattr(args, "task_cmd", "") or "list").replace("_", "-")
                return f"rf.firmware.task.{task_cmd}"
            if fw_cmd == "compat":
                compat_cmd = str(getattr(args, "compat_cmd", "") or "list").replace("_", "-")
                return f"rf.firmware.compat.{compat_cmd}"
            return f"rf.firmware.{fw_cmd}"
        if rf_cmd == "power":
            power_cmd = str(getattr(args, "power_cmd", "") or "").replace("_", "-")
            if power_cmd in {"on", "off", "cycle", "reset", "graceful-restart"}:
                return "rf.power.action"
            return f"rf.power.{power_cmd}" if power_cmd else "rf.power"
        if rf_cmd == "bmc":
            bmc_cmd = str(getattr(args, "bmc_cmd", "") or "").replace("_", "-")
            return f"rf.bmc.{bmc_cmd}" if bmc_cmd else "rf.bmc"
        if rf_cmd == "identify":
            identify_cmd = str(getattr(args, "identify_cmd", "") or "").replace("_", "-")
            if identify_cmd == "probe":
                return "rf.identify.probe"
            if identify_cmd == "status":
                return "rf.identify.status"
            return "rf.identify"
        if rf_cmd == "boot":
            boot_cmd = str(getattr(args, "boot_cmd", "") or "").replace("_", "-")
            return f"rf.boot.{boot_cmd}" if boot_cmd else "rf.boot"
        return f"rf.{rf_cmd}" if rf_cmd else "rf"
    if cmd == "cmd":
        cmd_cmd = str(getattr(args, "cmd_cmd", "") or "").replace("_", "-")
        return f"cmd.{cmd_cmd}" if cmd_cmd else "cmd"
    if cmd == "console":
        console_cmd = str(getattr(args, "console_cmd", "") or "").replace("_", "-")
        return f"console.{console_cmd}" if console_cmd else "console"
    if cmd == "config":
        config_cmd = str(getattr(args, "config_cmd", "") or "show").replace("_", "-")
        return f"config.{config_cmd}"
    if cmd == "plan":
        plan_cmd = str(getattr(args, "plan_cmd", "") or "").replace("_", "-")
        if plan_cmd == "actions":
            actions_cmd = str(getattr(args, "actions_cmd", "") or "list").replace("_", "-")
            return f"plan.actions.{actions_cmd}"
        return f"plan.{plan_cmd}" if plan_cmd else "plan"
    return cmd


# Builds fallback action keys so one view can serve a family of related commands.
def _action_key_fallbacks(action_key: str) -> List[str]:
    key = str(action_key or "global").strip() or "global"
    parts = key.split(".")
    out: List[str] = []
    for i in range(len(parts), 0, -1):
        cand = ".".join(parts[:i])
        if cand not in out:
            out.append(cand)
    if "global" not in out:
        out.append("global")
    return out


# Loads configured view sections from configparser into a simple lookup dict.
def _collect_view_config(cp: configparser.ConfigParser) -> Dict[str, str]:
    views: Dict[str, str] = {}
    for section in cp.sections():
        if not section.lower().startswith("view:"):
            continue
        parts = section.split(":")
        if len(parts) < 3:
            continue
        view_name = parts[-1].strip()
        action_key = ":".join(parts[1:-1]).strip()
        if not action_key or not view_name:
            continue
        cols = cp.get(section, "columns", fallback="").strip()
        if cols:
            views[f"{action_key}:{view_name}"] = cols
    return views


# Resolves the active column list from --columns, --view, and config defaults.
def resolve_output_columns(action_key: str, view_name: str, columns_spec: Any = "") -> List[str]:
    """Return the selected output columns, if any. Empty means keep full table."""
    direct = _parse_columns_spec(columns_spec)
    if direct:
        return direct
    view = str(view_name or "full").strip() or "full"
    if view.lower() in {"", "full", "all"}:
        return []
    view_map = dict(getattr(_ARGS_VIEW_CONFIG, "value", {}) or {})
    for key in _action_key_fallbacks(action_key):
        cfg_cols = view_map.get(f"{key}:{view}") or BUILTIN_VIEW_COLUMNS.get(f"{key}:{view}")
        parsed = _parse_columns_spec(cfg_cols)
        if parsed:
            return parsed
    return []


# Saves output selection knobs so formatter helpers can stay call-compatible.
def configure_output(args: argparse.Namespace, cfg: Optional[Dict[str, str]] = None) -> None:
    """Store output view/column config for table and CSV rendering."""
    _ARGS_NO_FLATTEN.value = bool(getattr(args, "no_flatten", False))
    _ARGS_COLUMNS.value = str(getattr(args, "columns", "") or "")
    _ARGS_VIEW.value = str(getattr(args, "view", "full") or "full")
    _ARGS_HIDE_EMPTY_COLUMNS.value = bool(getattr(args, "hide_empty_columns", True))
    _ARGS_ACTION_KEY.value = infer_action_key(args)
    raw = (cfg or {}).get("__views_json", "{}") if isinstance(cfg, dict) else "{}"
    try:
        _ARGS_VIEW_CONFIG.value = json.loads(raw) if raw else {}
    except Exception:
        _ARGS_VIEW_CONFIG.value = {}


# Applies named view / explicit column selection to tabular rows.
def _row_value_by_alias(row: Dict[str, Any], key: str) -> Any:
    """Return a row value with small compatibility aliases for view columns.

    why: saved/configured views should not go blank just because one command renamed
    FirmwareVersion to ManagerFirmwareVersion, or because a dotted flattened key differs
    only by case. Humans already have printers for blank paper.
    """
    if key in row:
        return row.get(key, "")
    alias_map = {
        "ManagerFirmwareVersion": ("FirmwareVersion", "manager_fw", "Manager.FirmwareVersion"),
        "FirmwareVersion": ("ManagerFirmwareVersion", "manager_fw", "Manager.FirmwareVersion"),
        "UpdateService.ServiceEnabled": ("update_service_enabled", "ServiceEnabled", "UpdateServiceEnabled"),
        "Status.Health": ("Health", "hardware_health", "system_health", "manager_health"),
        "Status.State": ("State", "system_state", "manager_state"),
        "host": ("Hostname",),
        "Hostname": ("host",),
    }
    for alt in alias_map.get(key, ()):  # explicit compatibility aliases first
        if alt in row and row.get(alt, "") not in (None, ""):
            return row.get(alt, "")
    target = key.lower().replace("_", ".")
    for rk, rv in row.items():
        if str(rk).lower().replace("_", ".") == target:
            return rv
    return ""


def _row_has_selected_data(row: Dict[str, Any], selected: List[str]) -> bool:
    """Return true when a row has meaningful data for a selected column."""
    identity_cols = {"host", "Hostname", "error"}
    meaningful_cols = [h for h in selected if h not in identity_cols]
    # Detail views should not keep rows that only have a host name. That is how
    # artifact/summary rows became blank duplicate DIMM tables. Peak machinery.
    for h in meaningful_cols:
        v = _row_value_by_alias(row, h)
        if v not in (None, ""):
            return True
    if meaningful_cols:
        return False
    for h in selected:
        v = _row_value_by_alias(row, h)
        if v not in (None, ""):
            return True
    return False


def apply_output_columns(headers: List[str], rows: List[Dict[str, Any]]) -> Tuple[List[str], List[Dict[str, Any]]]:
    """Filter/reorder table/CSV columns according to --columns or --view."""
    selected = resolve_output_columns(str(_ARGS_ACTION_KEY.value or "global"), str(_ARGS_VIEW.value or "full"), _ARGS_COLUMNS.value)
    if not selected:
        return headers, rows
    out_headers = selected
    out_rows = []
    for row in rows:
        projected = {h: _row_value_by_alias(row, h) for h in out_headers}
        # Drop formatter artifact/summary rows that become completely blank under
        # a detail view. That was producing duplicate empty DIMM tables. Tiny bug,
        # maximum visual nonsense.
        if _row_has_selected_data(projected, out_headers):
            out_rows.append(projected)
    return out_headers, out_rows


# Normalizes vague column names in human-facing tables without touching raw artifacts.
def clean_row_columns(row: Dict[str, Any]) -> Dict[str, Any]:
    """Make common table columns explain what they actually mean."""
    out: Dict[str, Any] = {}
    has_redfish_payload = any(k in row for k in ("resp", "payload", "path", "target", "reset_type", "online", "saw_offline"))
    for key, value in row.items():
        new_key = key
        new_value = value
        if key == "ok":
            new_key = "command_status"
            new_value = _command_status_label(value)
            if "command_status" in row:
                continue
        elif key == "rc":
            new_key = "http_status" if has_redfish_payload else "return_code"
        elif key == "resp":
            new_key = "response"
        elif key == "path":
            new_key = "redfish_path" if has_redfish_payload else "path"
        elif key == "target":
            new_key = "redfish_target" if has_redfish_payload else "target"
        elif key == "state" and has_redfish_payload:
            new_key = "identify_state"
        elif key == "method" and ("update_service" in row or "simple_update_target" in row):
            new_key = "update_method"
        elif key == "health":
            new_key = "hardware_health"
        if new_key in out and out[new_key] not in (None, ""):
            continue
        out[new_key] = new_value
    return out


# Converts a bool-ish status value into a readable table/CSV status.
def _command_status_label(value: Any) -> Any:
    if value in (None, ""):
        return ""
    if isinstance(value, bool):
        return "OK" if value else "Failed"
    text = str(value).strip()
    if text.lower() in {"1", "true", "yes", "ok", "success"}:
        return "OK"
    if text.lower() in {"0", "false", "no", "fail", "failed", "error"}:
        return "Failed"
    return value


# Sends an optional phase update to higher-level fanout code.
def _firmware_progress(
    args: argparse.Namespace,
    host: str,
    phase: str,
    status: str,
    pct: Any = None,
    detail: str = "",
    bytes_sent: Any = None,
    bytes_total: Any = None,
    rate_mib_s: Any = None,
    eta_s: Any = None,
    stalled: bool = False,
) -> None:
    """Report firmware progress when a caller has attached a progress callback."""
    cb = getattr(args, "_progress_callback", None)
    if not cb:
        return
    try:
        cb(
            host=host,
            phase=phase,
            status=status,
            pct=pct,
            detail=detail,
            bytes_sent=bytes_sent,
            bytes_total=bytes_total,
            rate_mib_s=rate_mib_s,
            eta_s=eta_s,
            stalled=stalled,
        )
    except Exception:
        pass


# Replaces vague status columns with readable names for human-facing formats.
def _humanize_status_columns(data: Any) -> Any:
    if isinstance(data, dict):
        return clean_row_columns(data)
    if isinstance(data, list) and (not data or isinstance(data[0], dict)):
        return [clean_row_columns(r) if isinstance(r, dict) else r for r in data]
    return data




# Returns true when a table cell is decorative empty noise.
def _table_cell_empty(value: Any) -> bool:
    """Return true for cells that should not keep a table column visible."""
    if value is None:
        return True
    if isinstance(value, str):
        return value.strip() == ""
    return False


# Drops columns that are empty across every row for human table output.
def auto_hide_empty_columns(headers: List[str], rows: List[Dict[str, Any]]) -> Tuple[List[str], List[Dict[str, Any]]]:
    """Hide all-empty table columns by default.

    why: Redfish outputs frequently include optional fields that are blank on a given
    platform. Printing those as permanent empty table real estate makes compact views
    look broken and full views look like a spreadsheet was attacked by moths.
    """
    if not bool(getattr(_ARGS_HIDE_EMPTY_COLUMNS, "value", True)):
        return headers, rows
    # Explicit --columns is a contract: if the user asked for it, show it.
    if str(getattr(_ARGS_COLUMNS, "value", "") or "").strip():
        return headers, rows
    if not rows:
        return headers, rows
    keep_always = {"host", "Hostname"}
    out_headers: List[str] = []
    for h in headers:
        if h in keep_always:
            out_headers.append(h)
            continue
        if any(not _table_cell_empty(row.get(h, "")) for row in rows):
            out_headers.append(h)
    if not out_headers:
        out_headers = list(headers[:1] or ["value"])
    out_rows = [{h: row.get(h, "") for h in out_headers} for row in rows]
    return out_headers, out_rows

# Formats normalized data as table, CSV, or JSON.
def print_format(fmt: str, data: Any) -> str:
    fmt = (fmt or "table").lower()
    data = _maybe_flatten_for_tabular(fmt, data, bool(getattr(globals().get('_ARGS_NO_FLATTEN', None), 'value', False)))
    if fmt in ("table", "csv", "json"):
        data = _humanize_status_columns(data)
    if fmt == "json":
        return json.dumps(data, indent=2)
    headers, rows = to_rows(data)
    if fmt in ("table", "csv"):
        headers, rows = apply_output_columns(headers, rows)
    if fmt == "csv":
        from io import StringIO
        sio = StringIO()
        w = csv.DictWriter(sio, fieldnames=headers)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in headers})
        return sio.getvalue().rstrip("\n")

    if fmt == "table":
        headers, rows = auto_hide_empty_columns(headers, rows)

    widths = {h: max([len(str(h)), *(len(str(r.get(h, ""))) for r in rows)]) for h in headers}
    line = " | ".join(f"{h:{widths[h]}}" for h in headers)
    sep = "-+-".join("-" * widths[h] for h in headers)
    body = "\n".join(" | ".join(f"{str(r.get(h,'')):{widths[h]}}" for h in headers) for r in rows)
    return f"{line}\n{sep}\n{body}"


# Groups artifact manager state and behavior behind a small interface.
class ArtifactManager:
    """Lightweight artifacts writer.

    Layout (per run):
      <root>/

      <root>/<host>__<serial>/
        events.jsonl        Host-scoped breadcrumbs (JSON Lines).
        snaps/              PNG screenshots.
        hardware/           Hardware-related CSV/JSON outputs.

      <root>/run-events.jsonl  Run-scoped breadcrumbs.
      <root>/*.json|*.csv      Run-scoped stable summaries (rotated only if content changes).

    why: When you're debugging a rack at 2am, stdout isn't enough. Receipts win arguments.
    """

    # Sets up ArtifactManager with the defaults its callers expect.
    def __init__(self, root: str | None, log_events: bool = False) -> None:
        self.root = Path(root or f"./{today_bucket()}").resolve()
        self.log_events = bool(log_events)
        self.root.mkdir(parents=True, exist_ok=True)
        self._serials: Dict[str, str] = {}
        self._dirs: Dict[str, Path] = {}

    # Loads set serial without leaking extra details to callers.
    def set_serial(self, host: str, serial: str | None) -> None:
        if serial:
            self._serials[host] = sanitize(serial)

    # Loads folder name without leaking extra details to callers.
    def _folder_name(self, host: str) -> str:
        base = sanitize(host)
        serial = self._serials.get(host)
        return f"{base}__{serial}" if serial else base

    # Checks unique dir without leaking extra details to callers.
    def _unique_dir(self, name: str) -> Path:
        p = self.root / name
        if not p.exists():
            return p
        i = 2
        while True:
            cand = self.root / f"{name}-{i}"
            if not cand.exists():
                return cand
            i += 1

    # Writes path for without leaking extra details to callers.
    def path_for(self, host: str) -> Path:
        """Return (and lazily create) the artifact dir for a host."""
        if host in self._dirs:
            return self._dirs[host]
        p = self._unique_dir(self._folder_name(host))
        p.mkdir(parents=True, exist_ok=True)
        (p / "snaps").mkdir(exist_ok=True)
        (p / "hardware").mkdir(exist_ok=True)
        self._dirs[host] = p
        return p

    # Maps rotate if different without leaking extra details to callers.
    def _rotate_if_different(self, p: Path, new_bytes: bytes) -> tuple[Path, bool]:
        """Write file only when content changes.

        behavior:
          * missing -> write
          * same -> do nothing
          * different -> move old to timestamped backup, then write new

        why: avoids the "1,000 identical files" problem while still keeping history.
        """
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.exists():
            try:
                old = p.read_bytes()
                if old == new_bytes:
                    return p, False
                ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
                bak = p.with_name(f"{p.stem}-{ts}{p.suffix}")
                p.replace(bak)
            except Exception:

                pass
        p.write_bytes(new_bytes)
        return p, True

    # Writes write text data without making callers handle file plumbing.
    def write_text(self, host: str, rel: str, txt: str) -> Path:
        p = self.path_for(host) / rel
        self._rotate_if_different(p, (txt or "").encode("utf-8"))
        return p

    # Writes write json data without making callers handle file plumbing.
    def write_json(self, host: str, rel: str, obj: Any) -> Path:
        return self.write_text(host, rel, json.dumps(obj, indent=2))

    # Loads append event without leaking extra details to callers.
    def append_event(self, host: str, rec: Dict[str, Any]) -> None:
        if not self.log_events:
            return
        rec = {"ts": dt.datetime.now().isoformat(timespec="seconds"), **rec}
        p = self.path_for(host) / "events.jsonl"
        with open(p, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")

    # Applies append run event without leaking extra details to callers.
    def append_run_event(self, rec: Dict[str, Any]) -> None:
        if not self.log_events:
            return
        rec = {"ts": dt.datetime.now().isoformat(timespec="seconds"), **rec}
        p = self.root / "run-events.jsonl"
        with open(p, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")

    # Parses snap path without leaking extra details to callers.
    def snap_path(self, host: str, hint: str) -> Path:
        ts = dt.datetime.now().strftime("%H%M%S")
        return self.path_for(host) / "snaps" / f"{sanitize(hint)}-{ts}.png"

    # Builds hardware dir without leaking extra details to callers.
    def hardware_dir(self, host: str) -> Path:
        return self.path_for(host) / "hardware"

    # Applies run file without leaking extra details to callers.
    def run_file(self, name: str) -> Path:
        """Stable run-level filename base; we rotate only when content changes."""
        return self.root / sanitize(name)

    # Writes write run json data without making callers handle file plumbing.
    def write_run_json(self, name: str, obj: Dict[str, Any]) -> Path:
        p = self.run_file(name).with_suffix(".json")
        data = json.dumps(obj, indent=2).encode("utf-8")
        self._rotate_if_different(p, data)
        return p

    # Writes write run csv data without making callers handle file plumbing.
    def write_run_csv(self, name: str, rows: List[Dict[str, Any]]) -> Path:
        p = self.run_file(name).with_suffix(".csv")
        if not rows:
            self._rotate_if_different(p, b"")
            return p
        headers, _ = to_rows(rows)
        import io
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=headers)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in headers})
        self._rotate_if_different(p, buf.getvalue().encode("utf-8"))
        return p
ART: Optional[ArtifactManager] = None


# Groups generic host-batch checkpoint state behind a small JSON file.
class BatchCheckpoint:
    """Small resumable checkpoint for host fanout commands.

    why: 100+ BMC jobs should survive Ctrl-C, VPN burps, and lunch happening.
    """

    # Sets up the checkpoint path and loads prior state if present.
    def __init__(self, path: str, command: str, hosts: List[str]) -> None:
        self.path = Path(os.path.expanduser(path)).resolve()
        self.command = command
        self.hosts = list(hosts)
        self.data: Dict[str, Any] = {
            "schema": 1,
            "command": command,
            "created_at": dt.datetime.now().isoformat(timespec="seconds"),
            "updated_at": dt.datetime.now().isoformat(timespec="seconds"),
            "hosts_total": len(self.hosts),
            "hosts": {},
        }
        self.load()

    # Loads existing checkpoint data when available.
    def load(self) -> None:
        if not self.path.exists():
            return
        try:
            old = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(old, dict):
                self.data.update(old)
                self.data.setdefault("hosts", {})
        except Exception:
            pass

    # Deletes old checkpoint state for a fresh run.
    def reset(self) -> None:
        self.data["hosts"] = {}
        self.data["created_at"] = dt.datetime.now().isoformat(timespec="seconds")
        self.save()

    # Persists the checkpoint atomically-ish.
    def save(self) -> None:
        self.data["updated_at"] = dt.datetime.now().isoformat(timespec="seconds")
        self.data["hosts_total"] = len(self.hosts)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    # Checks whether a host already completed successfully.
    def is_done(self, host: str) -> bool:
        rec = dict(self.data.get("hosts", {}).get(host, {}) or {})
        return str(rec.get("status", "")).lower() == "completed" and int(rec.get("exit_code", EC_FAIL)) == EC_OK

    # Returns a saved host output record if present.
    def record_for(self, host: str) -> Dict[str, Any]:
        return dict(self.data.get("hosts", {}).get(host, {}) or {})

    # Saves one host result.
    def update_host(self, host: str, status: str, exit_code: int, stdout: str = "", stderr: str = "", error: str = "") -> None:
        self.data.setdefault("hosts", {})[host] = {
            "host": host,
            "status": status,
            "exit_code": int(exit_code),
            "exit_meaning": exit_code_meaning(int(exit_code)),
            "completed_at": dt.datetime.now().isoformat(timespec="seconds"),
            "stdout": stdout or "",
            "stderr": stderr or "",
            "error": error or "",
        }
        self.save()

    # Adds a run-level status marker.
    def mark_run(self, status: str, exit_code: int = EC_OK) -> None:
        self.data["run_status"] = status
        self.data["exit_code"] = int(exit_code)
        self.data["exit_meaning"] = exit_code_meaning(int(exit_code))
        self.save()

    # Builds a small stats dictionary for status output.
    def stats(self) -> Dict[str, Any]:
        hosts = self.data.get("hosts", {}) or {}
        completed = sum(1 for r in hosts.values() if str(r.get("status", "")).lower() == "completed" and int(r.get("exit_code", EC_FAIL)) == EC_OK)
        failed = sum(1 for r in hosts.values() if str(r.get("status", "")).lower() == "completed" and int(r.get("exit_code", EC_OK)) != EC_OK)
        attempted = len(hosts)
        return {
            "checkpoint": str(self.path),
            "run_status": self.data.get("run_status", ""),
            "hosts_total": len(self.hosts),
            "attempted": attempted,
            "completed": completed,
            "failed": failed,
            "remaining": max(0, len(self.hosts) - attempted),
        }


# Builds a stable default checkpoint path for a fanout command.
def default_batch_checkpoint_path(args: argparse.Namespace, hosts: List[str], op: str) -> str:
    """Return a repeatable checkpoint path for this command/host set."""
    cache_root = os.path.expanduser(str(getattr(args, "cache_dir", "~/.obmc_cache") or "~/.obmc_cache"))
    cmd_bits = [str(x) for x in getattr(sys, "argv", [op])[1:] if str(x) not in ("--batch-resume", "--batch-reset-checkpoint")]
    digest_src = json.dumps({"op": op, "hosts": hosts, "argv": cmd_bits}, sort_keys=True)
    digest = hashlib.sha256(digest_src.encode("utf-8")).hexdigest()[:12]
    return str(Path(cache_root) / "jobs" / "checkpoints" / f"{sanitize(op)}-{digest}.json")


# Creates the checkpoint object when batch resume/checkpointing is enabled.
def make_batch_checkpoint(args: argparse.Namespace, hosts: List[str], op: str) -> Optional[BatchCheckpoint]:
    """Return an enabled checkpoint, or None when normal one-shot behavior is requested."""
    enabled = bool(getattr(args, "batch_checkpoint", "") or getattr(args, "batch_resume", False) or getattr(args, "batch_reset_checkpoint", False))
    if not enabled:
        return None
    path = str(getattr(args, "batch_checkpoint", "") or default_batch_checkpoint_path(args, hosts, op))
    ck = BatchCheckpoint(path, op, hosts)
    if getattr(args, "batch_reset_checkpoint", False):
        ck.reset()
    return ck


# Checks whether a cooperative stop file has been requested.
def stop_requested(args: argparse.Namespace) -> bool:
    """Return True when the caller asked the batch scheduler to stop launching new work."""
    stop_file = str(getattr(args, "stop_file", "") or "").strip()
    return bool(stop_file and Path(os.path.expanduser(stop_file)).exists())


# Runs status to str without leaking extra details to callers.
def _status_to_str(st: Any) -> str:
    """Render Redfish Status dict into a compact string.

    why: tables + CSV don't need 8 columns of nested stuff; we just want the vibe: OK/Enabled.
    """
    if isinstance(st, dict):
        h = st.get("Health") or ""
        s = st.get("State") or ""
        if h and s:
            return f"{h}/{s}"
        return h or s or json.dumps(st)
    if st is None:
        return ""
    return str(st)


_HW_CSV_PREF = [
    "Hostname",
    "category",
    "Id",
    "Manufacturer",
    "Name",
    "SerialNumber",
    "Model",
    "PartNumber",
    "OperatingSpeedMhz",
    "Status",
]

_HW_SUMMARY_PREF = [
    "host",
    "command_status",
    "hardware_health",
    "cpu_count",
    "dimm_count",
    "total_memory_gib",
    "p0_dimms",
    "p0_memory_gib",
    "p1_dimms",
    "p1_memory_gib",
    "unknown_dimms",
    "unknown_memory_gib",
    "drive_count",
    "nic_count",
    "psu_count",
    "fan_count",
    "temp_count",
    "other_counts",
]

_DIMM_CSV_PREF = [
    "Hostname",
    "Id",
    "Manufacturer",
    "PartNumber",
    "SerialNumber",
    "MemoryDeviceType",
    "BaseModuleType",
    "CapacityGiB",
    "OperatingSpeedMhz",
    "RankCount",
    "BusWidthBits",
    "State",
    "Health",
]

_FAN_CSV_PREF = [
    "Hostname",
    "command_status",
    "fan_check_status",
    "fan_count",
    "expected_fan_count",
    "failed_fans",
    "warning_fans",
    "Id",
    "Name",
    "fan_rpm",
    "reading_units",
    "fan_health",
    "fan_state",
    "reason",
    "category",
    "min_rpm",
    "lower_noncritical_rpm",
    "lower_critical_rpm",
    "upper_noncritical_rpm",
    "upper_critical_rpm",
]

_TEMP_CSV_PREF = [
    "Hostname",
    "category",
    "Id",
    "Name",
    "celsius",
    "upper_nc",
    "upper_cr",
    "thermal_state",
    "thermal_health",
]

_PSU_CSV_PREF = [
    "Hostname",
    "command_status",
    "psu_check_status",
    "psu_count",
    "expected_psu_count",
    "failed_psus",
    "warning_psus",
    "Id",
    "Name",
    "Model",
    "SerialNumber",
    "psu_capacity_w",
    "psu_output_w",
    "psu_health",
    "psu_state",
    "reason",
    "category",
]

_TEMP_CHECK_CSV_PREF = [
    "Hostname",
    "command_status",
    "temp_check_status",
    "temp_count",
    "failed_temps",
    "warning_temps",
    "Id",
    "Name",
    "celsius",
    "temp_max_c",
    "upper_nc",
    "upper_cr",
    "thermal_health",
    "thermal_state",
    "reason",
    "category",
]

_HW_HEALTH_CSV_PREF = [
    "Hostname",
    "command_status",
    "hardware_check_status",
    "check_category",
    "component_count",
    "expected_count",
    "failed_count",
    "warning_count",
    "fan_count",
    "psu_count",
    "temp_count",
    "dimm_count",
    "drive_count",
    "reason",
]


# Applies capacity mib to gib without leaking extra details to callers.
def _capacity_mib_to_gib(value: Any) -> Any:
    """Convert Redfish CapacityMiB to GiB without making the table ugly.

    why: Redfish reports DIMM size in MiB; humans doing rack work think in GiB.
    """
    if value in (None, ""):
        return ""
    try:
        gib = float(value) / 1024.0
    except (TypeError, ValueError):
        return ""
    if gib.is_integer():
        return int(gib)
    return round(gib, 2)


# Renders dimm capacity gib without leaking extra details to callers.
def _dimm_capacity_gib(row: Dict[str, Any]) -> float:
    """Return a DIMM capacity as a number so totals are sum-of-sticks, not vendor fairy dust.

    why: platform total memory fields can be missing or wrong; adding the DIMMs is boring and accurate.
    """
    cap = row.get("CapacityGiB")
    if cap in (None, ""):
        cap = _capacity_mib_to_gib(row.get("CapacityMiB"))
    try:
        return float(cap)
    except (TypeError, ValueError):
        return 0.0


# Writes dimm total memory gib without leaking extra details to callers.
def dimm_total_memory_gib(rows: List[Dict[str, Any]]) -> Any:
    """Sum installed DIMM capacity in GiB from the actual DIMM rows.

    why: totals should come from the sticks we found, not from a maybe-stale summary field.
    """
    total = sum(_dimm_capacity_gib(r) for r in rows if str(r.get("category", "")).lower() == "dimm")
    if total == 0:
        return ""
    if float(total).is_integer():
        return int(total)
    return round(total, 2)


# Formats format gib output for humans or scripts.
def _format_gib(value: float) -> Any:
    """Return memory totals as tidy GiB values for hardware summary rows."""
    if value <= 0:
        return ""
    if float(value).is_integer():
        return int(value)
    return round(value, 2)


# Loads dimm socket bucket without leaking extra details to callers.
def _dimm_socket_bucket(row: Dict[str, Any]) -> str:
    """Classify a DIMM into p0/p1/unknown without trusting one vendor naming style."""
    sock = str(row.get("Socket") or "").strip().lower()
    loc = " ".join(
        str(row.get(k) or "")
        for k in ("DeviceLocator", "Id", "Name", "MemoryController", "Slot")
    ).lower()
    if sock in {"0", "p0", "cpu0", "socket0", "processor0"}:
        return "p0"
    if sock in {"1", "p1", "cpu1", "socket1", "processor1"}:
        return "p1"
    if re.search(r"(^|[^a-z0-9])(p0|cpu0|socket0|processor0)([^a-z0-9]|$)", loc):
        return "p0"
    if re.search(r"(^|[^a-z0-9])(p1|cpu1|socket1|processor1)([^a-z0-9]|$)", loc):
        return "p1"
    return "unknown"


# Reads worst health without leaking extra details to callers.
def _worst_health(rows: List[Dict[str, Any]]) -> str:
    """Collapse per-component health into one summary value humans can scan fast."""
    rank = {"critical": 4, "failed": 4, "failure": 4, "warning": 3, "degraded": 3, "ok": 1}
    worst = ""
    worst_rank = 0
    for row in rows:
        st = row.get("Status") if isinstance(row.get("Status"), dict) else {}
        val = str(
            row.get("Health")
            or row.get("hardware_health")
            or row.get("fan_health")
            or row.get("psu_health")
            or row.get("thermal_health")
            or st.get("Health")
            or ""
        ).strip()
        score = rank.get(val.lower(), 0)
        if score > worst_rank:
            worst = val
            worst_rank = score
    return worst or "Unknown"


# Keeps hardware summary row without leaking extra details to callers.
def hardware_summary_row(host: str, rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Build one compact all-hardware row per host, because giant part dumps are not always the job."""
    counts = hardware_counts(rows)
    dimm_buckets: Dict[str, Dict[str, float]] = {
        "p0": {"count": 0, "gib": 0.0},
        "p1": {"count": 0, "gib": 0.0},
        "unknown": {"count": 0, "gib": 0.0},
    }
    for row in rows:
        if str(row.get("category", "")).lower() != "dimm":
            continue
        bucket = _dimm_socket_bucket(row)
        dimm_buckets[bucket]["count"] += 1
        dimm_buckets[bucket]["gib"] += _dimm_capacity_gib(row)

    known = {"cpu", "dimm", "drive", "nic", "psu", "fan", "temp"}
    other_counts = ",".join(f"{k}={v}" for k, v in sorted(counts.items()) if k not in known)

    return {
        "host": host,
        "command_status": "OK",
        "hardware_health": _worst_health(rows),
        "cpu_count": counts.get("cpu", 0),
        "dimm_count": counts.get("dimm", 0),
        "total_memory_gib": dimm_total_memory_gib(rows),
        "p0_dimms": int(dimm_buckets["p0"]["count"]),
        "p0_memory_gib": _format_gib(dimm_buckets["p0"]["gib"]),
        "p1_dimms": int(dimm_buckets["p1"]["count"]),
        "p1_memory_gib": _format_gib(dimm_buckets["p1"]["gib"]),
        "unknown_dimms": int(dimm_buckets["unknown"]["count"]),
        "unknown_memory_gib": _format_gib(dimm_buckets["unknown"]["gib"]),
        "drive_count": counts.get("drive", 0),
        "nic_count": counts.get("nic", 0),
        "psu_count": counts.get("psu", 0),
        "fan_count": counts.get("fan", 0),
        "temp_count": counts.get("temp", 0),
        "other_counts": other_counts,
    }


# Reads compact dimm row without leaking extra details to callers.
def _compact_dimm_row(host: str, row: Dict[str, Any]) -> Dict[str, Any]:
    """Keep DIMM output readable by default; full nerd confetti is still behind --full-info.

    why: DIMM tables were printing too much junk for the normal inventory-check use case.
    """
    st = row.get("Status") if isinstance(row.get("Status"), dict) else {}
    return {
        "Hostname": host,
        "Id": row.get("Id", ""),
        "Manufacturer": row.get("Manufacturer", ""),
        "PartNumber": row.get("PartNumber", ""),
        "SerialNumber": row.get("SerialNumber", ""),
        "MemoryDeviceType": row.get("MemoryDeviceType", ""),
        "BaseModuleType": row.get("BaseModuleType", ""),
        "CapacityGiB": row.get("CapacityGiB") if row.get("CapacityGiB") not in (None, "") else _capacity_mib_to_gib(row.get("CapacityMiB")),
        "OperatingSpeedMhz": row.get("OperatingSpeedMhz", ""),
        "RankCount": row.get("RankCount", ""),
        "BusWidthBits": row.get("BusWidthBits", ""),
        "State": row.get("State") or st.get("State", ""),
        "Health": row.get("Health") or st.get("Health", ""),
    }


# Converts a value to float for hardware health comparisons.
def _as_float(value: Any) -> Optional[float]:
    """Parse Redfish numeric fields without letting vendor strings explode checks."""
    if value in (None, ""):
        return None
    try:
        return float(str(value).strip())
    except Exception:
        return None



# Converts a Redfish health/state pair into a simple check status.
def _component_status_from_parts(kind: str, health: str, state: str, fail_on_warning: bool = False) -> Tuple[str, List[str]]:
    """Evaluate a generic Redfish component health/state pair.

    why: PSUs, DIMMs, drives, and sensors all say the same thing in slightly different costumes.
    """
    reasons: List[str] = []
    status = "OK"
    health_l = str(health or "").strip().lower()
    state_l = str(state or "").strip().lower()

    if health_l in {"critical", "failed", "failure"}:
        status = "Failed"
        reasons.append(f"{kind}_health={health}")
    elif health_l in {"warning", "degraded"}:
        status = "Failed" if fail_on_warning else "Warning"
        reasons.append(f"{kind}_health={health}")

    if state_l in {"absent", "disabled", "unavailableoffline", "offline", "standbyoffline"}:
        status = "Failed"
        reasons.append(f"{kind}_state={state}")
    elif state_l and state_l not in {"enabled", "standbyspare", "starting", "in test", "quiesced", "updating"}:
        if status != "Failed":
            status = "Failed" if fail_on_warning else "Warning"
        reasons.append(f"{kind}_state={state}")

    return status, reasons


# Converts a list of check statuses into a summary label.
def _summary_status(failed: int, warnings: int, fail_on_warning: bool = False, empty_failed: bool = False, count: int = 1) -> str:
    """Return a consistent OK/Warning/Failed summary label from checked component counts."""
    if empty_failed and count == 0:
        return "Failed"
    if failed:
        return "Failed"
    if warnings:
        return "Failed" if fail_on_warning else "Warning"
    return "OK"


# Evaluates one PSU row against Redfish health/state values.
def _psu_status_from_parts(health: str, state: str, fail_on_warning: bool = False) -> Tuple[str, str]:
    """Evaluate one power supply row."""
    status, reasons = _component_status_from_parts("psu", health, state, fail_on_warning=fail_on_warning)
    return status, "; ".join(reasons) or "OK"


# Builds PSU health/check rows for table, CSV, and JSON output.
def psu_check_rows_for_tabular(host: str, rows: List[Dict[str, Any]], fail_on_warning: bool = False) -> List[Dict[str, Any]]:
    """Return one checked row per PSU.

    why: raw Redfish PowerSupplies are useful, but a pass/fail PSU table is faster during triage.
    """
    out: List[Dict[str, Any]] = []
    for row in rows:
        if str(row.get("category", "")).lower() != "psu":
            continue
        health = str(row.get("psu_health") or row.get("health") or "").strip()
        state = str(row.get("psu_state") or row.get("state") or "").strip()
        status, reason = _psu_status_from_parts(health, state, fail_on_warning=fail_on_warning)
        out.append({
            "Hostname": host,
            "command_status": status,
            "psu_check_status": status,
            "category": "psu",
            "Id": row.get("Id") or row.get("id") or "",
            "Name": row.get("Name") or row.get("name") or "",
            "Manufacturer": row.get("Manufacturer") or row.get("manufacturer") or "",
            "Model": row.get("Model") or row.get("model") or "",
            "SerialNumber": row.get("SerialNumber") or row.get("serial") or "",
            "PartNumber": row.get("PartNumber") or row.get("part_number") or "",
            "psu_capacity_w": row.get("psu_capacity_w") if row.get("psu_capacity_w") not in (None, "") else row.get("capacity_w", ""),
            "psu_output_w": row.get("psu_output_w") if row.get("psu_output_w") not in (None, "") else row.get("last_out_w", ""),
            "psu_health": health,
            "psu_state": state,
            "redfish_path": row.get("redfish_path", ""),
            "reason": reason,
        })
    return out


# Builds a one-row PSU summary for each host.
def psu_check_summary_row(host: str, psu_rows: List[Dict[str, Any]], expected_psus: Any = None, fail_on_warning: bool = False) -> Dict[str, Any]:
    """Summarize PSU check results so multi-host runs can sort/filter cleanly."""
    checked = psu_check_rows_for_tabular(host, psu_rows, fail_on_warning=fail_on_warning)
    psu_count = len(checked)
    expected = None
    if expected_psus not in (None, ""):
        try:
            expected = int(expected_psus)
        except Exception:
            expected = None
    failed = sum(1 for r in checked if str(r.get("psu_check_status", "")).lower() == "failed")
    warnings = sum(1 for r in checked if str(r.get("psu_check_status", "")).lower() == "warning")
    reasons: List[str] = []
    if psu_count == 0:
        reasons.append("no PSU data returned")
    if expected is not None and psu_count != expected:
        failed += 1
        reasons.append(f"psu_count {psu_count} != expected {expected}")
    if failed:
        reasons.append(f"failed_psus={failed}")
    if warnings:
        reasons.append(f"warning_psus={warnings}")
    status = _summary_status(failed, warnings, fail_on_warning=fail_on_warning, empty_failed=True, count=psu_count)
    return {
        "Hostname": host,
        "command_status": status,
        "psu_check_status": status,
        "category": "psu_summary",
        "Id": "__summary__",
        "Name": "PSU check summary",
        "psu_count": psu_count,
        "expected_psu_count": "" if expected is None else expected,
        "failed_psus": failed,
        "warning_psus": warnings,
        "reason": "; ".join(reasons) or "OK",
    }


# Evaluates one temperature row against Redfish and optional max threshold.
def _temp_status_from_parts(health: str, state: str, celsius: Optional[float], temp_max_c: float, row: Dict[str, Any], fail_on_warning: bool = False) -> Tuple[str, str]:
    """Evaluate one temperature sensor row."""
    status, reasons = _component_status_from_parts("temp", health, state, fail_on_warning=fail_on_warning)
    upper_cr = _as_float(row.get("upper_cr") if row.get("upper_cr") not in (None, "") else row.get("UpperThresholdCritical"))
    upper_nc = _as_float(row.get("upper_nc") if row.get("upper_nc") not in (None, "") else row.get("UpperThresholdNonCritical"))
    if celsius is None:
        if not reasons:
            status = "Failed" if fail_on_warning else "Warning"
            reasons.append("no Celsius reading")
    else:
        if temp_max_c > 0 and celsius >= temp_max_c:
            status = "Failed"
            reasons.append(f"celsius {celsius:g} >= max {temp_max_c:g}")
        if upper_cr is not None and celsius >= upper_cr:
            status = "Failed"
            reasons.append(f"celsius {celsius:g} >= upper critical {upper_cr:g}")
        elif upper_nc is not None and celsius >= upper_nc:
            if status != "Failed":
                status = "Failed" if fail_on_warning else "Warning"
            reasons.append(f"celsius {celsius:g} >= upper noncritical {upper_nc:g}")
    return status, "; ".join(reasons) or "OK"


# Builds temperature health/check rows for table, CSV, and JSON output.
def temp_check_rows_for_tabular(host: str, rows: List[Dict[str, Any]], temp_max_c: Any = 0, fail_on_warning: bool = False) -> List[Dict[str, Any]]:
    """Return one checked row per temperature sensor."""
    temp_max = _as_float(temp_max_c) or 0.0
    out: List[Dict[str, Any]] = []
    for row in rows:
        if str(row.get("category", "")).lower() != "temp":
            continue
        celsius = _as_float(row.get("celsius") if row.get("celsius") not in (None, "") else row.get("ReadingCelsius"))
        health = str(row.get("thermal_health") or row.get("health") or "").strip()
        state = str(row.get("thermal_state") or row.get("state") or "").strip()
        status, reason = _temp_status_from_parts(health, state, celsius, temp_max, row, fail_on_warning=fail_on_warning)
        out.append({
            "Hostname": host,
            "command_status": status,
            "temp_check_status": status,
            "category": "temp",
            "Id": row.get("Id") or row.get("id") or "",
            "Name": row.get("Name") or row.get("name") or "",
            "celsius": "" if celsius is None else int(celsius) if float(celsius).is_integer() else round(celsius, 2),
            "temp_max_c": temp_max_c or "",
            "upper_nc": row.get("upper_nc", ""),
            "upper_cr": row.get("upper_cr", ""),
            "thermal_health": health,
            "thermal_state": state,
            "redfish_path": row.get("redfish_path", ""),
            "reason": reason,
        })
    return out


# Builds a one-row temperature summary for each host.
def temp_check_summary_row(host: str, temp_rows: List[Dict[str, Any]], temp_max_c: Any = 0, fail_on_warning: bool = False) -> Dict[str, Any]:
    """Summarize temperature sensor check results."""
    checked = temp_check_rows_for_tabular(host, temp_rows, temp_max_c=temp_max_c, fail_on_warning=fail_on_warning)
    temp_count = len(checked)
    failed = sum(1 for r in checked if str(r.get("temp_check_status", "")).lower() == "failed")
    warnings = sum(1 for r in checked if str(r.get("temp_check_status", "")).lower() == "warning")
    reasons: List[str] = []
    if temp_count == 0:
        reasons.append("no temperature data returned")
    if failed:
        reasons.append(f"failed_temps={failed}")
    if warnings:
        reasons.append(f"warning_temps={warnings}")
    status = _summary_status(failed, warnings, fail_on_warning=fail_on_warning, empty_failed=True, count=temp_count)
    return {
        "Hostname": host,
        "command_status": status,
        "temp_check_status": status,
        "category": "temp_summary",
        "Id": "__summary__",
        "Name": "Temperature check summary",
        "temp_count": temp_count,
        "failed_temps": failed,
        "warning_temps": warnings,
        "temp_max_c": temp_max_c or "",
        "reason": "; ".join(reasons) or "OK",
    }


# Summarizes generic Redfish component health for DIMMs, drives, CPUs, and NICs.
def component_check_summary_row(host: str, rows: List[Dict[str, Any]], category: str, fail_on_warning: bool = False) -> Dict[str, Any]:
    """Build one health-check row for a regular hardware category."""
    cat_rows = [r for r in rows if str(r.get("category", "")).lower() == category]
    failed = 0
    warnings = 0
    reasons: List[str] = []
    for row in cat_rows:
        st = row.get("Status") if isinstance(row.get("Status"), dict) else {}
        health = str(row.get("Health") or st.get("Health") or "").strip()
        state = str(row.get("State") or st.get("State") or "").strip()
        status, parts = _component_status_from_parts(category, health, state, fail_on_warning=fail_on_warning)
        if status == "Failed":
            failed += 1
            reasons.append(f"{row.get('Id') or row.get('Name') or category}: {'; '.join(parts)}")
        elif status == "Warning":
            warnings += 1
            reasons.append(f"{row.get('Id') or row.get('Name') or category}: {'; '.join(parts)}")
    status = _summary_status(failed, warnings, fail_on_warning=fail_on_warning)
    return {
        "Hostname": host,
        "command_status": status,
        "hardware_check_status": status,
        "check_category": category,
        "component_count": len(cat_rows),
        "failed_count": failed,
        "warning_count": warnings,
        "reason": "; ".join(reasons[:6]) or "OK",
    }


# Builds the combined hardware health check table.
def hardware_health_check_rows(
    host: str,
    rows: List[Dict[str, Any]],
    expected_fans: Any = None,
    fan_min_rpm: Any = 0,
    expect_psus: Any = None,
    temp_max_c: Any = 0,
    fail_on_warning: bool = False,
) -> List[Dict[str, Any]]:
    """Return an overall health row plus per-category check rows.

    why: this is the quick rack triage view: one command, one table, fewer tiny gremlins hiding in raw dumps.
    """
    fan_rows = [r for r in rows if str(r.get("category", "")).lower() == "fan"]
    psu_rows = [r for r in rows if str(r.get("category", "")).lower() == "psu"]
    temp_rows = [r for r in rows if str(r.get("category", "")).lower() == "temp"]

    category_rows: List[Dict[str, Any]] = []
    fsum = fan_check_summary_row(host, fan_rows, expected_fans=expected_fans, min_rpm=fan_min_rpm, fail_on_warning=fail_on_warning)
    category_rows.append({
        "Hostname": host,
        "command_status": fsum.get("command_status"),
        "hardware_check_status": fsum.get("fan_check_status"),
        "check_category": "fans",
        "component_count": fsum.get("fan_count"),
        "expected_count": fsum.get("expected_fan_count"),
        "failed_count": fsum.get("failed_fans"),
        "warning_count": fsum.get("warning_fans"),
        "reason": fsum.get("reason"),
    })
    psum = psu_check_summary_row(host, psu_rows, expected_psus=expect_psus, fail_on_warning=fail_on_warning)
    category_rows.append({
        "Hostname": host,
        "command_status": psum.get("command_status"),
        "hardware_check_status": psum.get("psu_check_status"),
        "check_category": "psus",
        "component_count": psum.get("psu_count"),
        "expected_count": psum.get("expected_psu_count"),
        "failed_count": psum.get("failed_psus"),
        "warning_count": psum.get("warning_psus"),
        "reason": psum.get("reason"),
    })
    tsum = temp_check_summary_row(host, temp_rows, temp_max_c=temp_max_c, fail_on_warning=fail_on_warning)
    category_rows.append({
        "Hostname": host,
        "command_status": tsum.get("command_status"),
        "hardware_check_status": tsum.get("temp_check_status"),
        "check_category": "temps",
        "component_count": tsum.get("temp_count"),
        "expected_count": "",
        "failed_count": tsum.get("failed_temps"),
        "warning_count": tsum.get("warning_temps"),
        "reason": tsum.get("reason"),
    })
    for category in ("dimm", "drive", "cpu", "nic"):
        category_rows.append(component_check_summary_row(host, rows, category, fail_on_warning=fail_on_warning))

    failed_total = sum(1 for r in category_rows if str(r.get("hardware_check_status", "")).lower() == "failed")
    warning_total = sum(1 for r in category_rows if str(r.get("hardware_check_status", "")).lower() == "warning")
    overall_status = _summary_status(failed_total, warning_total, fail_on_warning=fail_on_warning)
    counts = hardware_counts(rows)
    bad_reasons = [f"{r.get('check_category')}={r.get('hardware_check_status')}" for r in category_rows if str(r.get("hardware_check_status", "")).lower() != "ok"]
    overall = {
        "Hostname": host,
        "command_status": overall_status,
        "hardware_check_status": overall_status,
        "check_category": "overall",
        "component_count": sum(int(r.get("component_count") or 0) for r in category_rows if str(r.get("component_count") or "").isdigit()),
        "failed_count": failed_total,
        "warning_count": warning_total,
        "fan_count": counts.get("fan", 0),
        "psu_count": counts.get("psu", 0),
        "temp_count": counts.get("temp", 0),
        "dimm_count": counts.get("dimm", 0),
        "drive_count": counts.get("drive", 0),
        "reason": "; ".join(bad_reasons) or "OK",
    }
    return [overall] + category_rows


# Converts a fan health result into a command_status label.
def _fan_status_from_parts(health: str, state: str, rpm: Optional[float], min_rpm: float, row: Dict[str, Any], fail_on_warning: bool) -> Tuple[str, str]:
    """Evaluate one fan row against Redfish status plus optional RPM thresholds."""
    reasons: List[str] = []
    status = "OK"
    health_l = str(health or "").strip().lower()
    state_l = str(state or "").strip().lower()

    if health_l in {"critical", "failed", "failure"}:
        status = "Failed"
        reasons.append(f"health={health}")
    elif health_l in {"warning", "degraded"}:
        status = "Failed" if fail_on_warning else "Warning"
        reasons.append(f"health={health}")

    if state_l in {"absent", "disabled", "unavailableoffline", "offline", "standbyoffline"}:
        status = "Failed"
        reasons.append(f"state={state}")

    lower_critical = _as_float(row.get("lower_critical_rpm"))
    lower_noncritical = _as_float(row.get("lower_noncritical_rpm"))
    if rpm is None:
        if not reasons:
            status = "Warning" if not fail_on_warning else "Failed"
            reasons.append("no RPM reading")
    else:
        if min_rpm > 0 and rpm < min_rpm:
            status = "Failed"
            reasons.append(f"rpm {rpm:g} < min {min_rpm:g}")
        if lower_critical is not None and rpm <= lower_critical:
            status = "Failed"
            reasons.append(f"rpm {rpm:g} <= lower critical {lower_critical:g}")
        elif lower_noncritical is not None and rpm <= lower_noncritical:
            if status != "Failed":
                status = "Failed" if fail_on_warning else "Warning"
            reasons.append(f"rpm {rpm:g} <= lower noncritical {lower_noncritical:g}")

    return status, "; ".join(reasons) or "OK"


# Builds fan health/check rows for table, CSV, and JSON output.
def fan_check_rows_for_tabular(host: str, rows: List[Dict[str, Any]], min_rpm: Any = 0, fail_on_warning: bool = False) -> List[Dict[str, Any]]:
    """Return one checked row per fan.

    why: 'with thermal' dumped raw fan values; this tells you whether the fan is actually acceptable.
    """
    min_rpm_f = _as_float(min_rpm) or 0.0
    out: List[Dict[str, Any]] = []
    for row in rows:
        if str(row.get("category", "")).lower() != "fan":
            continue
        rpm = _as_float(row.get("fan_rpm") if row.get("fan_rpm") not in (None, "") else row.get("reading"))
        health = str(row.get("fan_health") or row.get("health") or "").strip()
        state = str(row.get("fan_state") or row.get("state") or "").strip()
        fan_status, reason = _fan_status_from_parts(health, state, rpm, min_rpm_f, row, fail_on_warning)
        out.append({
            "Hostname": host,
            "command_status": fan_status,
            "fan_check_status": fan_status,
            "category": "fan",
            "Id": row.get("Id") or row.get("id") or "",
            "Name": row.get("Name") or row.get("name") or "",
            "fan_rpm": "" if rpm is None else int(rpm) if float(rpm).is_integer() else round(rpm, 2),
            "reading_units": row.get("reading_units") or row.get("units") or "",
            "fan_health": health,
            "fan_state": state,
            "lower_noncritical_rpm": row.get("lower_noncritical_rpm", ""),
            "lower_critical_rpm": row.get("lower_critical_rpm", ""),
            "upper_noncritical_rpm": row.get("upper_noncritical_rpm", ""),
            "upper_critical_rpm": row.get("upper_critical_rpm", ""),
            "reason": reason,
        })
    return out


# Builds a one-row fan check summary for each host.
def fan_check_summary_row(host: str, fan_rows: List[Dict[str, Any]], expected_fans: Any = None, min_rpm: Any = 0, fail_on_warning: bool = False) -> Dict[str, Any]:
    """Summarize fan check results so multi-host runs can fail loudly and sort/filter cleanly."""
    checked = fan_check_rows_for_tabular(host, fan_rows, min_rpm=min_rpm, fail_on_warning=fail_on_warning)
    fan_count = len(checked)
    expected = None
    if expected_fans not in (None, ""):
        try:
            expected = int(expected_fans)
        except Exception:
            expected = None
    failed = sum(1 for r in checked if str(r.get("fan_check_status", "")).lower() == "failed")
    warnings = sum(1 for r in checked if str(r.get("fan_check_status", "")).lower() == "warning")
    reasons: List[str] = []
    status = "OK"
    if fan_count == 0:
        status = "Failed"
        reasons.append("no fan data returned")
    if expected is not None and fan_count != expected:
        status = "Failed"
        reasons.append(f"fan_count {fan_count} != expected {expected}")
    if failed:
        status = "Failed"
        reasons.append(f"failed_fans={failed}")
    if warnings:
        if status != "Failed":
            status = "Failed" if fail_on_warning else "Warning"
        reasons.append(f"warning_fans={warnings}")
    return {
        "Hostname": host,
        "command_status": status,
        "fan_check_status": status,
        "category": "fan_summary",
        "Id": "__summary__",
        "Name": "Fan check summary",
        "fan_count": fan_count,
        "expected_fan_count": "" if expected is None else expected,
        "failed_fans": failed,
        "warning_fans": warnings,
        "min_rpm": min_rpm or "",
        "reason": "; ".join(reasons) or "OK",
    }


# Renders hw rows for tabular without leaking extra details to callers.
def hw_rows_for_tabular(host: str, rows: List[Dict[str, Any]], dimm_full_info: bool = False) -> List[Dict[str, Any]]:
    """Normalize hardware rows for table/CSV.

    why: keep CSV sane + consistent for spreadsheet people (including Future You at 2AM).
    """
    out: List[Dict[str, Any]] = []
    for r in rows:
        cat = str(r.get("category", "")).lower()
        if cat == "dimm" and not dimm_full_info:
            out.append(_compact_dimm_row(host, r))
            continue
        if cat == "fan":
            fan_rows = fan_check_rows_for_tabular(host, [r])
            out.extend(fan_rows)
            continue
        if cat == "psu":
            psu_rows = psu_check_rows_for_tabular(host, [r])
            out.extend(psu_rows)
            continue
        if cat == "temp":
            temp_rows = temp_check_rows_for_tabular(host, [r])
            out.extend(temp_rows)
            continue

        rr = dict(r)
        rr["Hostname"] = host


        if str(rr.get("category", "")).lower() == "dimm":
            rr["CapacityGiB"] = rr.get("CapacityGiB") if rr.get("CapacityGiB") not in (None, "") else _capacity_mib_to_gib(rr.get("CapacityMiB"))
            st = rr.get("Status") if isinstance(rr.get("Status"), dict) else {}
            rr.setdefault("State", st.get("State", ""))
            rr.setdefault("Health", st.get("Health", ""))


        rr["Status"] = _status_to_str(rr.get("Status"))


        if rr.get("OperatingSpeedMhz") in (None, "") and rr.get("category") == "cpu":
            rr["OperatingSpeedMhz"] = rr.get("MaxSpeedMHz") or rr.get("OperatingSpeedMhz") or ""


        cat = str(rr.get("category", "")).lower()
        if cat == "dimm":
            pref = _DIMM_CSV_PREF
        elif cat == "temp":
            rr.setdefault("thermal_state", rr.get("state", ""))
            rr.setdefault("thermal_health", rr.get("health", ""))
            pref = _TEMP_CSV_PREF
        else:
            pref = _HW_CSV_PREF
        for k in pref:
            rr.setdefault(k, "")

        out.append(rr)
    return out


# Runs ordered headers without leaking extra details to callers.
def _ordered_headers(rows: List[Dict[str, Any]], preferred: List[str]) -> List[str]:
    keys = []
    seen = set()
    for r in rows:
        for k in r.keys():
            if k not in seen:
                seen.add(k)
                keys.append(k)

    head = [k for k in preferred if k in seen]
    tail = [k for k in keys if k not in head]

    tail_sorted = sorted(tail)
    return head + tail_sorted


# Detects fan check rows so full tables keep the useful health columns left.
def _looks_like_fan_rows(rows: List[Dict[str, Any]]) -> bool:
    """Detect fan check/detail rows for stable table ordering."""
    if not rows:
        return False
    sample = rows[0]
    if not isinstance(sample, dict):
        return False
    return "fan_check_status" in sample or str(sample.get("category", "")).lower() in {"fan", "fan_summary"}


# Detects PSU check rows so full tables keep useful power columns left.
def _looks_like_psu_rows(rows: List[Dict[str, Any]]) -> bool:
    """Detect PSU check/detail rows for stable table ordering."""
    if not rows:
        return False
    sample = rows[0]
    if not isinstance(sample, dict):
        return False
    return "psu_check_status" in sample or str(sample.get("category", "")).lower() in {"psu", "psu_summary"}


# Detects combined hardware health rows so the important columns land left.
def _looks_like_hw_health_rows(rows: List[Dict[str, Any]]) -> bool:
    """Detect hardware health-check rows for stable table ordering."""
    if not rows:
        return False
    sample = rows[0]
    if not isinstance(sample, dict):
        return False
    return "hardware_check_status" in sample or "check_category" in sample


# Detects thermal temperature rows so full tables keep useful thermal columns left.
def _looks_like_temp_rows(rows: List[Dict[str, Any]]) -> bool:
    """Detect temperature rows for stable table ordering."""
    if not rows:
        return False
    sample = rows[0]
    if not isinstance(sample, dict):
        return False
    return "temp_check_status" in sample or str(sample.get("category", "")).lower() in {"temp", "temp_summary"} or "thermal_health" in sample


# Applies looks like dimm rows without leaking extra details to callers.
def _looks_like_dimm_rows(rows: List[Dict[str, Any]]) -> bool:
    """Detect compact DIMM rows so headers stay in the exact human-friendly order.

    why: alphabetical memory columns are goblin behavior; inventory tables need muscle memory.
    """
    if not rows:
        return False
    sample = rows[0]
    if not isinstance(sample, dict):
        return False
    return "CapacityGiB" in sample and "MemoryDeviceType" in sample and "BaseModuleType" in sample


# Parses looks like hw summary rows without leaking extra details to callers.
def _looks_like_hw_summary_rows(rows: List[Dict[str, Any]]) -> bool:
    """Detect compact all-hardware summary rows so the useful columns stay left."""
    if not rows:
        return False
    sample = rows[0]
    if not isinstance(sample, dict):
        return False
    return "cpu_count" in sample and "total_memory_gib" in sample and "drive_count" in sample


# Handles looks like hw rows without leaking extra details to callers.
def _looks_like_hw_rows(rows: List[Dict[str, Any]]) -> bool:
    if not rows:
        return False
    sample = rows[0]
    if not isinstance(sample, dict):
        return False
    return ("category" in sample) and ("Id" in sample or "ID" in sample) and ("Manufacturer" in sample or "SerialNumber" in sample)

# Collects save hardware artifacts without leaking extra details to callers.
def save_hardware_artifacts(host: str, rows: List[Dict[str, Any]]) -> Dict[str, str]:
    """
    Save rf-hardware output per host.
    why: so you can build 10 boxes and still answer "what’s in server 7?" without re-running anything.
    """
    if not ART:
        return {}
    hdir = ART.hardware_dir(host)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")

    json_path = hdir / f"hardware-{stamp}.json"
    csv_path = hdir / f"hardware-{stamp}.csv"
    latest_json = hdir / "hardware-latest.json"
    latest_csv = hdir / "hardware-latest.csv"

    json_blob = json.dumps(rows, indent=2)
    json_path.write_text(json_blob, encoding="utf-8")
    latest_json.write_text(json_blob, encoding="utf-8")

    csv_rows = hw_rows_for_tabular(host, rows)

    headers, _ = to_rows(csv_rows)
    # Writes write csv data without making callers handle file plumbing.
    def _write_csv(path: Path) -> None:
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=headers)
            w.writeheader()
            for r in csv_rows:
                w.writerow({k: r.get(k, "") for k in headers})

    _write_csv(csv_path)
    _write_csv(latest_csv)

    return {"json": str(json_path), "csv": str(csv_path), "latest_json": str(latest_json), "latest_csv": str(latest_csv)}


# Loads load config data from disk or config.
def load_config(path: Optional[str], profile: Optional[str] = None) -> Dict[str, str]:
    cfg: Dict[str, str] = {}
    p = Path(path or CONFIG_DEFAULT_PATH)
    if not p.exists():
        cfg["__views_json"] = "{}"
        cfg["__config_path"] = str(p)
        return cfg
    cp = configparser.ConfigParser()
    cp.read(p)
    if cp.has_section("defaults"):
        for k, v in cp.items("defaults"):
            cfg[k.lower()] = v
    if profile:
        psec = f"profile:{profile}"
        if cp.has_section(psec):
            for k, v in cp.items(psec):
                cfg[k.lower()] = v
    cfg["__views_json"] = json.dumps(_collect_view_config(cp))
    cfg["__config_path"] = str(p)
    return cfg


# Loads resolve without leaking extra details to callers.
def resolve(cli: Optional[str], env_name: str, cfg: Dict[str, str], key: str, default: Optional[str]) -> Optional[str]:
    if cli is not None:
        return cli
    e = os.environ.get(env_name)
    if e not in (None, ""):
        return e
    if key in cfg:
        return cfg[key]
    return default


# Keeps apply settings without leaking extra details to callers.
def apply_settings(args: argparse.Namespace, cfg: Dict[str, str]) -> argparse.Namespace:
    """Apply config/env defaults onto parsed args, without clobbering explicit CLI flags.

    why: this keeps the CLI sane — flags win, then env, then INI, then hard defaults.
    """

    if getattr(args, "json", False):
        args.format = "json"


    try:
        configure_output(args, cfg)
    except Exception:
        pass


    args.rf_user = resolve(getattr(args, "rf_user", None), "OBMC_RF_USER", cfg, "rf_user", "root")
    args.rf_pass = resolve(getattr(args, "rf_pass", None), "OBMC_RF_PASS", cfg, "rf_pass", "")
    if getattr(args, "rf_verify", None) is None:
        args.rf_verify = (resolve(None, "OBMC_RF_VERIFY", cfg, "rf_verify", "false").lower() == "true")

    try:
        args.rf_timeout = int(resolve(str(getattr(args, "rf_timeout", None)) if getattr(args, "rf_timeout", None) is not None else None,
                                     "OBMC_RF_TIMEOUT", cfg, "rf_timeout", "30") or "30")
    except Exception:
        args.rf_timeout = 30


    args.ssh_user = resolve(getattr(args, "ssh_user", None), "OBMC_SSH_USER", cfg, "ssh_user", "root")
    args.ssh_pass = resolve(getattr(args, "ssh_pass", None), "OBMC_SSH_PASS", cfg, "ssh_pass", "")
    args.sol_method = resolve(getattr(args, "sol_method", None), "OBMC_SOL_METHOD", cfg, "sol_method", "auto")
    try:
        args.sol_port = int(resolve(str(getattr(args, "sol_port", None)) if getattr(args, "sol_port", None) is not None else None, "OBMC_SOL_PORT", cfg, "sol_port", "2200") or "2200")
    except Exception:
        args.sol_port = 2200
    try:
        args.sol_ssh_port = int(resolve(str(getattr(args, "sol_ssh_port", None)) if getattr(args, "sol_ssh_port", None) is not None else None, "OBMC_SOL_SSH_PORT", cfg, "sol_ssh_port", "22") or "22")
    except Exception:
        args.sol_ssh_port = 22
    args.sol_console_command = resolve(getattr(args, "sol_console_command", None), "OBMC_SOL_CONSOLE_COMMAND", cfg, "sol_console_command", "obmc-console-client")
    try:
        args.sol_connect_timeout = int(resolve(str(getattr(args, "sol_connect_timeout", None)) if getattr(args, "sol_connect_timeout", None) is not None else None, "OBMC_SOL_CONNECT_TIMEOUT", cfg, "sol_connect_timeout", "15") or "15")
    except Exception:
        args.sol_connect_timeout = 15
    args.sol_log_dir = os.path.expanduser(str(resolve(getattr(args, "sol_log_dir", None), "OBMC_SOL_LOG_DIR", cfg, "sol_log_dir", "./sol-logs") or "./sol-logs"))


    args.ipmi_user = resolve(getattr(args, "ipmi_user", None), "OBMC_IPMI_USER", cfg, "ipmi_user", "root")
    args.ipmi_pass = resolve(getattr(args, "ipmi_pass", None), "OBMC_IPMI_PASS", cfg, "ipmi_pass", "")
    args.ipmi_if = resolve(getattr(args, "ipmi_if", None), "OBMC_IPMI_IF", cfg, "ipmi_if", "lanplus")
    args.ipmi_priv = resolve(getattr(args, "ipmi_priv", None), "OBMC_IPMI_PRIV", cfg, "ipmi_priv", "OPERATOR")
    args.ipmi_cipher = resolve(getattr(args, "ipmi_cipher", None), "OBMC_IPMI_CIPHER", cfg, "ipmi_cipher", "17")


    try:
        args.parallel = int(resolve(str(getattr(args, "parallel", None)) if getattr(args, "parallel", None) is not None else None,
                                   "OBMC_PARALLEL", cfg, "parallel", "8") or "8")
    except Exception:
        args.parallel = 8

    try:
        args.timeout = int(resolve(str(getattr(args, "timeout", None)) if getattr(args, "timeout", None) is not None else None,
                                  "OBMC_TIMEOUT", cfg, "timeout", "120") or "120")
    except Exception:
        args.timeout = 120

    args.cache_dir = resolve(getattr(args, "cache_dir", None), "OBMC_CACHE", cfg, "cache_dir", "~/.obmc_cache")
    args.cache_dir = os.path.expanduser(str(args.cache_dir))
    args.identify_cache_file = resolve(getattr(args, "identify_cache_file", None), "OBMC_IDENTIFY_CACHE_FILE", cfg, "identify_cache_file", "") or ""
    if args.identify_cache_file:
        args.identify_cache_file = os.path.expanduser(str(args.identify_cache_file))
    args.firmware_cache_file = resolve(getattr(args, "firmware_cache_file", None), "OBMC_FIRMWARE_CACHE_FILE", cfg, "firmware_cache_file", "") or ""
    if args.firmware_cache_file:
        args.firmware_cache_file = os.path.expanduser(str(args.firmware_cache_file))

    if getattr(args, "skip_if_same", None) is None:
        args.skip_if_same = (resolve(None, "OBMC_SKIP_IF_SAME", cfg, "skip_if_same", "true").lower() == "true")


    art_root_cli = getattr(args, "artifacts_root", None) or getattr(args, "art_root", None)
    write_artifacts = bool(getattr(args, "write_artifacts", False) or art_root_cli)
    log_events = bool(getattr(args, "log_events", False))
    if log_events:
        write_artifacts = True

    art_root = os.path.expanduser(str(art_root_cli)) if art_root_cli else None
    args.write_artifacts = write_artifacts
    args.log_events = log_events

    global ART
    ART = ArtifactManager(art_root, log_events=log_events) if write_artifacts else None

    return args

# Command handler for init config.
def cmd_init_config(args: argparse.Namespace) -> int:
    """CLI wrapper for init-config.

    why: keep obmc.py thin and keep config logic in one place.
    """
    path = getattr(args, "config", None) or CONFIG_DEFAULT_PATH
    ok, msg = init_config(path, args, force=bool(getattr(args, "force", False)))
    print(msg)
    return EC_OK if ok else EC_FAIL


# Keeps init config without leaking extra details to callers.
def init_config(path: str, args: argparse.Namespace, force: bool) -> Tuple[bool, str]:
    p = Path(path)
    if p.exists() and not force:
        return False, f"Config exists: {p} (use --force)"
    cp = configparser.ConfigParser()
    cp["defaults"] = {
        "rf_user": args.rf_user or "root",
        "rf_pass": args.rf_pass or "",
        "rf_verify": str(bool(args.rf_verify)).lower() if args.rf_verify is not None else "false",
        "rf_timeout": str(args.rf_timeout or 30),
        "ssh_user": args.ssh_user or "root",
        "ssh_pass": args.ssh_pass or "",
        "sol_method": "auto",
        "sol_port": "2200",
        "sol_ssh_port": "22",
        "sol_console_command": "obmc-console-client",
        "sol_connect_timeout": "15",
        "sol_log_dir": "./sol-logs",
        "ipmi_user": args.ipmi_user or "root",
        "ipmi_pass": args.ipmi_pass or "",
        "ipmi_if": args.ipmi_if or "lanplus",
        "ipmi_priv": args.ipmi_priv or "OPERATOR",
        "ipmi_cipher": str(args.ipmi_cipher or "17"),
        "parallel": str(args.parallel or 8),
        "timeout": str(args.timeout or 120),
        "cache_dir": args.cache_dir or "~/.obmc_cache",
        "identify_cache_file": "~/.obmc_cache/identify_compat.json",
        "firmware_cache_file": "~/.obmc_cache/firmware_compat.json",
        "skip_if_same": "true",
    }

    # Named output views. Rename compact/custom1/custom2 to whatever makes sense.
    # Section format: [view:<action-key>:<view-name>]
    for full_key, cols in sorted(BUILTIN_VIEW_COLUMNS.items()):
        if not full_key.endswith(":compact"):
            continue
        action_key, view_name = full_key.rsplit(":", 1)
        cp[f"view:{action_key}:{view_name}"] = {"columns": cols}
        cp[f"view:{action_key}:custom1"] = {"columns": cols}
        cp[f"view:{action_key}:custom2"] = {"columns": cols}
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        cp.write(f)
    return True, f"Wrote config: {p}"


# Reads merge args without leaking extra details to callers.
def merge_args(args: argparse.Namespace) -> argparse.Namespace:
    cfg = load_config(getattr(args, "config", None), getattr(args, "profile", None))
    args.rf_user = resolve(getattr(args, "rf_user", None), "OBMC_RF_USER", cfg, "rf_user", "root")
    args.rf_pass = resolve(getattr(args, "rf_pass", None), "OBMC_RF_PASS", cfg, "rf_pass", "")
    if getattr(args, "rf_verify", None) is None:
        args.rf_verify = (resolve(None, "OBMC_RF_VERIFY", cfg, "rf_verify", "false").lower() == "true")
    args.rf_timeout = int(resolve(str(getattr(args, "rf_timeout", None)) if getattr(args, "rf_timeout", None) is not None else None, "OBMC_RF_TIMEOUT", cfg, "rf_timeout", "30") or "30")

    args.ssh_user = resolve(getattr(args, "ssh_user", None), "OBMC_SSH_USER", cfg, "ssh_user", "root")
    args.ssh_pass = resolve(getattr(args, "ssh_pass", None), "OBMC_SSH_PASS", cfg, "ssh_pass", "")
    args.sol_method = resolve(getattr(args, "sol_method", None), "OBMC_SOL_METHOD", cfg, "sol_method", "auto")
    args.sol_port = int(resolve(str(getattr(args, "sol_port", None)) if getattr(args, "sol_port", None) is not None else None, "OBMC_SOL_PORT", cfg, "sol_port", "2200") or "2200")
    args.sol_ssh_port = int(resolve(str(getattr(args, "sol_ssh_port", None)) if getattr(args, "sol_ssh_port", None) is not None else None, "OBMC_SOL_SSH_PORT", cfg, "sol_ssh_port", "22") or "22")
    args.sol_console_command = resolve(getattr(args, "sol_console_command", None), "OBMC_SOL_CONSOLE_COMMAND", cfg, "sol_console_command", "obmc-console-client")
    args.sol_log_dir = os.path.expanduser(str(resolve(getattr(args, "sol_log_dir", None), "OBMC_SOL_LOG_DIR", cfg, "sol_log_dir", "./sol-logs") or "./sol-logs"))

    args.ipmi_user = resolve(getattr(args, "ipmi_user", None), "OBMC_IPMI_USER", cfg, "ipmi_user", "root")
    args.ipmi_pass = resolve(getattr(args, "ipmi_pass", None), "OBMC_IPMI_PASS", cfg, "ipmi_pass", "")
    args.ipmi_if = resolve(getattr(args, "ipmi_if", None), "OBMC_IPMI_IF", cfg, "ipmi_if", "lanplus")
    args.ipmi_priv = resolve(getattr(args, "ipmi_priv", None), "OBMC_IPMI_PRIV", cfg, "ipmi_priv", "OPERATOR")
    args.ipmi_cipher = resolve(getattr(args, "ipmi_cipher", None), "OBMC_IPMI_CIPHER", cfg, "ipmi_cipher", "17")

    args.parallel = int(resolve(str(getattr(args, "parallel", None)) if getattr(args, "parallel", None) is not None else None, "OBMC_PARALLEL", cfg, "parallel", "8") or "8")
    args.timeout = int(resolve(str(getattr(args, "timeout", None)) if getattr(args, "timeout", None) is not None else None, "OBMC_TIMEOUT", cfg, "timeout", "120") or "120")
    args.cache_dir = resolve(getattr(args, "cache_dir", None), "OBMC_CACHE", cfg, "cache_dir", "~/.obmc_cache")
    if getattr(args, "skip_if_same", None) is None:
        args.skip_if_same = (resolve(None, "OBMC_SKIP_IF_SAME", cfg, "skip_if_same", "true").lower() == "true")
    return args


# Maps read hosts without leaking extra details to callers.
def read_hosts(args: argparse.Namespace) -> List[str]:
    hosts: List[str] = []
    if getattr(args, "hosts", None):
        hosts.extend(args.hosts)
    if getattr(args, "hosts_file", None):
        with open(args.hosts_file, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                hosts.append(s.split(",")[0].strip())
    if not hosts:
        raise SystemExit("No hosts specified. Use -H or --hosts-file.")
    seen = set()
    out: List[str] = []
    for h in hosts:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


# Groups r f resp state and behavior behind a small interface.
@dataclass
class RFResp:
    code: int
    body: Any
    headers: Dict[str, Any]
    upload_stats: Dict[str, Any] = field(default_factory=dict)


# Sends a Redfish request and returns a consistent status/body tuple.
def rf_req(
    host: str,
    path: str,
    method: str,
    data: Optional[bytes],
    user: str,
    pwd: str,
    verify: bool,
    timeout: int,
    content_type: Optional[str] = None,
) -> RFResp:
    url = f"https://{host}{path}" if not path.startswith("http") else path
    req = urllib.request.Request(url, data=data, method=method)
    auth = base64.b64encode(f"{user}:{pwd}".encode()).decode()
    req.add_header("Authorization", f"Basic {auth}")
    if content_type:
        req.add_header("Content-Type", content_type)

    ctx = None
    if not verify:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read()
            try:
                body = json.loads(raw.decode()) if raw else {}
            except Exception:
                body = raw.decode(errors="replace")
            return RFResp(resp.getcode(), body, dict(resp.headers))
    except urllib.error.HTTPError as e:
        try:
            raw = e.read().decode()
            body = json.loads(raw)
        except Exception:
            body = {"error": str(e)}
        return RFResp(e.code, body, {})
    except Exception as e:
        return RFResp(0, {"error": str(e)}, {})


# Redfish helper for get.
def rf_get(host: str, args: argparse.Namespace, path: str) -> RFResp:
    return rf_req(host, path, "GET", None, args.rf_user, args.rf_pass, args.rf_verify, args.rf_timeout)


# Redfish helper for patch.
def rf_patch(host: str, args: argparse.Namespace, path: str, body: Dict[str, Any]) -> RFResp:
    data = json.dumps(body).encode("utf-8")
    return rf_req(host, path, "PATCH", data, args.rf_user, args.rf_pass, args.rf_verify, args.rf_timeout, content_type="application/json")


# Redfish helper for post.
def rf_post(host: str, args: argparse.Namespace, path: str, body: Dict[str, Any]) -> RFResp:
    """POST JSON to a Redfish action target.

    why: actions like ComputerSystem.Reset are POSTs, not PATCHes. Tiny detail, huge pain if wrong.
    """
    data = json.dumps(body).encode("utf-8")
    return rf_req(host, path, "POST", data, args.rf_user, args.rf_pass, args.rf_verify, args.rf_timeout, content_type="application/json")


# Redfish helper for post bytes.
def rf_post_bytes(
    host: str,
    args: argparse.Namespace,
    path: str,
    data: bytes,
    content_type: str,
    extra_headers: Optional[Dict[str, str]] = None,
    progress_callback: Optional[Any] = None,
    progress_stall_seconds: int = 60,
    progress_chunk_bytes: int = 1048576,
) -> RFResp:
    """POST bytes to a Redfish URI and optionally report client-side upload progress."""
    url = f"https://{host}{path}" if not path.startswith("http") else path
    parsed = urllib.parse.urlsplit(url)
    request_path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    use_https = parsed.scheme.lower() != "http"
    conn_host = parsed.hostname or host
    conn_port = parsed.port
    total = len(data or b"")
    chunk_size = max(4096, int(progress_chunk_bytes or 1048576))
    stall_s = max(1, int(progress_stall_seconds or 60))
    started = time.time()
    last_progress = started
    sent = 0

    # Reports upload byte counters without making the caller know HTTP internals.
    def report(status: str, stalled: bool = False) -> None:
        elapsed = max(0.001, time.time() - started)
        rate = (sent / 1048576.0) / elapsed if sent else 0.0
        remaining = max(0, total - sent)
        eta = int(remaining / (rate * 1048576.0)) if rate > 0 else ""
        pct = round((sent / total) * 100.0, 1) if total else 100.0
        if progress_callback:
            try:
                progress_callback(
                    sent=sent,
                    total=total,
                    pct=pct,
                    rate_mib_s=round(rate, 2),
                    eta_s=eta,
                    status=status,
                    stalled=stalled,
                )
            except Exception:
                pass

    ctx = None
    if use_https and not args.rf_verify:
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    stats: Dict[str, Any] = {
        "upload_bytes_total": total,
        "upload_bytes_sent": 0,
        "upload_elapsed_s": 0.0,
        "upload_rate_mib_s": 0.0,
        "upload_eta_seconds": "",
        "upload_stalled": False,
    }

    try:
        conn_cls = http.client.HTTPSConnection if use_https else http.client.HTTPConnection
        conn_kwargs: Dict[str, Any] = {"timeout": args.rf_timeout}
        if use_https:
            conn_kwargs["context"] = ctx
        conn = conn_cls(conn_host, conn_port, **conn_kwargs)
        auth = base64.b64encode(f"{args.rf_user}:{args.rf_pass}".encode()).decode()
        headers = {
            "Authorization": f"Basic {auth}",
            "Content-Type": content_type,
            "Content-Length": str(total),
        }
        for k, v in (extra_headers or {}).items():
            headers[str(k)] = str(v)

        conn.putrequest("POST", request_path)
        for k, v in headers.items():
            conn.putheader(k, v)
        conn.endheaders()
        report("starting")

        view = memoryview(data or b"")
        while sent < total:
            end = min(sent + chunk_size, total)
            try:
                conn.send(view[sent:end].tobytes())
            except Exception:
                if time.time() - last_progress >= stall_s:
                    stats["upload_stalled"] = True
                    report("stalled", stalled=True)
                raise
            sent = end
            last_progress = time.time()
            report("streaming" if sent < total else "sent")

        resp = conn.getresponse()
        raw = resp.read()
        try:
            body = json.loads(raw.decode()) if raw else {}
        except Exception:
            body = raw.decode(errors="replace")
        elapsed = max(0.001, time.time() - started)
        stats.update({
            "upload_bytes_sent": sent,
            "upload_elapsed_s": round(elapsed, 2),
            "upload_rate_mib_s": round((sent / 1048576.0) / elapsed, 2) if sent else 0.0,
            "upload_eta_seconds": 0 if sent >= total else stats.get("upload_eta_seconds", ""),
        })
        return RFResp(resp.status, body, dict(resp.headers), upload_stats=stats)
    except Exception as e:
        elapsed = max(0.001, time.time() - started)
        stats.update({
            "upload_bytes_sent": sent,
            "upload_elapsed_s": round(elapsed, 2),
            "upload_rate_mib_s": round((sent / 1048576.0) / elapsed, 2) if sent else 0.0,
            "upload_eta_seconds": "",
        })
        return RFResp(0, {"error": str(e)}, {}, upload_stats=stats)


# Runs csv list without leaking extra details to callers.
def _csv_list(values: Any) -> List[str]:
    out: List[str] = []
    if values in (None, ""):
        return out
    if isinstance(values, str):
        values = [values]
    for item in values:
        for part in str(item).split(","):
            val = part.strip()
            if val:
                out.append(val)
    return out


# Keeps header value without leaking extra details to callers.
def _header_value(headers: Dict[str, Any], name: str) -> str:
    for k, v in (headers or {}).items():
        if str(k).lower() == name.lower():
            return str(v)
    return ""


# Checks sha256 file without leaking extra details to callers.
def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


# Redfish helper for update service info.
def rf_update_service_info(host: str, args: argparse.Namespace) -> Dict[str, Any]:
    """Return UpdateService capabilities in a compact row-friendly shape."""
    path = str(getattr(args, "target_path", "") or "/redfish/v1/UpdateService")
    r = rf_get(host, args, path)
    if r.code == 0 or r.code >= 400 or not isinstance(r.body, dict):
        raise RuntimeError(f"UpdateService GET failed rc={r.code}: {r.body}")

    body = r.body
    actions = body.get("Actions") if isinstance(body.get("Actions"), dict) else {}
    simple = actions.get("#UpdateService.SimpleUpdate") if isinstance(actions.get("#UpdateService.SimpleUpdate"), dict) else {}
    action_info = simple.get("@Redfish.ActionInfo") or simple.get("@Redfish.ActionInfo@odata.id") or ""

    return {
        "host": host,
        "ok": True,
        "update_service": path,
        "service_enabled": body.get("ServiceEnabled", ""),
        "firmware_inventory": (body.get("FirmwareInventory") or {}).get("@odata.id", "") if isinstance(body.get("FirmwareInventory"), dict) else body.get("FirmwareInventory", ""),
        "software_inventory": (body.get("SoftwareInventory") or {}).get("@odata.id", "") if isinstance(body.get("SoftwareInventory"), dict) else body.get("SoftwareInventory", ""),
        "simple_update_target": simple.get("target", ""),
        "simple_update_action_info": action_info,
        "multipart_http_push_uri": body.get("MultipartHttpPushUri", ""),
        "http_push_uri": body.get("HttpPushUri", ""),
        "http_push_uri_targets_busy": body.get("HttpPushUriTargetsBusy", ""),
        "http_push_uri_options_busy": body.get("HttpPushUriOptionsBusy", ""),
        "max_image_size_bytes": body.get("MaxImageSizeBytes", ""),
        "preferred_file_method": "multipart" if body.get("MultipartHttpPushUri") else ("http-push" if body.get("HttpPushUri") else ""),
        "supported": ",".join(
            name for name, val in (
                ("multipart", body.get("MultipartHttpPushUri")),
                ("http-push", body.get("HttpPushUri")),
                ("simple", simple.get("target")),
            ) if val
        ),
    }


# Renders fw related paths without leaking extra details to callers.
def _fw_related_paths(item: Dict[str, Any]) -> List[str]:
    related = item.get("RelatedItem")
    if not isinstance(related, list):
        return []
    out: List[str] = []
    for entry in related:
        if isinstance(entry, dict) and entry.get("@odata.id"):
            out.append(str(entry.get("@odata.id")))
    return out


# Builds fw aliases for item without leaking extra details to callers.
def _fw_aliases_for_item(item: Dict[str, Any]) -> List[str]:
    ident = str(item.get("Id") or "").lower()
    desc = str(item.get("Description") or "").lower()
    related = " ".join(_fw_related_paths(item)).lower()
    hay = " ".join([ident, desc, related])
    aliases: List[str] = []

    # Prepares add without leaking extra details to callers.
    def add(*vals: str) -> None:
        for val in vals:
            v = val.strip().lower()
            if v and v not in aliases:
                aliases.append(v)

    if "manager" in related or "bmc" in hay:
        add("bmc", "manager")
    if "bios" in hay or "host image" in desc:
        add("bios", "host-bios", "host")
    if "hpm_fpga" in hay or "hpm fpga" in hay:
        add("hpm-fpga", "hpm_fpga", "fpga")
    if "retimer" in hay:
        add("retimer", "retimer-bundle", "retimer_bundle")
    if "vr_bundle" in hay or "vr bundle" in hay:
        add("vr", "vr-bundle", "vr_bundle")
    if ident:
        add(ident)
    return aliases


# Maps FirmwareInventory entries to friendly component names.
def rf_firmware_targets(host: str, args: argparse.Namespace) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for item in rf_inventory(host, args):
        ref = str(item.get("Ref") or "")
        body: Dict[str, Any] = {}
        if ref:
            resp = rf_get(host, args, ref)
            if isinstance(resp.body, dict):
                body = resp.body
        merged = dict(item)
        merged.update({k: v for k, v in body.items() if k not in merged})
        aliases = _fw_aliases_for_item(merged)
        rows.append({
            "host": host,
            "alias": ",".join(aliases),
            "Id": merged.get("Id", ""),
            "Description": merged.get("Description", ""),
            "Version": merged.get("Version", ""),
            "Updateable": merged.get("Updateable", ""),
            "Health": (merged.get("Status") or {}).get("Health", "") if isinstance(merged.get("Status"), dict) else "",
            "State": (merged.get("Status") or {}).get("State", "") if isinstance(merged.get("Status"), dict) else "",
            "Ref": ref or str(merged.get("@odata.id") or ""),
            "RelatedItem": ",".join(_fw_related_paths(merged)),
        })
    return rows


# Applies resolve firmware components without leaking extra details to callers.
def _resolve_firmware_components(host: str, args: argparse.Namespace, components: List[str]) -> Tuple[List[str], List[Dict[str, Any]]]:
    wanted = {c.strip().lower() for c in components if c and c.strip()}
    if not wanted:
        return [], []

    rows = rf_firmware_targets(host, args)
    found: List[str] = []
    matched: List[Dict[str, Any]] = []
    allow_nonupdateable = bool(getattr(args, "allow_nonupdateable_target", False))

    for row in rows:
        aliases = {a.strip().lower() for a in str(row.get("alias") or "").split(",") if a.strip()}
        if aliases & wanted:
            if row.get("Updateable") is False and not allow_nonupdateable:
                raise RuntimeError(
                    f"firmware component {sorted(aliases & wanted)[0]!r} maps to {row.get('Ref')} but Updateable is false"
                )
            ref = str(row.get("Ref") or "")
            if ref and ref not in found:
                found.append(ref)
                matched.append(row)

    missing = sorted(wanted - {a for row in matched for a in str(row.get("alias") or "").lower().split(",") if a})
    if missing:
        known = sorted({a for row in rows for a in str(row.get("alias") or "").split(",") if a})
        raise RuntimeError(f"unknown firmware component(s): {', '.join(missing)}. Known aliases: {', '.join(known) or 'none'}")

    return found, matched


# Applies multipart body without leaking extra details to callers.
def _multipart_body(file_path: Path, params: Dict[str, Any], file_field: str, params_field: str) -> Tuple[bytes, str]:
    boundary = f"----obmc-{int(time.time() * 1000)}-{os.getpid()}"
    chunks: List[bytes] = []

    # Collects add text without leaking extra details to callers.
    def add_text(name: str, value: str, content_type: str = "text/plain") -> None:
        chunks.append(f"--{boundary}\r\n".encode())
        chunks.append(f'Content-Disposition: form-data; name="{name}"\r\n'.encode())
        chunks.append(f"Content-Type: {content_type}\r\n\r\n".encode())
        chunks.append(value.encode("utf-8"))
        chunks.append(b"\r\n")

    add_text(params_field, json.dumps(params), "application/json")
    chunks.append(f"--{boundary}\r\n".encode())
    chunks.append(
        f'Content-Disposition: form-data; name="{file_field}"; filename="{file_path.name}"\r\n'.encode()
    )
    chunks.append(b"Content-Type: application/octet-stream\r\n\r\n")
    chunks.append(file_path.read_bytes())
    chunks.append(b"\r\n")
    chunks.append(f"--{boundary}--\r\n".encode())
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


# Runs task path from response without leaking extra details to callers.
def _task_path_from_response(resp: RFResp) -> str:
    loc = _header_value(resp.headers, "Location")
    if loc:
        return loc
    body = resp.body if isinstance(resp.body, dict) else {}
    for key in ("TaskMonitor", "@odata.id"):
        val = body.get(key)
        if val:
            return str(val)
    task = body.get("Task") if isinstance(body.get("Task"), dict) else {}
    if task.get("@odata.id"):
        return str(task.get("@odata.id"))
    return ""


# Summarizes a Redfish task into columns that stay readable in bulk output.
def _task_summary(host: str, task_path: str, body: Dict[str, Any]) -> Dict[str, Any]:
    messages = body.get("Messages", "")
    if isinstance(messages, list):
        message_text = "; ".join(
            str(m.get("Message") or m.get("MessageId") or m) if isinstance(m, dict) else str(m)
            for m in messages
        )
    else:
        message_text = str(messages or "")
    return {
        "host": host,
        "ok": True,
        "task_path": task_path,
        "id": body.get("Id", ""),
        "name": body.get("Name", ""),
        "task_state": body.get("TaskState", ""),
        "task_status": body.get("TaskStatus", ""),
        "percent_complete": body.get("PercentComplete", ""),
        "start_time": body.get("StartTime", "") or body.get("Created", ""),
        "end_time": body.get("EndTime", ""),
        "messages": message_text,
    }


# Finds the Task collection without assuming every BMC exposes the same shape.
def rf_task_collection_path(host: str, args: argparse.Namespace) -> str:
    svc = rf_get(host, args, "/redfish/v1/TaskService")
    if 200 <= int(svc.code or 0) < 400 and isinstance(svc.body, dict):
        tasks = svc.body.get("Tasks")
        if isinstance(tasks, dict) and tasks.get("@odata.id"):
            return str(tasks.get("@odata.id"))
    return "/redfish/v1/TaskService/Tasks"


# Lists Redfish tasks so a firmware update can be watched even when the POST response is vague.
def rf_task_list(host: str, args: argparse.Namespace) -> List[Dict[str, Any]]:
    coll_path = str(getattr(args, "task_collection", "") or "").strip() or rf_task_collection_path(host, args)
    coll = rf_get(host, args, coll_path)
    if not (200 <= int(coll.code or 0) < 400) or not isinstance(coll.body, dict):
        raise RuntimeError(f"Task collection GET failed rc={coll.code}: {coll.body}")

    rows: List[Dict[str, Any]] = []
    for member in coll.body.get("Members") or []:
        path = member.get("@odata.id") if isinstance(member, dict) else ""
        if not path:
            continue
        task = rf_get(host, args, str(path))
        body = task.body if isinstance(task.body, dict) else {"raw": task.body}
        row = _task_summary(host, str(path), body)
        row["ok"] = 200 <= int(task.code or 0) < 400
        if not row["ok"]:
            row["error"] = f"Task GET failed rc={task.code}"
        rows.append(row)

    active_only = bool(getattr(args, "active_only", False))
    if active_only:
        terminal = {"completed", "exception", "killed", "cancelled", "canceled", "interrupted"}
        rows = [r for r in rows if str(r.get("task_state") or "").lower() not in terminal]

    rows.sort(key=lambda r: (str(r.get("start_time") or ""), str(r.get("id") or "")), reverse=bool(getattr(args, "latest_first", True)))
    limit = int(getattr(args, "limit", 0) or 0)
    if limit > 0:
        rows = rows[:limit]
    return rows


# Picks the newest task from TaskService for the fallback watch path.
def rf_task_latest_path(host: str, args: argparse.Namespace) -> str:
    list_args = _clone_args(args, active_only=bool(getattr(args, "active_only", True)), latest_first=True, limit=1)
    rows = rf_task_list(host, list_args)
    if not rows:
        raise RuntimeError("No matching Redfish tasks found")
    return str(rows[0].get("task_path") or "")


# Waits for a Redfish task monitor and returns the final observed state.
def rf_task_wait(host: str, args: argparse.Namespace, task_path: str, timeout_s: int, interval_s: int) -> Dict[str, Any]:
    end = time.time() + max(1, int(timeout_s))
    last: Dict[str, Any] = {}
    while time.time() < end:
        r = rf_get(host, args, task_path)
        body = r.body if isinstance(r.body, dict) else {"raw": r.body}
        last = body
        state = str(body.get("TaskState") or body.get("task_state") or "").strip()
        status = str(body.get("TaskStatus") or body.get("task_status") or "").strip()
        pct = body.get("PercentComplete", body.get("percent_complete", ""))
        _firmware_progress(args, host, "task-wait", state or "polling", pct=pct, detail=status)
        if state.lower() in {"completed", "exception", "killed", "cancelled", "canceled", "interrupted"}:
            row = _task_summary(host, task_path, body)
            row["ok"] = state.lower() == "completed" and status.lower() not in {"critical", "warning"}
            _firmware_progress(args, host, "task-wait", state or "terminal", pct=pct, detail=status)
            return row
        time.sleep(max(1, int(interval_s)))
    _firmware_progress(args, host, "task-wait", "timeout", detail="timed out waiting for task")
    return {
        "host": host,
        "ok": False,
        "task_path": task_path,
        "error": "Timed out waiting for task",
        "last_task_state": last.get("TaskState", "") if isinstance(last, dict) else "",
        "last_task_status": last.get("TaskStatus", "") if isinstance(last, dict) else "",
    }


# Captures compact firmware inventory so update runs have before/after receipts.
def rf_firmware_snapshot(host: str, args: argparse.Namespace) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for item in rf_firmware_targets(host, args):
        rows.append({
            "Id": item.get("Id", ""),
            "Description": item.get("Description", ""),
            "Version": item.get("Version", ""),
            "Updateable": item.get("Updateable", ""),
            "Health": item.get("Health", ""),
            "State": item.get("State", ""),
            "Ref": item.get("Ref", ""),
            "alias": item.get("alias", ""),
        })
    return rows


# Filters a firmware snapshot to a component alias or target path.
def _snapshot_matches(snapshot: List[Dict[str, Any]], selectors: List[str]) -> List[Dict[str, Any]]:
    wanted = {str(s).strip().lower() for s in selectors if str(s).strip()}
    if not wanted:
        return snapshot
    out: List[Dict[str, Any]] = []
    for row in snapshot:
        aliases = {a.strip().lower() for a in str(row.get("alias") or "").split(",") if a.strip()}
        ref = str(row.get("Ref") or "").lower()
        ident = str(row.get("Id") or "").lower()
        if wanted & aliases or ref in wanted or ident in wanted:
            out.append(row)
    return out



# Returns a stable target id from a Redfish FirmwareInventory URI.
def _firmware_target_id(target: str) -> str:
    """Return the final URI segment, because some OpenBMC paths internally match software IDs.

    why: bmcweb may convert /redfish/v1/UpdateService/FirmwareInventory/bios_active
    into the DBus software id bios_active before starting the update. Some vendor forks
    disagree about whether the URI, the related item, or no target should be sent. Naturally.
    """
    target = str(target or "").strip()
    if not target:
        return ""
    path = urllib.parse.urlsplit(target).path if "//" in target else target
    return path.rstrip("/").split("/")[-1]


# Extracts RelatedItem target URIs from firmware target rows.
def _firmware_related_targets(component_rows: List[Dict[str, Any]]) -> List[str]:
    """Return deduplicated RelatedItem URIs for matched firmware components."""
    out: List[str] = []
    for row in component_rows or []:
        for item in str(row.get("RelatedItem") or "").split(","):
            val = item.strip()
            if val and val not in out:
                out.append(val)
    return out


# Builds firmware update target lists in the caller-requested format.
def _firmware_targets_by_format(fmt: str, targets: List[str], component_rows: List[Dict[str, Any]]) -> List[str]:
    """Translate selected component targets into a specific UpdateParameters Targets style."""
    fmt = (fmt or "inventory-uri").strip().lower()
    raw = [str(t).strip() for t in (targets or []) if str(t).strip()]
    if fmt in {"", "inventory-uri", "uri"}:
        return raw
    if fmt in {"inventory-id", "id"}:
        return [t for t in (_firmware_target_id(x) for x in raw) if t]
    if fmt in {"related-uri", "related"}:
        rel = _firmware_related_targets(component_rows)
        return rel or raw
    if fmt in {"none", "omit", "untargeted"}:
        return []
    return raw


# Builds UpdateParameters target attempts for firmware update retries.
def _firmware_target_attempts(
    target_format: str,
    targets: List[str],
    component_rows: List[Dict[str, Any]],
    apply_time: str = "",
    simple_base: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Return ordered candidate UpdateParameters payloads for multipart/simple update.

    OpenBMC bmcweb versions differ here: some want FirmwareInventory URIs, some can
    use RelatedItem URIs, and some BIOS packages only work when Targets is omitted.
    The auto order is cautious: exact inventory URI first, then related URI, then id,
    then omitted Targets as the last-resort fallback.
    """
    requested = (target_format or "auto").strip().lower()
    if requested in {"auto", ""}:
        formats = ["inventory-uri", "related-uri", "inventory-id", "none"]
    else:
        formats = [requested]

    out: List[Dict[str, Any]] = []
    seen: set = set()
    for fmt in formats:
        candidate_targets = _firmware_targets_by_format(fmt, targets, component_rows)
        params: Dict[str, Any] = dict(simple_base or {})
        if candidate_targets:
            params["Targets"] = candidate_targets
        if apply_time:
            params["@Redfish.OperationApplyTime"] = apply_time
        # Deduplicate candidates so related-uri that equals inventory-uri does not re-upload.
        key = json.dumps(params, sort_keys=True, default=str)
        if key in seen:
            continue
        seen.add(key)
        out.append({"target_format": fmt, "targets": candidate_targets, "parameters": params})
    if not out:
        params = dict(simple_base or {})
        if apply_time:
            params["@Redfish.OperationApplyTime"] = apply_time
        out.append({"target_format": "none", "targets": [], "parameters": params})
    return out


# Detects whether a failed firmware update POST should retry with a different Targets format.
def _firmware_response_is_targets_format_error(body: Any) -> bool:
    """Return True when Redfish says the UpdateParameters Targets value was malformed."""
    try:
        text = json.dumps(body, default=str)
    except Exception:
        text = str(body)
    low = text.lower()
    return "targets" in low and (
        "propertyvalueformaterror" in low
        or "targets/0" in low
        or "not a format that the property can accept" in low
        or "no valid dbus path" in low
    )



# Returns the firmware compatibility cache path.
def firmware_cache_path(args: argparse.Namespace) -> Path:
    """Return the JSON cache used for firmware update method/target compatibility."""
    explicit = str(getattr(args, "firmware_cache_file", "") or "").strip()
    if explicit:
        return Path(os.path.expanduser(explicit))
    cache_dir = os.path.expanduser(str(getattr(args, "cache_dir", "~/.obmc_cache") or "~/.obmc_cache"))
    return Path(cache_dir) / "firmware_compat.json"


# Loads the firmware compatibility cache without turning cache damage into a work outage.
def firmware_cache_load(args: argparse.Namespace) -> Dict[str, Any]:
    """Load firmware compatibility cache, returning a safe empty structure on errors."""
    p = firmware_cache_path(args)
    try:
        if p.exists():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("version", 1)
                data.setdefault("hosts", {})
                data.setdefault("signatures", {})
                return data
    except Exception:
        pass
    return {"version": 1, "hosts": {}, "signatures": {}}


# Writes the firmware compatibility cache quietly; firmware flashing should not fail because JSON had feelings.
def firmware_cache_save_all(args: argparse.Namespace, data: Dict[str, Any]) -> None:
    """Persist firmware compatibility cache data."""
    p = firmware_cache_path(args)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(p)


# Normalizes a firmware component/cache key.
def _firmware_component_cache_key(args: argparse.Namespace, components: Optional[List[str]] = None, targets: Optional[List[str]] = None) -> str:
    """Return a stable component key for firmware compatibility records."""
    comps = _csv_list(components if components is not None else getattr(args, "component", None))
    if comps:
        return "+".join(sorted({str(c).strip().lower() for c in comps if str(c).strip()}))
    tgts = _csv_list(targets if targets is not None else getattr(args, "targets", None))
    if tgts:
        return "targets:" + hashlib.sha256("|".join(sorted(tgts)).encode("utf-8")).hexdigest()[:12]
    return "all"


# Reads one firmware cache entry by host or BMC signature.
def firmware_cache_lookup(host: str, args: argparse.Namespace, component: str = "") -> Dict[str, Any]:
    """Return the best cached firmware compatibility record for host/component."""
    if bool(getattr(args, "no_firmware_cache", False)):
        return {}
    component = component or _firmware_component_cache_key(args)
    cache = firmware_cache_load(args)
    host_bucket = cache.get("hosts", {}).get(host, {})
    if isinstance(host_bucket, dict):
        rec = host_bucket.get(component) or host_bucket.get("all")
        if isinstance(rec, dict):
            out = dict(rec)
            out["cache_match"] = "host"
            out["cache_file"] = str(firmware_cache_path(args))
            return out
    try:
        sig = _identify_bmc_signature(host, args)
        sig_bucket = cache.get("signatures", {}).get(str(sig.get("signature_key", "")), {})
        if isinstance(sig_bucket, dict):
            rec = sig_bucket.get(component) or sig_bucket.get("all")
            if isinstance(rec, dict):
                out = dict(rec)
                out["cache_match"] = "signature"
                out["cache_file"] = str(firmware_cache_path(args))
                return out
    except Exception:
        pass
    return {}


# Saves one working firmware compatibility record.
def firmware_cache_save_result(host: str, args: argparse.Namespace, result: Dict[str, Any], component_rows: Optional[List[Dict[str, Any]]] = None, source: str = "update-success") -> Dict[str, Any]:
    """Store a successful update method/target-format by host and by BMC signature."""
    if bool(getattr(args, "no_firmware_cache", False)):
        return {}
    method = str(result.get("method") or result.get("update_method") or result.get("selected_update_method") or "").strip()
    target_format = str(result.get("accepted_target_format") or result.get("target_format_used") or result.get("selected_target_format") or "").strip()
    if not method:
        return {}
    component = _firmware_component_cache_key(args, targets=_csv_list(result.get("targets", "")))
    if component == "all":
        component = _firmware_component_cache_key(args)
    sig = _identify_bmc_signature(host, args)
    record = {
        "component": component,
        "update_method": method,
        "target_format": target_format,
        "supported_methods": result.get("supported", result.get("supported_methods", "")),
        "update_service_target": result.get("target", result.get("update_service_target", "")),
        "accepted_target_format": target_format,
        "manager_firmware": sig.get("manager_firmware", ""),
        "manager_model": sig.get("manager_model", ""),
        "system_model": sig.get("system_model", ""),
        "system_manufacturer": sig.get("system_manufacturer", ""),
        "signature_key": sig.get("signature_key", ""),
        "signature_text": sig.get("signature_text", ""),
        "component_matches": component_rows or result.get("component_matches", []),
        "source": source,
        "updated_at": dt.datetime.now().isoformat(timespec="seconds"),
    }
    cache = firmware_cache_load(args)
    cache.setdefault("hosts", {}).setdefault(host, {})[component] = record
    skey = str(sig.get("signature_key", "") or "")
    if skey:
        cache.setdefault("signatures", {}).setdefault(skey, {})[component] = record
    firmware_cache_save_all(args, cache)
    return record


# Lists firmware compatibility cache entries as table-friendly rows.
def firmware_cache_rows(args: argparse.Namespace) -> List[Dict[str, Any]]:
    """Flatten firmware compatibility cache for humans and scripts."""
    cache = firmware_cache_load(args)
    rows: List[Dict[str, Any]] = []
    for host, bucket in sorted((cache.get("hosts", {}) or {}).items()):
        if not isinstance(bucket, dict):
            continue
        for comp, rec in sorted(bucket.items()):
            if not isinstance(rec, dict):
                continue
            rows.append({"cache_scope": "host", "host": host, "component": comp, **rec, "cache_file": str(firmware_cache_path(args))})
    for sig, bucket in sorted((cache.get("signatures", {}) or {}).items()):
        if not isinstance(bucket, dict):
            continue
        for comp, rec in sorted(bucket.items()):
            if not isinstance(rec, dict):
                continue
            rows.append({"cache_scope": "signature", "signature_key": sig, "component": comp, **rec, "cache_file": str(firmware_cache_path(args))})
    return rows


# Clears selected firmware compatibility cache entries.
def firmware_cache_clear(args: argparse.Namespace, host: str = "", signature_key: str = "", component: str = "", clear_all: bool = False) -> Dict[str, Any]:
    """Remove firmware compatibility cache entries without guessing what the user meant."""
    cache = firmware_cache_load(args)
    removed_hosts = 0
    removed_signatures = 0
    removed_records = 0
    component = str(component or "").strip().lower()
    if clear_all:
        removed_hosts = len(cache.get("hosts", {}) or {})
        removed_signatures = len(cache.get("signatures", {}) or {})
        for bucket in list((cache.get("hosts", {}) or {}).values()) + list((cache.get("signatures", {}) or {}).values()):
            if isinstance(bucket, dict):
                removed_records += len(bucket)
        cache["hosts"] = {}
        cache["signatures"] = {}
    else:
        if host and host in cache.get("hosts", {}):
            if component:
                if component in cache["hosts"][host]:
                    del cache["hosts"][host][component]
                    removed_records += 1
                if not cache["hosts"][host]:
                    del cache["hosts"][host]
                    removed_hosts += 1
            else:
                removed_records += len(cache["hosts"].get(host, {}) or {})
                del cache["hosts"][host]
                removed_hosts += 1
        if signature_key and signature_key in cache.get("signatures", {}):
            if component:
                if component in cache["signatures"][signature_key]:
                    del cache["signatures"][signature_key][component]
                    removed_records += 1
                if not cache["signatures"][signature_key]:
                    del cache["signatures"][signature_key]
                    removed_signatures += 1
            else:
                removed_records += len(cache["signatures"].get(signature_key, {}) or {})
                del cache["signatures"][signature_key]
                removed_signatures += 1
    firmware_cache_save_all(args, cache)
    return {
        "command_status": "OK",
        "cache_file": str(firmware_cache_path(args)),
        "removed_hosts": removed_hosts,
        "removed_signatures": removed_signatures,
        "removed_records": removed_records,
    }


# Chooses a firmware update method from cache/capabilities/user flags.
def _firmware_choose_method(method: str, file_path: Optional[Path], image_uri: str, info: Dict[str, Any], cache_rec: Dict[str, Any]) -> Tuple[str, str]:
    """Return (chosen_method, source)."""
    requested = str(method or "auto").lower()
    supported = {m.strip() for m in str(info.get("supported") or "").split(",") if m.strip()}
    if requested != "auto":
        return requested, "cli"
    cached = str(cache_rec.get("update_method") or "").strip().lower()
    if cached and cached in supported:
        if (cached in {"multipart", "http-push"} and file_path) or (cached == "simple" and image_uri):
            return cached, "cache"
    if file_path and info.get("multipart_http_push_uri"):
        return "multipart", "capability"
    if file_path and info.get("http_push_uri"):
        return "http-push", "capability"
    if image_uri and info.get("simple_update_target"):
        return "simple", "capability"
    raise RuntimeError("No usable update method found. Need MultipartHttpPushUri/HttpPushUri for --file, or SimpleUpdate target for --image-uri.")


# Builds a complete non-destructive firmware update plan.
def rf_firmware_preflight(host: str, args: argparse.Namespace, save_cache: bool = False) -> Dict[str, Any]:
    """Inspect firmware update feasibility without POSTing the image."""
    file_arg = str(getattr(args, "file", "") or "").strip()
    image_uri = str(getattr(args, "image_uri", "") or "").strip()
    if not file_arg and not image_uri:
        raise ValueError("firmware preflight needs --file or --image-uri")

    file_path: Optional[Path] = None
    file_size: Any = ""
    file_sha = ""
    file_ok: Any = ""
    if file_arg:
        file_path = Path(file_arg).expanduser()
        file_ok = file_path.is_file()
        if not file_ok:
            raise FileNotFoundError(f"firmware file not found: {file_path}")
        file_size = file_path.stat().st_size
        file_sha = _sha256_file(file_path)
        expected = str(getattr(args, "sha256", "") or "").strip().lower()
        if expected and expected != file_sha.lower():
            raise ValueError(f"sha256 mismatch for {file_path}: expected {expected}, got {file_sha}")

    info = rf_update_service_info(host, args)
    components = _csv_list(getattr(args, "component", None))
    targets = _csv_list(getattr(args, "targets", None))
    component_targets, component_rows = _resolve_firmware_components(host, args, components)
    for comp_target in component_targets:
        if comp_target not in targets:
            targets.append(comp_target)

    component_key = _firmware_component_cache_key(args, components, targets)
    cache_rec = firmware_cache_lookup(host, args, component_key)
    chosen, method_source = _firmware_choose_method(str(getattr(args, "method", "auto") or "auto"), file_path, image_uri, info, cache_rec)
    target_format = str(getattr(args, "target_format", "auto") or "auto").strip().lower()
    target_format_source = "cli" if target_format != "auto" else "default"
    if target_format == "auto" and cache_rec.get("target_format"):
        target_format = str(cache_rec.get("target_format") or "auto")
        target_format_source = "cache"

    apply_time = str(getattr(args, "apply_time", "") or "").strip()
    transfer_protocol = str(getattr(args, "transfer_protocol", "") or "").strip()
    simple_base: Dict[str, Any] = {}
    if chosen == "simple":
        simple_base["ImageURI"] = image_uri
        if transfer_protocol:
            simple_base["TransferProtocol"] = transfer_protocol
    attempts = _firmware_target_attempts(target_format, targets, component_rows, apply_time=apply_time, simple_base=simple_base if simple_base else None)

    target = ""
    if chosen == "multipart":
        target = str(getattr(args, "update_uri", "") or info.get("multipart_http_push_uri") or "")
    elif chosen == "http-push":
        target = str(getattr(args, "update_uri", "") or info.get("http_push_uri") or "")
    elif chosen == "simple":
        target = str(getattr(args, "update_uri", "") or info.get("simple_update_target") or "")

    max_size_raw = info.get("max_image_size_bytes", "")
    max_size_ok = ""
    if file_path and max_size_raw not in ("", None):
        try:
            max_size_ok = int(file_size) <= int(max_size_raw)
        except Exception:
            max_size_ok = "unknown"

    task_status = "Unknown"
    task_collection = ""
    try:
        task_collection = rf_task_collection_path(host, args)
        task_status = "OK" if task_collection else "Unknown"
    except Exception as e:
        task_status = f"Failed: {e}"

    sol_status = "Not checked"
    sol_method = ""
    if bool(getattr(args, "check_sol", False)):
        try:
            sol = sol_probe_host(host, args, try_auth=False)
            sol_method = str(sol.get("recommended_method", "") or "")
            sol_status = str(sol.get("command_status", "") or "Unknown")
        except Exception as e:
            sol_status = f"Failed: {e}"

    current_versions = []
    current_version = ""
    updateable: Any = ""
    if component_rows:
        for r in component_rows:
            if r.get("Version"):
                current_versions.append(str(r.get("Version")))
        current_version = ",".join(sorted(set(current_versions)))
        updateable_vals = sorted({str(r.get("Updateable")) for r in component_rows if r.get("Updateable") not in (None, "")})
        updateable = ",".join(updateable_vals)

    row: Dict[str, Any] = {
        "host": host,
        "command_status": "OK",
        "preflight_status": "Ready",
        "component": component_key,
        "component_matches": component_rows,
        "current_version": current_version,
        "updateable": updateable,
        "firmware_file": str(file_path) if file_path else "",
        "firmware_file_bytes": file_size,
        "firmware_file_sha256": file_sha,
        "file_ok": file_ok,
        "image_uri": image_uri,
        "update_service": info.get("update_service", ""),
        "service_enabled": info.get("service_enabled", ""),
        "supported_methods": info.get("supported", ""),
        "selected_update_method": chosen,
        "selected_update_method_source": method_source,
        "selected_target_format": target_format,
        "selected_target_format_source": target_format_source,
        "update_service_target": target,
        "planned_targets": ",".join(targets),
        "planned_target_formats": ",".join(str(a.get("target_format", "")) for a in attempts),
        "target_attempts_planned": attempts,
        "cache_status": "Hit" if cache_rec else "Miss",
        "cache_match": cache_rec.get("cache_match", ""),
        "cache_file": str(firmware_cache_path(args)),
        "max_image_size_bytes": max_size_raw,
        "max_image_size_ok": max_size_ok,
        "task_service_status": task_status,
        "task_collection": task_collection,
        "sol_status": sol_status,
        "sol_method": sol_method,
    }
    if not target:
        row["command_status"] = "Failed"
        row["preflight_status"] = "No update target URI"
        row["error"] = f"Chosen method {chosen!r} has no target URI"
    if max_size_ok is False:
        row["command_status"] = "Failed"
        row["preflight_status"] = "File too large"
        row["error"] = f"firmware file is {file_size} bytes, larger than MaxImageSizeBytes={max_size_raw}"
    if save_cache and row.get("command_status") == "OK":
        saved = firmware_cache_save_result(host, args, {
            "method": chosen,
            "accepted_target_format": target_format,
            "supported": info.get("supported", ""),
            "target": target,
            "targets": ",".join(targets),
        }, component_rows, source="preflight-save")
        row["cache_saved"] = bool(saved)
    return row


# Probes common OpenBMC/bmcweb KVM endpoints without trying to automate the graphical console.
def kvm_info(host: str, args: argparse.Namespace) -> List[Dict[str, Any]]:
    """Return discovery rows for graphical KVM/web console support."""
    rows: List[Dict[str, Any]] = []
    candidates = [
        ("web-ui", "/", "BMC web UI root"),
        ("kvm-websocket", "/kvm/0", "Common OpenBMC noVNC/RFB websocket endpoint"),
        ("kvm-websocket", "/kvm/1", "Alternate KVM websocket candidate"),
        ("serial-websocket", "/console0", "Common host serial websocket candidate"),
        ("serial-websocket", "/console1", "Alternate host serial websocket candidate"),
        ("virtual-media", "/redfish/v1/Managers/bmc/VirtualMedia", "VirtualMedia collection, often useful next to KVM"),
    ]
    for category, path, note in candidates:
        try:
            r = rf_get(host, args, path)
            code = int(r.code or 0)
            if code in {200, 101, 400, 426}:
                status = "Candidate"
            elif code in {401, 403}:
                status = "AuthRequired"
            elif code == 404:
                status = "Missing"
            elif code == 0:
                status = "Failed"
            else:
                status = "Unknown"
            rows.append({
                "host": host,
                "command_status": "OK" if status in {"Candidate", "AuthRequired", "Unknown"} else "Failed" if status == "Failed" else "OK",
                "kvm_status": status,
                "category": category,
                "path": path,
                "http_status": code,
                "probe_status": status,
                "url": f"https://{host}{path}",
                "note": note,
                "response_hint": r.body if isinstance(r.body, str) else "",
            })
        except Exception as e:
            rows.append({"host": host, "command_status": "Failed", "kvm_status": "Failed", "category": category, "path": path, "http_status": 0, "error": str(e), "note": note})
    # Add Redfish Managers links as hints without assuming endpoint names.
    try:
        mgr = rf_get(host, args, "/redfish/v1/Managers/bmc")
        if isinstance(mgr.body, dict):
            links = mgr.body.get("Links") if isinstance(mgr.body.get("Links"), dict) else {}
            rows.append({
                "host": host,
                "command_status": "OK",
                "kvm_status": "Info",
                "category": "manager",
                "path": "/redfish/v1/Managers/bmc",
                "http_status": mgr.code,
                "probe_status": "Info",
                "url": f"https://{host}/redfish/v1/Managers/bmc",
                "note": "Manager resource checked; full JSON may include vendor links for KVM/VirtualMedia.",
                "manager_firmware": mgr.body.get("FirmwareVersion", "") or mgr.body.get("ManagerFirmwareVersion", ""),
                "manager_model": mgr.body.get("Model", ""),
            })
    except Exception:
        pass
    return rows


# Uploads or starts firmware updates with dry-run and confirm gates.
def rf_firmware_update(host: str, args: argparse.Namespace) -> Dict[str, Any]:
    """Run a Redfish firmware update using multipart push, legacy push, or SimpleUpdate pull."""
    _firmware_progress(args, host, "preflight", "starting")
    file_arg = str(getattr(args, "file", "") or "").strip()
    image_uri = str(getattr(args, "image_uri", "") or "").strip()
    method = str(getattr(args, "method", "auto") or "auto").lower()
    dry_run = bool(getattr(args, "dry_run", False))

    if not file_arg and not image_uri:
        raise ValueError("firmware update needs --file for push upload or --image-uri for SimpleUpdate pull")

    file_path: Optional[Path] = None
    file_size = ""
    file_sha = ""
    if file_arg:
        file_path = Path(file_arg).expanduser()
        if not file_path.is_file():
            raise FileNotFoundError(f"firmware file not found: {file_path}")
        file_size = file_path.stat().st_size
        file_sha = _sha256_file(file_path)
        expected = str(getattr(args, "sha256", "") or "").strip().lower()
        if expected and expected != file_sha.lower():
            raise ValueError(f"sha256 mismatch for {file_path}: expected {expected}, got {file_sha}")
        _firmware_progress(args, host, "preflight", "file-ok", detail=f"bytes={file_size}")

    _firmware_progress(args, host, "discover", "update-service")
    info = rf_update_service_info(host, args)
    targets = _csv_list(getattr(args, "targets", None))
    components = _csv_list(getattr(args, "component", None))
    _firmware_progress(args, host, "discover", "targets")
    component_targets, component_rows = _resolve_firmware_components(host, args, components)
    for comp_target in component_targets:
        if comp_target not in targets:
            targets.append(comp_target)
    apply_time = str(getattr(args, "apply_time", "") or "").strip()
    transfer_protocol = str(getattr(args, "transfer_protocol", "") or "").strip()
    target_format = str(getattr(args, "target_format", "auto") or "auto").strip().lower()
    component_key = _firmware_component_cache_key(args, components, targets)
    cache_rec = firmware_cache_lookup(host, args, component_key)
    if method == "auto" and cache_rec.get("update_method"):
        cached_method = str(cache_rec.get("update_method") or "").strip().lower()
        if cached_method in {"multipart", "http-push", "simple"}:
            method = cached_method
            _firmware_progress(args, host, "compat-cache", "method", detail=cached_method)
    if target_format == "auto" and cache_rec.get("target_format"):
        target_format = str(cache_rec.get("target_format") or "auto").strip().lower()
        _firmware_progress(args, host, "compat-cache", "target-format", detail=target_format)

    snapshot_before: List[Dict[str, Any]] = []
    if bool(getattr(args, "snapshot_before", False)):
        _firmware_progress(args, host, "snapshot-before", "running")
        snapshot_before = rf_firmware_snapshot(host, args)
        _firmware_progress(args, host, "snapshot-before", "captured", detail=f"items={len(snapshot_before)}")

    max_size_raw = info.get("max_image_size_bytes", "")
    if file_path and max_size_raw not in ("", None):
        try:
            max_size = int(max_size_raw)
            if max_size > 0 and int(file_size) > max_size:
                raise ValueError(f"firmware file is {file_size} bytes, larger than MaxImageSizeBytes={max_size}")
        except ValueError:
            raise
        except Exception:
            pass

    simple_target = str(info.get("simple_update_target") or "")
    multipart_uri = str(info.get("multipart_http_push_uri") or "")
    http_push_uri = str(info.get("http_push_uri") or "")

    chosen = method
    if chosen == "auto":
        if file_path and multipart_uri:
            chosen = "multipart"
        elif file_path and http_push_uri:
            chosen = "http-push"
        elif image_uri and simple_target:
            chosen = "simple"
        else:
            raise RuntimeError(
                "No usable update method found. Need MultipartHttpPushUri/HttpPushUri for --file, or SimpleUpdate target for --image-uri."
            )

    target = ""
    body_preview: Dict[str, Any] = {}
    target_attempts: List[Dict[str, Any]] = []
    if chosen == "multipart":
        if not file_path:
            raise ValueError("multipart update requires --file")
        target = str(getattr(args, "update_uri", "") or multipart_uri)
        target_attempts = _firmware_target_attempts(target_format, targets, component_rows, apply_time=apply_time)
        body_preview = dict(target_attempts[0].get("parameters") or {})
    elif chosen == "http-push":
        if not file_path:
            raise ValueError("http-push update requires --file")
        target = str(getattr(args, "update_uri", "") or http_push_uri)
        target_attempts = [{"target_format": "not-applicable", "targets": targets, "parameters": {}}]
    elif chosen == "simple":
        if not image_uri:
            raise ValueError("simple update requires --image-uri because the BMC must pull the file")
        target = str(getattr(args, "update_uri", "") or simple_target)
        simple_base = {"ImageURI": image_uri}
        if transfer_protocol:
            simple_base["TransferProtocol"] = transfer_protocol
        target_attempts = _firmware_target_attempts(target_format, targets, component_rows, apply_time=apply_time, simple_base=simple_base)
        body_preview = dict(target_attempts[0].get("parameters") or {})
    else:
        raise ValueError("--method must be auto, multipart, http-push, or simple")
    _firmware_progress(args, host, "plan", chosen, detail=target)

    result: Dict[str, Any] = {
        "host": host,
        "ok": True,
        "method": chosen,
        "target": target,
        "dry_run": dry_run,
        "file": str(file_path) if file_path else "",
        "file_size": file_size,
        "sha256": file_sha,
        "image_uri": image_uri,
        "targets": ",".join(targets),
        "components": ",".join(components),
        "component_targets": ",".join(component_targets),
        "component_matches": component_rows,
        "target_format": target_format,
        "firmware_cache_status": "Hit" if cache_rec else "Miss",
        "firmware_cache_match": cache_rec.get("cache_match", "") if cache_rec else "",
        "target_attempts_planned": [
            {
                "target_format": a.get("target_format"),
                "targets": a.get("targets", []),
                "parameters": a.get("parameters", {}),
            }
            for a in target_attempts
        ],
        "apply_time": apply_time,
        "supported": info.get("supported", ""),
    }
    if snapshot_before:
        result["snapshot_before"] = snapshot_before
    if body_preview:
        result["parameters"] = body_preview
    if file_path and chosen in {"multipart", "http-push"} and not targets:
        result["target_note"] = "No --component/--targets supplied; OpenBMC will try to infer the target from the image."
    elif chosen in {"multipart", "simple"} and target_format == "auto" and len(target_attempts) > 1:
        result["target_note"] = "Auto target-format enabled; will retry alternate UpdateParameters Targets forms only when Redfish rejects Targets formatting."

    if dry_run:
        result["would_post"] = True
        _firmware_progress(args, host, "dry-run", "ready", detail=chosen)
        return result

    upload_stats: Dict[str, Any] = {}

    # Translates low-level HTTP byte counters into useful firmware progress lines.
    def upload_progress(**kw: Any) -> None:
        nonlocal upload_stats
        sent = int(kw.get("sent") or 0)
        total = int(kw.get("total") or 0)
        pct = kw.get("pct", "")
        rate = kw.get("rate_mib_s", "")
        eta = kw.get("eta_s", "")
        stalled = bool(kw.get("stalled", False))
        status = str(kw.get("status") or ("stalled" if stalled else "streaming"))
        upload_stats = {
            "upload_bytes_total": total,
            "upload_bytes_sent": sent,
            "upload_rate_mib_s": rate,
            "upload_eta_seconds": eta,
            "upload_stalled": stalled,
        }
        mib_sent = sent / 1048576.0
        mib_total = total / 1048576.0 if total else 0.0
        detail = f"{mib_sent:.1f} MiB / {mib_total:.1f} MiB | {rate} MiB/s"
        if eta not in (None, ""):
            detail += f" | ETA {eta}s"
        _firmware_progress(
            args,
            host,
            "upload",
            "stalled" if stalled else status,
            pct=pct,
            detail=detail,
            bytes_sent=sent,
            bytes_total=total,
            rate_mib_s=rate,
            eta_s=eta,
            stalled=stalled,
        )

    stall_s = int(getattr(args, "upload_stall_seconds", 60) or 60)
    post_attempts: List[Dict[str, Any]] = []
    resp: RFResp
    if chosen == "multipart":
        assert file_path is not None
        resp = RFResp(0, {"error": "multipart update was not attempted"}, {})
        for idx, attempt in enumerate(target_attempts, start=1):
            params = dict(attempt.get("parameters") or {})
            fmt = str(attempt.get("target_format") or "")
            _firmware_progress(args, host, "upload", "preparing", detail=f"{target} | target-format={fmt}")
            data, content_type = _multipart_body(
                file_path,
                params,
                str(getattr(args, "file_field", "UpdateFile") or "UpdateFile"),
                str(getattr(args, "params_field", "UpdateParameters") or "UpdateParameters"),
            )
            resp = rf_post_bytes(host, args, target, data, content_type, progress_callback=upload_progress, progress_stall_seconds=stall_s)
            ok = 200 <= int(resp.code or 0) < 300
            post_attempts.append({
                "attempt": idx,
                "target_format": fmt,
                "targets": attempt.get("targets", []),
                "parameters": params,
                "http_status": resp.code,
                "response": resp.body,
            })
            if ok:
                result["accepted_target_format"] = fmt
                break
            if target_format != "auto" or idx >= len(target_attempts) or not _firmware_response_is_targets_format_error(resp.body):
                break
            next_fmt = str(target_attempts[idx].get("target_format") or "")
            _firmware_progress(args, host, "target-retry", "retrying", detail=f"{fmt} rejected Targets; next={next_fmt}")
    elif chosen == "http-push":
        assert file_path is not None
        _firmware_progress(args, host, "upload", "preparing", detail=target)
        resp = rf_post_bytes(host, args, target, file_path.read_bytes(), "application/octet-stream", progress_callback=upload_progress, progress_stall_seconds=stall_s)
    else:
        resp = RFResp(0, {"error": "simple update was not attempted"}, {})
        for idx, attempt in enumerate(target_attempts, start=1):
            params = dict(attempt.get("parameters") or {})
            fmt = str(attempt.get("target_format") or "")
            _firmware_progress(args, host, "simple-update", "posting", detail=f"{target} | target-format={fmt}")
            resp = rf_post(host, args, target, params)
            ok = 200 <= int(resp.code or 0) < 300
            post_attempts.append({
                "attempt": idx,
                "target_format": fmt,
                "targets": attempt.get("targets", []),
                "parameters": params,
                "http_status": resp.code,
                "response": resp.body,
            })
            if ok:
                result["accepted_target_format"] = fmt
                break
            if target_format != "auto" or idx >= len(target_attempts) or not _firmware_response_is_targets_format_error(resp.body):
                break
            next_fmt = str(target_attempts[idx].get("target_format") or "")
            _firmware_progress(args, host, "target-retry", "retrying", detail=f"{fmt} rejected Targets; next={next_fmt}")

    if getattr(resp, "upload_stats", None):
        upload_stats.update(resp.upload_stats)
        result.update(resp.upload_stats)
    if post_attempts:
        result["target_attempts"] = post_attempts
        last_attempt = post_attempts[-1]
        result["target_format_used"] = last_attempt.get("target_format", "")
        result["parameters"] = last_attempt.get("parameters", {})
    result["rc"] = resp.code
    result["response"] = resp.body
    result["location"] = _header_value(resp.headers, "Location")
    task_path = _task_path_from_response(resp)
    result["task_path"] = task_path
    result["ok"] = 200 <= int(resp.code or 0) < 300
    if result["ok"] and "accepted_target_format" not in result:
        result["accepted_target_format"] = result.get("target_format_used", "")
    _firmware_progress(args, host, "post", "accepted" if result["ok"] else "failed", detail=f"rc={resp.code}")

    if result["ok"] and bool(getattr(args, "wait_task", False)):
        wait_path = task_path
        if not wait_path and bool(getattr(args, "watch_latest_task", False)):
            _firmware_progress(args, host, "task-discovery", "latest-active")
            latest_args = _clone_args(args, active_only=True, latest_first=True, limit=1)
            wait_path = rf_task_latest_path(host, latest_args)
            result["task_path"] = wait_path
            result["task_path_source"] = "latest-active-task"
        if wait_path:
            _firmware_progress(args, host, "task-wait", "starting", detail=wait_path)
            result["task"] = rf_task_wait(
                host,
                args,
                wait_path,
                int(getattr(args, "task_timeout", 1800) or 1800),
                int(getattr(args, "task_interval", 10) or 10),
            )
            result["ok"] = bool(result["task"].get("ok"))
        else:
            result["task_note"] = "No task URI returned; use rf firmware task list/watch if the BMC created one anyway."
            _firmware_progress(args, host, "task-wait", "skipped", detail="no task URI")

    if result.get("ok") and bool(getattr(args, "bmc_wait_online", False)):
        _firmware_progress(args, host, "bmc-wait", "starting")
        wait_args = _clone_args(
            args,
            timeout=int(getattr(args, "bmc_wait_timeout", 300) or 300),
            interval=int(getattr(args, "bmc_wait_interval", 5) or 5),
            require_offline=bool(getattr(args, "bmc_require_offline", False)),
        )
        result["bmc_wait"] = rf_bmc_wait_online(host, wait_args)
        result["bmc_wait_ok"] = bool(result["bmc_wait"].get("ok"))
        result["ok"] = bool(result["ok"] and result["bmc_wait_ok"])

    snapshot_after: List[Dict[str, Any]] = []
    if bool(getattr(args, "snapshot_after", False)):
        delay = int(getattr(args, "snapshot_after_delay", 0) or 0)
        if delay > 0:
            _firmware_progress(args, host, "snapshot-after", "delay", detail=f"seconds={delay}")
            time.sleep(delay)
        _firmware_progress(args, host, "snapshot-after", "running")
        snapshot_after = rf_firmware_snapshot(host, args)
        result["snapshot_after"] = snapshot_after
        _firmware_progress(args, host, "snapshot-after", "captured", detail=f"items={len(snapshot_after)}")

    expected_version = str(getattr(args, "post_check_version", "") or "").strip()
    if expected_version:
        _firmware_progress(args, host, "post-check", "version", detail=expected_version)
        selectors = _csv_list(getattr(args, "post_check_component", None)) or components or targets
        check_rows = _snapshot_matches(snapshot_after or rf_firmware_snapshot(host, args), selectors)
        versions = sorted({str(r.get("Version") or "") for r in check_rows if str(r.get("Version") or "")})
        result["post_check_expected_version"] = expected_version
        result["post_check_versions"] = ",".join(versions)
        result["post_check_ok"] = expected_version in versions
        result["ok"] = bool(result.get("ok") and result["post_check_ok"])
        if not result["post_check_ok"]:
            result["error"] = f"post-check version {expected_version!r} not found; saw {versions or 'no matching component rows'}"
        _firmware_progress(args, host, "post-check", "OK" if result["post_check_ok"] else "Failed", detail=",".join(versions))

    if bool(result.get("ok")) and not dry_run:
        try:
            saved = firmware_cache_save_result(host, args, result, component_rows, source="update-success")
            if saved:
                result["firmware_cache_saved"] = True
                result["firmware_cache_file"] = str(firmware_cache_path(args))
        except Exception as e:
            result["firmware_cache_warning"] = str(e)

    return result


# Converts firmware update internals into clean user-facing output fields.
def firmware_update_output_result(row: Dict[str, Any]) -> Dict[str, Any]:
    """Return firmware update results without legacy ok/rc/target-style names."""
    key_map = {
        "ok": "command_status",
        "method": "update_method",
        "target": "update_service_target",
        "file": "firmware_file",
        "file_size": "firmware_file_bytes",
        "sha256": "firmware_file_sha256",
        "image_uri": "firmware_image_uri",
        "targets": "update_targets",
        "components": "update_components",
        "supported": "update_service_methods",
        "rc": "http_status",
        "location": "response_location",
        "target_note": "update_target_note",
        "would_post": "dry_run_would_post",
        "bmc_wait_ok": "bmc_wait_status",
        "post_check_ok": "post_check_status",
    }
    out: Dict[str, Any] = {}
    for key, value in row.items():
        new_key = key_map.get(key, key)
        if key in {"ok", "bmc_wait_ok", "post_check_ok"}:
            out[new_key] = _command_status_label(value)
        else:
            out[new_key] = value
    if "command_status" not in out and "error" in row:
        out["command_status"] = "Failed"
    return out


# Redfish helper for first system path.
def rf_first_system_path(host: str, args: argparse.Namespace) -> str:
    r = rf_get(host, args, "/redfish/v1/Systems")
    if r.code >= 400:
        raise RuntimeError(f"Systems GET failed rc={r.code}")
    body = r.body if isinstance(r.body, dict) else {}
    mem = body.get("Members") or []
    if not mem:
        raise RuntimeError("No Systems members found")
    return mem[0].get("@odata.id") or "/redfish/v1/Systems/1"


# Redfish helper for system.
def rf_system(host: str, args: argparse.Namespace) -> Dict[str, Any]:
    sys_path = rf_first_system_path(host, args)
    r = rf_get(host, args, sys_path)
    if r.code >= 400:
        raise RuntimeError(f"System GET failed rc={r.code}")
    return r.body if isinstance(r.body, dict) else {}


# Reads the host/server power state from Redfish.
def rf_power_state(host: str, args: argparse.Namespace) -> Dict[str, Any]:
    """Return BMC reachability plus host power state from the first ComputerSystem.

    why: table output should tell humans what succeeded instead of making them decode `ok` and `state`.
    """
    sys_obj = rf_system(host, args)
    st = sys_obj.get("Status") if isinstance(sys_obj.get("Status"), dict) else {}
    host_power_state = sys_obj.get("PowerState") or ""
    system_state = st.get("State", "")
    system_health = st.get("Health", "")
    return {
        "host": host,
        "command_status": "OK",
        "bmc_status": "Online",
        "host_power_state": host_power_state,
        "system_health": system_health,
        "system_state": system_state,
        "system_path": sys_obj.get("@odata.id") or "",
    }


# Converts explicit command status labels back into boolean decisions for workflow chaining.
def _command_status_ok(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in {"ok", "success", "true", "1", "yes"}


# Maps rf reset target without leaking extra details to callers.
def _rf_reset_target(sys_obj: Dict[str, Any], sys_path: str) -> tuple[str, List[str]]:
    actions = sys_obj.get("Actions") if isinstance(sys_obj.get("Actions"), dict) else {}
    reset = actions.get("#ComputerSystem.Reset") if isinstance(actions.get("#ComputerSystem.Reset"), dict) else {}
    target = reset.get("target") or f"{sys_path.rstrip('/')}/Actions/ComputerSystem.Reset"
    allowable = reset.get("ResetType@Redfish.AllowableValues") or []
    if not isinstance(allowable, list):
        allowable = []
    return str(target), [str(x) for x in allowable]


# Posts the host-side ComputerSystem reset action.
def rf_power_action(host: str, args: argparse.Namespace, reset_type: str, target_path: str = "", dry_run: bool = False) -> Dict[str, Any]:
    """Invoke ComputerSystem.Reset with a ResetType such as On or ForceRestart.

    why: this powers the server/OS side, not the BMC itself. BMC reset is a different beast.
    """
    sys_obj = rf_system(host, args)
    sys_path = sys_obj.get("@odata.id") or rf_first_system_path(host, args)
    discovered_target, allowable = _rf_reset_target(sys_obj, sys_path)
    target = target_path or discovered_target
    payload = {"ResetType": reset_type}
    base = {
        "host": host,
        "command_status": "OK",
        "dry_run": bool(dry_run),
        "system_path": sys_path,
        "host_power_state_before": sys_obj.get("PowerState") or "",
        "reset_type": reset_type,
        "reset_action_path": target,
        "allowable_reset_types": ",".join(allowable),
    }
    if allowable and reset_type not in allowable:
        base.update({"command_status": "Failed", "error": f"ResetType {reset_type!r} not advertised by this host"})
        return base
    if dry_run:
        base["payload"] = payload
        return base
    r = rf_post(host, args, target, payload)
    base.update({"command_status": _command_status_label(r.code < 400), "ok": r.code < 400, "http_status": r.code, "response": r.body})
    try:
        after = rf_power_state(host, args)
        base["host_power_state_after"] = after.get("host_power_state", "")
    except Exception:
        base["host_power_state_after"] = ""
    return base


# Builds duration deadline without leaking extra details to callers.
def _duration_deadline(timeout_s: int) -> float:
    """Return a monotonic deadline.

    why: wall-clock time jumps are annoying; monotonic time does not care about NTP drama.
    """
    return time.monotonic() + max(1, int(timeout_s or 1))


# Writes clone args without leaking extra details to callers.
def _clone_args(args: argparse.Namespace, **updates: Any) -> argparse.Namespace:
    """Return an argparse-ish copy with a few fields overridden.

    why: chained workflows reuse existing helpers without mutating the user's original flags.
    """
    data = vars(args).copy() if isinstance(args, argparse.Namespace) else {}
    data.update(updates)
    return argparse.Namespace(**data)


# Redfish helper for power expected state.
def rf_power_expected_state(power_action: str) -> str:
    """Return the likely final PowerState for a friendly power action."""
    action = str(power_action or "").lower()
    if action == "off":
        return "Off"
    return "On"


# Parses ping host without leaking extra details to callers.
def ping_host(target: str, timeout_s: int = 2) -> bool:
    """Return True when the OS responds to one ping."""
    target = str(target or "").strip()
    if not target:
        return False
    timeout_s = max(1, int(timeout_s or 1))

    cmd = ["ping", "-c", "1", "-W", str(timeout_s), target]
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout_s + 2).returncode == 0
    except Exception:
        return False


# Parses tcp port open without leaking extra details to callers.
def tcp_port_open(target: str, port: int, timeout_s: int = 2) -> bool:
    """Return True when a TCP port opens."""
    target = str(target or "").strip()
    if not target:
        return False
    try:
        with socket.create_connection((target, int(port)), timeout=max(1, int(timeout_s or 1))):
            return True
    except Exception:
        return False


# Loads load os host map data from disk or config.
def _load_os_host_map(path: str) -> Dict[str, str]:
    """Load a BMC-to-OS hostname map.

    Accepts either:
      bmc01.example.net,server01.example.net
      bmc01.example.net=server01.example.net

    why: BMC names and OS names are siblings, not twins. Labs love making this weird.
    """
    out: Dict[str, str] = {}
    if not path:
        return out
    try:
        with open(os.path.expanduser(path), "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if "=" in s:
                    k, v = [x.strip() for x in s.split("=", 1)]
                else:
                    parts = [x.strip() for x in s.split(",")]
                    if len(parts) < 2:
                        continue
                    k, v = parts[0], parts[1]
                if k and v:
                    out[k] = v
    except Exception:
        return out
    return out


# Handles resolve os host without leaking extra details to callers.
def resolve_os_host(host: str, args: argparse.Namespace) -> str:
    """Resolve the OS-side hostname/IP for boot checks."""
    explicit = str(getattr(args, "os_host", "") or "").strip()
    if explicit:
        return explicit
    m = _load_os_host_map(str(getattr(args, "os_host_map", "") or ""))
    if host in m:
        return m[host]
    prefix = str(getattr(args, "os_host_prefix", "") or "")
    suffix = str(getattr(args, "os_host_suffix", "") or "")
    if prefix or suffix:
        return f"{prefix}{host}{suffix}"
    return host


# Redfish helper for power wait.
def rf_power_wait(host: str, args: argparse.Namespace, desired_state: str, timeout_s: int, interval_s: int) -> Dict[str, Any]:
    """Wait until Redfish reports the host/server PowerState.

    why: a POST can mean "accepted", not "done". This polls until the BMC stops being coy.
    """
    desired = str(desired_state or "On").strip()
    start = time.monotonic()
    deadline = _duration_deadline(timeout_s)
    interval = max(1, int(interval_s or 1))
    attempts = 0
    last: Dict[str, Any] = {}
    while time.monotonic() <= deadline:
        attempts += 1
        try:
            last = rf_power_state(host, args)
            current_state = str(last.get("host_power_state") or "")
            if current_state.lower() == desired.lower():
                return {
                    "host": host,
                    "command_status": "OK",
                    "desired_state": desired,
                    "host_power_state": current_state,
                    "wait_attempts": attempts,
                    "elapsed_s": round(time.monotonic() - start, 3),
                }
        except Exception as e:
            last = {"error": str(e)}
        time.sleep(interval)
    return {
        "host": host,
        "command_status": "Failed",
        "desired_state": desired,
        "host_power_state": last.get("host_power_state", ""),
        "wait_attempts": attempts,
        "timeout_s": int(timeout_s or 0),
        "error": last.get("error", "timed out waiting for power state"),
    }


# Redfish helper for power boot check.
def rf_power_boot_check(host: str, args: argparse.Namespace) -> Dict[str, Any]:
    """Wait for host power plus optional OS reachability checks."""
    timeout_s = int(getattr(args, "timeout", 600) or 600)
    interval_s = max(1, int(getattr(args, "interval", 5) or 5))
    port_timeout_s = max(1, int(getattr(args, "probe_timeout", 2) or 2))
    check_ping = bool(getattr(args, "ping", False))
    check_ssh = bool(getattr(args, "ssh", False))
    if not check_ping and not check_ssh:

        check_ping = True
        check_ssh = True
    os_host = resolve_os_host(host, args)
    ssh_port = int(getattr(args, "ssh_port", 22) or 22)
    deadline = _duration_deadline(timeout_s)
    attempts = 0
    last_power = ""
    ping_ok = False
    ssh_ok = False

    while time.monotonic() <= deadline:
        attempts += 1
        try:
            st = rf_power_state(host, args)
            last_power = str(st.get("host_power_state") or "")
        except Exception:
            last_power = ""

        if last_power.lower() == "on":
            if check_ping:
                ping_ok = ping_host(os_host, timeout_s=port_timeout_s)
            else:
                ping_ok = True
            if check_ssh:
                ssh_ok = tcp_port_open(os_host, ssh_port, timeout_s=port_timeout_s)
            else:
                ssh_ok = True
            if ping_ok and ssh_ok:
                return {
                    "host": host,
                    "command_status": "OK",
                    "os_host": os_host,
                    "host_power_state": last_power,
                    "os_ping_status": _command_status_label(ping_ok),
                    "os_ssh_status": _command_status_label(ssh_ok),
                    "ssh_port": ssh_port,
                    "boot_attempts": attempts,
                }
        time.sleep(interval_s)

    return {
        "host": host,
        "command_status": "Failed",
        "os_host": os_host,
        "host_power_state": last_power,
        "os_ping_status": _command_status_label(ping_ok),
        "os_ssh_status": _command_status_label(ssh_ok),
        "ssh_port": ssh_port,
        "boot_attempts": attempts,
        "timeout_s": timeout_s,
        "error": "timed out waiting for OS reachability",
    }


# Redfish helper for power sequence.
def rf_power_sequence(
    host: str,
    args: argparse.Namespace,
    power_action: str,
    reset_type: str,
    target_path: str = "",
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Run an optional BMC-wait -> power action -> wait -> OS boot-check workflow.

    why: after plugging a system into a bus bar, the BMC has to wake up before it can
    accept a host power-on. This keeps that whole dance in one command instead of
    making you babysit it like a tiny, expensive campfire.
    """
    action = str(power_action or "").lower()
    result: Dict[str, Any] = {
        "host": host,
        "command_status": "OK",
        "action": action,
        "dry_run": bool(dry_run),
        "reset_type": reset_type,
    }

    if bool(getattr(args, "wait_bmc", False)):
        if dry_run:
            result["bmc_wait_status"] = "Skipped: dry-run"
        else:
            bmc_args = _clone_args(
                args,
                timeout=int(getattr(args, "bmc_timeout", 300) or 300),
                interval=int(getattr(args, "bmc_interval", 5) or 5),
                require_offline=False,
            )
            bmc_res = rf_bmc_wait_online(host, bmc_args)
            result.update({
                "bmc_wait_status": _command_status_label(bool(bmc_res.get("ok"))),
                "bmc_wait_attempts": bmc_res.get("attempts", 0),
                "bmc_wait_http_status": bmc_res.get("http_status", bmc_res.get("rc", 0)),
            })
            if not bool(bmc_res.get("ok")):
                result.update({"command_status": "Failed", "error": bmc_res.get("error") or "BMC did not become reachable"})
                return result

    action_res = rf_power_action(host, args, reset_type=reset_type, target_path=target_path, dry_run=dry_run)
    result.update({
        "power_action_status": action_res.get("command_status", "Failed"),
        "power_http_status": action_res.get("http_status", ""),
        "host_power_state_before": action_res.get("host_power_state_before", ""),
        "host_power_state_after": action_res.get("host_power_state_after", ""),
        "reset_action_path": action_res.get("reset_action_path", ""),
        "allowable_reset_types": action_res.get("allowable_reset_types", ""),
    })
    if dry_run:
        result["payload"] = action_res.get("payload", {})
    if not _command_status_ok(action_res.get("command_status")):
        result.update({"command_status": "Failed", "error": action_res.get("error") or f"power action failed http_status={action_res.get('http_status')}"})
        return result

    if dry_run:
        if bool(getattr(args, "wait", False)):
            result["power_wait_status"] = "Skipped: dry-run"
        if bool(getattr(args, "boot_check", False)):
            result["boot_check_status"] = "Skipped: dry-run"
        return result

    if bool(getattr(args, "wait", False)):
        desired = rf_power_expected_state(action)
        wait_res = rf_power_wait(
            host,
            args,
            desired_state=desired,
            timeout_s=int(getattr(args, "wait_timeout", 300) or 300),
            interval_s=int(getattr(args, "wait_interval", 5) or 5),
        )
        result.update({
            "power_wait_status": wait_res.get("command_status", "Failed"),
            "desired_state": desired,
            "host_power_state": wait_res.get("host_power_state", ""),
            "wait_attempts": wait_res.get("wait_attempts", 0),
        })
        if not _command_status_ok(wait_res.get("command_status")):
            result.update({"command_status": "Failed", "error": wait_res.get("error") or "timed out waiting for power state"})
            return result

    if bool(getattr(args, "boot_check", False)):

        boot_args = _clone_args(
            args,
            timeout=int(getattr(args, "boot_timeout", getattr(args, "wait_timeout", 600)) or 600),
            interval=int(getattr(args, "boot_interval", getattr(args, "wait_interval", 5)) or 5),
        )
        boot_res = rf_power_boot_check(host, boot_args)
        result.update({
            "boot_check_status": boot_res.get("command_status", "Failed"),
            "os_host": boot_res.get("os_host", ""),
            "os_ping_status": boot_res.get("os_ping_status", "Failed"),
            "os_ssh_status": boot_res.get("os_ssh_status", "Failed"),
            "ssh_port": boot_res.get("ssh_port", ""),
            "boot_attempts": boot_res.get("boot_attempts", 0),
        })
        if not _command_status_ok(boot_res.get("command_status")):
            result.update({"command_status": "Failed", "error": boot_res.get("error") or "OS boot-check failed"})
            return result

    return result


# Redfish helper for first manager path.
def rf_first_manager_path(host: str, args: argparse.Namespace) -> str:
    """Return the first Manager path, with old OpenBMC fallback."""
    r = rf_get(host, args, "/redfish/v1/Managers")
    if isinstance(r.body, dict):
        mem = r.body.get("Members")
        if isinstance(mem, list) and mem:
            ref = mem[0].get("@odata.id") if isinstance(mem[0], dict) else ""
            if ref:
                return str(ref)
    return "/redfish/v1/Managers/bmc"


# Prepares rf manager reset target without leaking extra details to callers.
def _rf_manager_reset_target(mgr_obj: Dict[str, Any], mgr_path: str) -> tuple[str, List[str]]:
    actions = mgr_obj.get("Actions") if isinstance(mgr_obj.get("Actions"), dict) else {}
    reset = actions.get("#Manager.Reset") if isinstance(actions.get("#Manager.Reset"), dict) else {}
    target = reset.get("target") or f"{mgr_path.rstrip('/')}/Actions/Manager.Reset"
    allowable = reset.get("ResetType@Redfish.AllowableValues") or []
    if not isinstance(allowable, list):
        allowable = []
    return str(target), [str(x) for x in allowable]


# Posts Manager.Reset so the BMC reboots without touching host power.
def rf_bmc_reboot(host: str, args: argparse.Namespace, reset_type: str = "ForceRestart", target_path: str = "", dry_run: bool = False) -> Dict[str, Any]:
    """Reboot the BMC/manager through Redfish Manager.Reset."""
    mgr_path = rf_first_manager_path(host, args)
    r_mgr = rf_get(host, args, mgr_path)
    mgr_obj = r_mgr.body if isinstance(r_mgr.body, dict) else {}
    discovered_target, allowable = _rf_manager_reset_target(mgr_obj, mgr_path)
    target = target_path or discovered_target
    payload = {"ResetType": reset_type}
    base = {
        "host": host,
        "command_status": "OK",
        "ok": True,
        "bmc_status": "Online" if int(r_mgr.code or 0) > 0 else "Offline",
        "dry_run": bool(dry_run),
        "manager_id": mgr_obj.get("Id") or "",
        "manager_path": mgr_path,
        "reset_type": reset_type,
        "reset_action_path": target,
        "allowable_reset_types": ",".join(allowable),
    }
    if allowable and reset_type not in allowable:
        base.update({"command_status": "Failed", "ok": False, "error": f"Manager ResetType {reset_type!r} not advertised by this host"})
        return base
    if dry_run:
        base["payload"] = payload
        return base
    r = rf_post(host, args, target, payload)
    base.update({"command_status": _command_status_label(r.code < 400), "ok": r.code < 400, "http_status": r.code, "response": r.body})
    return base


# Polls Redfish until the BMC is reachable again.
def rf_bmc_wait_online(host: str, args: argparse.Namespace) -> Dict[str, Any]:
    """Wait until the BMC Redfish service is reachable."""
    timeout_s = int(getattr(args, "timeout", 180) or 180)
    interval_s = max(1, int(getattr(args, "interval", 5) or 5))
    require_offline = bool(getattr(args, "require_offline", False))
    deadline = _duration_deadline(timeout_s)
    attempts = 0
    saw_offline = not require_offline
    last_code = 0

    while time.monotonic() <= deadline:
        attempts += 1
        r = rf_get(host, args, "/redfish/v1")
        last_code = int(r.code or 0)
        online = 200 <= last_code < 400
        _firmware_progress(args, host, "bmc-wait", "online" if online else "offline", detail=f"attempt={attempts} rc={last_code}")
        if not online:
            saw_offline = True
        if online and saw_offline:
            _firmware_progress(args, host, "bmc-wait", "ready", detail=f"attempts={attempts} rc={last_code}")
            return {"host": host, "command_status": "OK", "ok": True, "bmc_status": "Online", "online": True, "http_status": last_code, "attempts": attempts, "saw_offline": saw_offline}
        time.sleep(interval_s)
    _firmware_progress(args, host, "bmc-wait", "timeout", detail=f"attempts={attempts} rc={last_code}")
    return {
        "host": host,
        "command_status": "Failed",
        "ok": False,
        "bmc_status": "Offline",
        "online": False,
        "http_status": last_code,
        "attempts": attempts,
        "saw_offline": saw_offline,
        "timeout_s": timeout_s,
        "error": "timed out waiting for BMC Redfish service",
    }


# Redfish helper for chassis paths.
def rf_chassis_paths(host: str, args: argparse.Namespace) -> List[str]:
    """Return Chassis member paths, best-effort."""
    r = rf_get(host, args, "/redfish/v1/Chassis")
    paths: List[str] = []
    if isinstance(r.body, dict):
        for m in r.body.get("Members", []) or []:
            if isinstance(m, dict) and m.get("@odata.id"):
                paths.append(str(m["@odata.id"]))
    return paths


# Builds PATCH payload attempts for Redfish locator/identify LED changes.
def _identify_payload_attempts(requested: str, body: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Return ordered identify PATCH payloads with modern Redfish first where possible."""
    indicator = {"on": "Lit", "off": "Off", "blink": "Blinking"}.get(str(requested or "").lower())
    active = str(requested or "").lower() in {"on", "blink"}
    if not indicator:
        return []

    modern = {"LocationIndicatorActive": active}
    legacy = {"IndicatorLED": indicator}

    # Blink is only expressible with the deprecated enum. Try it first when advertised,
    # but still fall back to LocationIndicatorActive=True for newer OpenBMC/bmcweb.
    ordered = [legacy, modern] if requested == "blink" else [modern, legacy]

    seen: set[str] = set()
    attempts: List[Dict[str, Any]] = []
    for payload in ordered:
        prop = next(iter(payload.keys()))
        if prop in seen:
            continue
        seen.add(prop)
        attempts.append(payload)
    return attempts


# Pulls common Redfish error identifiers out of a response body.
def _redfish_message_ids(body: Any) -> str:
    """Return a compact list of Redfish MessageId values from a response body."""
    ids: List[str] = []

    # Recursively walk dict/list payloads because ExtendedInfo can be nested under property names.
    def walk(value: Any) -> None:
        """Collect MessageId entries without assuming a vendor-specific payload shape."""
        if isinstance(value, dict):
            mid = value.get("MessageId")
            if mid and str(mid) not in ids:
                ids.append(str(mid))
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(body)
    return ",".join(ids)


# Reads the HTTP Allow header with GET/OPTIONS when available.
def _rf_allowed_methods(host: str, args: argparse.Namespace, path: str) -> str:
    """Return allowed methods for a Redfish resource, best-effort."""
    methods: List[str] = []
    opt = rf_req(host, path, "OPTIONS", None, args.rf_user, args.rf_pass, args.rf_verify, args.rf_timeout)
    allow = (opt.headers.get("Allow") or opt.headers.get("allow")) if isinstance(opt.headers, dict) else ""
    if allow:
        methods.extend([m.strip().upper() for m in str(allow).split(",") if m.strip()])
    if not methods:
        get_r = rf_get(host, args, path)
        allow = (get_r.headers.get("Allow") or get_r.headers.get("allow")) if isinstance(get_r.headers, dict) else ""
        if allow:
            methods.extend([m.strip().upper() for m in str(allow).split(",") if m.strip()])
    return ",".join(dict.fromkeys(methods))


# Builds candidate Redfish identify resources for discovery/probing.
def _identify_probe_paths(host: str, args: argparse.Namespace, scope: str) -> List[Tuple[str, str]]:
    """Return (scope, path) resources that might expose locator/identify controls."""
    scope_l = str(scope or "both").lower()
    paths: List[Tuple[str, str]] = []
    if scope_l in {"system", "both"}:
        try:
            r = rf_get(host, args, "/redfish/v1/Systems")
            body = r.body if isinstance(r.body, dict) else {}
            for m in body.get("Members", []) or []:
                if isinstance(m, dict) and m.get("@odata.id"):
                    paths.append(("system", str(m["@odata.id"])))
        except Exception:
            pass
    if scope_l in {"chassis", "both"}:
        for pth in rf_chassis_paths(host, args):
            paths.append(("chassis", pth))
    return list(dict.fromkeys(paths))


# Normalizes the caller-facing identify method names.
def _normalize_identify_method(method: str) -> str:
    """Map user/probe/cache method names to the internal method names."""
    m = str(method or "auto").strip().lower().replace("_", "-")
    if m in {"auto", ""}:
        return "auto"
    if m in {"location", "locationindicatoractive", "location-indicator-active", "lia"}:
        return "location"
    if m in {"indicator", "indicatorled", "indicator-led"}:
        return "indicator"
    if m in {"legacy", "openbmc", "openbmc-legacy", "asserted", "openbmc legacy asserted"}:
        return "legacy"
    return m


# Converts a state request to the body for one identify method.
def _identify_payload_for_method(method: str, requested: str) -> Tuple[Dict[str, Any], str, str]:
    """Return payload, property name, and HTTP verb family for an identify method."""
    state_l = str(requested or "").lower()
    m = _normalize_identify_method(method)
    if m == "location":
        return {"LocationIndicatorActive": state_l in {"on", "blink"}}, "LocationIndicatorActive", "PATCH"
    if m == "indicator":
        indicator = {"on": "Lit", "off": "Off", "blink": "Blinking"}.get(state_l, "Off")
        return {"IndicatorLED": indicator}, "IndicatorLED", "PATCH"
    if m == "legacy":
        return {"data": state_l in {"on", "blink"}}, "OpenBMC legacy Asserted", "PUT"
    return {}, "", ""


# Classifies current identify state from one Redfish/legacy resource body.
def _identify_status_from_body(method: str, body: Dict[str, Any]) -> str:
    """Return On/Off/Blinking/Unknown for one locator resource body."""
    m = _normalize_identify_method(method)
    if m == "location":
        val = body.get("LocationIndicatorActive") if isinstance(body, dict) else None
        if isinstance(val, bool):
            return "On" if val else "Off"
    if m == "indicator":
        val = str(body.get("IndicatorLED", "") if isinstance(body, dict) else "").strip()
        if val:
            return "Blinking" if val.lower() == "blinking" else "On" if val.lower() in {"lit", "on"} else "Off" if val.lower() == "off" else val
    if m == "legacy":
        val = body.get("data") if isinstance(body, dict) else None
        if isinstance(val, bool):
            return "On" if val else "Off"
    return "Unknown"


# Reads BMC identity information used to share cached compatibility safely.
def _identify_bmc_signature(host: str, args: argparse.Namespace) -> Dict[str, Any]:
    """Return a best-effort BMC signature for compatibility cache matching."""
    details: Dict[str, Any] = {"host": host}
    manager_paths = ["/redfish/v1/Managers/bmc"]
    try:
        mgr_coll = rf_get(host, args, "/redfish/v1/Managers")
        if isinstance(mgr_coll.body, dict):
            for m in mgr_coll.body.get("Members", []) or []:
                ref = m.get("@odata.id") if isinstance(m, dict) else ""
                if ref and str(ref) not in manager_paths:
                    manager_paths.insert(0, str(ref))
                    break
    except Exception:
        pass
    mgr_body: Dict[str, Any] = {}
    for pth in manager_paths:
        try:
            r = rf_get(host, args, pth)
            if r.code and r.code < 400 and isinstance(r.body, dict):
                mgr_body = r.body
                details["manager_path"] = pth
                break
        except Exception:
            continue
    try:
        sys_body = rf_system(host, args)
    except Exception:
        sys_body = {}
    for key, source, out_key in [
        ("Id", mgr_body, "manager_id"),
        ("Name", mgr_body, "manager_name"),
        ("Model", mgr_body, "manager_model"),
        ("FirmwareVersion", mgr_body, "manager_firmware"),
        ("ManagerFirmwareVersion", mgr_body, "manager_firmware"),
        ("Model", sys_body, "system_model"),
        ("Manufacturer", sys_body, "system_manufacturer"),
        ("BiosVersion", sys_body, "bios_version"),
    ]:
        if isinstance(source, dict) and source.get(key) and not details.get(out_key):
            details[out_key] = str(source.get(key))
    sig_parts = [
        details.get("system_manufacturer", ""),
        details.get("system_model", ""),
        details.get("manager_model", ""),
        details.get("manager_firmware", ""),
        details.get("manager_id", ""),
    ]
    sig_text = "|".join(str(x or "").strip() for x in sig_parts)
    if not sig_text.replace("|", ""):
        sig_text = f"host:{host}"
    details["signature_text"] = sig_text
    details["signature_key"] = hashlib.sha256(sig_text.encode("utf-8")).hexdigest()[:16]
    return details


# Returns the identify compatibility cache path.
def _identify_cache_path(args: argparse.Namespace) -> Path:
    """Return the JSON cache file used for identify method compatibility."""
    explicit = str(getattr(args, "identify_cache_file", "") or "").strip()
    if explicit:
        return Path(os.path.expanduser(explicit))
    cache_dir = os.path.expanduser(str(getattr(args, "cache_dir", "~/.obmc_cache") or "~/.obmc_cache"))
    return Path(cache_dir) / "identify_compat.json"


# Loads identify compatibility cache data.
def _identify_cache_load(args: argparse.Namespace) -> Dict[str, Any]:
    """Load identify compatibility cache, returning an empty structure on errors."""
    p = _identify_cache_path(args)
    try:
        if p.exists():
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("hosts", {})
                data.setdefault("signatures", {})
                return data
    except Exception:
        pass
    return {"version": 1, "hosts": {}, "signatures": {}}


# Saves identify compatibility cache data.
def _identify_cache_save_all(args: argparse.Namespace, data: Dict[str, Any]) -> None:
    """Write identify compatibility cache without making the main command fail."""
    try:
        p = _identify_cache_path(args)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    except Exception:
        pass


# Converts a successful probe row into an internal identify method.
def _identify_method_from_probe_row(row: Dict[str, Any]) -> str:
    """Return location/indicator/legacy from a successful probe row."""
    prop = str(row.get("tested_property") or row.get("recommended_method") or row.get("identify_property") or "")
    return _normalize_identify_method(prop)


# Saves one successful identify compatibility result.
def _identify_cache_save_result(host: str, args: argparse.Namespace, row: Dict[str, Any], source: str = "probe") -> None:
    """Store a working identify method by host and by BMC signature."""
    if bool(getattr(args, "no_identify_cache", False)):
        return
    method = _identify_method_from_probe_row(row)
    if method not in {"location", "indicator", "legacy"}:
        return
    sig = _identify_bmc_signature(host, args)
    record = {
        "method": method,
        "redfish_path": row.get("redfish_path", ""),
        "resource_scope": row.get("resource_scope", ""),
        "identify_property": row.get("tested_property") or row.get("identify_property") or row.get("recommended_method") or "",
        "signature_key": sig.get("signature_key", ""),
        "signature_text": sig.get("signature_text", ""),
        "manager_firmware": sig.get("manager_firmware", ""),
        "manager_model": sig.get("manager_model", ""),
        "system_model": sig.get("system_model", ""),
        "source": source,
        "updated_at": dt.datetime.now().isoformat(timespec="seconds"),
    }
    cache = _identify_cache_load(args)
    cache.setdefault("hosts", {})[host] = record
    skey = str(sig.get("signature_key", "") or "")
    if skey:
        cache.setdefault("signatures", {})[skey] = record
    _identify_cache_save_all(args, cache)


# Looks up a cached identify compatibility result.
def _identify_cache_lookup(host: str, args: argparse.Namespace) -> Dict[str, Any]:
    """Return cached identify method for this host or matching BMC signature."""
    if bool(getattr(args, "no_identify_cache", False)):
        return {}
    cache = _identify_cache_load(args)
    host_entry = cache.get("hosts", {}).get(host)
    if isinstance(host_entry, dict) and host_entry.get("method"):
        out = dict(host_entry)
        out["cache_match"] = "host"
        out["cache_file"] = str(_identify_cache_path(args))
        return out
    try:
        sig = _identify_bmc_signature(host, args)
        sig_entry = cache.get("signatures", {}).get(str(sig.get("signature_key", "")))
        if isinstance(sig_entry, dict) and sig_entry.get("method"):
            out = dict(sig_entry)
            out["cache_match"] = "signature"
            out["cache_file"] = str(_identify_cache_path(args))
            return out
    except Exception:
        pass
    return {}


# Safely restores an identify property after a probe PATCH.
def _identify_restore_value(host: str, args: argparse.Namespace, path: str, prop: str, previous: Any) -> Dict[str, Any]:
    """Restore a locator property to its previous value or a conservative off value."""
    if prop == "LocationIndicatorActive":
        value = bool(previous) if isinstance(previous, bool) else False
    elif prop == "IndicatorLED":
        value = str(previous) if previous not in (None, "") else "Off"
    else:
        return {"restore_status": "Skipped", "restore_reason": "unknown property"}
    r = rf_patch(host, args, path, {prop: value})
    return {
        "restore_status": _command_status_label(bool(r.code and r.code < 400)),
        "restore_http_status": r.code,
        "restore_payload": {prop: value},
        "restore_response": r.body,
    }


# Reads the older OpenBMC REST LED group endpoint used by some bmcweb builds.
def _openbmc_legacy_identify_status(host: str, args: argparse.Namespace) -> Dict[str, Any]:
    """Read /xyz/openbmc_project LED group state without changing it."""
    path = "/xyz/openbmc_project/led/groups/enclosure_identify/attr/Asserted"
    get_r = rf_req(host, path, "GET", None, args.rf_user, args.rf_pass, args.rf_verify, args.rf_timeout)
    body = get_r.body if isinstance(get_r.body, dict) else {}
    available = bool(get_r.code and get_r.code < 400)
    current = body.get("data", "") if isinstance(body, dict) else ""
    return {
        "host": host,
        "command_status": _command_status_label(available),
        "identify_status": _identify_status_from_body("legacy", body),
        "resource_scope": "openbmc-legacy",
        "redfish_path": path,
        "get_status": get_r.code,
        "identify_property": "OpenBMC legacy Asserted",
        "legacy_asserted": current,
        "recommended_method": "OpenBMC legacy Asserted" if available else "None",
        "response": body if not available else {},
        "error": "legacy identify status unavailable" if not available else "",
    }


# Probes the older OpenBMC REST LED group endpoint used by some bmcweb builds.
def _openbmc_legacy_identify_probe(host: str, args: argparse.Namespace, try_patch: bool = False, restore: bool = True) -> Dict[str, Any]:
    """Probe /xyz/openbmc_project LED group compatibility."""
    base = _openbmc_legacy_identify_status(host, args)
    base.update({
        "probe_status": "DiscoveryOnly" if base.get("command_status") == "OK" else "NotAvailable",
        "odata_type": "",
        "name": "OpenBMC enclosure_identify LED group",
        "allow_methods": "GET,PUT",
        "patch_allowed": "PUT",
        "has_location_indicator_active": False,
        "current_location_indicator_active": "",
        "has_indicator_led": False,
        "current_indicator_led": "",
        "reason": "legacy OpenBMC LED group is reachable" if base.get("command_status") == "OK" else f"legacy OpenBMC LED group not available rc={base.get('get_status')}",
    })
    if base.get("command_status") != "OK" or not try_patch:
        return base

    current = base.get("legacy_asserted", "")
    payload = {"data": True}
    data = json.dumps(payload).encode("utf-8")
    path = str(base.get("redfish_path"))
    put_r = rf_req(host, path, "PUT", data, args.rf_user, args.rf_pass, args.rf_verify, args.rf_timeout, content_type="application/json")
    ok = bool(put_r.code and put_r.code < 400)
    attempt: Dict[str, Any] = {
        "identify_property": "OpenBMC legacy Asserted",
        "http_status": put_r.code,
        "command_status": _command_status_label(ok),
        "message_ids": _redfish_message_ids(put_r.body),
        "payload": payload,
        "response": put_r.body,
    }
    if ok and restore:
        restore_value = bool(current) if isinstance(current, bool) else False
        restore_payload = {"data": restore_value}
        restore_r = rf_req(host, path, "PUT", json.dumps(restore_payload).encode("utf-8"), args.rf_user, args.rf_pass, args.rf_verify, args.rf_timeout, content_type="application/json")
        attempt.update({
            "restore_status": _command_status_label(bool(restore_r.code and restore_r.code < 400)),
            "restore_http_status": restore_r.code,
            "restore_payload": restore_payload,
            "restore_response": restore_r.body,
        })
    base.update({
        "command_status": _command_status_label(ok),
        "probe_status": "Works" if ok else "Failed",
        "recommended_method": "OpenBMC legacy Asserted" if ok else "None",
        "tested_property": "OpenBMC legacy Asserted",
        "http_status": put_r.code,
        "message_ids": _redfish_message_ids(put_r.body),
        "payload": payload,
        "patch_attempts": [attempt],
        "reason": "PUT accepted for OpenBMC legacy Asserted" if ok else "legacy OpenBMC LED group PUT failed",
    })
    if ok:
        _identify_cache_save_result(host, args, base, source="probe")
    else:
        base["error"] = "legacy identify probe failed"
    return base


# Discovers and optionally tests locator/identify support on Redfish resources.
def rf_identify_probe(host: str, args: argparse.Namespace, scope: str = "both", try_patch: bool = False, restore: bool = True, include_missing: bool = False, check_legacy: bool = True) -> List[Dict[str, Any]]:
    """Probe Redfish resources to learn which identify/locator property actually works."""
    paths = _identify_probe_paths(host, args, scope)

    rows: List[Dict[str, Any]] = []
    if not paths and not check_legacy:
        return [{
            "host": host,
            "command_status": "Failed",
            "probe_status": "Failed",
            "scope": scope,
            "error": "no system/chassis resources discovered",
        }]
    for resource_scope, path in paths:
        get_r = rf_get(host, args, path)
        body = get_r.body if isinstance(get_r.body, dict) else {}
        has_location = "LocationIndicatorActive" in body
        has_indicator = "IndicatorLED" in body
        allow_methods = _rf_allowed_methods(host, args, path)
        patch_allowed = "PATCH" in allow_methods.split(",") if allow_methods else "Unknown"
        odata_type = str(body.get("@odata.type", "")) if isinstance(body, dict) else ""
        current_location = body.get("LocationIndicatorActive", "") if isinstance(body, dict) else ""
        current_indicator = body.get("IndicatorLED", "") if isinstance(body, dict) else ""

        candidates: List[Tuple[str, Dict[str, Any], Any]] = []
        if has_location or include_missing:
            candidates.append(("LocationIndicatorActive", {"LocationIndicatorActive": True}, current_location))
        if has_indicator or include_missing:
            candidates.append(("IndicatorLED", {"IndicatorLED": "Lit"}, current_indicator))

        recommended = "LocationIndicatorActive" if has_location else "IndicatorLED" if has_indicator else "None"
        reason = "resource advertises LocationIndicatorActive" if has_location else "resource advertises IndicatorLED" if has_indicator else "resource does not advertise LocationIndicatorActive or IndicatorLED"
        base = {
            "host": host,
            "command_status": "Unknown" if try_patch else "OK",
            "probe_status": "NotTested" if try_patch else "DiscoveryOnly",
            "resource_scope": resource_scope,
            "redfish_path": path,
            "get_status": get_r.code,
            "odata_type": odata_type,
            "name": body.get("Name", "") if isinstance(body, dict) else "",
            "allow_methods": allow_methods,
            "patch_allowed": patch_allowed,
            "has_location_indicator_active": has_location,
            "current_location_indicator_active": current_location,
            "has_indicator_led": has_indicator,
            "current_indicator_led": current_indicator,
            "recommended_method": recommended,
            "reason": reason,
        }

        if not try_patch:
            rows.append(base)
            continue

        if not candidates:
            row = dict(base)
            row.update({
                "command_status": "OK",
                "probe_status": "NoCandidate",
                "reason": reason + "; use --include-missing to force-test common properties anyway",
            })
            rows.append(row)
            continue

        attempts: List[Dict[str, Any]] = []
        worked = False
        for prop, payload, previous in candidates:
            r = rf_patch(host, args, path, payload)
            ok = bool(r.code and r.code < 400)
            attempt: Dict[str, Any] = {
                "identify_property": prop,
                "http_status": r.code,
                "command_status": _command_status_label(ok),
                "message_ids": _redfish_message_ids(r.body),
                "payload": payload,
                "response": r.body,
            }
            if ok and restore:
                attempt.update(_identify_restore_value(host, args, path, prop, previous))
            attempts.append(attempt)
            if ok and not worked:
                worked = True
                row = dict(base)
                row.update({
                    "command_status": "OK",
                    "probe_status": "Works",
                    "recommended_method": prop,
                    "tested_property": prop,
                    "http_status": r.code,
                    "message_ids": _redfish_message_ids(r.body),
                    "payload": payload,
                    "patch_attempts": attempts,
                    "reason": f"PATCH accepted for {prop}",
                })
                _identify_cache_save_result(host, args, row, source="probe")
                rows.append(row)
                break
        if not worked:
            row = dict(base)
            last = attempts[-1] if attempts else {}
            row.update({
                "command_status": "Failed",
                "probe_status": "Failed",
                "tested_property": str(last.get("identify_property", "")),
                "http_status": last.get("http_status", ""),
                "message_ids": ";".join([str(a.get("message_ids", "")) for a in attempts if a.get("message_ids")]),
                "patch_attempts": attempts,
                "reason": "no identify PATCH candidate was accepted",
                "error": "identify probe failed",
            })
            rows.append(row)
    if check_legacy:
        rows.append(_openbmc_legacy_identify_probe(host, args, try_patch=try_patch, restore=restore))
    if not rows:
        rows.append({
            "host": host,
            "command_status": "Failed",
            "probe_status": "Failed",
            "scope": scope,
            "error": "no identify resources discovered",
        })
    return rows


# Reads identify/locator state without changing it.
def rf_identify_status(host: str, args: argparse.Namespace, scope: str = "both", check_legacy: bool = True) -> List[Dict[str, Any]]:
    """Return current locator state for Redfish and optional OpenBMC legacy resources."""
    rows: List[Dict[str, Any]] = []
    for resource_scope, path in _identify_probe_paths(host, args, scope):
        r = rf_get(host, args, path)
        body = r.body if isinstance(r.body, dict) else {}
        has_location = "LocationIndicatorActive" in body
        has_indicator = "IndicatorLED" in body
        if has_location:
            status = _identify_status_from_body("location", body)
            prop = "LocationIndicatorActive"
            recommended = "LocationIndicatorActive"
        elif has_indicator:
            status = _identify_status_from_body("indicator", body)
            prop = "IndicatorLED"
            recommended = "IndicatorLED"
        else:
            status = "Unknown"
            prop = ""
            recommended = "None"
        rows.append({
            "host": host,
            "command_status": _command_status_label(bool(r.code and r.code < 400)),
            "identify_status": status,
            "resource_scope": resource_scope,
            "redfish_path": path,
            "get_status": r.code,
            "identify_property": prop,
            "has_location_indicator_active": has_location,
            "current_location_indicator_active": body.get("LocationIndicatorActive", "") if isinstance(body, dict) else "",
            "has_indicator_led": has_indicator,
            "current_indicator_led": body.get("IndicatorLED", "") if isinstance(body, dict) else "",
            "recommended_method": recommended,
            "response": body if not (r.code and r.code < 400) else {},
            "error": "identify status read failed" if not (r.code and r.code < 400) else "",
        })
    if check_legacy:
        rows.append(_openbmc_legacy_identify_status(host, args))
    if not rows:
        rows.append({"host": host, "command_status": "Failed", "identify_status": "Unknown", "error": "no identify resources discovered"})
    return rows


# Sets the OpenBMC legacy LED group state.
def _identify_set_legacy(host: str, args: argparse.Namespace, requested: str, dry_run: bool = False, source: str = "explicit") -> List[Dict[str, Any]]:
    """Set legacy OpenBMC enclosure_identify Asserted state."""
    path = "/xyz/openbmc_project/led/groups/enclosure_identify/attr/Asserted"
    payload, prop, verb = _identify_payload_for_method("legacy", requested)
    if dry_run:
        return [{
            "host": host,
            "command_status": "OK",
            "ok": True,
            "dry_run": True,
            "redfish_path": path,
            "identify_state": requested,
            "identify_method": "legacy",
            "identify_property": prop,
            "payload": payload,
            "source": source,
        }]
    r = rf_req(host, path, "PUT", json.dumps(payload).encode("utf-8"), args.rf_user, args.rf_pass, args.rf_verify, args.rf_timeout, content_type="application/json")
    ok = bool(r.code and r.code < 400)
    row: Dict[str, Any] = {
        "host": host,
        "command_status": _command_status_label(ok),
        "ok": ok,
        "redfish_path": path,
        "identify_state": requested,
        "identify_method": "legacy",
        "identify_property": prop,
        "http_status": r.code,
        "response": r.body,
        "payload": payload,
        "source": source,
    }
    if requested == "blink":
        row["warning"] = "legacy Asserted is boolean; platform may show steady locator light instead of blinking"
    if ok:
        _identify_cache_save_result(host, args, {**row, "tested_property": "OpenBMC legacy Asserted", "resource_scope": "openbmc-legacy"}, source="set")
    else:
        row["error"] = "legacy identify set failed"
    return [row]


# Sets identify state using one concrete method.
def _identify_set_with_method(host: str, args: argparse.Namespace, requested: str, method: str, scope: str, dry_run: bool = False, preferred_path: str = "", source: str = "explicit") -> List[Dict[str, Any]]:
    """Set locator state with location/indicator/legacy instead of guessing."""
    m = _normalize_identify_method(method)
    if m == "legacy":
        return _identify_set_legacy(host, args, requested, dry_run=dry_run, source=source)
    if m not in {"location", "indicator"}:
        return [{"host": host, "command_status": "Failed", "ok": False, "identify_method": method, "error": f"unknown identify method: {method}"}]

    target_paths: List[str] = []
    if preferred_path:
        target_paths.append(preferred_path)
    else:
        scope_l = str(scope or "chassis").lower()
        if scope_l in {"system", "both"}:
            target_paths.append(rf_first_system_path(host, args))
        if scope_l in {"chassis", "both"}:
            target_paths.extend(rf_chassis_paths(host, args))
        if not target_paths:
            target_paths.append(rf_first_system_path(host, args))

    payload, prop, verb = _identify_payload_for_method(m, requested)
    rows: List[Dict[str, Any]] = []
    for path in dict.fromkeys(target_paths):
        if dry_run:
            rows.append({
                "host": host,
                "command_status": "OK",
                "ok": True,
                "dry_run": True,
                "redfish_path": path,
                "identify_state": requested,
                "identify_method": m,
                "identify_property": prop,
                "payload": payload,
                "source": source,
            })
            continue
        r = rf_patch(host, args, path, payload)
        ok = bool(r.code and r.code < 400)
        row: Dict[str, Any] = {
            "host": host,
            "command_status": _command_status_label(ok),
            "ok": ok,
            "redfish_path": path,
            "identify_state": requested,
            "identify_method": m,
            "identify_property": prop,
            "http_status": r.code,
            "response": r.body,
            "payload": payload,
            "source": source,
        }
        if ok and requested == "blink" and m == "location":
            row["warning"] = "LocationIndicatorActive is boolean; platform may show steady locator light instead of blinking"
        if ok:
            _identify_cache_save_result(host, args, {**row, "tested_property": prop, "resource_scope": scope}, source="set")
        else:
            row["error"] = "identify locator set failed"
        rows.append(row)
    return rows


# Redfish helper for identify set.
def rf_identify_set(host: str, args: argparse.Namespace, state: str, scope: str = "chassis", dry_run: bool = False) -> List[Dict[str, Any]]:
    """Set identification LED/locator state with cache + probe fallback."""
    requested = str(state or "").lower()
    if requested not in {"on", "off", "blink"}:
        return [{"host": host, "command_status": "Failed", "ok": False, "error": "state must be one of: on, off, blink"}]

    method = _normalize_identify_method(str(getattr(args, "identify_method", "auto") or "auto"))
    if method != "auto":
        return _identify_set_with_method(host, args, requested, method, scope, dry_run=dry_run, source="explicit")

    cached = _identify_cache_lookup(host, args)
    if cached:
        rows = _identify_set_with_method(
            host,
            args,
            requested,
            str(cached.get("method", "")),
            scope,
            dry_run=dry_run,
            preferred_path=str(cached.get("redfish_path", "") or ""),
            source=f"cache:{cached.get('cache_match', 'unknown')}",
        )
        if all(bool(r.get("ok")) for r in rows):
            for row in rows:
                row["cache_file"] = cached.get("cache_file", "")
            return rows

    probe_rows = rf_identify_probe(host, args, scope=scope, try_patch=not dry_run, restore=True, include_missing=True, check_legacy=True)
    if dry_run:
        working = next((r for r in probe_rows if str(r.get("recommended_method", "")).lower() not in {"", "none"} and str(r.get("command_status", "")).lower() == "ok"), None)
    else:
        working = next((r for r in probe_rows if str(r.get("probe_status", "")).lower() == "works"), None)
    if not working:
        return [{
            "host": host,
            "command_status": "Failed",
            "ok": False,
            "identify_state": requested,
            "identify_method": "auto",
            "source": "auto-probe",
            "probe_rows": probe_rows,
            "error": "auto identify probe found no working method",
        }]
    chosen_method = _identify_method_from_probe_row(working)
    rows = _identify_set_with_method(
        host,
        args,
        requested,
        chosen_method,
        scope,
        dry_run=dry_run,
        preferred_path=str(working.get("redfish_path", "") or ""),
        source="auto-probe",
    )
    for row in rows:
        row["probe_selected_method"] = chosen_method
    return rows


# Redfish helper for boot options.
def rf_boot_options(host: str, args: argparse.Namespace) -> List[Dict[str, Any]]:
    sys_obj = rf_system(host, args)
    sys_path = sys_obj.get("@odata.id") or rf_first_system_path(host, args)

    cand: List[str] = []
    bo = sys_obj.get("BootOptions")
    if isinstance(bo, dict) and bo.get("@odata.id"):
        cand.append(bo["@odata.id"])
    cand.append(f"{sys_path.rstrip('/')}/BootOptions")

    for p in cand:
        r = rf_get(host, args, p)
        if r.code >= 400:
            continue
        body = r.body if isinstance(r.body, dict) else {}
        members = body.get("Members") or []
        out: List[Dict[str, Any]] = []
        for m in members:
            mid = m.get("@odata.id")
            if not mid:
                continue
            rr = rf_get(host, args, mid)
            if rr.code >= 400:
                continue
            obj = rr.body if isinstance(rr.body, dict) else {}
            out.append(
                {
                    "Id": obj.get("Id") or mid.rsplit("/", 1)[-1],
                    "Name": obj.get("Name") or "",
                    "DisplayName": obj.get("DisplayName") or obj.get("Name") or "",
                    "BootOptionEnabled": obj.get("BootOptionEnabled", ""),
                    "UefiDevicePath": obj.get("UefiDevicePath", ""),
                    "odata": mid,
                }
            )
        return out
    return []


# Redfish helper for boot get.
def rf_boot_get(host: str, args: argparse.Namespace) -> Dict[str, Any]:
    sys_obj = rf_system(host, args)
    boot = sys_obj.get("Boot") if isinstance(sys_obj.get("Boot"), dict) else {}
    return {
        "SystemId": (sys_obj.get("Id") or ""),
        "SystemPath": (sys_obj.get("@odata.id") or ""),
        "BootSourceOverrideTarget": boot.get("BootSourceOverrideTarget", ""),
        "BootSourceOverrideEnabled": boot.get("BootSourceOverrideEnabled", ""),
        "BootSourceOverrideMode": boot.get("BootSourceOverrideMode", ""),
        "BootOrder": boot.get("BootOrder", sys_obj.get("BootOrder", [])),
    }


# Redfish helper for boot once.
def rf_boot_once(host: str, args: argparse.Namespace, target: str, mode: str = "") -> Dict[str, Any]:
    sys_obj = rf_system(host, args)
    sys_path = sys_obj.get("@odata.id") or rf_first_system_path(host, args)
    payload: Dict[str, Any] = {"Boot": {"BootSourceOverrideEnabled": "Once", "BootSourceOverrideTarget": target}}
    if mode:
        payload["Boot"]["BootSourceOverrideMode"] = mode
    r = rf_patch(host, args, sys_path, payload)
    return {"command_status": _command_status_label(r.code < 400), "ok": r.code < 400, "http_status": r.code, "redfish_path": sys_path, "payload": payload, "response": r.body}


# Redfish helper for boot reorder first match.
def rf_boot_reorder_first_match(host: str, args: argparse.Namespace, match: str) -> Dict[str, Any]:
    sys_obj = rf_system(host, args)
    sys_path = sys_obj.get("@odata.id") or rf_first_system_path(host, args)
    boot = sys_obj.get("Boot") if isinstance(sys_obj.get("Boot"), dict) else {}
    order = boot.get("BootOrder", sys_obj.get("BootOrder"))
    if not isinstance(order, list) or not order:
        return {"command_status": "Failed", "ok": False, "error": "BootOrder not exposed on this platform", "redfish_path": sys_path}

    match_l = match.lower()
    new_order = list(order)


    for entry in list(new_order):
        if match_l in str(entry).lower():
            new_order.remove(entry)
            new_order.insert(0, entry)
            break

    payload = {"Boot": {"BootOrder": new_order}} if "BootOrder" in boot else {"BootOrder": new_order}
    r = rf_patch(host, args, sys_path, payload)
    return {"command_status": _command_status_label(r.code < 400), "ok": r.code < 400, "http_status": r.code, "redfish_path": sys_path, "payload": payload, "response": r.body, "old": order, "new": new_order}


# Collects ServiceRoot, Manager, and UpdateService details for one BMC.
def rf_info(host: str, args: argparse.Namespace) -> Dict[str, Any]:
    sroot = rf_get(host, args, "/redfish/v1")
    upsvc = rf_get(host, args, "/redfish/v1/UpdateService")
    mgr = rf_get(host, args, "/redfish/v1/Managers/bmc")
    return {"ServiceRoot": sroot.body, "UpdateService": upsvc.body, "Manager": mgr.body}


# Redfish helper for inventory.
def rf_inventory(host: str, args: argparse.Namespace) -> List[Dict[str, Any]]:
    coll = rf_get(host, args, "/redfish/v1/UpdateService/FirmwareInventory")
    out: List[Dict[str, Any]] = []
    if not isinstance(coll.body, dict):
        return out
    for m in coll.body.get("Members", []):
        ref = m.get("@odata.id")
        if not ref:
            continue
        item = rf_get(host, args, ref)
        if isinstance(item.body, dict):
            out.append({"Id": item.body.get("Id"), "Version": item.body.get("Version"), "Updateable": item.body.get("Updateable"), "Ref": ref})
    return out


# Runs split filters without leaking extra details to callers.
def _split_filters(vals: Optional[List[str]]) -> List[str]:
    out: List[str] = []
    for v in vals or []:
        for part in str(v).split(","):
            part = part.strip()
            if part:
                out.append(part)
    return out


# Parses parse since input into a safer internal shape.
def _parse_since(value: Optional[str]) -> Optional[dt.datetime]:
    """Parse ISO timestamps or relative durations (24h, 7d, 90m)."""
    if not value:
        return None
    v = str(value).strip()
    m = re.match(r"^(\d+)([smhd])$", v, re.I)
    if m:
        n = int(m.group(1))
        unit = m.group(2).lower()
        delta = {"s": dt.timedelta(seconds=n), "m": dt.timedelta(minutes=n), "h": dt.timedelta(hours=n), "d": dt.timedelta(days=n)}[unit]
        return dt.datetime.now(dt.timezone.utc) - delta
    try:
        iso = v.replace("Z", "+00:00")
        parsed = dt.datetime.fromisoformat(iso)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed
    except Exception:
        return None


# Loads entry time without leaking extra details to callers.
def _entry_time(entry: Dict[str, Any]) -> Optional[dt.datetime]:
    for k in ("Created", "Modified", "EventTimestamp"):
        raw = entry.get(k)
        if not raw:
            continue
        try:
            parsed = dt.datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed
        except Exception:
            continue
    return None


# Collects Redfish log entries and applies local filters.
def rf_logs(host: str, args: argparse.Namespace) -> List[Dict[str, Any]]:
    svc = rf_get(host, args, "/redfish/v1/Managers/bmc/LogServices")
    out: List[Dict[str, Any]] = []
    if not isinstance(svc.body, dict):
        return out
    for mem in svc.body.get("Members", []):
        ref = mem.get("@odata.id")
        if not ref:
            continue
        entries = rf_get(host, args, f"{ref}/Entries")
        if isinstance(entries.body, dict):
            out.extend(entries.body.get("Members", []))

    since = _parse_since(getattr(args, "since", None))
    if since:
        out = [e for e in out if isinstance(e, dict) and (_entry_time(e) is None or _entry_time(e) >= since)]

    severities = {x.lower() for x in _split_filters(getattr(args, "severity", None))}
    if severities:
        out = [e for e in out if str(e.get("Severity", "")).lower() in severities]

    needles = [x.lower() for x in _split_filters(getattr(args, "contains", None))]
    if needles:
        # Runs hay without leaking extra details to callers.
        def hay(e: Dict[str, Any]) -> str:
            return " ".join(str(e.get(k, "")) for k in ("Message", "MessageId", "Name", "EntryType", "Severity")).lower()
        out = [e for e in out if all(n in hay(e) for n in needles)]

    out.sort(key=lambda e: str(e.get("Created") or e.get("Modified") or e.get("Id") or ""))
    last = getattr(args, "last", None)
    if last:
        try:
            out = out[-int(last):]
        except Exception:
            pass
    return out


# Parses rf first member without leaking extra details to callers.
def _rf_first_member(host: str, args: argparse.Namespace, collection: str, fallback: str) -> str:
    r = rf_get(host, args, collection)
    if isinstance(r.body, dict):
        mems = r.body.get("Members", [])
        if mems:
            ref = mems[0].get("@odata.id")
            if isinstance(ref, str) and ref.startswith("/redfish/"):
                return ref
    return fallback


# Redfish helper for system path.
def rf_system_path(host: str, args: argparse.Namespace) -> str:
    return _rf_first_member(host, args, "/redfish/v1/Systems", "/redfish/v1/Systems/system")


# Redfish helper for chassis path.
def rf_chassis_path(host: str, args: argparse.Namespace) -> str:
    return _rf_first_member(host, args, "/redfish/v1/Chassis", "/redfish/v1/Chassis/chassis")


# Redfish helper for collect items.
def rf_collect_items(host: str, args: argparse.Namespace, coll_path: str) -> List[Dict[str, Any]]:
    coll = rf_get(host, args, coll_path)
    items: List[Dict[str, Any]] = []
    if not isinstance(coll.body, dict):
        return items
    for m in coll.body.get("Members", []):
        ref = m.get("@odata.id")
        if not ref:
            continue
        it = rf_get(host, args, ref)
        if isinstance(it.body, dict):
            items.append(it.body)
    return items


# Builds a normalized fan row from old Thermal or newer ThermalSubsystem resources.
def _fan_obj_to_row(fan: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize vendor fan shapes into one table-friendly row."""
    st = fan.get("Status", {}) if isinstance(fan, dict) else {}
    fan_rpm = (
        fan.get("ReadingRPM")
        or fan.get("SpeedRPM")
        or fan.get("Reading")
        or fan.get("Speed")
    )
    units = fan.get("ReadingUnits") or fan.get("SpeedUnits") or ("RPM" if fan_rpm not in (None, "") else "")
    return {
        "category": "fan",
        "Id": fan.get("MemberId") or fan.get("Id") or fan.get("Name"),
        "id": fan.get("MemberId") or fan.get("Id") or fan.get("Name"),
        "Name": fan.get("Name"),
        "name": fan.get("Name"),
        "fan_rpm": fan_rpm,
        "reading": fan_rpm,
        "reading_units": units,
        "units": units,
        "fan_state": st.get("State") or fan.get("State"),
        "fan_health": st.get("Health") or fan.get("Health"),
        "state": st.get("State") or fan.get("State"),
        "health": st.get("Health") or fan.get("Health"),
        "lower_noncritical_rpm": fan.get("LowerThresholdNonCritical"),
        "lower_critical_rpm": fan.get("LowerThresholdCritical"),
        "lower_fatal_rpm": fan.get("LowerThresholdFatal"),
        "upper_noncritical_rpm": fan.get("UpperThresholdNonCritical"),
        "upper_critical_rpm": fan.get("UpperThresholdCritical"),
        "upper_fatal_rpm": fan.get("UpperThresholdFatal"),
        "redfish_path": fan.get("@odata.id", ""),
    }


# Builds a normalized temperature row from old Thermal resources.
def _temp_obj_to_row(tmp: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize temperature readings so fan and thermal tables do not have nested Status blobs."""
    st = tmp.get("Status", {}) if isinstance(tmp, dict) else {}
    return {
        "category": "temp",
        "Id": tmp.get("MemberId") or tmp.get("Id") or tmp.get("Name"),
        "id": tmp.get("MemberId") or tmp.get("Id") or tmp.get("Name"),
        "Name": tmp.get("Name"),
        "name": tmp.get("Name"),
        "celsius": tmp.get("ReadingCelsius"),
        "upper_nc": tmp.get("UpperThresholdNonCritical"),
        "upper_cr": tmp.get("UpperThresholdCritical"),
        "thermal_state": st.get("State"),
        "thermal_health": st.get("Health"),
        "state": st.get("State"),
        "health": st.get("Health"),
        "redfish_path": tmp.get("@odata.id", ""),
    }


# Redfish helper for thermal flat.
def rf_thermal_flat(host: str, args: argparse.Namespace) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    ch = rf_chassis_path(host, args)
    t = rf_get(host, args, f"{ch}/Thermal")
    body = t.body if isinstance(t.body, dict) else {}
    for fan in body.get("Fans", []) or []:
        if isinstance(fan, dict):
            rows.append(_fan_obj_to_row(fan))
    for tmp in body.get("Temperatures", []) or []:
        if isinstance(tmp, dict):
            rows.append(_temp_obj_to_row(tmp))

    # Newer Redfish implementations may expose fans as a collection under
    # ThermalSubsystem instead of stuffing everything into Chassis/Thermal.
    if not any(str(r.get("category", "")).lower() == "fan" for r in rows):
        try:
            for fan in rf_collect_items(host, args, f"{ch}/ThermalSubsystem/Fans"):
                if isinstance(fan, dict):
                    rows.append(_fan_obj_to_row(fan))
        except Exception:
            pass
    return rows


# Redfish helper for power flat.
def rf_power_flat(host: str, args: argparse.Namespace) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    ch = rf_chassis_path(host, args)
    p = rf_get(host, args, f"{ch}/Power")
    body = p.body if isinstance(p.body, dict) else {}
    for psu in body.get("PowerSupplies", []) or []:
        st = psu.get("Status", {}) if isinstance(psu, dict) else {}
        rows.append({
            "category": "psu",
            "Id": psu.get("MemberId") or psu.get("Id") or psu.get("Name") or psu.get("SerialNumber"),
            "id": psu.get("MemberId") or psu.get("Id") or psu.get("Name") or psu.get("SerialNumber"),
            "Name": psu.get("Name"),
            "name": psu.get("Name"),
            "Manufacturer": psu.get("Manufacturer"),
            "manufacturer": psu.get("Manufacturer"),
            "Model": psu.get("Model"),
            "model": psu.get("Model"),
            "PartNumber": psu.get("PartNumber"),
            "part_number": psu.get("PartNumber"),
            "SerialNumber": psu.get("SerialNumber"),
            "serial": psu.get("SerialNumber"),
            "psu_capacity_w": psu.get("PowerCapacityWatts"),
            "capacity_w": psu.get("PowerCapacityWatts"),
            "psu_output_w": psu.get("LastPowerOutputWatts"),
            "last_out_w": psu.get("LastPowerOutputWatts"),
            "psu_state": st.get("State") or psu.get("State"),
            "psu_health": st.get("Health") or psu.get("Health"),
            "state": st.get("State") or psu.get("State"),
            "health": st.get("Health") or psu.get("Health"),
            "redfish_path": psu.get("@odata.id", ""),
        })
    return rows


# Runs hardware counts without leaking extra details to callers.
def hardware_counts(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for r in rows:
        cat = str(r.get("category", "")).lower()
        if not cat or cat == "meta":
            continue
        counts[cat] = counts.get(cat, 0) + 1
    return counts


# Redfish helper for hardware flat.
def rf_hardware_flat(host: str, args: argparse.Namespace, include_thermal: bool, include_power: bool) -> List[Dict[str, Any]]:
    sys_path = rf_system_path(host, args)
    rows: List[Dict[str, Any]] = []


    for cpu in rf_collect_items(host, args, f"{sys_path}/Processors"):
        st = cpu.get("Status", {}) if isinstance(cpu, dict) else {}
        pid = cpu.get("ProcessorId", {}) if isinstance(cpu, dict) else {}
        rows.append(
            {
                "category": "cpu",
                "Id": cpu.get("Id"),
                "Manufacturer": cpu.get("Manufacturer"),
                "MaxSpeedMHz": cpu.get("MaxSpeedMHz"),
                "Model": cpu.get("Model"),
                "Name": cpu.get("Name"),
                "PartNumber": (cpu.get("PartNumber") or "").rstrip(),
                "ProcessorId": pid,
                "ProcessorType": cpu.get("ProcessorType"),
                "Socket": cpu.get("Socket"),
                "Status": st,
                "TotalCores": cpu.get("TotalCores"),
                "TotalThreads": cpu.get("TotalThreads"),
                "VendorId": cpu.get("VendorId"),
                "SerialNumber": (cpu.get("SerialNumber") or "").rstrip(),
                "FirmwareVersion": cpu.get("FirmwareVersion"),
            }
        )


    for dimm in rf_collect_items(host, args, f"{sys_path}/Memory"):
        st = dimm.get("Status", {}) if isinstance(dimm, dict) else {}
        rows.append(
            {
                "category": "dimm",
                "Id": dimm.get("Id"),
                "Name": dimm.get("Name"),
                "Manufacturer": dimm.get("Manufacturer"),
                "PartNumber": (dimm.get("PartNumber") or "").rstrip(),
                "SerialNumber": (dimm.get("SerialNumber") or "").rstrip(),
                "Model": dimm.get("Model"),
                "DeviceLocator": dimm.get("DeviceLocator") or dimm.get("Name"),
                "Socket": (dimm.get("MemoryLocation") or {}).get("Socket") if isinstance(dimm.get("MemoryLocation"), dict) else "",
                "MemoryController": (dimm.get("MemoryLocation") or {}).get("MemoryController") if isinstance(dimm.get("MemoryLocation"), dict) else "",
                "Channel": (dimm.get("MemoryLocation") or {}).get("Channel") if isinstance(dimm.get("MemoryLocation"), dict) else "",
                "Slot": (dimm.get("MemoryLocation") or {}).get("Slot") if isinstance(dimm.get("MemoryLocation"), dict) else "",
                "MemoryDeviceType": dimm.get("MemoryDeviceType"),
                "BaseModuleType": dimm.get("BaseModuleType"),
                "CapacityMiB": dimm.get("CapacityMiB"),
                "CapacityGiB": _capacity_mib_to_gib(dimm.get("CapacityMiB")),
                "OperatingSpeedMhz": dimm.get("OperatingSpeedMhz"),
                "RankCount": dimm.get("RankCount"),
                "DataWidthBits": dimm.get("DataWidthBits"),
                "BusWidthBits": dimm.get("BusWidthBits"),
                "FirmwareRevision": dimm.get("FirmwareRevision"),
                "Status": st,
            }
        )


    try:
        ch = rf_chassis_path(host, args)
        na = rf_get(host, args, f"{ch}/NetworkAdapters")
        if isinstance(na.body, dict):
            for mem in na.body.get("Members", []) or []:
                apath = mem.get("@odata.id")
                if not apath:
                    continue
                a = rf_get(host, args, apath).body
                if not isinstance(a, dict):
                    continue
                st = a.get("Status", {})
                rows.append(
                    {
                        "category": "nic",
                        "Id": a.get("Id"),
                        "Name": a.get("Name"),
                        "Manufacturer": a.get("Manufacturer"),
                        "Model": a.get("Model"),
                        "PartNumber": (a.get("PartNumber") or "").rstrip(),
                        "SerialNumber": (a.get("SerialNumber") or "").rstrip(),
                        "FirmwareVersion": a.get("FirmwareVersion"),
                        "Status": st,
                        "Source": "NetworkAdapters",
                    }
                )
    except Exception:

        pass

    for nic in rf_collect_items(host, args, f"{sys_path}/EthernetInterfaces"):
        st = nic.get("Status", {}) if isinstance(nic, dict) else {}
        ipv4 = []
        for a in (nic.get("IPv4Addresses") or []):
            ip = a.get("Address")
            gw = a.get("Gateway")
            if ip:
                ipv4.append(ip if not gw else f"{ip} (gw {gw})")
        rows.append(
            {
                "category": "nic",
                "Id": nic.get("Id"),
                "Name": nic.get("Name"),
                "MAC": nic.get("MACAddress"),
                "PermanentMAC": nic.get("PermanentMACAddress"),
                "SpeedMbps": nic.get("SpeedMbps"),
                "MTU": nic.get("MTUSize"),
                "LinkStatus": nic.get("LinkStatus"),
                "IPv4": ",".join(ipv4),
                "Status": st,
                "Source": "EthernetInterfaces",
            }
        )


    storage = rf_get(host, args, f"{sys_path}/Storage")
    if isinstance(storage.body, dict):
        for mem in storage.body.get("Members", []) or []:
            ctrl_path = mem.get("@odata.id")
            if not ctrl_path:
                continue
            ctrl = rf_get(host, args, ctrl_path).body
            if not isinstance(ctrl, dict):
                continue
            for dmem in (ctrl.get("Drives") or []):
                dpath = dmem.get("@odata.id")
                if not dpath:
                    continue
                d = rf_get(host, args, dpath).body
                if not isinstance(d, dict):
                    continue
                st = d.get("Status", {})
                rows.append(
                    {
                        "category": "drive",
                        "ControllerId": ctrl.get("Id"),
                        "Id": d.get("Id"),
                        "Name": d.get("Name"),
                        "Manufacturer": d.get("Manufacturer"),
                        "Model": d.get("Model"),
                        "PartNumber": (d.get("PartNumber") or "").rstrip(),
                        "SerialNumber": (d.get("SerialNumber") or "").rstrip(),
                        "Protocol": d.get("Protocol"),
                        "MediaType": d.get("MediaType"),
                        "CapacityBytes": d.get("CapacityBytes"),
                        "RotationSpeedRPM": d.get("RotationSpeedRPM"),
                        "Status": st,
                    }
                )

    if include_thermal:
        rows.extend(rf_thermal_flat(host, args))
    if include_power:
        rows.extend(rf_power_flat(host, args))
    return rows



# Strips common ANSI escape sequences from SOL capture output.
def strip_ansi(text: str) -> str:
    """Remove terminal control sequences from captured console text."""
    return re.sub(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])", "", text or "")


# Builds a timestamped log filename for a host console capture.
def sol_log_path(host: str, args: argparse.Namespace, title: str = "sol") -> Path:
    """Return the output path for a SOL capture log."""
    out_dir = Path(os.path.expanduser(str(getattr(args, "output_dir", "") or getattr(args, "sol_log_dir", "./sol-logs") or "./sol-logs")))
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    safe_title = sanitize(title or "sol")
    return out_dir / f"{sanitize(host)}-{safe_title}-{stamp}.sol.log"


# Resolves the requested SOL connection method.
def sol_resolve_method(host: str, args: argparse.Namespace) -> str:
    """Pick the best supported SOL method for a host."""
    method = str(getattr(args, "sol_method", "auto") or "auto").strip().lower()
    if method in {"ssh2200", "obmc-console-client"}:
        return method
    port_timeout = int(getattr(args, "port_timeout", 2) or 2)
    if tcp_port_open(host, int(getattr(args, "sol_port", 2200) or 2200), port_timeout):
        return "ssh2200"
    if tcp_port_open(host, int(getattr(args, "sol_ssh_port", 22) or 22), port_timeout):
        return "obmc-console-client"
    return "ssh2200"


# Builds the SSH command used for SOL.
def sol_ssh_command(host: str, args: argparse.Namespace, method: str) -> Tuple[List[str], int]:
    """Build the SSH command list and selected port for a SOL connection."""
    user = str(getattr(args, "ssh_user", "root") or "root")
    method = str(method or "ssh2200").strip().lower()
    base = [
        "ssh",
        "-tt",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ServerAliveInterval=15",
        "-o", "ServerAliveCountMax=2",
    ]
    if method == "obmc-console-client":
        port = int(getattr(args, "sol_ssh_port", 22) or 22)
        console_cmd = str(getattr(args, "sol_console_command", "obmc-console-client") or "obmc-console-client")
        return base + ["-p", str(port), f"{user}@{host}", console_cmd], port
    port = int(getattr(args, "sol_port", 2200) or 2200)
    return base + ["-p", str(port), f"{user}@{host}"], port


# Authenticates an SSH-backed SOL session and leaves it attached for callers.
def sol_spawn(host: str, args: argparse.Namespace, method: str = "auto") -> Tuple[Any, str, str, int]:
    """Spawn and authenticate a SOL session using pexpect."""
    if not HAVE_PEXPECT:
        raise RuntimeError("pexpect not available. Install: pip install pexpect")
    chosen = sol_resolve_method(host, args) if method == "auto" else method
    cmd, port = sol_ssh_command(host, args, chosen)
    timeout_s = max(1, int(getattr(args, "sol_connect_timeout", 15) or 15))
    child = pexpect.spawn(" ".join(shlex.quote(c) for c in cmd), timeout=1, encoding="utf-8", codec_errors="replace", maxread=1_000_000)
    auth_buf = io.StringIO()
    child.logfile_read = auth_buf
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            i = child.expect([r"[Pp]assword:", r"yes/no", r"(?i)permission denied", r"(?i)connection (refused|closed)", pexpect.EOF, pexpect.TIMEOUT], timeout=1)
        except Exception as e:
            raise RuntimeError(str(e))
        if i == 0:
            child.sendline(str(getattr(args, "ssh_pass", "") or ""))
            continue
        if i == 1:
            child.sendline("yes")
            continue
        if i == 2:
            raise RuntimeError("SSH permission denied")
        if i == 3:
            raise RuntimeError("SSH connection refused/closed")
        if i == 4:
            raise RuntimeError("SSH session ended before SOL attached")
        if i == 5:
            break
    child.logfile_read = None
    return child, auth_buf.getvalue(), chosen, port


# Encodes a friendly key name into bytes/characters for SOL input.
def sol_key_sequence(name: str) -> str:
    """Translate a friendly key name into a serial-console sequence."""
    key = str(name or "").strip().lower()
    mapping = {
        "enter": "\r",
        "return": "\r",
        "esc": "\x1b",
        "escape": "\x1b",
        "tab": "\t",
        "space": " ",
        "backspace": "\x7f",
        "ctrl-c": "\x03",
        "ctrl-d": "\x04",
        "ctrl-]": "\x1d",
        "up": "\x1b[A",
        "down": "\x1b[B",
        "right": "\x1b[C",
        "left": "\x1b[D",
        "f1": "\x1bOP",
        "f2": "\x1bOQ",
        "f3": "\x1bOR",
        "f4": "\x1bOS",
        "f5": "\x1b[15~",
        "f6": "\x1b[17~",
        "f7": "\x1b[18~",
        "f8": "\x1b[19~",
        "f9": "\x1b[20~",
        "f10": "\x1b[21~",
        "f11": "\x1b[23~",
        "f12": "\x1b[24~",
    }
    if key in mapping:
        return mapping[key]
    if key.startswith("ctrl-") and len(key) == 6:
        ch = key[-1]
        return chr(ord(ch.upper()) - 64)
    return str(name or "")


# Sends requested text and key sequences to an open SOL session.
def sol_send_inputs(child: Any, args: argparse.Namespace) -> int:
    """Send queued SOL input actions to the open console."""
    sent = 0
    delay = float(getattr(args, "send_delay", 0.25) or 0.25)
    if bool(getattr(args, "send_enter", False)):
        child.send("\r")
        sent += 1
        time.sleep(delay)
    for text in getattr(args, "send_text", None) or []:
        child.send(str(text))
        sent += 1
        time.sleep(delay)
    for line in getattr(args, "send_line", None) or []:
        child.send(str(line) + "\r")
        sent += 1
        time.sleep(delay)
    for key in getattr(args, "send_key", None) or []:
        child.send(sol_key_sequence(str(key)))
        sent += 1
        time.sleep(delay)
    return sent


# Adds timestamps to captured console lines when requested.
def sol_timestamp_lines(text: str) -> str:
    """Prefix each captured line with a local timestamp."""
    out: List[str] = []
    for line in (text or "").splitlines():
        out.append(f"{dt.datetime.now().isoformat(timespec='seconds')} {line}")
    return "\n".join(out) + ("\n" if out else "")



# Compiles SOL watch patterns into regex objects.
def sol_compile_patterns(args: argparse.Namespace) -> List[Tuple[str, Any]]:
    """Compile requested SOL patterns for live detection.

    why: serial logs are text soup; matching once here keeps capture, watch,
    and firmware watchdog behavior consistent.
    """
    raw: List[str] = []
    for attr in ("pattern", "sol_pattern", "fail_on_sol_pattern"):
        val = getattr(args, attr, None)
        if isinstance(val, str) and val:
            raw.append(val)
        elif isinstance(val, list):
            raw.extend([str(x) for x in val if str(x)])
    flags = re.IGNORECASE if bool(getattr(args, "ignore_case", True)) else 0
    fixed = bool(getattr(args, "fixed_string", False))
    out: List[Tuple[str, Any]] = []
    for pat in raw:
        try:
            expr = re.escape(pat) if fixed else pat
            out.append((pat, re.compile(expr, flags)))
        except re.error as e:
            raise ValueError(f"invalid SOL pattern {pat!r}: {e}")
    return out


# Checks one text chunk for configured SOL patterns.
def sol_match_patterns(text: str, patterns: List[Tuple[str, Any]]) -> List[Dict[str, str]]:
    """Return pattern matches found in a SOL text chunk."""
    matches: List[Dict[str, str]] = []
    if not text or not patterns:
        return matches
    for line in text.splitlines() or [text]:
        for raw, rx in patterns:
            m = rx.search(line)
            if m:
                matches.append({"pattern": raw, "line": line, "match": m.group(0)})
    return matches


# Captures SOL output for a fixed time or until an external stop event fires.
def sol_capture(host: str, args: argparse.Namespace, *, title: str = "sol", method: str = "auto", seconds: Optional[int] = None, stop_event: Any = None, save: bool = True) -> Dict[str, Any]:
    """Capture serial console output and optionally save it to a per-host log."""
    started = time.time()
    child = None
    chunks: List[str] = []
    chosen = ""
    port = 0
    sent = 0
    pattern_matches: List[Dict[str, str]] = []
    try:
        patterns = sol_compile_patterns(args)
        stop_on_match = bool(getattr(args, "stop_on_match", False))
        child, auth_text, chosen, port = sol_spawn(host, args, method=method)
        if bool(getattr(args, "include_auth", False)) and auth_text:
            chunks.append(auth_text)
            pattern_matches.extend(sol_match_patterns(auth_text, patterns))
        sent = sol_send_inputs(child, args)
        capture_seconds = int(seconds if seconds is not None else getattr(args, "seconds", 60) or 60)
        idle_timeout = int(getattr(args, "idle_timeout", 0) or 0)
        last_data = time.time()
        deadline = time.time() + max(0, capture_seconds)
        while time.time() < deadline:
            if stop_event is not None and getattr(stop_event, "is_set", lambda: False)():
                break
            try:
                data = child.read_nonblocking(size=8192, timeout=0.25)
                if data:
                    chunks.append(data)
                    last_data = time.time()
                    new_matches = sol_match_patterns(strip_ansi(data) if bool(getattr(args, "strip_ansi", False)) else data, patterns)
                    if new_matches:
                        pattern_matches.extend(new_matches)
                        if bool(getattr(args, "print_matches", False)):
                            for m in new_matches:
                                print(f"[sol-watch] {host}: pattern={m.get('pattern')} match={m.get('match')} line={m.get('line')}", file=sys.stderr, flush=True)
                        if stop_on_match:
                            break
            except pexpect.TIMEOUT:
                if idle_timeout and time.time() - last_data >= idle_timeout:
                    break
                continue
            except pexpect.EOF:
                break
        text = "".join(chunks)
        if bool(getattr(args, "strip_ansi", False)):
            text = strip_ansi(text)
        if bool(getattr(args, "timestamp_lines", False)):
            text = sol_timestamp_lines(text)
        log_file = ""
        if save:
            path = sol_log_path(host, args, title=title)
            mode = "a" if bool(getattr(args, "append", False)) else "w"
            with open(path, mode, encoding="utf-8", errors="replace") as f:
                f.write(text)
            log_file = str(path)
        lines = len(text.splitlines())
        matched_patterns = sorted({m.get("pattern", "") for m in pattern_matches if m.get("pattern")})
        status = "Matched" if pattern_matches else ("NoMatch" if patterns else "NotWatched")
        fail_on_match = bool(getattr(args, "fail_on_pattern", False) or getattr(args, "fail_on_sol_match", False) or getattr(args, "fail_on_sol_pattern", None))
        command_status = "Failed" if (fail_on_match and pattern_matches) else "OK"
        return {
            "host": host,
            "command_status": command_status,
            "sol_method": chosen,
            "sol_port": port,
            "sent_count": sent,
            "elapsed_s": round(time.time() - started, 2),
            "bytes": len(text.encode("utf-8", errors="replace")),
            "lines": lines,
            "log_file": log_file,
            "pattern_match_status": status,
            "match_count": len(pattern_matches),
            "matched_patterns": ",".join(matched_patterns),
            "first_match": pattern_matches[0].get("line", "") if pattern_matches else "",
            "matches": pattern_matches,
            "captured_text": text if bool(getattr(args, "print_output", False)) else "",
        }
    except Exception as e:
        return {
            "host": host,
            "command_status": "Failed",
            "sol_method": chosen or str(getattr(args, "sol_method", "auto") or "auto"),
            "sol_port": port,
            "sent_count": sent,
            "elapsed_s": round(time.time() - started, 2),
            "bytes": 0,
            "lines": 0,
            "log_file": "",
            "pattern_match_status": "Failed",
            "match_count": len(pattern_matches),
            "matched_patterns": ",".join(sorted({m.get("pattern", "") for m in pattern_matches if m.get("pattern")})),
            "first_match": pattern_matches[0].get("line", "") if pattern_matches else "",
            "matches": pattern_matches,
            "error": str(e),
        }
    finally:
        try:
            if child is not None and child.isalive():
                child.close(force=True)
        except Exception:
            pass


# Parses a timestamped SOL log line into replay timing metadata.
def sol_parse_replay_line(line: str) -> Tuple[Optional[dt.datetime], str]:
    """Return the timestamp and display text for a captured SOL log line."""
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+(.*)$", line.rstrip("\n"))
    if not m:
        return None, line.rstrip("\n")
    try:
        return dt.datetime.fromisoformat(m.group(1)), m.group(2)
    except Exception:
        return None, line.rstrip("\n")


# Replays a SOL capture file using captured timestamps when present.
def sol_replay_file(args: argparse.Namespace) -> Dict[str, Any]:
    """Replay a saved SOL log with optional timing."""
    src = Path(os.path.expanduser(str(getattr(args, "file", "") or "")))
    started = time.time()
    if not src.exists():
        return {"command_status": "Failed", "source_file": str(src), "lines": 0, "replay_elapsed_s": 0, "timing_mode": "none", "error": "file not found"}
    speed = float(getattr(args, "speed", 1.0) or 1.0)
    if speed <= 0:
        speed = 1.0
    max_delay = float(getattr(args, "max_delay", 5.0) or 5.0)
    no_timing = bool(getattr(args, "no_timing", False))
    strip_ts = bool(getattr(args, "strip_timestamps", False))
    lines = src.read_text(encoding="utf-8", errors="replace").splitlines()
    prev_ts: Optional[dt.datetime] = None
    used_timing = False
    for raw in lines:
        ts, body = sol_parse_replay_line(raw)
        if not no_timing and ts is not None and prev_ts is not None:
            delay = max(0.0, min(max_delay, (ts - prev_ts).total_seconds() / speed))
            if delay:
                used_timing = True
                time.sleep(delay)
        if ts is not None:
            prev_ts = ts
        print(body if strip_ts else raw, flush=True)
    return {
        "command_status": "OK",
        "source_file": str(src),
        "lines": len(lines),
        "replay_elapsed_s": round(time.time() - started, 2),
        "timing_mode": "timestamped" if used_timing else ("disabled" if no_timing else "raw"),
        "error": "",
    }


# Starts a SOL capture in the background and returns a small handle.
def sol_start_background_capture(host: str, args: argparse.Namespace, *, title: str = "sol") -> Dict[str, Any]:
    """Start an interrupt-safe background SOL capture thread."""
    stop_event = threading.Event()
    handle: Dict[str, Any] = {"stop_event": stop_event, "thread": None, "result": {"host": host, "command_status": "Running", "log_file": ""}}

    # Runs the capture loop for firmware/watch workflows.
    def _runner() -> None:
        local_args = argparse.Namespace(**vars(args))
        setattr(local_args, "seconds", int(getattr(args, "sol_capture_seconds", 86400) or 86400))
        setattr(local_args, "output_dir", getattr(args, "sol_log_dir", "./sol-logs"))
        handle["result"] = sol_capture(host, local_args, title=title, method=str(getattr(args, "sol_method", "auto") or "auto"), stop_event=stop_event, save=True)

    t = threading.Thread(target=_runner, name=f"sol-capture-{sanitize(host)}", daemon=True)
    handle["thread"] = t
    t.start()
    return handle


# Stops a background SOL capture and returns its result row.
def sol_stop_background_capture(handle: Dict[str, Any], post_seconds: int = 0) -> Dict[str, Any]:
    """Stop a background SOL capture after an optional tail period."""
    try:
        if post_seconds > 0:
            time.sleep(int(post_seconds))
        ev = handle.get("stop_event")
        if ev is not None:
            ev.set()
        th = handle.get("thread")
        if th is not None:
            th.join(timeout=max(5, int(post_seconds or 0) + 5))
    except Exception:
        pass
    return dict(handle.get("result") or {})


# Probes SOL reachability and optional authentication behavior.
def sol_probe(host: str, args: argparse.Namespace) -> Dict[str, Any]:
    """Check which console transport looks usable on this BMC."""
    port_timeout = int(getattr(args, "port_timeout", 2) or 2)
    sol_port = int(getattr(args, "sol_port", 2200) or 2200)
    ssh_port = int(getattr(args, "sol_ssh_port", 22) or 22)
    sol_open = tcp_port_open(host, sol_port, port_timeout)
    ssh_open = tcp_port_open(host, ssh_port, port_timeout)
    recommended = "ssh2200" if sol_open else ("obmc-console-client" if ssh_open else "")
    row: Dict[str, Any] = {
        "host": host,
        "command_status": "OK" if (sol_open or ssh_open) else "Failed",
        "sol_ssh2200_status": "Open" if sol_open else "Closed",
        "bmc_ssh_status": "Open" if ssh_open else "Closed",
        "sol_port": sol_port,
        "sol_ssh_port": ssh_port,
        "recommended_method": recommended,
        "auth_test_status": "Not tested",
    }
    if bool(getattr(args, "try_auth", False)) and recommended:
        local_args = argparse.Namespace(**vars(args))
        setattr(local_args, "seconds", int(getattr(args, "auth_seconds", 2) or 2))
        setattr(local_args, "idle_timeout", int(getattr(args, "auth_seconds", 2) or 2))
        res = sol_capture(host, local_args, title="sol-probe", method=recommended, save=False)
        row["auth_test_status"] = res.get("command_status", "Failed")
        row["auth_method"] = res.get("sol_method", recommended)
        row["auth_error"] = res.get("error", "")
        if res.get("command_status") != "OK":
            row["command_status"] = "Failed"
    return row


# Attaches the user's terminal to a single SOL session.
def sol_interactive(host: str, args: argparse.Namespace) -> int:
    """Attach stdin/stdout directly to a live SOL session."""
    child = None
    try:
        child, auth_text, chosen, port = sol_spawn(host, args, method=str(getattr(args, "sol_method", "auto") or "auto"))
        if auth_text:
            try:
                print(auth_text, end="", flush=True)
            except Exception:
                pass
        print(f"[sol] attached to {host} using {chosen} on port {port}. Exit with SSH escape '~.' on a fresh line.", file=sys.stderr, flush=True)
        child.interact()
        return EC_OK
    except Exception as e:
        print(f"SOL attach failed for {host}: {e}", file=sys.stderr, flush=True)
        return EC_SSH
    finally:
        try:
            if child is not None and child.isalive():
                child.close(force=True)
        except Exception:
            pass

# Renders pexpect cmd without leaking extra details to callers.
def _pexpect_cmd(cmd: List[str], password: str, timeout: int) -> Tuple[int, str, str]:
    if not HAVE_PEXPECT:
        return 127, "", "pexpect not available. Install: pip install pexpect"
    child = pexpect.spawn(" ".join(shlex.quote(c) for c in cmd), timeout=timeout, encoding="utf-8", maxread=1_000_000)
    buf = io.StringIO()
    child.logfile_read = buf
    err: List[str] = []
    try:
        while True:
            i = child.expect([r"[Pp]assword:", r"yes/no", pexpect.EOF, pexpect.TIMEOUT])
            if i == 0:
                child.sendline(password)
            elif i == 1:
                child.sendline("yes")
            elif i == 2:
                break
            else:
                err.append("Timeout")
                break
    except Exception as e:
        err.append(str(e))
    out_txt = buf.getvalue()
    rc = child.exitstatus if child.exitstatus is not None else child.signalstatus or 0
    return rc, out_txt, "\n".join(err)


# Collects ssh run many without leaking extra details to callers.
def ssh_run_many(host: str, args: argparse.Namespace, commands: List[str]) -> List[Dict[str, Any]]:
    """Run multiple commands in ONE SSH session and return per-command results.

    why: faster + less SSH overhead when you're doing triage bundles.
    """
    cmds = [str(c).strip() for c in (commands or []) if str(c).strip()]
    if not cmds:
        return []

    lines: List[str] = []
    lines.append("set +e")
    lines.append("export LC_ALL=C")
    for i, c in enumerate(cmds, start=1):
        lines.append(f'echo "__OBMC_CMD_START__{i}__"')
        lines.append(f"( {c} ) 2>&1")
        lines.append("rc=$?")
        lines.append(f'echo "__OBMC_CMD_RC__{i}__=${rc}__"')
        lines.append(f'echo "__OBMC_CMD_END__{i}__"')

    script = "\n".join(lines)
    remote = "bash -lc " + shlex.quote(script)

    cmd = ["ssh", "-o", "StrictHostKeyChecking=no", f"{args.ssh_user}@{host}", remote]
    rc, out, err = _pexpect_cmd(cmd, args.ssh_pass or "", args.timeout)

    results: List[Dict[str, Any]] = []
    current_idx: Optional[int] = None
    current_lines: List[str] = []
    rc_map: Dict[int, int] = {}

    for line in (out or "").splitlines():
        m = re.match(r"^__OBMC_CMD_START__(\d+)__$", line)
        if m:
            if current_idx is not None:
                results.append({"index": current_idx, "cmd": cmds[current_idx - 1], "rc": rc_map.get(current_idx, -1), "out": "\n".join(current_lines).rstrip()})
            current_idx = int(m.group(1))
            current_lines = []
            continue

        m = re.match(r"^__OBMC_CMD_RC__(\d+)__=(\d+)__$", line)
        if m:
            rc_map[int(m.group(1))] = int(m.group(2))
            continue

        m = re.match(r"^__OBMC_CMD_END__(\d+)__$", line)
        if m:
            idx = int(m.group(1))
            if current_idx == idx:
                results.append({"index": idx, "cmd": cmds[idx - 1], "rc": rc_map.get(idx, -1), "out": "\n".join(current_lines).rstrip()})
                current_idx = None
                current_lines = []
            continue

        if current_idx is not None:
            current_lines.append(line)

    if err:
        results.append({"index": 0, "cmd": "", "rc": rc, "out": "", "ssh_err": err})

    return results

# Prepares ssh run without leaking extra details to callers.
def ssh_run(host: str, args: argparse.Namespace, command: str) -> Tuple[int, str, str]:
    cmd = ["ssh", "-o", "StrictHostKeyChecking=no", f"{args.ssh_user}@{host}", command]
    return _pexpect_cmd(cmd, args.ssh_pass or "", args.timeout)


# Maps ipmi power without leaking extra details to callers.
def ipmi_power(host: str, args: argparse.Namespace, action: str) -> Tuple[int, str, str]:
    cmd = ["ipmitool", "-I", args.ipmi_if, "-H", host, "-U", args.ipmi_user, "-L", args.ipmi_priv, "chassis", "power", action]
    if args.ipmi_pass:
        cmd.extend(["-P", args.ipmi_pass])
    if args.ipmi_cipher:
        cmd.extend(["-C", str(args.ipmi_cipher)])
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=args.timeout, check=False)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired as e:
        return EC_TIMEOUT, "", f"Timeout after {args.timeout}s: {e}"


# Formats map wsl path without leaking extra details to callers.
def _map_wsl_path(src: str) -> str:
    m = re.match(r"^([A-Za-z]):\\", src)
    if not m:
        return src
    drive = m.group(1).lower()
    return "/mnt/{}/{}".format(drive, src[3:].replace("\\", "/"))


# Handles fetch source without leaking extra details to callers.
def fetch_source(args: argparse.Namespace, source: str, alias: str, sha256_hex: Optional[str] = None, out_dir: Optional[str] = None) -> Dict[str, Any]:
    cache = Path(out_dir or args.cache_dir or "~/.obmc_cache").expanduser().resolve()
    cache.mkdir(parents=True, exist_ok=True)

    src = _map_wsl_path(source)
    target = cache / alias
    meta: Dict[str, Any] = {"alias": alias, "source": source}
    if re.match(r"^https?://", src):
        with urllib.request.urlopen(src, timeout=args.timeout) as r:
            data = r.read()
        meta["origin"] = "http"
        (cache / f"{alias}.url").write_text(source, encoding="utf-8")
    else:
        data = Path(src).read_bytes()
        meta["origin"] = "file"

    if sha256_hex:
        digest = hashlib.sha256(data).hexdigest()
        if digest.lower() != sha256_hex.lower():
            raise SystemExit("Checksum mismatch for fetched file.")
        meta["sha256"] = digest

    target.write_bytes(data)
    target.with_suffix(target.suffix + ".meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return {"ok": True, "alias": alias, "path": str(target), "bytes": len(data), "origin": meta["origin"]}


# Runs text to png without leaking extra details to callers.
def text_to_png(title: str, body: str, path: Path, font_path: Optional[str] = None) -> Path:
    if not HAVE_PIL:
        path.with_suffix(".txt").write_text(f"{title}\n\n{body}", encoding="utf-8")
        return path.with_suffix(".txt")

    w = 1200
    pad = 20
    font = ImageFont.truetype(font_path, 14) if (font_path and os.path.exists(font_path)) else ImageFont.load_default()
    lines = (title + "\n\n" + body).splitlines()
    h = pad * 2 + len(lines) * 18

    img = Image.new("RGB", (w, h), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    y = pad
    for line in lines:
        draw.text((pad, y), line, font=font, fill=(0, 0, 0))
        y += 18
    img.save(str(path))
    return path

# Internal namespace for this section.
core = SimpleNamespace(
    ART=ART,
    ArtifactManager=ArtifactManager,
    BUILTIN_VIEW_COLUMNS=BUILTIN_VIEW_COLUMNS,
    BatchCheckpoint=BatchCheckpoint,
    CONFIG_DEFAULT_PATH=CONFIG_DEFAULT_PATH,
    DEBUG=DEBUG,
    DEBUG_HTTP=DEBUG_HTTP,
    EC_AUTH=EC_AUTH,
    EC_BACKGROUND=EC_BACKGROUND,
    EC_FAIL=EC_FAIL,
    EC_INT=EC_INT,
    EC_IPMI=EC_IPMI,
    EC_NET=EC_NET,
    EC_OK=EC_OK,
    EC_PARTIAL=EC_PARTIAL,
    EC_REDFISH=EC_REDFISH,
    EC_SSH=EC_SSH,
    EC_STOPPED=EC_STOPPED,
    EC_TIMEOUT=EC_TIMEOUT,
    EC_USAGE=EC_USAGE,
    EC_VALID=EC_VALID,
    EXIT_CODE_MEANINGS=EXIT_CODE_MEANINGS,
    OBMC_SEMVER=OBMC_SEMVER,
    OBMC_TARBALL=OBMC_TARBALL,
    OBMC_VERSION=OBMC_VERSION,
    RFResp=RFResp,
    _ARGS_ACTION_KEY=_ARGS_ACTION_KEY,
    _ARGS_COLUMNS=_ARGS_COLUMNS,
    _ARGS_HIDE_EMPTY_COLUMNS=_ARGS_HIDE_EMPTY_COLUMNS,
    _ARGS_NO_FLATTEN=_ARGS_NO_FLATTEN,
    _ARGS_VIEW=_ARGS_VIEW,
    _ARGS_VIEW_CONFIG=_ARGS_VIEW_CONFIG,
    _ArgCell=_ArgCell,
    _DIMM_CSV_PREF=_DIMM_CSV_PREF,
    _FAN_CSV_PREF=_FAN_CSV_PREF,
    _HW_CSV_PREF=_HW_CSV_PREF,
    _HW_HEALTH_CSV_PREF=_HW_HEALTH_CSV_PREF,
    _HW_SUMMARY_PREF=_HW_SUMMARY_PREF,
    _PSU_CSV_PREF=_PSU_CSV_PREF,
    _TEMP_CHECK_CSV_PREF=_TEMP_CHECK_CSV_PREF,
    _TEMP_CSV_PREF=_TEMP_CSV_PREF,
    _action_key_fallbacks=_action_key_fallbacks,
    _as_float=_as_float,
    _capacity_mib_to_gib=_capacity_mib_to_gib,
    _clone_args=_clone_args,
    _collect_view_config=_collect_view_config,
    _command_status_label=_command_status_label,
    _command_status_ok=_command_status_ok,
    _compact_dimm_row=_compact_dimm_row,
    _component_status_from_parts=_component_status_from_parts,
    _csv_list=_csv_list,
    _dimm_capacity_gib=_dimm_capacity_gib,
    _dimm_socket_bucket=_dimm_socket_bucket,
    _duration_deadline=_duration_deadline,
    _entry_time=_entry_time,
    _fan_obj_to_row=_fan_obj_to_row,
    _fan_status_from_parts=_fan_status_from_parts,
    _firmware_choose_method=_firmware_choose_method,
    _firmware_component_cache_key=_firmware_component_cache_key,
    _firmware_progress=_firmware_progress,
    _firmware_related_targets=_firmware_related_targets,
    _firmware_response_is_targets_format_error=_firmware_response_is_targets_format_error,
    _firmware_target_attempts=_firmware_target_attempts,
    _firmware_target_id=_firmware_target_id,
    _firmware_targets_by_format=_firmware_targets_by_format,
    _format_gib=_format_gib,
    _fw_aliases_for_item=_fw_aliases_for_item,
    _fw_related_paths=_fw_related_paths,
    _header_value=_header_value,
    _humanize_status_columns=_humanize_status_columns,
    _identify_bmc_signature=_identify_bmc_signature,
    _identify_cache_load=_identify_cache_load,
    _identify_cache_lookup=_identify_cache_lookup,
    _identify_cache_path=_identify_cache_path,
    _identify_cache_save_all=_identify_cache_save_all,
    _identify_cache_save_result=_identify_cache_save_result,
    _identify_method_from_probe_row=_identify_method_from_probe_row,
    _identify_payload_attempts=_identify_payload_attempts,
    _identify_payload_for_method=_identify_payload_for_method,
    _identify_probe_paths=_identify_probe_paths,
    _identify_restore_value=_identify_restore_value,
    _identify_set_legacy=_identify_set_legacy,
    _identify_set_with_method=_identify_set_with_method,
    _identify_status_from_body=_identify_status_from_body,
    _load_os_host_map=_load_os_host_map,
    _looks_like_dimm_rows=_looks_like_dimm_rows,
    _looks_like_fan_rows=_looks_like_fan_rows,
    _looks_like_hw_health_rows=_looks_like_hw_health_rows,
    _looks_like_hw_rows=_looks_like_hw_rows,
    _looks_like_hw_summary_rows=_looks_like_hw_summary_rows,
    _looks_like_psu_rows=_looks_like_psu_rows,
    _looks_like_temp_rows=_looks_like_temp_rows,
    _map_wsl_path=_map_wsl_path,
    _maybe_flatten_for_tabular=_maybe_flatten_for_tabular,
    _multipart_body=_multipart_body,
    _normalize_identify_method=_normalize_identify_method,
    _openbmc_legacy_identify_probe=_openbmc_legacy_identify_probe,
    _openbmc_legacy_identify_status=_openbmc_legacy_identify_status,
    _ordered_headers=_ordered_headers,
    _parse_columns_spec=_parse_columns_spec,
    _parse_since=_parse_since,
    _pexpect_cmd=_pexpect_cmd,
    _psu_status_from_parts=_psu_status_from_parts,
    _redfish_message_ids=_redfish_message_ids,
    _resolve_firmware_components=_resolve_firmware_components,
    _rf_allowed_methods=_rf_allowed_methods,
    _rf_first_member=_rf_first_member,
    _rf_manager_reset_target=_rf_manager_reset_target,
    _rf_reset_target=_rf_reset_target,
    _row_has_selected_data=_row_has_selected_data,
    _row_value_by_alias=_row_value_by_alias,
    _sha256_file=_sha256_file,
    _snapshot_matches=_snapshot_matches,
    _split_filters=_split_filters,
    _status_to_str=_status_to_str,
    _stringify_cell=_stringify_cell,
    _summary_status=_summary_status,
    _table_cell_empty=_table_cell_empty,
    _task_path_from_response=_task_path_from_response,
    _task_summary=_task_summary,
    _temp_obj_to_row=_temp_obj_to_row,
    _temp_status_from_parts=_temp_status_from_parts,
    _worst_health=_worst_health,
    apply_output_columns=apply_output_columns,
    apply_settings=apply_settings,
    auto_hide_empty_columns=auto_hide_empty_columns,
    clean_row_columns=clean_row_columns,
    cmd_init_config=cmd_init_config,
    component_check_summary_row=component_check_summary_row,
    configure_output=configure_output,
    dbg=dbg,
    dbg_http=dbg_http,
    default_batch_checkpoint_path=default_batch_checkpoint_path,
    dimm_total_memory_gib=dimm_total_memory_gib,
    exit_code_meaning=exit_code_meaning,
    fan_check_rows_for_tabular=fan_check_rows_for_tabular,
    fan_check_summary_row=fan_check_summary_row,
    fetch_source=fetch_source,
    firmware_cache_clear=firmware_cache_clear,
    firmware_cache_load=firmware_cache_load,
    firmware_cache_lookup=firmware_cache_lookup,
    firmware_cache_path=firmware_cache_path,
    firmware_cache_rows=firmware_cache_rows,
    firmware_cache_save_all=firmware_cache_save_all,
    firmware_cache_save_result=firmware_cache_save_result,
    firmware_update_output_result=firmware_update_output_result,
    flatten_dict=flatten_dict,
    hardware_counts=hardware_counts,
    hardware_health_check_rows=hardware_health_check_rows,
    hardware_summary_row=hardware_summary_row,
    have=have,
    hw_rows_for_tabular=hw_rows_for_tabular,
    infer_action_key=infer_action_key,
    init_config=init_config,
    ipmi_power=ipmi_power,
    kvm_info=kvm_info,
    load_config=load_config,
    make_batch_checkpoint=make_batch_checkpoint,
    merge_args=merge_args,
    ping_host=ping_host,
    print_format=print_format,
    psu_check_rows_for_tabular=psu_check_rows_for_tabular,
    psu_check_summary_row=psu_check_summary_row,
    read_hosts=read_hosts,
    resolve=resolve,
    resolve_os_host=resolve_os_host,
    resolve_output_columns=resolve_output_columns,
    rf_bmc_reboot=rf_bmc_reboot,
    rf_bmc_wait_online=rf_bmc_wait_online,
    rf_boot_get=rf_boot_get,
    rf_boot_once=rf_boot_once,
    rf_boot_options=rf_boot_options,
    rf_boot_reorder_first_match=rf_boot_reorder_first_match,
    rf_chassis_path=rf_chassis_path,
    rf_chassis_paths=rf_chassis_paths,
    rf_collect_items=rf_collect_items,
    rf_firmware_preflight=rf_firmware_preflight,
    rf_firmware_snapshot=rf_firmware_snapshot,
    rf_firmware_targets=rf_firmware_targets,
    rf_firmware_update=rf_firmware_update,
    rf_first_manager_path=rf_first_manager_path,
    rf_first_system_path=rf_first_system_path,
    rf_get=rf_get,
    rf_hardware_flat=rf_hardware_flat,
    rf_identify_probe=rf_identify_probe,
    rf_identify_set=rf_identify_set,
    rf_identify_status=rf_identify_status,
    rf_info=rf_info,
    rf_inventory=rf_inventory,
    rf_logs=rf_logs,
    rf_patch=rf_patch,
    rf_post=rf_post,
    rf_post_bytes=rf_post_bytes,
    rf_power_action=rf_power_action,
    rf_power_boot_check=rf_power_boot_check,
    rf_power_expected_state=rf_power_expected_state,
    rf_power_flat=rf_power_flat,
    rf_power_sequence=rf_power_sequence,
    rf_power_state=rf_power_state,
    rf_power_wait=rf_power_wait,
    rf_req=rf_req,
    rf_system=rf_system,
    rf_system_path=rf_system_path,
    rf_task_collection_path=rf_task_collection_path,
    rf_task_latest_path=rf_task_latest_path,
    rf_task_list=rf_task_list,
    rf_task_wait=rf_task_wait,
    rf_thermal_flat=rf_thermal_flat,
    rf_update_service_info=rf_update_service_info,
    sanitize=sanitize,
    save_hardware_artifacts=save_hardware_artifacts,
    set_debug=set_debug,
    set_debug_http=set_debug_http,
    sol_capture=sol_capture,
    sol_compile_patterns=sol_compile_patterns,
    sol_interactive=sol_interactive,
    sol_key_sequence=sol_key_sequence,
    sol_log_path=sol_log_path,
    sol_match_patterns=sol_match_patterns,
    sol_parse_replay_line=sol_parse_replay_line,
    sol_probe=sol_probe,
    sol_replay_file=sol_replay_file,
    sol_resolve_method=sol_resolve_method,
    sol_send_inputs=sol_send_inputs,
    sol_spawn=sol_spawn,
    sol_ssh_command=sol_ssh_command,
    sol_start_background_capture=sol_start_background_capture,
    sol_stop_background_capture=sol_stop_background_capture,
    sol_timestamp_lines=sol_timestamp_lines,
    ssh_run=ssh_run,
    ssh_run_many=ssh_run_many,
    stop_requested=stop_requested,
    strip_ansi=strip_ansi,
    tcp_port_open=tcp_port_open,
    temp_check_rows_for_tabular=temp_check_rows_for_tabular,
    temp_check_summary_row=temp_check_summary_row,
    text_to_png=text_to_png,
    to_rows=to_rows,
    today_bucket=today_bucket,
    worst_ec=worst_ec
)

# =============================================================================
# Section: Batch orchestration helpers
# =============================================================================

"""Plan orchestration + concurrency.

why: you want a repeatable 'do these steps to N servers' workflow with checkpoints,
     and you don't want to babysit it like it's 2009.
"""

import argparse
import json
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple


# Groups host identity state and behavior behind a small interface.
@dataclass
class HostIdentity:
    host: str
    serial: Optional[str] = None


# Maps read hosts without leaking extra details to callers.
def read_hosts(args: argparse.Namespace) -> List[HostIdentity]:
    hosts: List[HostIdentity] = []
    if getattr(args, "hosts", None):
        for h in args.hosts:
            hosts.append(HostIdentity(host=h, serial=None))

    if getattr(args, "hosts_file", None):
        with open(args.hosts_file, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                parts = [p.strip() for p in s.split(",") if p.strip()]
                host = parts[0]
                serial = None
                for p in parts[1:]:
                    if p.lower().startswith("serial="):
                        serial = p.split("=", 1)[1].strip()
                hosts.append(HostIdentity(host=host, serial=serial))

    if not hosts:
        raise SystemExit("No hosts specified. Use -H or --hosts-file.")


    seen: Dict[str, HostIdentity] = {}
    for hi in hosts:
        if hi.host not in seen:
            seen[hi.host] = hi
        elif not seen[hi.host].serial and hi.serial:
            seen[hi.host].serial = hi.serial

    out = list(seen.values())
    if core.ART:
        for hi in out:
            core.ART.set_serial(hi.host, hi.serial)
    return out


# Keeps action defs without leaking extra details to callers.
def _action_defs() -> Dict[str, Dict[str, Any]]:
    """Central registry for plan actions.

    why: this is the single source of truth for:
      - plan validation
      - plan action listing/help
      - manual command equivalents (so automation always has an escape hatch)
    """

    return {
        "fetch": {
            "desc": "Fetch a blob into the local cache (URL or local path).",
            "required": ["source", "alias"],
            "optional": ["sha256", "out_dir"],
        },
        "rf-info": {
            "desc": "Redfish ServiceRoot + Manager info.",
            "required": [],
            "optional": [],
        },
        "rf-firmware-list": {
            "desc": "Firmware inventory via Redfish UpdateService/FirmwareInventory.",
            "required": [],
            "optional": [],
        },
        "rf-logs": {
            "desc": "BMC logs via Redfish LogServices.",
            "required": [],
            "optional": [],
        },
        "rf-hardware": {
            "desc": "Hardware inventory via Redfish (cpu/dimm/nic/drive + optional thermal/power).",
            "required": [],
            "optional": ["with_thermal", "with_power", "mode"],
        },
        "rf-power": {
            "desc": "Server/OS power action via Redfish ComputerSystem.Reset, with optional BMC pre-wait, PowerState wait, and OS boot-check.",
            "required": ["power_action"],
            "optional": [
                "reset_type", "target_path", "force",
                "wait_bmc", "bmc_timeout", "bmc_interval",
                "wait", "wait_timeout", "wait_interval",
                "boot_check", "boot_timeout", "boot_interval", "probe_timeout",
                "ping", "ssh", "ssh_port", "os_host", "os_host_map", "os_host_prefix", "os_host_suffix",
            ],
        },
        "rf-power-bringup": {
            "desc": "Bus-bar power-on workflow: wait for BMC, power on host, wait for PowerState=On, optionally boot-check OS.",
            "required": [],
            "optional": [
                "reset_type", "target_path",
                "bmc_timeout", "bmc_interval",
                "wait", "wait_timeout", "wait_interval",
                "boot_check", "boot_timeout", "boot_interval", "probe_timeout",
                "ping", "ssh", "ssh_port", "os_host", "os_host_map", "os_host_prefix", "os_host_suffix",
            ],
        },
        "rf-power-wait": {
            "desc": "Wait for Redfish PowerState On/Off.",
            "required": ["state"],
            "optional": ["timeout", "interval"],
        },
        "rf-power-boot-check": {
            "desc": "Wait for host PowerState=On plus OS ping/SSH reachability.",
            "required": [],
            "optional": ["timeout", "interval", "ping", "ssh", "ssh_port", "os_host", "os_host_map"],
        },
        "rf-bmc-reboot": {
            "desc": "Reboot the BMC/Manager through Redfish Manager.Reset.",
            "required": [],
            "optional": ["reset_type", "target_path"],
        },
        "rf-bmc-wait-online": {
            "desc": "Wait until the BMC Redfish service is reachable.",
            "required": [],
            "optional": ["timeout", "interval", "require_offline"],
        },
        "rf-identify": {
            "desc": "Set locator/identify LED state on chassis/system resources.",
            "required": ["state"],
            "optional": ["scope", "duration"],
        },
        "rf-firmware-update": {
            "desc": "Upload/start firmware update through Redfish UpdateService.",
            "required": [],
            "optional": [
                "file", "image_uri", "method", "update_uri", "target_path", "targets", "component",
                "allow_nonupdateable_target", "apply_time", "transfer_protocol", "sha256", "dry_run", "wait_task", "watch_latest_task",
                "task_timeout", "task_interval", "snapshot_before", "snapshot_after", "snapshot_after_delay", "bmc_wait_online",
                "bmc_wait_timeout", "bmc_wait_interval", "bmc_require_offline", "post_check_version", "post_check_component",
            ],
        },
        "rf-boot-order": {
            "desc": "Reorder BootOrder so the first matching entry is moved to the top.",
            "required": ["set_first_match"],
            "optional": ["match"],
        },
        "cmd-snap": {
            "desc": "Run one/many SSH commands and save output as text + screenshot.",
            "required": [],
            "optional": ["title", "cmd", "cmds", "ignore_errors", "single_session"],
        },
    }


# Loads list actions without leaking extra details to callers.
def list_actions(prog: str = "obmc.py") -> List[Dict[str, Any]]:
    """Return plan actions as rows for table/csv/json."""
    rows: List[Dict[str, Any]] = []
    for name, d in _action_defs().items():
        rows.append(
            {
                "action": name,
                "required": ",".join(d.get("required", [])),
                "optional": ",".join(d.get("optional", [])),
                "desc": d.get("desc", ""),
                "manual": manual_command_for_step({"action": name}, host="<host>", prog=prog),
            }
        )
    rows.sort(key=lambda r: r.get("action", ""))
    return rows


# Builds the manual CLI equivalent for a plan step.
def manual_command_for_step(step: Dict[str, Any], host: str = "<host>", prog: str = "obmc.py") -> str:
    """Best-effort manual CLI equivalent for a plan step.

    why: when automation breaks on one weird box, you still need a clean manual fallback.
    """

    action = str(step.get("action") or "")
    if not action:
        return f"{prog} help"

    if action == "fetch":
        src = str(step.get("source") or "<source>")
        alias = str(step.get("alias") or "<alias>")
        cmd = f"{prog} fetch --source {src} --alias {alias}"
        if step.get("sha256"):
            cmd += f" --sha256 {step.get('sha256')}"
        if step.get("out_dir"):
            cmd += f" --out-dir {step.get('out_dir')}"
        return cmd

    if action == "rf-info":
        return f"{prog} -H {host} rf info"

    if action == "rf-firmware-list":
        return f"{prog} -H {host} rf firmware list"

    if action == "rf-logs":
        return f"{prog} -H {host} rf logs"

    if action == "rf-hardware":
        cmd = f"{prog} -H {host} rf hardware"
        if step.get("mode"):
            cmd += f" --mode {step.get('mode')}"
        if step.get("with_thermal"):
            cmd += " --with-thermal"
        if step.get("with_power"):
            cmd += " --with-power"
        return cmd

    if action == "rf-power":
        power_action = str(step.get("power_action") or "on")
        cmd = f"{prog} -H {host} rf power {power_action}"
        if power_action in {"off", "cycle", "reset", "graceful-restart"}:
            cmd += " --confirm"
        if step.get("reset_type"):
            cmd += f" --reset-type {step.get('reset_type')}"
        if step.get("target_path"):
            cmd += f" --target-path {step.get('target_path')}"
        if step.get("force"):
            cmd += " --force"
        if step.get("wait_bmc"):
            cmd += " --wait-bmc"
        if step.get("bmc_timeout"):
            cmd += f" --bmc-timeout {step.get('bmc_timeout')}"
        if step.get("bmc_interval"):
            cmd += f" --bmc-interval {step.get('bmc_interval')}"
        if step.get("wait"):
            cmd += " --wait"
        if step.get("wait_timeout"):
            cmd += f" --wait-timeout {step.get('wait_timeout')}"
        if step.get("wait_interval"):
            cmd += f" --wait-interval {step.get('wait_interval')}"
        if step.get("boot_check"):
            cmd += " --boot-check"
        if step.get("boot_timeout"):
            cmd += f" --boot-timeout {step.get('boot_timeout')}"
        if step.get("boot_interval"):
            cmd += f" --boot-interval {step.get('boot_interval')}"
        if step.get("probe_timeout"):
            cmd += f" --probe-timeout {step.get('probe_timeout')}"
        if step.get("ping"):
            cmd += " --ping"
        if step.get("ssh"):
            cmd += " --ssh"
        if step.get("ssh_port"):
            cmd += f" --ssh-port {step.get('ssh_port')}"
        if step.get("os_host"):
            cmd += f" --os-host {step.get('os_host')}"
        if step.get("os_host_map"):
            cmd += f" --os-host-map {step.get('os_host_map')}"
        if step.get("os_host_prefix"):
            cmd += f" --os-host-prefix {step.get('os_host_prefix')}"
        if step.get("os_host_suffix"):
            cmd += f" --os-host-suffix {step.get('os_host_suffix')}"
        return cmd

    if action == "rf-power-bringup":
        cmd = f"{prog} -H {host} rf power bringup"
        if step.get("reset_type"):
            cmd += f" --reset-type {step.get('reset_type')}"
        if step.get("target_path"):
            cmd += f" --target-path {step.get('target_path')}"
        if step.get("bmc_timeout"):
            cmd += f" --bmc-timeout {step.get('bmc_timeout')}"
        if step.get("bmc_interval"):
            cmd += f" --bmc-interval {step.get('bmc_interval')}"
        if step.get("wait") is False:
            cmd += " --no-wait"
        if step.get("wait_timeout"):
            cmd += f" --wait-timeout {step.get('wait_timeout')}"
        if step.get("wait_interval"):
            cmd += f" --wait-interval {step.get('wait_interval')}"
        if step.get("boot_check"):
            cmd += " --boot-check"
        if step.get("boot_timeout"):
            cmd += f" --boot-timeout {step.get('boot_timeout')}"
        if step.get("boot_interval"):
            cmd += f" --boot-interval {step.get('boot_interval')}"
        if step.get("probe_timeout"):
            cmd += f" --probe-timeout {step.get('probe_timeout')}"
        if step.get("ping"):
            cmd += " --ping"
        if step.get("ssh"):
            cmd += " --ssh"
        if step.get("ssh_port"):
            cmd += f" --ssh-port {step.get('ssh_port')}"
        if step.get("os_host"):
            cmd += f" --os-host {step.get('os_host')}"
        if step.get("os_host_map"):
            cmd += f" --os-host-map {step.get('os_host_map')}"
        if step.get("os_host_prefix"):
            cmd += f" --os-host-prefix {step.get('os_host_prefix')}"
        if step.get("os_host_suffix"):
            cmd += f" --os-host-suffix {step.get('os_host_suffix')}"
        return cmd

    if action == "rf-power-wait":
        cmd = f"{prog} -H {host} rf power wait --state {step.get('state') or 'On'}"
        if step.get("timeout"):
            cmd += f" --timeout {step.get('timeout')}"
        if step.get("interval"):
            cmd += f" --interval {step.get('interval')}"
        return cmd

    if action == "rf-power-boot-check":
        cmd = f"{prog} -H {host} rf power boot-check"
        for key in ("timeout", "interval", "ssh_port"):
            if step.get(key):
                cmd += f" --{key.replace('_', '-')} {step.get(key)}"
        if step.get("ping"):
            cmd += " --ping"
        if step.get("ssh"):
            cmd += " --ssh"
        if step.get("os_host"):
            cmd += f" --os-host {step.get('os_host')}"
        if step.get("os_host_map"):
            cmd += f" --os-host-map {step.get('os_host_map')}"
        return cmd

    if action == "rf-bmc-reboot":
        cmd = f"{prog} -H {host} rf bmc reboot --confirm"
        if step.get("reset_type"):
            cmd += f" --reset-type {step.get('reset_type')}"
        if step.get("target_path"):
            cmd += f" --target-path {step.get('target_path')}"
        return cmd

    if action == "rf-bmc-wait-online":
        cmd = f"{prog} -H {host} rf bmc wait-online"
        if step.get("timeout"):
            cmd += f" --timeout {step.get('timeout')}"
        if step.get("interval"):
            cmd += f" --interval {step.get('interval')}"
        if step.get("require_offline"):
            cmd += " --require-offline"
        return cmd

    if action == "rf-identify":
        cmd = f"{prog} -H {host} rf identify {step.get('state') or 'blink'}"
        if step.get("scope"):
            cmd += f" --scope {step.get('scope')}"
        if step.get("duration"):
            cmd += f" --duration {step.get('duration')}"
        return cmd


    if action == "rf-firmware-update":
        cmd = f"{prog} -H {host} rf firmware update"
        if step.get("file"):
            cmd += f" --file {step.get('file')}"
        if step.get("image_uri"):
            cmd += f" --image-uri {step.get('image_uri')}"
        if step.get("method"):
            cmd += f" --method {step.get('method')}"
        if step.get("update_uri"):
            cmd += f" --update-uri {step.get('update_uri')}"
        if step.get("target_path"):
            cmd += f" --target-path {step.get('target_path')}"
        if step.get("targets"):
            vals = step.get("targets") if isinstance(step.get("targets"), list) else [step.get("targets")]
            for val in vals:
                cmd += f" --targets {val}"
        if step.get("component"):
            vals = step.get("component") if isinstance(step.get("component"), list) else [step.get("component")]
            for val in vals:
                cmd += f" --component {val}"
        if step.get("allow_nonupdateable_target"):
            cmd += " --allow-nonupdateable-target"
        if step.get("apply_time"):
            cmd += f" --apply-time {step.get('apply_time')}"
        if step.get("transfer_protocol"):
            cmd += f" --transfer-protocol {step.get('transfer_protocol')}"
        if step.get("sha256"):
            cmd += f" --sha256 {step.get('sha256')}"
        if step.get("dry_run"):
            cmd += " --dry-run"
        if step.get("wait_task"):
            cmd += " --wait-task"
        if step.get("watch_latest_task"):
            cmd += " --watch-latest-task"
        if step.get("task_timeout"):
            cmd += f" --task-timeout {step.get('task_timeout')}"
        if step.get("task_interval"):
            cmd += f" --task-interval {step.get('task_interval')}"
        if step.get("snapshot_before"):
            cmd += " --snapshot-before"
        if step.get("snapshot_after"):
            cmd += " --snapshot-after"
        if step.get("snapshot_after_delay"):
            cmd += f" --snapshot-after-delay {step.get('snapshot_after_delay')}"
        if step.get("bmc_wait_online"):
            cmd += " --bmc-wait-online"
        if step.get("bmc_wait_timeout"):
            cmd += f" --bmc-wait-timeout {step.get('bmc_wait_timeout')}"
        if step.get("bmc_wait_interval"):
            cmd += f" --bmc-wait-interval {step.get('bmc_wait_interval')}"
        if step.get("bmc_require_offline"):
            cmd += " --bmc-require-offline"
        if step.get("post_check_version"):
            cmd += f" --post-check-version {step.get('post_check_version')}"
        if step.get("post_check_component"):
            vals = step.get("post_check_component") if isinstance(step.get("post_check_component"), list) else [step.get("post_check_component")]
            for val in vals:
                cmd += f" --post-check-component {val}"
        if not step.get("dry_run"):
            cmd += " --confirm"
        return cmd

    if action == "rf-boot-order":
        match = step.get("set_first_match") or step.get("match") or "<match>"

        return f"{prog} -H {host} rf boot order --set-first-match '{match}'"

    if action == "cmd-snap":
        title = str(step.get("title") or "cmd-snap")
        cmds = step.get("cmds")
        one = str(step.get("cmd") or "").strip()

        pieces = [f"{prog} -H {host} cmd snap --title '{title}'"]

        if isinstance(cmds, list) and cmds:
            for c in cmds:
                pieces.append(f"--cmd '{str(c)}'")
        elif one:
            pieces.append(f"--cmd '{one}'")
        else:
            pieces.append("--cmd '<command>'")

        if step.get("ignore_errors"):
            pieces.append("--ignore-errors")
        if step.get("single_session") is False:
            pieces.append("--no-single-session")

        return " ".join(pieces)

    return f"{prog} help"

# Keeps validate step without leaking extra details to callers.
def validate_step(step: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Validate one expanded plan step."""
    errs: List[str] = []
    if not isinstance(step, dict):
        return False, ["step must be an object"]

    action = step.get("action")
    if not action:
        return False, ["step is missing required 'action'"]

    defs = _action_defs()
    if action not in defs:
        return False, [f"Unknown action: {action!r}"]

    d = defs[action]
    for k in d.get("required", []):
        if not step.get(k):
            errs.append(f"{action} requires '{k}'")

    if action == "rf-hardware":
        mode = str(step.get("mode") or "").lower()
        if mode and mode not in {"full", "counts", "summary", "cpu", "dimms", "storage", "network"}:
            errs.append("rf-hardware mode must be one of: full,counts,summary,cpu,dimms,storage,network")

    if action == "rf-power":
        power_action = str(step.get("power_action") or "").lower()
        if power_action not in {"state", "on", "off", "cycle", "reset", "graceful-restart"}:
            errs.append("rf-power power_action must be one of: state,on,off,cycle,reset,graceful-restart")

    if action == "rf-power-wait":
        state = str(step.get("state") or "").lower()
        if state not in {"on", "off"}:
            errs.append("rf-power-wait state must be On or Off")

    if action == "rf-firmware-update":
        if not step.get("file") and not step.get("image_uri"):
            errs.append("rf-firmware-update requires file or image_uri")
        method = str(step.get("method") or "auto").lower()
        if method not in {"auto", "multipart", "http-push", "simple"}:
            errs.append("rf-firmware-update method must be one of: auto,multipart,http-push,simple")

    if action == "rf-identify":
        state = str(step.get("state") or "").lower()
        if state not in {"on", "off", "blink"}:
            errs.append("rf-identify state must be one of: on,off,blink")
        if step.get("duration") is not None:
            try:
                if int(step.get("duration")) < 0:
                    errs.append("rf-identify duration must be >= 0")
            except Exception:
                errs.append("rf-identify duration must be an integer number of seconds")


    if action == "rf-firmware-update":
        if not (step.get("file") or step.get("image_uri")):
            errs.append("rf-firmware-update requires file or image_uri")
        method = str(step.get("method") or "auto").lower()
        if method not in {"auto", "multipart", "http-push", "simple"}:
            errs.append("rf-firmware-update method must be one of: auto,multipart,http-push,simple")
        if step.get("task_timeout") is not None:
            try:
                if int(step.get("task_timeout")) <= 0:
                    errs.append("rf-firmware-update task_timeout must be positive")
            except Exception:
                errs.append("rf-firmware-update task_timeout must be an integer")
        for field in ("task_interval", "snapshot_after_delay", "bmc_wait_timeout", "bmc_wait_interval"):
            if step.get(field) is not None:
                try:
                    if int(step.get(field)) < 0:
                        errs.append(f"rf-firmware-update {field} must be >= 0")
                except Exception:
                    errs.append(f"rf-firmware-update {field} must be an integer")

    if action == "rf-boot-order":
        if not (step.get("set_first_match") or step.get("match")):
            errs.append("rf-boot-order requires set_first_match (example: M.2)")

    if action == "cmd-snap":
        cmds = step.get("cmds")
        one = str(step.get("cmd") or "").strip()
        if isinstance(cmds, str):
            cmds = [c.strip() for c in cmds.splitlines() if c.strip()]
        if (not one) and (not isinstance(cmds, list) or not cmds):
            errs.append("cmd-snap requires 'cmd' or a non-empty 'cmds' list")

    return (len(errs) == 0), errs


# Validates plan structure before any remote action can run.
def validate_plan(plan: Dict[str, Any]) -> Tuple[bool, List[str]]:
    errs: List[str] = []
    if not isinstance(plan, dict):
        return False, ["Plan must be a JSON object."]

    steps = plan.get("steps")
    if not isinstance(steps, list):
        return False, ["Plan missing 'steps' list."]

    for i, st in enumerate(steps):
        ok, e = validate_step(st)
        if not ok:
            errs.extend([f"steps[{i}]: {msg}" for msg in e])

    return (len(errs) == 0), errs


# Parses render plan for hosts without leaking extra details to callers.
def render_plan_for_hosts(hosts: List[HostIdentity], plan: Dict[str, Any], prog: str = "obmc.py") -> Dict[str, Any]:
    """Expand macros per host and attach manual command equivalents."""

    rendered: Dict[str, Any] = {
        "plan_name": str(plan.get("name") or ""),
        "host_count": len(hosts),
        "hosts": [],
    }

    for hi in hosts:
        ctx = {
            "HOST": hi.host,
            "SERIAL": hi.serial or "",
            "RUN_DIR": str(core.ART.root) if core.ART else "",
            "HOST_DIR": str(core.ART.path_for(hi.host)) if core.ART else "",
        }
        steps = expand_macros(plan.get("steps", []), ctx)
        out_steps: List[Dict[str, Any]] = []
        for idx, st in enumerate(steps):
            st2 = dict(st)
            st2["_index"] = idx
            st2["manual_cmd"] = manual_command_for_step(st2, host=hi.host, prog=prog)
            ok, e = validate_step(st2)
            st2["valid"] = ok
            st2["errors"] = e
            out_steps.append(st2)

        rendered["hosts"].append({"host": hi.host, "serial": hi.serial or "", "steps": out_steps})

    return rendered
# Writes validate policy without leaking extra details to callers.
def validate_policy(policy: Optional[Dict[str, Any]]) -> Tuple[bool, List[str]]:
    if policy is None:
        return True, []
    if not isinstance(policy, dict):
        return False, ["Policy must be a JSON object."]
    return True, []


# Renders checkpoint path without leaking extra details to callers.
def _checkpoint_path(host: str) -> Optional[str]:
    if not core.ART:
        return None
    return str(core.ART.path_for(host) / "checkpoint.json")


# Loads load checkpoint data from disk or config.
def load_checkpoint(host: str) -> Dict[str, Any]:
    p = _checkpoint_path(host)
    if not p:
        return {}
    try:
        return json.loads(open(p, "r", encoding="utf-8").read())
    except Exception:
        return {}


# Builds save checkpoint without leaking extra details to callers.
def save_checkpoint(host: str, ckpt: Dict[str, Any]) -> None:
    p = _checkpoint_path(host)
    if not p:
        return
    with open(p, "w", encoding="utf-8") as f:
        json.dump(ckpt, f, indent=2)


# Parses expand macros without leaking extra details to callers.
def expand_macros(obj: Any, ctx: Dict[str, str]) -> Any:
    if isinstance(obj, str):
        out = obj
        for k, v in ctx.items():
            out = out.replace("${" + k + "}", v)
        return out
    if isinstance(obj, list):
        return [expand_macros(x, ctx) for x in obj]
    if isinstance(obj, dict):
        return {k: expand_macros(v, ctx) for k, v in obj.items()}
    return obj


# Collects args with step without leaking extra details to callers.
def _args_with_step(args: argparse.Namespace, step: Dict[str, Any]) -> argparse.Namespace:
    """Return an args clone with plan-step fields overlaid.

    why: plan actions reuse the same helpers as manual commands instead of growing a second brain.
    """
    data = vars(args).copy()
    data.update(step)
    return argparse.Namespace(**data)


# Reads run step without leaking extra details to callers.
def _run_step(host: str, args: argparse.Namespace, action: str, step: Dict[str, Any]) -> None:
    if action == "fetch":
        core.fetch_source(args, step["source"], step["alias"], step.get("sha256"), step.get("out_dir"))
        return

    if action == "rf-info":
        core.rf_info(host, args)
        return

    if action == "rf-firmware-list":
        core.rf_inventory(host, args)
        return

    if action == "rf-logs":
        core.rf_logs(host, args)
        return

    if action == "rf-hardware":
        rows = core.rf_hardware_flat(
            host,
            args,
            include_thermal=bool(step.get("with_thermal", False)),
            include_power=bool(step.get("with_power", False)),
        )
        core.save_hardware_artifacts(host, rows)
        return

    if action == "rf-hardware":
        mode = str(step.get("mode") or "").lower()
        if mode and mode not in {"full", "counts", "summary", "cpu", "dimms", "storage", "network"}:
            errs.append("rf-hardware mode must be one of: full,counts,summary,cpu,dimms,storage,network")

    if action == "rf-power":
        power_action = str(step.get("power_action") or "").lower()
        if power_action == "state":
            res = core.rf_power_state(host, args)
        else:
            reset_type = str(step.get("reset_type") or "")
            if not reset_type:
                if power_action == "on":
                    reset_type = "On"
                elif power_action == "off":
                    reset_type = "ForceOff" if step.get("force") else "GracefulShutdown"
                elif power_action == "graceful-restart":
                    reset_type = "GracefulRestart"
                else:
                    reset_type = "ForceRestart"
            step_args = _args_with_step(args, step)
            sequence_requested = any(bool(step.get(k)) for k in ("wait_bmc", "wait", "boot_check"))
            if sequence_requested:

                res = core.rf_power_sequence(
                    host,
                    step_args,
                    power_action=power_action,
                    reset_type=reset_type,
                    target_path=str(step.get("target_path") or ""),
                    dry_run=False,
                )
            else:
                res = core.rf_power_action(host, step_args, reset_type=reset_type, target_path=str(step.get("target_path") or ""), dry_run=False)
        if core.ART:
            core.ART.write_json(host, f"plan-rf-power-{power_action}.json", res)
            core.ART.append_event(host, {"event": f"plan-rf-power-{power_action}", "ok": bool(res.get("ok"))})
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or f"rf-power {power_action} failed rc={res.get('rc')}")
        return

    if action == "rf-power-bringup":
        step_args = _args_with_step(
            args,
            {
                **step,
                "power_cmd": "on",
                "wait_bmc": True,
                "wait": bool(step.get("wait", True)),
                "boot_check": bool(step.get("boot_check", False)),
            },
        )
        reset_type = str(step.get("reset_type") or "On")

        res = core.rf_power_sequence(
            host,
            step_args,
            power_action="on",
            reset_type=reset_type,
            target_path=str(step.get("target_path") or ""),
            dry_run=False,
        )
        res["action"] = "bringup"
        if core.ART:
            core.ART.write_json(host, "plan-rf-power-bringup.json", res)
            core.ART.append_event(host, {"event": "plan-rf-power-bringup", "ok": bool(res.get("ok"))})
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or "rf-power-bringup failed")
        return

    if action == "rf-power-wait":
        step_args = _args_with_step(args, step)
        res = core.rf_power_wait(host, step_args, str(step.get("state") or "On"), int(step.get("timeout", 300) or 300), int(step.get("interval", 5) or 5))
        if core.ART:
            core.ART.write_json(host, "plan-rf-power-wait.json", res)
            core.ART.append_event(host, {"event": "plan-rf-power-wait", "ok": bool(res.get("ok"))})
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or "rf-power-wait failed")
        return

    if action == "rf-power-boot-check":
        step_args = _args_with_step(args, step)
        res = core.rf_power_boot_check(host, step_args)
        if core.ART:
            core.ART.write_json(host, "plan-rf-power-boot-check.json", res)
            core.ART.append_event(host, {"event": "plan-rf-power-boot-check", "ok": bool(res.get("ok"))})
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or "rf-power-boot-check failed")
        return

    if action == "rf-bmc-reboot":
        res = core.rf_bmc_reboot(host, args, reset_type=str(step.get("reset_type") or "ForceRestart"), target_path=str(step.get("target_path") or ""), dry_run=False)
        if core.ART:
            core.ART.write_json(host, "plan-rf-bmc-reboot.json", res)
            core.ART.append_event(host, {"event": "plan-rf-bmc-reboot", "ok": bool(res.get("ok"))})
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or "rf-bmc-reboot failed")
        return

    if action == "rf-bmc-wait-online":
        step_args = _args_with_step(args, step)
        res = core.rf_bmc_wait_online(host, step_args)
        if core.ART:
            core.ART.write_json(host, "plan-rf-bmc-wait-online.json", res)
            core.ART.append_event(host, {"event": "plan-rf-bmc-wait-online", "ok": bool(res.get("ok"))})
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or "rf-bmc-wait-online failed")
        return

    if action == "rf-identify":
        state = str(step.get("state") or "blink")
        scope = str(step.get("scope") or "chassis")
        rows = core.rf_identify_set(host, args, state=state, scope=scope, dry_run=False)
        duration = max(0, int(step.get("duration") or 0))
        if duration and state.lower() != "off":
            for row in rows:
                row["duration_s"] = duration
                row["auto_off"] = True
            if all(bool(r.get("ok")) for r in rows):
                time.sleep(duration)
                rows.extend(core.rf_identify_set(host, args, state="off", scope=scope, dry_run=False))
        ok = all(bool(r.get("ok")) for r in rows)
        if core.ART:
            core.ART.write_json(host, "plan-rf-identify.json", {"rows": rows})
            core.ART.append_event(host, {"event": "plan-rf-identify", "ok": ok})
        if not ok:
            raise RuntimeError("rf-identify failed")
        return


    if action == "rf-firmware-update":
        step_args = _args_with_step(args, step)
        if not getattr(step_args, "method", None):
            step_args.method = "auto"
        if not getattr(step_args, "file_field", None):
            step_args.file_field = "UpdateFile"
        if not getattr(step_args, "params_field", None):
            step_args.params_field = "UpdateParameters"
        if not getattr(step_args, "dry_run", None):
            step_args.dry_run = False
        for name, default in {
            "snapshot_before": False,
            "snapshot_after": False,
            "snapshot_after_delay": 0,
            "bmc_wait_online": False,
            "bmc_wait_timeout": 300,
            "bmc_wait_interval": 5,
            "bmc_require_offline": False,
            "watch_latest_task": False,
            "post_check_version": "",
            "post_check_component": [],
        }.items():
            if not hasattr(step_args, name):
                setattr(step_args, name, default)
        res = core.rf_firmware_update(host, step_args)
        if core.ART:
            core.ART.write_json(host, "plan-rf-firmware-update.json", res)
            core.ART.append_event(host, {"event": "plan-rf-firmware-update", "ok": bool(res.get("ok")), "method": res.get("method", "")})
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or f"rf-firmware-update failed rc={res.get('rc')}")
        return

    if action == "rf-boot-order":
        match = step.get("set_first_match") or step.get("match")
        if not match:
            raise ValueError('rf-boot-order step requires set_first_match (example: "M.2")')
        res = core.rf_boot_reorder_first_match(host, args, str(match))
        if core.ART:
            core.ART.write_json(host, "plan-rf-boot-order.json", res)
            core.ART.append_event(host, {"event": "plan-rf-boot-order", "ok": bool(res.get("ok")), "match": str(match)})
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or f"boot order update failed rc={res.get('rc')}")
        return

    if action == "cmd-snap":
        title = str(step.get("title") or "").strip() or "cmd-snap"
        ignore_errors = bool(step.get("ignore_errors", False))
        single_session = bool(step.get("single_session", True))

        cmds = step.get("cmds")
        if isinstance(cmds, str):
            cmds = [c.strip() for c in cmds.splitlines() if c.strip()]
        if not isinstance(cmds, list) or not cmds:
            one = str(step.get("cmd") or "").strip()
            if not one:
                raise ValueError("cmd-snap step requires 'cmd' or non-empty 'cmds'")
            cmds = [one]

        parts: List[str] = []
        overall_ok = True

        if single_session and len(cmds) > 1:
            results = core.ssh_run_many(host, args, [str(c) for c in cmds])
            for r in results:
                idx = int(r.get("index", 0) or 0)
                cmd = str(r.get("cmd") or "")
                rc = int(r.get("rc", -1) or -1)
                out = str(r.get("out") or "")
                parts.append(f"## ({idx}/{len(cmds)}) $ {cmd}\n")
                parts.append(f"[rc={rc}]\n")
                if out:
                    parts.append(out.rstrip() + "\n")
                if rc != 0:
                    overall_ok = False
        else:
            for idx, cmd in enumerate(cmds, start=1):
                cmd = str(cmd).strip()
                if not cmd:
                    continue
                rc, out, serr = core.ssh_run(host, args, cmd)

                parts.append(f"## ({idx}/{len(cmds)}) $ {cmd}\n")
                parts.append(f"[rc={rc}]\n")
                if out:
                    parts.append(out.rstrip() + "\n")
                if serr:
                    parts.append("[stderr]\n" + serr.rstrip() + "\n")

                if rc != 0:
                    overall_ok = False

        body = "\n".join(parts).rstrip() + "\n"


        if core.ART:
            png = core.ART.snap_path(host, title)
            core.ART.write_text(host, f"snaps/{png.stem}.txt", body)
            try:
                core.text_to_png(f"{title} ({host})", body, png)
            except Exception as e:
                core.ART.append_event(host, {"event": "snap-warn", "ok": False, "error": str(e), "title": title})
            core.ART.append_event(
                host,
                {
                    "event": "cmd-snap",
                    "ok": overall_ok or ignore_errors,
                    "cmd_count": len(cmds),
                    "title": title,
                    "ignore_errors": ignore_errors,
                    "single_session": single_session,
                    "png": str(png.name),
                },
            )

        if not overall_ok and not ignore_errors:
            raise RuntimeError("cmd-snap failed (one or more commands returned non-zero)")
        return
    raise ValueError(f"Unknown action: {action}")


# Loads run host plan without leaking extra details to callers.
def run_host_plan(hi: HostIdentity, args: argparse.Namespace, plan: Dict[str, Any]) -> rpt.HostReport:
    host = hi.host
    if core.ART:
        core.ART.set_serial(host, hi.serial)

    hr = rpt.HostReport(host=host, serial=hi.serial or "")
    hr.started = rpt.now_iso()

    ckpt = load_checkpoint(host) if getattr(args, "resume", False) else {}
    done = set(ckpt.get("done", [])) if isinstance(ckpt.get("done"), list) else set()

    ctx = {
        "HOST": host,
        "SERIAL": hi.serial or "",
        "RUN_DIR": str(core.ART.root) if core.ART else "",
        "HOST_DIR": str(core.ART.path_for(host)) if core.ART else "",
    }
    steps_raw = expand_macros(plan.get("steps", []), ctx)


    steps: List[Dict[str, Any]] = []
    for i, st in enumerate(steps_raw):
        st2 = dict(st) if isinstance(st, dict) else {"action": "(invalid)", "raw": st}
        st2["_index"] = i
        st2["manual_cmd"] = manual_command_for_step(st2, host=host, prog="obmc.py")
        steps.append(st2)

    dry_run = bool(getattr(args, "dry_run", False))
    if dry_run and core.ART:
        core.ART.write_json(
            host,
            "plan-preview.json",
            {
                "host": host,
                "serial": hi.serial or "",
                "plan_name": str(plan.get("name") or ""),
                "step_count": len(steps),
                "steps": steps,
            },
        )
        core.ART.append_event(host, {"event": "plan-preview", "ok": True, "steps": len(steps)})

    for idx, step in enumerate(steps):
        action = str(step.get("action") or "")
        step_id = f"{idx}:{action}"

        if step_id in done:
            if core.ART:
                core.ART.append_event(host, {"event": "step-skip", "action": action, "reason": "resume"})
            continue
        if dry_run:
            ok, verrs = validate_step(step)
            err = "; ".join(verrs)

            s_started = rpt.now_iso()
            s_finished = s_started
            hr.steps.append(
                rpt.StepMetric(
                    action=action or "(missing)",
                    ok=ok,
                    started=s_started,
                    finished=s_finished,
                    duration_s=0.0,
                    error=("dry-run: ok" if ok else f"dry-run: {err}"),
                )
            )

            if core.ART:
                core.ART.append_event(
                    host,
                    {
                        "event": "step-dry-run",
                        "action": action,
                        "ok": ok,
                        "error": err,
                        "manual_cmd": step.get("manual_cmd", ""),
                    },
                )

            if not ok:
                hr.ok = False
                hr.exit_code = core.EC_FAIL

            continue

        t0 = time.time()
        s_started = rpt.now_iso()

        retries = int(step.get("retries", 0) or 0)
        backoff_s = float(step.get("backoff_s", 2.0) or 2.0)

        ok = True
        err = ""
        attempt = 0

        while True:
            try:
                _run_step(host, args, action, step)
                break
            except Exception as e:
                ok = False
                err = str(e)

                if attempt < retries:
                    if core.ART:
                        core.ART.append_event(
                            host,
                            {"event": "step-retry", "action": action, "attempt": attempt + 1, "retries": retries, "error": err},
                        )
                    time.sleep(backoff_s)
                    attempt += 1
                    ok = True
                    continue

                hr.ok = False
                hr.exit_code = core.EC_FAIL
                if core.ART:
                    core.ART.append_event(host, {"event": "step-error", "action": action, "error": err})
                break

        dur = time.time() - t0
        s_finished = rpt.now_iso()
        hr.steps.append(
            rpt.StepMetric(
                action=action,
                ok=ok,
                started=s_started,
                finished=s_finished,
                duration_s=dur,
                error=err,
            )
        )

        if core.ART:
            core.ART.append_event(host, {"event": "step-metric", "action": action, "ok": ok, "duration_s": round(dur, 3)})

        if ok and not dry_run:
            done.add(step_id)
            save_checkpoint(host, {"done": sorted(done)})
        else:
            break

    hr.finished = rpt.now_iso()
    try:
        from datetime import datetime

        t_start = datetime.fromisoformat(hr.started)
        t_end = datetime.fromisoformat(hr.finished)
        hr.duration_s = (t_end - t_start).total_seconds()
    except Exception:
        pass

    if core.ART:
        core.ART.write_json(host, "report.json", hr.to_dict())

    return hr


# Builds run apply without leaking extra details to callers.
def run_apply(hosts: List[HostIdentity], args: argparse.Namespace, plan: Dict[str, Any], policy: Optional[Dict[str, Any]] = None) -> int:
    ok, errs = validate_plan(plan)
    if not ok:
        for e in errs:
            print(e)
        return core.EC_VALID

    pok, perrs = validate_policy(policy)
    if not pok:
        for e in perrs:
            print(e)
        return core.EC_VALID

    dry_run = bool(getattr(args, "dry_run", False))
    cmd_name = "plan apply" + (" (dry-run)" if dry_run else "")
    run = rpt.RunReport(command=cmd_name, format=getattr(args, "format", "table"))

    worst = core.EC_OK
    try:
        with ThreadPoolExecutor(max_workers=max(1, int(getattr(args, "parallel", 1)))) as ex:
            fut_map = {ex.submit(run_host_plan, hi, args, plan): hi.host for hi in hosts}
            for fut in as_completed(fut_map):
                hr = fut.result()
                run.host_reports.append(hr)
                worst = core.worst_ec(worst, hr.exit_code)

    except KeyboardInterrupt:
        if core.ART:
            core.ART.append_run_event({"event": "interrupt", "ok": False, "command": "plan-apply"})
        return core.EC_INT

    run.finalize()

    if core.ART:
        core.ART.write_run_json("run-summary", run.to_dict())
        core.ART.write_run_csv("run-summary", run.summary_rows())
        core.ART.append_run_event({"event": "run-finished", **run.stats()})

    if getattr(args, "format", "table") == "json":
        print(core.print_format("json", run.to_dict()))
    else:
        print(core.print_format(getattr(args, "format", "table"), run.summary_rows()))
        print(core.print_format(getattr(args, "format", "table"), [run.stats()]))

    return core.EC_OK if worst == core.EC_OK else core.EC_FAIL

# Internal namespace for this section.
orch = SimpleNamespace(
    HostIdentity=HostIdentity,
    _action_defs=_action_defs,
    _args_with_step=_args_with_step,
    _checkpoint_path=_checkpoint_path,
    _run_step=_run_step,
    expand_macros=expand_macros,
    list_actions=list_actions,
    load_checkpoint=load_checkpoint,
    manual_command_for_step=manual_command_for_step,
    read_hosts=read_hosts,
    render_plan_for_hosts=render_plan_for_hosts,
    run_apply=run_apply,
    run_host_plan=run_host_plan,
    save_checkpoint=save_checkpoint,
    validate_plan=validate_plan,
    validate_policy=validate_policy,
    validate_step=validate_step
)

# =============================================================================
# Section: Command handlers
# =============================================================================

"""Command implementations for obmc.py.

why: keep the CLI entrypoint readable; put the heavy lifting here.
"""
import argparse
import configparser
import json
import time
import threading
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed, wait, FIRST_COMPLETED
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
import sys

_PRINT_LOCK = threading.Lock()


# Formats emit without leaking extra details to callers.
def _emit(txt: str) -> None:
    """Thread-safe stdout.

    why: host fanout prints concurrently; this keeps output readable.
    """
    with _PRINT_LOCK:
        print(txt, flush=True)


# Tracks long firmware updates without corrupting final table/csv/json stdout.
class FirmwareProgressTracker:
    """Thread-safe stderr progress reporter for multi-host firmware updates."""

    # Sets up the tracker with simple per-host de-dupe so it does not spam the terminal.
    def __init__(self, total: int, enabled: bool = True, interval_s: int = 5) -> None:
        self.total = max(1, int(total or 1))
        self.enabled = bool(enabled)
        self.interval_s = max(1, int(interval_s or 5))
        self.lock = threading.Lock()
        self.state: Dict[str, Dict[str, Any]] = {}
        self.last_print: Dict[str, float] = {}

    # Records a phase update and prints compact progress to stderr when useful.
    def update(
        self,
        host: str,
        phase: str,
        status: str,
        pct: Any = None,
        detail: str = "",
        done: bool = False,
        ok: Optional[bool] = None,
        bytes_sent: Any = None,
        bytes_total: Any = None,
        rate_mib_s: Any = None,
        eta_s: Any = None,
        stalled: bool = False,
    ) -> None:
        if not self.enabled:
            return
        now = time.time()
        with self.lock:
            prev = self.state.get(host, {})
            pct_text = "" if pct in (None, "") else str(pct)
            changed = (prev.get("phase"), prev.get("status"), prev.get("pct"), prev.get("detail")) != (phase, status, pct_text, detail)
            if not changed and not done and now - float(self.last_print.get(host, 0)) < self.interval_s:
                return
            prior_started = prev.get("started_at") or now
            self.state[host] = {
                "host": host,
                "phase": phase,
                "status": status,
                "pct": pct_text,
                "detail": detail,
                "done": done,
                "ok": ok,
                "bytes_sent": bytes_sent,
                "bytes_total": bytes_total,
                "rate_mib_s": rate_mib_s,
                "eta_s": eta_s,
                "stalled": stalled,
                "started_at": prior_started,
                "updated_at": now,
            }
            self.last_print[host] = now
            done_count = sum(1 for row in self.state.values() if row.get("done"))
            fail_count = sum(1 for row in self.state.values() if row.get("done") and row.get("ok") is False)
            pct_part = f" {pct_text}%" if pct_text else ""
            detail_part = f" | {detail}" if detail else ""
            print(
                f"[firmware-progress] {done_count}/{self.total} done, {fail_count} failed | {host}: {phase}={status}{pct_part}{detail_part}",
                file=sys.stderr,
                flush=True,
            )

    # Builds final per-host progress rows for stderr summaries and artifact output.
    def summary_rows(self) -> List[Dict[str, Any]]:
        with self.lock:
            rows: List[Dict[str, Any]] = []
            for host in sorted(self.state):
                row = dict(self.state[host])
                row["elapsed_s"] = round(float(row.get("updated_at") or time.time()) - float(row.get("started_at") or time.time()), 2)
                row.pop("started_at", None)
                row.pop("updated_at", None)
                rows.append(row)
            return rows

    # Prints a compact end-of-run summary to stderr so stdout stays machine-readable.
    def print_summary(self) -> None:
        if not self.enabled:
            return
        rows = self.summary_rows()
        if not rows:
            return
        print("[firmware-summary] host | final_phase | final_status | pct | elapsed_s | detail", file=sys.stderr, flush=True)
        for row in rows:
            print(
                f"[firmware-summary] {row.get('host')} | {row.get('phase')} | {row.get('status')} | {row.get('pct') or ''} | {row.get('elapsed_s')} | {row.get('detail') or ''}",
                file=sys.stderr,
                flush=True,
            )


# Maintains a JSON checkpoint so interrupted firmware batches can resume safely.
class FirmwareCheckpoint:
    """Small thread-safe firmware checkpoint file manager."""

    # Creates a checkpoint manager and loads existing data if present.
    def __init__(self, path: str, enabled: bool = True) -> None:
        self.path = Path(path).expanduser() if path else Path("obmc-firmware-update-checkpoint.json")
        self.enabled = bool(enabled)
        self.lock = threading.Lock()
        self.data: Dict[str, Any] = {"hosts": {}}
        if self.enabled and self.path.exists():
            try:
                self.data = json.loads(self.path.read_text())
                if not isinstance(self.data.get("hosts"), dict):
                    self.data["hosts"] = {}
            except Exception:
                self.data = {"hosts": {}}

    # Removes an existing checkpoint when the caller wants a clean run.
    def reset(self) -> None:
        if not self.enabled:
            return
        with self.lock:
            self.data = {"hosts": {}}
            try:
                self.path.unlink(missing_ok=True)
            except Exception:
                pass

    # Persists checkpoint data atomically enough for local CLI usage.
    def save(self) -> None:
        if not self.enabled:
            return
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(self.data, indent=2))
        tmp.replace(self.path)

    # Checks whether a host already completed successfully in a prior run.
    def completed(self, host: str) -> bool:
        if not self.enabled:
            return False
        with self.lock:
            rec = (self.data.get("hosts") or {}).get(host) or {}
            return rec.get("command_status") == "OK" or rec.get("ok") is True

    # Records a host result after a firmware attempt.
    def mark(self, host: str, res: Dict[str, Any]) -> None:
        if not self.enabled:
            return
        with self.lock:
            hosts = self.data.setdefault("hosts", {})
            hosts[host] = {
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "command_status": "OK" if bool(res.get("ok")) else "Failed",
                "ok": bool(res.get("ok")),
                "update_method": res.get("method", ""),
                "http_status": res.get("rc", ""),
                "task_path": res.get("task_path", ""),
                "error": res.get("error", ""),
            }
            self.save()


# Parses parse csv set input into a safer internal shape.
def _parse_csv_set(vals: Optional[List[str]]) -> set[str]:
    out: set[str] = set()
    for tok in (vals or []):
        for part in str(tok).split(","):
            part = part.strip()
            if part:
                out.add(part)
    return out


# Parses parse expect input into a safer internal shape.
def _parse_expect(vals: Optional[List[str]]) -> Dict[str, int]:
    exp: Dict[str, int] = {}
    for tok in (vals or []):
        for part in str(tok).split(","):
            part = part.strip()
            if "=" not in part:
                continue
            k, v = part.split("=", 1)
            k = k.strip().lower()
            v = v.strip()
            if not k:
                continue
            try:
                exp[k] = int(v)
            except Exception:
                continue
    return exp


# Prepares row matches without leaking extra details to callers.
def _row_matches(r: Dict[str, Any], ids: set[str], needles: List[str]) -> bool:
    if ids:
        rid = str(r.get("Id") or r.get("id") or "")
        if rid not in ids:
            return False
    if needles:
        hay = " ".join(
            str(x or "")
            for x in (
                r.get("Id") or r.get("id"),
                r.get("Name") or r.get("name"),
                r.get("Model") or r.get("model"),
                r.get("Manufacturer"),
                r.get("SerialNumber") or r.get("serial"),
                r.get("PartNumber") or r.get("part"),
            )
        ).lower()
        for n in needles:
            if n.lower() not in hay:
                return False
    return True


# Reads apply hw mode without leaking extra details to callers.
def _apply_hw_mode(args: argparse.Namespace) -> None:
    mode = getattr(args, "mode", None)
    if not mode:
        return


    if mode == "full":
        if not getattr(args, "all", False):
            args.all = True
        if not getattr(args, "summary", False):
            args.summary = True
        return

    if mode == "counts":
        if not getattr(args, "counts_only", False):
            args.counts_only = True
        if not getattr(args, "summary", False):
            args.summary = True
        return

    if mode == "summary":
        args.hardware_summary = True
        args.all = True
        return

    presets = {
        "cpu": "cpu",
        "dimms": "dimm",
        "storage": "drive",
        "network": "nic",
        "fans": "fan",
        "psus": "psu",
        "temps": "temp",
    }
    if mode in presets:
        if mode in {"fans", "temps"}:
            args.with_thermal = True
        if mode == "psus":
            args.with_power = True
        if not getattr(args, "only", None):
            args.only = [presets[mode]]

    if mode == "thermal":
        args.with_thermal = True
        if not getattr(args, "only", None):
            args.only = ["fan", "temp"]

    if mode == "health-check":
        args.hardware_health_check = True
        args.all = True


# Parses parse table output input into a safer internal shape.
def _parse_table_output(txt: str) -> Optional[Tuple[List[str], List[Dict[str, str]]]]:
    lines = [ln.rstrip() for ln in (txt or '').splitlines() if ln.strip()]
    if len(lines) < 2 or ' | ' not in lines[0] or '-+-' not in lines[1]:
        return None
    headers = [h.strip() for h in lines[0].split(' | ')]
    rows: List[Dict[str, str]] = []
    for ln in lines[2:]:
        if ' | ' not in ln:
            return None
        parts = [x.strip() for x in ln.split(' | ')]
        if len(parts) < len(headers):
            parts.extend([''] * (len(headers) - len(parts)))
        rows.append({h: parts[i] if i < len(parts) else '' for i, h in enumerate(headers)})
    return headers, rows


# Parses parse csv output input into a safer internal shape.
def _parse_csv_output(txt: str) -> Optional[Tuple[List[str], List[Dict[str, str]]]]:
    if not (txt or '').strip() or ',' not in txt.splitlines()[0]:
        return None
    try:
        import csv
        from io import StringIO
        reader = csv.DictReader(StringIO(txt))
        headers = list(reader.fieldnames or [])
        if not headers:
            return None
        return headers, [dict(r) for r in reader]
    except Exception:
        return None


# Renders extend headers without leaking extra details to callers.
def _extend_headers(headers: List[str], row_headers: List[str]) -> List[str]:
    out = list(headers)
    for h in row_headers:
        if h not in out:
            out.append(h)
    return out


# Keeps the highest-value columns on the left for human table output.
def _order_headers_for_display(headers: List[str]) -> List[str]:
    preferred = [
        "host", "Hostname", "command_status", "bmc_status", "error",
        "update_method", "http_status", "upload_bytes_sent", "upload_bytes_total",
        "upload_rate_mib_s", "upload_eta_seconds", "upload_stalled", "checkpoint_file",
        "task_path", "bmc_wait_status", "post_check_status",
        "host_power_state", "system_health", "system_state",
        "hardware_health", "hardware_check_status", "check_category", "component_count", "failed_count", "warning_count",
        "fan_check_status", "fan_count", "expected_fan_count", "failed_fans", "warning_fans",
        "psu_check_status", "psu_count", "expected_psu_count", "failed_psus", "warning_psus",
        "temp_check_status", "temp_count", "failed_temps", "warning_temps",
        "Id", "Name", "fan_rpm", "celsius", "reading_units",
        "fan_health", "fan_state", "psu_health", "psu_state", "thermal_health", "thermal_state", "reason",
        "host_power_state_before", "host_power_state_after",
        "power_action_status", "power_wait_status", "boot_check_status",
        "os_host", "os_ping_status", "os_ssh_status", "system_path",
        "Id", "Name", "State", "Health",
    ]
    out: List[str] = []
    for h in preferred:
        if h in headers and h not in out:
            out.append(h)
    for h in headers:
        if h not in out:
            out.append(h)
    return out


# Converts common status cells into a boolean for --ok-only/--failed-only filters.
def _cell_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"1", "true", "yes", "ok", "success", "online"}


# Picks the best available success indicator from mixed command output rows.
def _row_success_value(row: Dict[str, Any]) -> Any:
    for key in ("ok", "command_status", "hardware_check_status", "fan_check_status", "psu_check_status", "temp_check_status", "operation_status", "status"):
        if key in row and row.get(key) not in (None, ""):
            return row.get(key)
    return False


# Applies row filters after fanout has merged per-host output.
def _apply_row_filters(args: argparse.Namespace, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    ok_only = bool(getattr(args, "ok_only", False))
    failed_only = bool(getattr(args, "failed_only", False))
    if ok_only and failed_only:
        return rows
    if ok_only:
        return [r for r in rows if _cell_bool(_row_success_value(r))]
    if failed_only:
        return [r for r in rows if not _cell_bool(_row_success_value(r))]
    return rows


# Chooses compact columns for --summary-only without hiding the actual status meaning.
def _summary_headers(headers: List[str]) -> List[str]:
    preferred = [
        "host", "Hostname", "command_status", "bmc_status", "error", "action",
        "host_power_state", "system_health", "system_state",
        "hardware_health", "hardware_check_status", "check_category", "component_count", "failed_count", "warning_count",
        "fan_check_status", "fan_count", "expected_fan_count", "failed_fans", "warning_fans",
        "psu_check_status", "psu_count", "expected_psu_count", "failed_psus", "warning_psus",
        "temp_check_status", "temp_count", "failed_temps", "warning_temps", "reason",
        "host_power_state_before", "host_power_state_after", "desired_state",
        "power_wait_status", "bmc_wait_status", "power_action_status", "boot_check_status",
        "os_host", "os_ping_status", "os_ssh_status",
        "http_status", "power_http_status", "bmc_wait_http_status",
        "wait_attempts", "boot_attempts", "bmc_wait_attempts",
    ]
    out: List[str] = []
    for h in preferred:
        if h in headers and h not in out:
            out.append(h)
    if not out:
        for h in ("host", "Hostname", "command_status", "error"):
            if h in headers and h not in out:
                out.append(h)
    return out or headers


# Loads apply summary only without leaking extra details to callers.
def _apply_summary_only(args: argparse.Namespace, headers: List[str], rows: List[Dict[str, Any]]) -> Tuple[List[str], List[Dict[str, Any]]]:
    if not bool(getattr(args, "summary_only", False)):
        return headers, rows
    short_headers = _summary_headers(headers)
    short_rows = [{h: row.get(h, "") for h in short_headers} for row in rows]
    return short_headers, short_rows


# Collects sort key for row without leaking extra details to callers.
def _sort_key_for_row(row: Dict[str, Any], field: str) -> Tuple[int, str]:
    field = str(field or "").strip()
    value = row.get(field, "")
    if value is None or str(value) == "":
        return (1, "")
    return (0, str(value).lower())


# Formats sort rows without leaking extra details to callers.
def _sort_rows(args: argparse.Namespace, hosts: List[str], rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    sort_field = str(getattr(args, "sort", "") or "input").strip()
    host_order = {str(h): i for i, h in enumerate(hosts)}

    if sort_field in ("", "input"):
        return sorted(rows, key=lambda r: (host_order.get(str(r.get("host") or r.get("Hostname") or ""), 10**9), str(r.get("host") or r.get("Hostname") or "")))

    reverse = False
    if sort_field.startswith("-"):
        reverse = True
        sort_field = sort_field[1:].strip() or "input"

    if sort_field == "input":
        return sorted(rows, key=lambda r: (host_order.get(str(r.get("host") or r.get("Hostname") or ""), 10**9), str(r.get("host") or r.get("Hostname") or "")), reverse=reverse)

    return sorted(rows, key=lambda r: (_sort_key_for_row(r, sort_field), host_order.get(str(r.get("host") or r.get("Hostname") or ""), 10**9)), reverse=reverse)


# Formats format rows output for humans or scripts.
def _format_rows(fmt: str, headers: List[str], rows: List[Dict[str, Any]]) -> str:
    fmt = (fmt or 'table').lower()
    if fmt in ('table', 'csv'):
        headers, rows = core.apply_output_columns(headers, rows)
    if fmt == 'csv':
        import csv
        from io import StringIO
        sio = StringIO()
        writer = csv.DictWriter(sio, fieldnames=headers)
        writer.writeheader()
        for row in rows:
            writer.writerow({h: row.get(h, '') for h in headers})
        return sio.getvalue().rstrip('\n')

    if fmt == 'table':
        headers, rows = core.auto_hide_empty_columns(headers, rows)

    widths = {}
    for h in headers:
        row_widths = [len(str(row.get(h, ''))) for row in rows]
        widths[h] = max([len(str(h)), *row_widths])
    line = ' | '.join(f'{h:{widths[h]}}' for h in headers)
    sep = '-+-'.join('-' * widths[h] for h in headers)
    body = '\n'.join(' | '.join(f"{str(row.get(h, '')):{widths[h]}}" for h in headers) for row in rows)
    return f'{line}\n{sep}' + (f'\n{body}' if body else '')


# Runs per-host work in parallel and prints one combined result.
def fanout(args: argparse.Namespace, hosts: List[str], worker: Callable[[str], Tuple[int, str, str]], parallel: int, op: str = "cmd") -> int:
    """Run a worker across hosts with controlled parallelism, checkpointing, and clean stops.

    why: long 100+ host jobs should be stoppable, resumable, and parseable instead of becoming a terminal snowstorm.
    """
    run = rpt.RunReport(command=op, format=getattr(args, "format", "table"))
    worst = core.EC_OK
    t_run0 = time.time()
    fmt = (getattr(args, "format", "table") or "table").lower()
    aggregate_rows: List[Dict[str, Any]] = []
    aggregate_headers: List[str] = []
    raw_outputs: List[str] = []
    raw_errors: List[str] = []
    stopped = False

    checkpoint = core.make_batch_checkpoint(args, hosts, op) if hasattr(core, "make_batch_checkpoint") else None
    if checkpoint:
        checkpoint.mark_run("running", core.EC_OK)

    def _consume_output(out: str) -> None:
        """Add one host stdout to aggregate output buffers."""
        if not out:
            return
        parsed = None
        if fmt == "table":
            parsed = _parse_table_output(out)
        elif fmt == "csv":
            parsed = _parse_csv_output(out)
        if parsed:
            row_headers, rows = parsed
            aggregate_headers[:] = _extend_headers(aggregate_headers, row_headers)
            aggregate_rows.extend(rows)
        else:
            raw_outputs.append(out)

    def _record_result(h: str, rc: int, out: str, err: str, dur: float) -> None:
        """Record one completed host into reports and optional checkpoint."""
        nonlocal worst
        hr = rpt.HostReport(
            host=h,
            ok=(rc == core.EC_OK),
            exit_code=rc,
            started=rpt.now_iso(),
            finished=rpt.now_iso(),
            duration_s=dur,
        )
        run.host_reports.append(hr)
        worst = core.worst_ec(worst, rc)
        _consume_output(out)
        if err:
            raw_errors.append(err)
        if checkpoint:
            checkpoint.update_host(h, "completed", rc, stdout=out, stderr=err)

    pending_hosts: List[str] = []
    skipped = 0
    for h in hosts:
        if checkpoint and getattr(args, "batch_resume", False) and checkpoint.is_done(h):
            rec = checkpoint.record_for(h)
            skipped += 1
            _record_result(h, int(rec.get("exit_code", core.EC_OK)), str(rec.get("stdout", "")), str(rec.get("stderr", "")), 0.0)
            continue
        pending_hosts.append(h)

    if skipped:
        print(f"[batch-resume] skipped {skipped} completed host(s) from checkpoint: {checkpoint.path}", file=sys.stderr, flush=True)

    executor: Optional[ThreadPoolExecutor] = None
    fut_map: Dict[Any, Tuple[str, float]] = {}
    host_iter = iter(pending_hosts)

    def _submit_next() -> bool:
        """Submit one more host unless a cooperative stop was requested."""
        if core.stop_requested(args):
            return False
        try:
            h = next(host_iter)
        except StopIteration:
            return False
        fut_map[executor.submit(worker, h)] = (h, time.time())  # type: ignore[union-attr]
        return True

    try:
        executor = ThreadPoolExecutor(max_workers=max(1, int(parallel)))
        for _ in range(max(1, int(parallel))):
            if not _submit_next():
                break

        while fut_map:
            if core.stop_requested(args):
                stopped = True
                break
            done, _pending = wait(list(fut_map.keys()), timeout=1, return_when=FIRST_COMPLETED)
            if not done:
                continue
            for fut in done:
                h, t0 = fut_map.pop(fut)
                try:
                    rc, out, err = fut.result()
                except Exception as e:
                    rc = core.EC_FAIL
                    err = f"Exception: {e}"
                    if getattr(args, "debug", False):
                        err += "\n" + traceback.format_exc()
                    out = ""
                _record_result(h, rc, out, err, time.time() - t0)
                if not _submit_next():
                    if core.stop_requested(args):
                        stopped = True
                    break
            if stopped:
                break

    except KeyboardInterrupt:
        stopped = True
        worst = core.worst_ec(worst, core.EC_INT)
        print("[batch] interrupt received; cancelling unscheduled work and waiting only for in-flight calls to timeout naturally", file=sys.stderr, flush=True)
    finally:
        if stopped:
            for fut in list(fut_map.keys()):
                fut.cancel()
            if executor:
                executor.shutdown(wait=False, cancel_futures=True)
        elif executor:
            executor.shutdown(wait=True, cancel_futures=False)

    if stopped and worst not in (core.EC_INT,):
        worst = core.worst_ec(worst, core.EC_STOPPED)

    if aggregate_rows:
        aggregate_headers = _order_headers_for_display(aggregate_headers)
        aggregate_rows = _apply_row_filters(args, aggregate_rows)
        aggregate_headers, aggregate_rows = _apply_summary_only(args, aggregate_headers, aggregate_rows)
        aggregate_rows = _sort_rows(args, hosts, aggregate_rows)
        _emit(_format_rows(fmt, aggregate_headers, aggregate_rows))
    for out in raw_outputs:
        _emit(out)
    for err in raw_errors:
        _emit(err)

    run.run_finished = rpt.now_iso()
    run.duration_s = time.time() - t_run0
    if core.ART:
        core.ART.write_run_json(f"{op}-summary", run.to_dict())
        core.ART.write_run_csv(f"{op}-summary", run.summary_rows())
        core.ART.append_run_event({"event": "cmd-summary", "command": op, **run.stats()})

    if checkpoint:
        checkpoint.mark_run("stopped" if stopped else "completed", worst)
        print(f"[batch-checkpoint] {checkpoint.path}", file=sys.stderr, flush=True)

    if stopped:
        return worst
    attempted_failures = any(hr.exit_code != core.EC_OK for hr in run.host_reports)
    attempted_successes = any(hr.exit_code == core.EC_OK for hr in run.host_reports)
    if attempted_successes and attempted_failures:
        return core.EC_PARTIAL
    return worst




# Embedded self-test fixtures used by the standalone script and the multi-file tree.
SELFTEST_FIXTURES: Dict[str, Any] = {
    "firmware_inventory": [
        {
            "host": "fixture-bmc",
            "alias": "bios,host-bios,host,bios_active",
            "Id": "bios_active",
            "Description": "Host image",
            "Version": "1.2.3",
            "Updateable": True,
            "Health": "OK",
            "State": "Enabled",
            "Ref": "/redfish/v1/UpdateService/FirmwareInventory/bios_active",
            "RelatedItem": "/redfish/v1/Systems/system/Bios",
        }
    ],
    "targets_format_error": {
        "Targets/0@Message.ExtendedInfo": [
            {
                "MessageId": "Base.1.19.PropertyValueFormatError",
                "Message": "The value for Targets/0 is not a format that the property can accept.",
            }
        ]
    },
    "hardware_rows": [
        {"category": "fan", "Id": "Fan0", "Name": "Fan 0", "fan_rpm": 7200, "reading_units": "RPM", "fan_health": "OK", "fan_state": "Enabled"},
        {"category": "fan", "Id": "Fan1", "Name": "Fan 1", "fan_rpm": 0, "reading_units": "RPM", "fan_health": "Critical", "fan_state": "Enabled"},
        {"category": "psu", "Id": "PSU0", "Name": "PSU 0", "psu_capacity_w": 1600, "psu_output_w": 420, "psu_health": "OK", "psu_state": "Enabled"},
        {"category": "temp", "Id": "CPU0Temp", "Name": "CPU0 Temp", "celsius": 81, "upper_nc": 75, "upper_cr": 90, "thermal_health": "OK", "thermal_state": "Enabled"},
        {"category": "dimm", "Id": "DIMM0", "Health": "OK", "State": "Enabled"},
    ],
    "identify_status": {
        "host": "fixture-bmc",
        "command_status": "OK",
        "resource_scope": "Chassis",
        "redfish_path": "/redfish/v1/Chassis/chassis0",
        "current_location_indicator_active": True,
        "recommended_method": "LocationIndicatorActive",
    },
    "sol_log": "[2026-05-16 12:00:00.000] Booting fixture host\n[2026-05-16 12:00:01.000] Machine Check: fixture failure\n",
}


# Builds a self-test result row with stable columns.
def _selftest_row(suite: str, test: str, ok: bool, detail: str = "", error: str = "") -> Dict[str, Any]:
    """Return one self-test row."""
    return {
        "suite": suite,
        "test": test,
        "command_status": "OK" if ok else "Failed",
        "detail": detail,
        "error": error,
    }


# Checks a self-test condition and records the result instead of exploding immediately.
def _selftest_check(rows: List[Dict[str, Any]], suite: str, test: str, cond: bool, detail: str = "", error: str = "") -> None:
    """Append a pass/fail row for one self-test assertion."""
    rows.append(_selftest_row(suite, test, bool(cond), detail, "" if cond else error or detail))


# Runs firmware parsing/target-format tests without touching a real BMC.
def _selftest_firmware() -> List[Dict[str, Any]]:
    """Test firmware helper behavior with fake OpenBMC-ish payloads."""
    rows: List[Dict[str, Any]] = []
    fw_rows = list(SELFTEST_FIXTURES["firmware_inventory"])
    target = fw_rows[0]["Ref"]
    attempts = core._firmware_target_attempts("auto", [target], fw_rows)  # private on purpose: regression guard, not public API theater.
    formats = [a.get("target_format") for a in attempts]
    _selftest_check(rows, "firmware", "target-format-auto-order", formats == ["inventory-uri", "related-uri", "inventory-id", "none"], detail=",".join(formats))
    related = core._firmware_targets_by_format("related-uri", [target], fw_rows)
    _selftest_check(rows, "firmware", "related-uri-target", related == ["/redfish/v1/Systems/system/Bios"], detail=str(related))
    inv_id = core._firmware_targets_by_format("inventory-id", [target], fw_rows)
    _selftest_check(rows, "firmware", "inventory-id-target", inv_id == ["bios_active"], detail=str(inv_id))
    is_fmt_err = core._firmware_response_is_targets_format_error(SELFTEST_FIXTURES["targets_format_error"])
    _selftest_check(rows, "firmware", "targets-format-error-detected", is_fmt_err, detail="Base.1.19.PropertyValueFormatError")
    cleaned = core.firmware_update_output_result({"host": "fixture-bmc", "ok": True, "method": "multipart", "rc": 202, "target_format_used": "inventory-id", "accepted_target_format": "inventory-id"})
    _selftest_check(rows, "firmware", "clean-output-fields", cleaned.get("command_status") == "OK" and cleaned.get("http_status") == 202, detail=json.dumps(cleaned, sort_keys=True))
    return rows


# Runs hardware health evaluation tests with fake fan/PSU/temp rows.
def _selftest_hardware() -> List[Dict[str, Any]]:
    """Test hardware check summaries without a real BMC."""
    rows: List[Dict[str, Any]] = []
    hw_rows = list(SELFTEST_FIXTURES["hardware_rows"])
    fan_summary = core.fan_check_summary_row("fixture-bmc", hw_rows, expected_fans=2, min_rpm=1200)
    _selftest_check(rows, "hardware", "fan-summary-fails-bad-fan", fan_summary.get("fan_check_status") == "Failed" and int(fan_summary.get("failed_fans") or 0) >= 1, detail=json.dumps(fan_summary, sort_keys=True))
    psu_summary = core.psu_check_summary_row("fixture-bmc", hw_rows, expected_psus=1)
    _selftest_check(rows, "hardware", "psu-summary-ok", psu_summary.get("psu_check_status") == "OK", detail=json.dumps(psu_summary, sort_keys=True))
    temp_summary = core.temp_check_summary_row("fixture-bmc", hw_rows, temp_max_c=75)
    _selftest_check(rows, "hardware", "temp-summary-fails-threshold", temp_summary.get("temp_check_status") == "Failed", detail=json.dumps(temp_summary, sort_keys=True))
    health = core.hardware_health_check_rows("fixture-bmc", hw_rows, expected_fans=2, fan_min_rpm=1200, expect_psus=1, temp_max_c=75)
    overall = health[0] if health else {}
    _selftest_check(rows, "hardware", "combined-health-overall-failed", overall.get("hardware_check_status") == "Failed" and len(health) >= 6, detail=json.dumps(overall, sort_keys=True))
    return rows


# Runs identify status/fallback shape tests without patching a real locator LED.
def _selftest_identify() -> List[Dict[str, Any]]:
    """Test identify output shape and compatibility-cache row assumptions."""
    rows: List[Dict[str, Any]] = []
    status = dict(SELFTEST_FIXTURES["identify_status"])
    _selftest_check(rows, "identify", "status-fixture-method", status.get("recommended_method") == "LocationIndicatorActive", detail=json.dumps(status, sort_keys=True))
    text = core.print_format("json", status)
    loaded = json.loads(text)
    _selftest_check(rows, "identify", "json-output-keeps-status", loaded.get("command_status") == "OK" and loaded.get("redfish_path"), detail=text.replace("\n", " ")[:180])
    probe_row = {
        "host": "fixture-bmc",
        "command_status": "OK",
        "resource_scope": "legacy",
        "recommended_method": "legacy",
        "probe_status": "Works",
        "legacy_asserted": False,
    }
    _selftest_check(rows, "identify", "legacy-probe-row-shape", probe_row.get("recommended_method") == "legacy" and probe_row.get("probe_status") == "Works", detail=json.dumps(probe_row, sort_keys=True))
    return rows


# Runs SOL pattern and replay parsing tests without opening SSH.
def _selftest_sol() -> List[Dict[str, Any]]:
    """Test SOL pattern matching and timestamp parsing with captured-log fixtures."""
    rows: List[Dict[str, Any]] = []
    args = argparse.Namespace(pattern=["Machine Check|panic"], ignore_case=True, fixed_string=False, sol_pattern=None, fail_on_sol_pattern=None)
    patterns = core.sol_compile_patterns(args)
    matches = core.sol_match_patterns(SELFTEST_FIXTURES["sol_log"], patterns)
    _selftest_check(rows, "sol", "pattern-match-machine-check", len(matches) == 1 and matches[0].get("pattern") == "Machine Check|panic", detail=json.dumps(matches, sort_keys=True))
    ts, text = core.sol_parse_replay_line("2026-05-16T12:00:01.250 POST complete")
    _selftest_check(rows, "sol", "timestamped-replay-line", ts is not None and text == "POST complete", detail=f"ts={ts} text={text}")
    key = core.sol_key_sequence("ctrl-c")
    _selftest_check(rows, "sol", "friendly-key-ctrl-c", key == "\x03", detail=repr(key))
    return rows


# Runs formatter/view tests that catch column regressions before humans do, allegedly.
def _selftest_output() -> List[Dict[str, Any]]:
    """Test JSON/table/CSV formatting and configurable columns."""
    rows: List[Dict[str, Any]] = []
    old_cols = core._ARGS_COLUMNS.value
    old_view = core._ARGS_VIEW.value
    old_key = core._ARGS_ACTION_KEY.value
    try:
        core._ARGS_COLUMNS.value = "host,command_status,error"
        core._ARGS_VIEW.value = "full"
        core._ARGS_ACTION_KEY.value = "global"
        table = core.print_format("table", [{"host": "fixture-bmc", "ok": True, "extra": "hidden", "error": ""}])
        _selftest_check(rows, "output", "columns-override-table", "extra" not in table and "command_status" in table, detail=table.replace("\n", " | "))
        csv_text = core.print_format("csv", [{"host": "fixture-bmc", "ok": False, "error": "boom"}])
        _selftest_check(rows, "output", "csv-status-humanized", csv_text.splitlines()[0] == "host,command_status,error" and "Failed" in csv_text, detail=csv_text)
        core._ARGS_COLUMNS.value = ""
        core._ARGS_VIEW.value = "compact"
        core._ARGS_ACTION_KEY.value = "rf.firmware.update"
        headers = ["host", "command_status", "update_method", "http_status", "target_attempts", "error"]
        filtered_headers, _ = core.apply_output_columns(headers, [{h: h for h in headers}])
        _selftest_check(rows, "output", "compact-view-firmware-update", "target_attempts" not in filtered_headers and "update_method" in filtered_headers, detail=",".join(filtered_headers))

        core._ARGS_VIEW.value = "compact"
        core._ARGS_ACTION_KEY.value = "rf.info"
        info_headers = ["host", "FirmwareVersion", "UpdateService.ServiceEnabled", "RedfishVersion", "error"]
        info_rows = [{"host": "fixture-bmc", "FirmwareVersion": "fixture-fw", "UpdateService.ServiceEnabled": True, "RedfishVersion": "1.17.0", "error": ""}]
        _, filtered_info = core.apply_output_columns(info_headers, info_rows)
        _selftest_check(rows, "output", "compact-view-rf-info-has-data", filtered_info and filtered_info[0].get("FirmwareVersion") == "fixture-fw", detail=json.dumps(filtered_info, sort_keys=True))

        core._ARGS_ACTION_KEY.value = "rf.hardware.dimms"
        dimm_headers = ["Hostname", "Id", "Manufacturer", "PartNumber", "SerialNumber", "CapacityGiB", "OperatingSpeedMhz", "State", "Health", "error"]
        dimm_rows = [
            {"Hostname": "fixture-bmc", "Id": "DIMM0", "Manufacturer": "Samsung", "PartNumber": "P", "SerialNumber": "S", "CapacityGiB": 64, "OperatingSpeedMhz": 8000, "State": "Enabled", "Health": "OK", "error": ""},
            {"host": "fixture-bmc"},
        ]
        _, filtered_dimms = core.apply_output_columns(dimm_headers, dimm_rows)
        _selftest_check(rows, "output", "compact-view-drops-empty-projected-rows", len(filtered_dimms) == 1 and filtered_dimms[0].get("Id") == "DIMM0", detail=json.dumps(filtered_dimms, sort_keys=True))
        core._ARGS_VIEW.value = "full"
        core._ARGS_ACTION_KEY.value = "global"
        table = core.print_format("table", [{"host": "bmc01", "visible": "yes", "empty_col": ""}, {"host": "bmc02", "visible": "ok", "empty_col": ""}])
        _selftest_check(rows, "output", "table-auto-hides-empty-columns", "empty_col" not in table and "visible" in table, detail=table.replace("\n", " | "))
    finally:
        core._ARGS_COLUMNS.value = old_cols
        core._ARGS_VIEW.value = old_view
        core._ARGS_ACTION_KEY.value = old_key
    return rows


# Runs checkpoint/job helper tests without starting a background process.
def _selftest_jobs() -> List[Dict[str, Any]]:
    """Test exit-code and checkpoint helper behavior without launching jobs."""
    rows: List[Dict[str, Any]] = []
    _selftest_check(rows, "jobs", "exit-code-partial-worse-than-fail", core.worst_ec(core.EC_FAIL, core.EC_PARTIAL) == core.EC_PARTIAL, detail=f"{core.EC_FAIL}->{core.EC_PARTIAL}")
    _selftest_check(rows, "jobs", "exit-code-meaning", core.exit_code_meaning(core.EC_STOPPED).startswith("stopped"), detail=core.exit_code_meaning(core.EC_STOPPED))
    return rows


# Writes bundled self-test fixture samples to disk for debugging and outside review.
def _write_selftest_fixtures(out_dir: str) -> str:
    """Write bundled fixtures to a directory and return the path."""
    dest = Path(out_dir or "selftest-fixtures").expanduser().resolve()
    dest.mkdir(parents=True, exist_ok=True)
    for name, payload in SELFTEST_FIXTURES.items():
        suffix = ".log" if name == "sol_log" else ".json"
        p = dest / f"{name}{suffix}"
        if suffix == ".log":
            p.write_text(str(payload), encoding="utf-8")
        else:
            p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return str(dest)


# Command handler for self-test fixtures.
def cmd_self_test(args: argparse.Namespace) -> int:
    """Run offline self-tests using fake Redfish/SOL/output fixtures."""
    suite_map = {
        "firmware": _selftest_firmware,
        "hardware": _selftest_hardware,
        "identify": _selftest_identify,
        "sol": _selftest_sol,
        "output": _selftest_output,
        "jobs": _selftest_jobs,
    }
    requested = list(getattr(args, "suite", None) or ["all"])
    if getattr(args, "list_suites", False):
        out = [{"suite": k, "command_status": "Available", "detail": "offline fixture suite"} for k in sorted(suite_map)]
        _emit(core.print_format(getattr(args, "format", "table"), out))
        return core.EC_OK
    suites: List[str] = []
    for item in requested:
        if item == "all":
            suites.extend([k for k in suite_map if k not in suites])
        elif item in suite_map and item not in suites:
            suites.append(item)
    if not suites:
        _emit(core.print_format(getattr(args, "format", "table"), [_selftest_row("self-test", "suite-selection", False, error="No valid suite selected")]))
        return core.EC_USAGE
    rows: List[Dict[str, Any]] = []
    for suite in suites:
        try:
            rows.extend(suite_map[suite]())
        except Exception as e:
            err = str(e)
            if getattr(args, "debug", False):
                err += "\n" + traceback.format_exc()
            rows.append(_selftest_row(suite, "suite-exception", False, error=err))
            if not getattr(args, "keep_going", False):
                break
    if getattr(args, "write_fixtures", ""):
        path = _write_selftest_fixtures(str(getattr(args, "write_fixtures", "")))
        rows.append(_selftest_row("fixtures", "write-fixtures", True, detail=path))
    failed = [r for r in rows if str(r.get("command_status", "")).lower() != "ok"]
    summary = {
        "suite": "summary",
        "test": "self-test-summary",
        "command_status": "Failed" if failed else "OK",
        "detail": f"passed={len(rows) - len(failed)} failed={len(failed)} suites={','.join(suites)}",
        "error": "" if not failed else f"{len(failed)} self-test failure(s)",
    }
    rows.append(summary)
    _emit(core.print_format(getattr(args, "format", "table"), rows))
    return core.EC_OK if not failed else core.EC_FAIL

# Command handler for doctor.
def cmd_doctor(args: argparse.Namespace, hosts: List[str]) -> int:
    """Preflight checks.

    What it does:
      - Verifies local dependencies (ssh/scp/ipmitool/curl + python:pexpect)
      - Optionally, if host(s) are provided, does a quick Redfish ping to grab Manager FW

    why: you don't want to find out you're missing ipmitool *after* you already started a 30-host run.
    """

    need_bins = ["ssh", "scp", "ipmitool", "curl"]
    missing = [b for b in need_bins if not core.have(b)]

    try:
        import pexpect
        pexpect_ok = True
    except Exception:
        pexpect_ok = False
        missing.append("python:pexpect")

    local_ok = not missing


    if not hosts:
        row = {
            "host": "(local)",
            "ok": local_ok,
            "missing": ",".join(missing),
            "pexpect": pexpect_ok,
            "manager_fw": "",
        }
        if core.ART:
            core.ART.write_run_json("doctor", row)
            core.ART.append_run_event({"event": "doctor", "ok": local_ok, "missing": missing})
        _emit(core.print_format(getattr(args, "format", "table"), [row]))
        return core.EC_OK if local_ok else core.EC_FAIL

    # Runs one host for cmd_doctor during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        ok = local_ok
        manager_fw = ""


        if ok:
            try:
                info = core.rf_info(h, args)
                manager_fw = info.get("Manager", {}).get("FirmwareVersion", "")
            except Exception as e:
                ok = False
                if core.ART:
                    core.ART.append_event(h, {"event": "doctor", "ok": False, "error": str(e)})

        if core.ART:
            core.ART.write_json(h, "doctor.json", {"ok": ok, "missing": missing, "manager_fw": manager_fw})
            core.ART.append_event(h, {"event": "doctor", "ok": ok, "missing": missing})

        out = core.print_format(
            getattr(args, "format", "table"),
            [{"host": h, "ok": ok, "missing": ",".join(missing), "pexpect": pexpect_ok, "manager_fw": manager_fw}],
        )
        return (core.EC_OK if ok else core.EC_FAIL, out, "")

    return fanout(args, hosts, worker, args.parallel, op="doctor")


# Command handler for rf info.
def cmd_rf_info(args: argparse.Namespace, hosts: List[str]) -> int:
    # Runs one host for cmd_rf_info during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            data = core.rf_info(h, args)
            if core.ART:
                core.ART.write_json(h, "rf-info.json", data)
                core.ART.append_event(h, {"event": "rf-info", "ok": True})
            if args.format == "json":
                return core.EC_OK, core.print_format("json", {"host": h, **data}), ""

            mgr = data.get("Manager", {}) if isinstance(data.get("Manager"), dict) else {}
            root = data.get("ServiceRoot", {}) if isinstance(data.get("ServiceRoot"), dict) else {}
            upsvc = data.get("UpdateService", {}) if isinstance(data.get("UpdateService"), dict) else {}

            row = {
                "host": h,
                "command_status": "OK",
                **mgr,
                "ManagerFirmwareVersion": mgr.get("FirmwareVersion", ""),
                "UpdateService.ServiceEnabled": upsvc.get("ServiceEnabled", ""),
                "UpdateService.FirmwareInventory": (upsvc.get("FirmwareInventory") or {}).get("@odata.id", "") if isinstance(upsvc.get("FirmwareInventory"), dict) else "",
                "RedfishVersion": root.get("RedfishVersion", ""),
            }
            out = core.print_format(args.format, [row])
            return core.EC_OK, out, ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-info", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(args.format, [{"host": h, "ok": False, "error": str(e)}]), ""

    return fanout(args, hosts, worker, args.parallel, op="rf")


# Command handler for rf firmware list.
def cmd_rf_firmware_list(args: argparse.Namespace, hosts: List[str]) -> int:
    # Runs one host for cmd_rf_firmware_list during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            inv = core.rf_inventory(h, args)
            if core.ART:
                core.ART.write_json(h, "rf-firmware-list.json", inv)
                core.ART.append_event(h, {"event": "rf-firmware-list", "ok": True})
            if args.format == "json":
                return core.EC_OK, core.print_format("json", {"host": h, "inventory": inv}), ""
            rows = [{"host": h, **x} for x in inv]
            return core.EC_OK, core.print_format(args.format, rows), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-firmware-list", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(args.format, [{"host": h, "ok": False, "error": str(e)}]), ""

    return fanout(args, hosts, worker, args.parallel, op="rf")


# Command handler for rf firmware full.
def cmd_rf_firmware_full(args: argparse.Namespace, hosts: List[str]) -> int:
    """Fetch full JSON for each FirmwareInventory member.

    why: the summary list is nice for humans; full JSON is nice for diffing vendors.
    """

    # Runs one host for cmd_rf_firmware_full during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            inv = core.rf_inventory(h, args)
            full: List[Dict[str, Any]] = []
            errors: List[str] = []

            for item in inv:
                ref = item.get("Ref")
                if not ref:
                    continue
                resp = core.rf_get(h, args, ref)
                if isinstance(resp.body, dict):
                    full.append(resp.body)
                else:
                    errors.append(f"No JSON body for {ref}")

            if core.ART:
                core.ART.write_json(h, "rf-firmware-full.json", full)
                core.ART.append_event(h, {"event": "rf-firmware-full", "ok": True, "count": len(full), "errors": len(errors)})

            payload = {"host": h, "count": len(full), "errors": errors, "inventory": full}
            if args.format == "json":
                return core.EC_OK, core.print_format("json", payload), ""


            rows = []
            for b in full:
                rows.append({
                    "host": h,
                    "Id": b.get("Id"),
                    "Name": b.get("Name"),
                    "Version": b.get("Version"),
                    "Updateable": b.get("Updateable"),
                    "Status": (b.get("Status") or {}).get("Health") if isinstance(b.get("Status"), dict) else "",
                })
            return core.EC_OK, core.print_format(args.format, rows), ""

        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-firmware-full", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(args.format, [{"host": h, "ok": False, "error": str(e)}]), ""

    return fanout(args, hosts, worker, args.parallel, op="rf")


def _firmware_component_selectors(args: argparse.Namespace) -> List[str]:
    """Return normalized firmware component selectors from repeatable CLI flags."""
    out: List[str] = []
    for val in getattr(args, "component", None) or []:
        for part in str(val).split(","):
            item = part.strip().lower()
            if item and item not in out:
                out.append(item)
    return out


def _firmware_key(row: Dict[str, Any]) -> str:
    """Pick a stable firmware component key for compare/summary output."""
    aliases = [a.strip() for a in str(row.get("alias") or "").split(",") if a.strip()]
    for preferred in ("bmc", "bios", "hpm-fpga", "retimer", "vr-bundle", "vr"):
        if preferred in aliases:
            return preferred
    if aliases:
        return aliases[0]
    return str(row.get("Id") or row.get("Ref") or "unknown").strip() or "unknown"


def _firmware_snapshot_for_host(host: str, args: argparse.Namespace) -> List[Dict[str, Any]]:
    """Fetch compact firmware rows for one host and apply --component filters."""
    rows = core.rf_firmware_snapshot(host, args)
    selectors = _firmware_component_selectors(args)
    if selectors:
        rows = core._snapshot_matches(rows, selectors)
    out: List[Dict[str, Any]] = []
    for row in rows:
        r = dict(row)
        r["host"] = host
        r["component_key"] = _firmware_key(r)
        out.append(r)
    return out


def _count_bad_firmware(rows: List[Dict[str, Any]]) -> Tuple[int, int]:
    """Count failed/warning-ish firmware inventory states without pretending vendors agree."""
    failed = 0
    warning = 0
    for row in rows:
        health = str(row.get("Health") or "").lower()
        state = str(row.get("State") or "").lower()
        if health in {"critical", "failed"} or state in {"absent", "disabled", "unavailableoffline"}:
            failed += 1
        elif health in {"warning", "degraded"}:
            warning += 1
    return failed, warning


def _pick_fw_version(rows: List[Dict[str, Any]], keys: List[str]) -> str:
    """Return the first version that matches any of the requested component keys."""
    wanted = {k.lower() for k in keys}
    for row in rows:
        aliases = {a.strip().lower() for a in str(row.get("alias") or "").split(",") if a.strip()}
        ident = str(row.get("Id") or "").lower()
        key = str(row.get("component_key") or "").lower()
        if key in wanted or ident in wanted or wanted & aliases:
            return str(row.get("Version") or "")
    return ""


def _firmware_versions_text(rows: List[Dict[str, Any]]) -> str:
    """Render a compact key=version list for summary tables."""
    parts: List[str] = []
    for row in sorted(rows, key=lambda r: (str(r.get("component_key") or ""), str(r.get("Id") or ""))):
        key = str(row.get("component_key") or row.get("Id") or "unknown")
        ver = str(row.get("Version") or "")
        if ver:
            parts.append(f"{key}={ver}")
        else:
            parts.append(f"{key}=(blank)")
    return "; ".join(parts)


def cmd_rf_firmware_summary(args: argparse.Namespace, hosts: List[str]) -> int:
    """Print one compact firmware summary row per host."""
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            rows = _firmware_snapshot_for_host(h, args)
            failed, warning = _count_bad_firmware(rows)
            out_row = {
                "host": h,
                "command_status": "OK",
                "firmware_count": len(rows),
                "updateable_count": sum(1 for r in rows if str(r.get("Updateable") or "").lower() == "true"),
                "failed_count": failed,
                "warning_count": warning,
                "bmc_version": _pick_fw_version(rows, ["bmc", "manager"]),
                "bios_version": _pick_fw_version(rows, ["bios", "host-bios", "host"]),
                "firmware_versions": _firmware_versions_text(rows),
                "error": "",
            }
            if core.ART:
                core.ART.write_json(h, "rf-firmware-summary.json", {"summary": out_row, "firmware": rows})
                core.ART.append_event(h, {"event": "rf-firmware-summary", "ok": True, "count": len(rows)})
            if args.format == "json":
                return core.EC_OK, core.print_format("json", {"host": h, "summary": out_row, "firmware": rows}), ""
            return core.EC_OK, core.print_format(args.format, [out_row]), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-firmware-summary", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(args.format, [{"host": h, "command_status": "Failed", "error": str(e)}]), ""

    return fanout(args, hosts, worker, args.parallel, op="rf-firmware-summary")


def _load_firmware_baseline(path: str) -> Dict[str, str]:
    """Load component_key -> version from a baseline JSON file when provided."""
    if not path:
        return {}
    data = json.loads(Path(path).read_text())
    rows: List[Dict[str, Any]] = []

    def walk(obj: Any) -> None:
        if isinstance(obj, dict):
            if "Version" in obj and ("Id" in obj or "Ref" in obj or "component_key" in obj or "alias" in obj):
                rows.append(obj)
            for key in ("firmware", "inventory", "rows", "items"):
                if key in obj:
                    walk(obj[key])
        elif isinstance(obj, list):
            for item in obj:
                walk(item)

    walk(data)
    out: Dict[str, str] = {}
    for row in rows:
        key = str(row.get("component_key") or _firmware_key(row))
        ver = str(row.get("Version") or row.get("version") or "")
        if key and ver and key not in out:
            out[key] = ver
    return out


def cmd_rf_firmware_compare(args: argparse.Namespace, hosts: List[str]) -> int:
    """Compare firmware versions across hosts using a baseline host/file or common version."""
    results: Dict[str, List[Dict[str, Any]]] = {}
    errors: Dict[str, str] = {}
    worst = core.EC_OK

    with ThreadPoolExecutor(max_workers=max(1, int(getattr(args, "parallel", 8) or 8))) as ex:
        futs = {ex.submit(_firmware_snapshot_for_host, h, args): h for h in hosts}
        for fut in as_completed(futs):
            h = futs[fut]
            try:
                results[h] = fut.result()
            except Exception as e:
                errors[h] = str(e)
                worst = core.worst_ec(worst, core.EC_FAIL)

    baseline_map = _load_firmware_baseline(str(getattr(args, "baseline_file", "") or ""))
    baseline_source = "baseline-file" if baseline_map else "common-version"
    baseline_host = str(getattr(args, "baseline_host", "") or "").strip()
    if baseline_host:
        baseline_map = {r["component_key"]: str(r.get("Version") or "") for r in results.get(baseline_host, []) if r.get("component_key")}
        baseline_source = f"baseline-host:{baseline_host}"

    all_keys = sorted({str(r.get("component_key") or "unknown") for rows in results.values() for r in rows})
    if not all_keys:
        rows = []
        for h in hosts:
            rows.append({
                "host": h,
                "command_status": "Failed" if h in errors else "OK",
                "component_key": "",
                "compare_status": "NoData",
                "version": "",
                "baseline_version": "",
                "baseline_source": "none",
                "error": errors.get(h, "no firmware inventory components discovered"),
            })
        if core.ART:
            core.ART.write_run_json("rf-firmware-compare", {"rows": rows, "baseline": {}})
            core.ART.write_run_csv("rf-firmware-compare", rows)
        if getattr(args, "format", "table") == "json":
            _emit(core.print_format("json", {"baseline": {}, "rows": rows}))
        else:
            _emit(core.print_format(getattr(args, "format", "table"), rows))
        return core.EC_FAIL if errors else core.EC_OK

    if not baseline_map:
        for key in all_keys:
            counts: Dict[str, int] = {}
            for rows in results.values():
                for row in rows:
                    if row.get("component_key") == key:
                        ver = str(row.get("Version") or "")
                        counts[ver] = counts.get(ver, 0) + 1
            if counts:
                baseline_map[key] = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]

    compare_rows: List[Dict[str, Any]] = []
    for h in hosts:
        if h in errors:
            compare_rows.append({"host": h, "command_status": "Failed", "compare_status": "Error", "error": errors[h]})
            continue
        by_key = {str(r.get("component_key") or "unknown"): r for r in results.get(h, [])}
        for key in all_keys:
            base_ver = str(baseline_map.get(key, ""))
            row = by_key.get(key)
            if not row:
                out = {
                    "host": h,
                    "command_status": "Failed",
                    "component_key": key,
                    "compare_status": "Missing",
                    "version": "",
                    "baseline_version": base_ver,
                    "baseline_source": baseline_source,
                    "error": "component missing on host",
                }
            else:
                ver = str(row.get("Version") or "")
                status = "Match" if ver == base_ver else "Diff"
                out = {
                    "host": h,
                    "command_status": "OK" if status == "Match" else "Failed",
                    "component_key": key,
                    "Id": row.get("Id", ""),
                    "alias": row.get("alias", ""),
                    "version": ver,
                    "baseline_version": base_ver,
                    "compare_status": status,
                    "baseline_source": baseline_source,
                    "Health": row.get("Health", ""),
                    "State": row.get("State", ""),
                    "Ref": row.get("Ref", ""),
                    "error": "" if status == "Match" else "version differs from baseline",
                }
            if out.get("compare_status") == "Match" and not getattr(args, "show_matches", False):
                continue
            compare_rows.append(out)
            if out.get("compare_status") != "Match":
                worst = core.worst_ec(worst, core.EC_FAIL)

    if not compare_rows:
        compare_rows.append({
            "host": "ALL",
            "command_status": "OK",
            "component_key": "",
            "compare_status": "AllMatch",
            "version": "",
            "baseline_version": "",
            "baseline_source": baseline_source,
            "error": "no firmware differences found; add --show-matches to print every component",
        })

    if core.ART:
        core.ART.write_run_json("rf-firmware-compare", {"rows": compare_rows, "baseline": baseline_map})
        core.ART.write_run_csv("rf-firmware-compare", compare_rows)
    if getattr(args, "format", "table") == "json":
        _emit(core.print_format("json", {"baseline": baseline_map, "rows": compare_rows}))
    else:
        _emit(core.print_format(getattr(args, "format", "table"), compare_rows))
    return worst


# Command handler for firmware target alias discovery.
def cmd_rf_firmware_targets(args: argparse.Namespace, hosts: List[str]) -> int:
    """List firmware inventory targets with friendly aliases."""
    # Runs one host for cmd_rf_firmware_targets during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            rows = core.rf_firmware_targets(h, args)
            if core.ART:
                core.ART.write_json(h, "rf-firmware-targets.json", rows)
                core.ART.append_event(h, {"event": "rf-firmware-targets", "ok": True, "count": len(rows)})
            if args.format == "json":
                return core.EC_OK, core.print_format("json", {"host": h, "targets": rows}), ""
            return core.EC_OK, core.print_format(args.format, rows), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-firmware-targets", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(args.format, [{"host": h, "ok": False, "error": str(e)}]), ""

    return fanout(args, hosts, worker, args.parallel, op="rf-firmware-targets")


# Command handler for rf firmware update info.
def cmd_rf_firmware_update_info(args: argparse.Namespace, hosts: List[str]) -> int:
    """Show Redfish UpdateService upload/update capabilities for each host."""
    # Runs one host for cmd_rf_firmware_update_info during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            row = core.rf_update_service_info(h, args)
            if core.ART:
                core.ART.write_json(h, "rf-firmware-update-info.json", row)
                core.ART.append_event(h, {"event": "rf-firmware-update-info", "ok": True})
            return core.EC_OK, core.print_format(getattr(args, "format", "table"), [row]), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-firmware-update-info", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(getattr(args, "format", "table"), [{"host": h, "ok": False, "error": str(e)}]), ""


    return fanout(args, hosts, worker, args.parallel, op="rf-firmware-update-info")


# Command handler for non-destructive firmware update preflight.
def cmd_rf_firmware_preflight(args: argparse.Namespace, hosts: List[str]) -> int:
    """Show the exact firmware update plan without flashing anything."""
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            row = core.rf_firmware_preflight(h, args, save_cache=bool(getattr(args, "save_compat", False)))
            ok = str(row.get("command_status", "")).lower() == "ok"
            if core.ART:
                core.ART.write_json(h, "rf-firmware-preflight.json", row)
                core.ART.append_event(h, {"event": "rf-firmware-preflight", "ok": ok})
            return (core.EC_OK if ok else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), [row]), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-firmware-preflight", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(getattr(args, "format", "table"), [{"host": h, "command_status": "Failed", "error": str(e)}]), ""
    return fanout(args, hosts, worker, args.parallel, op="rf-firmware-preflight")


# Command handler for firmware compatibility cache operations.
def cmd_rf_firmware_compat(args: argparse.Namespace, hosts: List[str]) -> int:
    """List, clear, or populate firmware update compatibility cache records."""
    action = str(getattr(args, "compat_cmd", "") or "list").lower()
    if action == "list":
        rows = core.firmware_cache_rows(args)
        host_filter = str(getattr(args, "compat_host", "") or "").strip()
        comp_filter = str(getattr(args, "component", "") or "").strip().lower()
        if host_filter:
            rows = [r for r in rows if str(r.get("host", "")) == host_filter]
        if comp_filter:
            rows = [r for r in rows if str(r.get("component", "")).lower() == comp_filter]
        if not rows:
            rows = [{"command_status": "OK", "cache_file": str(core.firmware_cache_path(args)), "note": "No firmware compatibility records found."}]
        _emit(core.print_format(getattr(args, "format", "table"), rows))
        return core.EC_OK

    if action == "clear":
        if not (getattr(args, "all", False) or getattr(args, "compat_host", "") or getattr(args, "signature_key", "") or getattr(args, "component", "")):
            row = {"command_status": "Failed", "error": "Use --all, --host, --signature-key, or --component so we do not vaporize cache records by accident."}
            _emit(core.print_format(getattr(args, "format", "table"), [row]))
            return core.EC_USAGE
        row = core.firmware_cache_clear(
            args,
            host=str(getattr(args, "compat_host", "") or ""),
            signature_key=str(getattr(args, "signature_key", "") or ""),
            component=str(getattr(args, "component", "") or ""),
            clear_all=bool(getattr(args, "all", False)),
        )
        _emit(core.print_format(getattr(args, "format", "table"), [row]))
        return core.EC_OK

    if action == "probe":
        if not hosts:
            row = {"command_status": "Failed", "error": "compat probe needs -H or --hosts-file"}
            _emit(core.print_format(getattr(args, "format", "table"), [row]))
            return core.EC_USAGE
        def worker(h: str) -> Tuple[int, str, str]:
            try:
                row = core.rf_firmware_preflight(h, args, save_cache=bool(getattr(args, "save", False)))
                row["cache_saved"] = bool(row.get("cache_saved", False))
                ok = str(row.get("command_status", "")).lower() == "ok"
                return (core.EC_OK if ok else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), [row]), ""
            except Exception as e:
                return core.EC_FAIL, core.print_format(getattr(args, "format", "table"), [{"host": h, "command_status": "Failed", "error": str(e)}]), ""
        return fanout(args, hosts, worker, args.parallel, op="rf-firmware-compat-probe")

    row = {"command_status": "Failed", "error": f"Unknown firmware compat action: {action}"}
    _emit(core.print_format(getattr(args, "format", "table"), [row]))
    return core.EC_USAGE


# Lists firmware/Redfish tasks across hosts for update troubleshooting.
def cmd_rf_firmware_task_list(args: argparse.Namespace, hosts: List[str]) -> int:
    """List Redfish TaskService tasks for each host."""
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            rows = core.rf_task_list(h, args)
            if core.ART:
                core.ART.write_json(h, "rf-firmware-task-list.json", rows)
                core.ART.append_event(h, {"event": "rf-firmware-task-list", "ok": True, "count": len(rows)})
            if args.format == "json":
                return core.EC_OK, core.print_format("json", {"host": h, "tasks": rows}), ""
            return core.EC_OK, core.print_format(args.format, rows), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-firmware-task-list", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(args.format, [{"host": h, "ok": False, "error": str(e)}]), ""

    return fanout(args, hosts, worker, args.parallel, op="rf-firmware-task-list")


# Watches a specific task or the newest active task when the BMC does not return a clean URI.
def cmd_rf_firmware_task_watch(args: argparse.Namespace, hosts: List[str]) -> int:
    """Watch one Redfish task per host until completion or timeout."""
    if not getattr(args, "task_uri", "") and not getattr(args, "latest", False):
        row = {"ok": False, "error": "Use --task-uri <uri> or --latest."}
        _emit(core.print_format(getattr(args, "format", "table"), [row]))
        return core.EC_USAGE

    def worker(h: str) -> Tuple[int, str, str]:
        try:
            task_uri = str(getattr(args, "task_uri", "") or "").strip()
            if not task_uri:
                task_uri = core.rf_task_latest_path(h, args)
            res = core.rf_task_wait(
                h,
                args,
                task_uri,
                int(getattr(args, "task_timeout", 1800) or 1800),
                int(getattr(args, "task_interval", 10) or 10),
            )
            if core.ART:
                core.ART.write_json(h, "rf-firmware-task-watch.json", res)
                core.ART.append_event(h, {"event": "rf-firmware-task-watch", "ok": bool(res.get("ok")), "task_path": task_uri})
            rows = [res] if args.format != "json" else res
            return (core.EC_OK if res.get("ok") else core.EC_FAIL), core.print_format(args.format, rows), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-firmware-task-watch", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(args.format, [{"host": h, "ok": False, "error": str(e)}]), ""

    return fanout(args, hosts, worker, args.parallel, op="rf-firmware-task-watch")


# Builds a deterministic default checkpoint path for firmware update runs.
def _default_firmware_checkpoint_path(args: argparse.Namespace) -> str:
    """Create a stable checkpoint filename that avoids cross-image resume accidents."""
    base = str(getattr(args, "file", "") or getattr(args, "image_uri", "") or "image-uri")
    name = Path(base).name or "firmware"
    component = "-".join(sorted(_parse_csv_set(getattr(args, "component", None)) or {"all"}))
    safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in f"{name}-{component}")
    return f"obmc-firmware-update-{safe}.checkpoint.json"


# Command handler for bulk firmware updates.
def cmd_rf_firmware_update(args: argparse.Namespace, hosts: List[str]) -> int:
    """Run firmware update across one or more hosts."""
    if not getattr(args, "dry_run", False) and not getattr(args, "confirm", False):
        row = {
            "command_status": "Failed",
            "error": "Refusing to start firmware update without --confirm. Use --dry-run to inspect target/method first.",
            "example": "rf firmware update --file firmware.zip --dry-run",
        }
        _emit(core.print_format(getattr(args, "format", "table"), [row]))
        return core.EC_USAGE

    if bool(getattr(args, "resume", False)) and bool(getattr(args, "no_checkpoint", False)):
        row = {"command_status": "Failed", "error": "--resume cannot be used with --no-checkpoint"}
        _emit(core.print_format(getattr(args, "format", "table"), [row]))
        return core.EC_USAGE

    progress_enabled = not bool(getattr(args, "no_progress", False)) and (
        bool(getattr(args, "progress", False))
        or len(hosts) > 1
        or bool(getattr(args, "wait_task", False))
        or bool(getattr(args, "bmc_wait_online", False))
    )
    tracker = FirmwareProgressTracker(
        total=len(hosts),
        enabled=progress_enabled,
        interval_s=int(getattr(args, "progress_interval", 5) or 5),
    )
    setattr(args, "_progress_callback", tracker.update)

    checkpoint_path = str(getattr(args, "checkpoint_file", "") or _default_firmware_checkpoint_path(args))
    checkpoint = FirmwareCheckpoint(checkpoint_path, enabled=not bool(getattr(args, "no_checkpoint", False)) and not bool(getattr(args, "dry_run", False)))
    if bool(getattr(args, "reset_checkpoint", False)):
        checkpoint.reset()

    # Runs one host for cmd_rf_firmware_update during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            if bool(getattr(args, "resume", False)) and checkpoint.completed(h):
                tracker.update(h, "checkpoint", "skipped", detail="already completed", done=True, ok=True)
                skipped = {
                    "host": h,
                    "command_status": "Skipped: checkpoint",
                    "checkpoint_status": "completed",
                    "checkpoint_file": str(checkpoint.path),
                }
                return core.EC_OK, core.print_format(getattr(args, "format", "table"), [skipped] if getattr(args, "format", "table") != "json" else skipped), ""

            tracker.update(h, "queued", "starting")
            sol_handle = None
            sol_row: Dict[str, Any] = {}
            try:
                if bool(getattr(args, "watch_sol", False)):
                    # Keep a live serial-console log running alongside the update.
                    if bool(getattr(args, "sol_send_enter", False)):
                        setattr(args, "send_enter", True)
                    if bool(getattr(args, "sol_strip_ansi", False)):
                        setattr(args, "strip_ansi", True)
                    tracker.update(h, "sol", "capture-starting", detail=str(getattr(args, "sol_log_dir", "./sol-logs") or "./sol-logs"))
                    sol_handle = core.sol_start_background_capture(h, args, title="firmware-sol")
                res = core.rf_firmware_update(h, args)
            finally:
                if sol_handle is not None:
                    tracker.update(h, "sol", "capture-stopping", detail=f"post-seconds={int(getattr(args, 'sol_post_seconds', 30) or 0)}")
                    sol_row = core.sol_stop_background_capture(sol_handle, int(getattr(args, "sol_post_seconds", 30) or 0))
            if sol_row:
                res["sol_capture"] = sol_row
                res["sol_log_file"] = sol_row.get("log_file", "")
                res["sol_command_status"] = sol_row.get("command_status", "")
                res["sol_match_count"] = sol_row.get("match_count", 0)
                res["sol_matched_patterns"] = sol_row.get("matched_patterns", "")
                res["sol_first_match"] = sol_row.get("first_match", "")
                if getattr(args, "fail_on_sol_pattern", None) and int(sol_row.get("match_count", 0) or 0) > 0:
                    # The update may have succeeded in Redfish terms, but a watched console panic/error is a real failure.
                    res["ok"] = False
                    res["command_status"] = "Failed"
                    res["error"] = (str(res.get("error", "") or "") + "; " if res.get("error") else "") + "SOL failure pattern matched"
            checkpoint.mark(h, res)
            tracker.update(h, "complete", "OK" if res.get("ok") else "Failed", done=True, ok=bool(res.get("ok")))
            if core.ART:
                core.ART.write_json(h, "rf-firmware-update.json", res)
                core.ART.append_event(h, {"event": "rf-firmware-update", "ok": bool(res.get("ok")), "method": res.get("method", ""), "checkpoint_file": str(checkpoint.path)})
            out_res = core.firmware_update_output_result(res)
            out_res["checkpoint_file"] = str(checkpoint.path) if checkpoint.enabled else ""
            rows = [out_res] if getattr(args, "format", "table") != "json" else out_res
            return (core.EC_OK if res.get("ok") else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), rows), ""
        except Exception as e:
            fail_res = {"host": h, "ok": False, "error": str(e)}
            try:
                if "sol_row" in locals() and sol_row:
                    fail_res["sol_capture"] = sol_row
                    fail_res["sol_log_file"] = sol_row.get("log_file", "")
                    fail_res["sol_command_status"] = sol_row.get("command_status", "")
            except Exception:
                pass
            checkpoint.mark(h, fail_res)
            tracker.update(h, "complete", "Failed", detail=str(e), done=True, ok=False)
            if core.ART:
                core.ART.append_event(h, {"event": "rf-firmware-update", "ok": False, "error": str(e), "checkpoint_file": str(checkpoint.path)})
            out_res = core.firmware_update_output_result(fail_res)
            out_res["checkpoint_file"] = str(checkpoint.path) if checkpoint.enabled else ""
            return core.EC_FAIL, core.print_format(getattr(args, "format", "table"), [out_res] if getattr(args, "format", "table") != "json" else out_res), ""

    rc = fanout(args, hosts, worker, args.parallel, op="rf-firmware-update")
    tracker.print_summary()
    if core.ART and tracker.summary_rows():
        core.ART.write_run_json("rf-firmware-update-progress", {"checkpoint_file": str(checkpoint.path), "hosts": tracker.summary_rows()})
    return rc


# Command handler for rf logs.
def cmd_rf_logs(args: argparse.Namespace, hosts: List[str]) -> int:
    # Runs one host for cmd_rf_logs during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            logs = core.rf_logs(h, args)
            if core.ART:
                core.ART.write_json(h, "rf-logs.json", logs)
                core.ART.append_event(h, {"event": "rf-logs", "ok": True})
            if args.format == "json":
                return core.EC_OK, core.print_format("json", {"host": h, "logs": logs}), ""
            rows = [{"host": h, **x} for x in logs]
            return core.EC_OK, core.print_format(args.format, rows), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-logs", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(args.format, [{"host": h, "ok": False, "error": str(e)}]), ""

    return fanout(args, hosts, worker, args.parallel, op="rf")


# Command handler for rf collect.
def cmd_rf_collect(args: argparse.Namespace, hosts: List[str]) -> int:
    """Do the 'give me everything useful' Redfish sweep.

    why: when you're building 10 boxes, you want one button that leaves a tidy evidence folder.
    """

    inc_th = bool(getattr(args, "with_thermal", False) or getattr(args, "all", False))
    inc_pw = bool(getattr(args, "with_power", False) or getattr(args, "all", False))
    want_summary = bool(getattr(args, "summary", False) or getattr(args, "counts_only", False) or getattr(args, "expect", None))
    consolidated = bool(getattr(args, "consolidated", False))
    totals_row = bool(getattr(args, "totals_row", False))
    json_array = bool(getattr(args, "json_array", False))

    # Runs one host without leaking extra details to callers.
    def one_host(h: str) -> Tuple[int, Dict[str, Any]]:
        row: Dict[str, Any] = {"host": h}
        rc = core.EC_OK
        err_msgs: List[str] = []

        try:
            if not getattr(args, "skip_info", False):
                info = core.rf_info(h, args)
                if core.ART:
                    core.ART.write_json(h, "rf-info.json", info)
                    core.ART.append_event(h, {"event": "rf-info", "ok": True})
                row["info_ok"] = True
            else:
                row["info_ok"] = "skipped"
        except Exception as e:
            row["info_ok"] = False
            row["info_err"] = str(e)
            err_msgs.append(f"info: {e}")
            rc = core.worst_ec(rc, core.EC_FAIL)

        try:
            if not getattr(args, "skip_firmware", False):
                inv = core.rf_inventory(h, args)
                if core.ART:
                    core.ART.write_json(h, "rf-firmware-list.json", inv)
                    core.ART.append_event(h, {"event": "rf-firmware-list", "ok": True})
                row["firmware_ok"] = True
                row["firmware_items"] = len(inv) if isinstance(inv, list) else ""
            else:
                row["firmware_ok"] = "skipped"
        except Exception as e:
            row["firmware_ok"] = False
            row["firmware_err"] = str(e)
            err_msgs.append(f"firmware: {e}")
            rc = core.worst_ec(rc, core.EC_FAIL)

        try:
            if not getattr(args, "skip_logs", False):
                logs = core.rf_logs(h, args)
                if core.ART:
                    core.ART.write_json(h, "rf-logs.json", logs)
                    core.ART.append_event(h, {"event": "rf-logs", "ok": True})
                row["logs_ok"] = True
                row["log_items"] = len(logs) if isinstance(logs, list) else ""
            else:
                row["logs_ok"] = "skipped"
        except Exception as e:
            row["logs_ok"] = False
            row["logs_err"] = str(e)
            err_msgs.append(f"logs: {e}")
            rc = core.worst_ec(rc, core.EC_FAIL)

        try:
            if not getattr(args, "skip_hardware", False):
                rows_all = core.rf_hardware_flat(h, args, inc_th, inc_pw)
                if core.ART:
                    core.save_hardware_artifacts(h, rows_all)
                    core.ART.append_event(h, {"event": "rf-hardware", "ok": True})
                counts = core.hardware_counts(rows_all)
                row["cpu"] = counts.get("cpu", "")
                row["dimm"] = counts.get("dimm", "")
                row["total_memory_gib"] = core.dimm_total_memory_gib(rows_all)
                row["nic"] = counts.get("nic", "")
                row["drive"] = counts.get("drive", "")
                if want_summary:
                    row["hw_summary"] = True
                else:
                    row["hw_items"] = len(rows_all)
                row["hardware_ok"] = True
            else:
                row["hardware_ok"] = "skipped"
        except Exception as e:
            row["hardware_ok"] = False
            row["hardware_err"] = str(e)
            err_msgs.append(f"hardware: {e}")
            rc = core.worst_ec(rc, core.EC_FAIL)

        row["ok"] = (rc == core.EC_OK)
        if err_msgs:
            row["errors"] = "; ".join(err_msgs)

        return rc, row


    if consolidated:
        rows: List[Dict[str, Any]] = []
        worst = core.EC_OK
        t0 = time.time()

        try:
            with ThreadPoolExecutor(max_workers=max(1, int(args.parallel))) as ex:
                fut_map = {ex.submit(one_host, h): h for h in hosts}
                for fut in as_completed(fut_map):
                    rc, row = fut.result()
                    rows.append(row)
                    worst = core.worst_ec(worst, rc)
        except KeyboardInterrupt:
            if core.ART:
                core.ART.append_run_event({"event": "interrupt", "ok": False, "command": "rf-collect"})
            return core.EC_INT

        rows.sort(key=lambda r: str(r.get("host", "")))

        if totals_row:
            # Renders to int without leaking extra details to callers.
            def _to_int(v: Any) -> int:
                try:
                    if v is None or v == "":
                        return 0
                    return int(str(v).strip())
                except Exception:
                    return 0

            totals: Dict[str, Any] = {"host": "TOTALS", "ok": ""}
            for f in ["cpu", "dimm", "nic", "drive", "firmware_items", "log_items"]:
                totals[f] = sum(_to_int(r.get(f)) for r in rows)

            for okf in ["info_ok", "firmware_ok", "logs_ok", "hardware_ok"]:
                totals[okf] = sum(1 for r in rows if r.get(okf) is True)

            rows.append(totals)


        if args.format == "json" and not json_array:
            for r in rows:
                _emit(json.dumps(r))
        else:
            _emit(core.print_format(args.format, rows))

        if core.ART:
            core.ART.write_run_json("rf-collect-summary", {"rows": rows, "duration_s": round(time.time() - t0, 3)})
            core.ART.write_run_csv("rf-collect-summary", rows)

        return worst


    # Runs one host for cmd_rf_collect during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        rc, row = one_host(h)
        if args.format == "json":
            return rc, core.print_format("json", {"host": h, "result": row}), ""
        return rc, core.print_format(args.format, [row]), ""

    return fanout(args, hosts, worker, args.parallel, op="rf-collect")

# Picks a simple OK/Warning/Failed aggregate status from collected rows.
def _status_rank(value: Any) -> int:
    """Score status cells so the health bundle can pick the worst one."""
    text = str(value or "").strip().lower()
    if text in {"failed", "fail", "critical", "error", "false", "0"}:
        return 3
    if text in {"warning", "degraded"}:
        return 2
    if text in {"ok", "success", "true", "1", "enabled", "on"}:
        return 1
    return 0


# Turns a status rank back into the label used by tables.
def _rank_label(rank: int) -> str:
    """Convert worst-status rank into a user-facing label."""
    if rank >= 3:
        return "Failed"
    if rank == 2:
        return "Warning"
    return "OK"


# Writes one text report for a host health bundle.
def _write_health_text(path: Path, row: Dict[str, Any], details: Dict[str, Any]) -> None:
    """Write a compact per-host health report humans can skim."""
    lines = [
        f"Host: {row.get('host','')}",
        f"Status: {row.get('health_status','')}",
        f"BMC: {row.get('bmc_status','')}",
        f"Manager FW: {row.get('manager_fw','')}",
        f"BIOS: {row.get('bios_version','')}",
        f"Power: {row.get('host_power_state','')}",
        f"Hardware: {row.get('hardware_check_status','')}",
        f"Counts: cpu={row.get('cpu_count','')} dimm={row.get('dimm_count','')} drive={row.get('drive_count','')} nic={row.get('nic_count','')} fan={row.get('fan_count','')} psu={row.get('psu_count','')} temp={row.get('temp_count','')}",
        f"Errors: {row.get('error','') or 'none'}",
        "",
    ]
    for key in ("hardware_health_rows", "firmware", "logs", "sol", "kvm"):
        if key in details:
            lines.append(f"[{key}]")
            try:
                lines.append(json.dumps(details[key], indent=2, sort_keys=True))
            except Exception:
                lines.append(str(details[key]))
            lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")


# Command handler for rf health.
def cmd_rf_health(args: argparse.Namespace, hosts: List[str]) -> int:
    """Run the one-pass Redfish health bundle summary.

    why: this is the 'are these boxes sane?' command. It avoids making the user
    stitch together rf info, firmware summary, power state, and hardware checks by hand.
    """
    out_dir = Path(str(getattr(args, "output_dir", "") or "")).expanduser() if getattr(args, "output_dir", "") else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "per-host").mkdir(parents=True, exist_ok=True)

    summary_rows: List[Dict[str, Any]] = []
    details_by_host: Dict[str, Dict[str, Any]] = {}
    lock = threading.Lock()

    # Runs one host for cmd_rf_health during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        row: Dict[str, Any] = {"host": h, "command_status": "OK", "health_status": "OK", "error": ""}
        details: Dict[str, Any] = {}
        errors: List[str] = []
        worst = 1

        try:
            if not getattr(args, "skip_info", False):
                info = core.rf_info(h, args)
                details["info"] = info
                mgr = info.get("Manager", {}) if isinstance(info.get("Manager"), dict) else {}
                root = info.get("ServiceRoot", {}) if isinstance(info.get("ServiceRoot"), dict) else {}
                row["bmc_status"] = "OK"
                row["manager_fw"] = mgr.get("FirmwareVersion", "")
                row["manager_model"] = mgr.get("Model", "")
                row["redfish_version"] = root.get("RedfishVersion", "")
            else:
                row["bmc_status"] = "Skipped"
        except Exception as e:
            row["bmc_status"] = "Failed"
            errors.append(f"info: {e}")
            worst = max(worst, 3)

        try:
            if not getattr(args, "skip_power", False):
                power = core.rf_power_state(h, args)
                details["power"] = power
                row["host_power_state"] = power.get("host_power_state") or power.get("PowerState") or power.get("state") or ""
                pstatus = power.get("command_status") or ("OK" if power.get("ok") is True else "")
                worst = max(worst, _status_rank(pstatus))
            else:
                row["host_power_state"] = "Skipped"
        except Exception as e:
            row["host_power_state"] = "Failed"
            errors.append(f"power: {e}")
            worst = max(worst, 3)

        try:
            if not getattr(args, "skip_firmware", False):
                fw_rows = _firmware_snapshot_for_host(h, args)
                details["firmware"] = fw_rows
                failed, warning = _count_bad_firmware(fw_rows)
                row["firmware_count"] = len(fw_rows)
                row["firmware_failed_count"] = failed
                row["firmware_warning_count"] = warning
                row["bmc_version"] = _pick_fw_version(fw_rows, ["bmc", "manager"])
                row["bios_version"] = _pick_fw_version(fw_rows, ["bios", "host-bios", "host"])
                if failed:
                    worst = max(worst, 3)
                elif warning:
                    worst = max(worst, 2)
            else:
                row["firmware_count"] = "Skipped"
        except Exception as e:
            errors.append(f"firmware: {e}")
            row["firmware_count"] = "Failed"
            worst = max(worst, 3)

        try:
            if not getattr(args, "skip_hardware", False):
                hw_rows = core.rf_hardware_flat(h, args, include_thermal=True, include_power=True)
                details["hardware"] = hw_rows
                hrows = core.hardware_health_check_rows(
                    h,
                    hw_rows,
                    expected_fans=getattr(args, "expect_fans", None),
                    fan_min_rpm=getattr(args, "fan_min_rpm", 0),
                    expect_psus=getattr(args, "expect_psus", None),
                    temp_max_c=getattr(args, "temp_max_c", 0),
                    fail_on_warning=bool(getattr(args, "hardware_fail_on_warning", False)),
                )
                details["hardware_health_rows"] = hrows
                overall = hrows[0] if hrows else {}
                counts = core.hardware_counts(hw_rows)
                row["hardware_check_status"] = overall.get("hardware_check_status", "")
                row["failed_count"] = overall.get("failed_count", "")
                row["warning_count"] = overall.get("warning_count", "")
                row["cpu_count"] = counts.get("cpu", 0)
                row["dimm_count"] = counts.get("dimm", 0)
                row["total_memory_gib"] = core.dimm_total_memory_gib(hw_rows)
                row["drive_count"] = counts.get("drive", 0)
                row["nic_count"] = counts.get("nic", 0)
                row["fan_count"] = counts.get("fan", 0)
                row["psu_count"] = counts.get("psu", 0)
                row["temp_count"] = counts.get("temp", 0)
                worst = max(worst, _status_rank(overall.get("hardware_check_status")))
            else:
                row["hardware_check_status"] = "Skipped"
        except Exception as e:
            row["hardware_check_status"] = "Failed"
            errors.append(f"hardware: {e}")
            worst = max(worst, 3)

        try:
            if getattr(args, "include_logs", False):
                logs = core.rf_logs(h, args)
                details["logs"] = logs
                row["log_count"] = len(logs) if isinstance(logs, list) else ""
                sev = [str(x.get("Severity", "")) for x in logs if isinstance(x, dict)] if isinstance(logs, list) else []
                row["critical_log_count"] = sum(1 for x in sev if x.lower() in {"critical", "fatal"})
                if int(row.get("critical_log_count") or 0) > 0:
                    worst = max(worst, 2)
        except Exception as e:
            errors.append(f"logs: {e}")
            row["log_count"] = "Failed"
            worst = max(worst, 2)

        try:
            if getattr(args, "include_console", False):
                local_args = argparse.Namespace(**vars(args))
                if not hasattr(local_args, "port_timeout"):
                    local_args.port_timeout = 2
                if not hasattr(local_args, "try_auth"):
                    local_args.try_auth = False
                sol = core.sol_probe(h, local_args)
                details["sol"] = sol
                row["sol_status"] = sol.get("command_status", "")
                row["sol_method"] = sol.get("recommended_method", "")
                worst = max(worst, _status_rank(sol.get("command_status")))
        except Exception as e:
            row["sol_status"] = "Failed"
            errors.append(f"sol: {e}")
            worst = max(worst, 2)

        try:
            if getattr(args, "include_kvm", False):
                kvm_rows = core.kvm_info(h, args)
                details["kvm"] = kvm_rows
                candidates = [r for r in kvm_rows if str(r.get("kvm_status", "")).lower() in {"candidate", "authrequired", "info", "unknown"}]
                row["kvm_status"] = "OK" if candidates else "Missing"
                row["kvm_candidates"] = len(candidates)
        except Exception as e:
            row["kvm_status"] = "Failed"
            errors.append(f"kvm: {e}")
            worst = max(worst, 2)

        if errors:
            row["error"] = "; ".join(errors)
        row["health_status"] = _rank_label(worst if not errors else max(worst, 3 if any(x.startswith(("info:", "firmware:", "hardware:", "power:")) for x in errors) else worst))
        row["command_status"] = row["health_status"]
        if out_dir:
            host_dir = out_dir / "per-host"
            safe_host = core.sanitize(h)
            details_path = host_dir / f"{safe_host}.json"
            text_path = host_dir / f"{safe_host}.txt"
            details_path.write_text(json.dumps({"summary": row, **details}, indent=2, sort_keys=True), encoding="utf-8")
            _write_health_text(text_path, row, details)
            row["bundle_json"] = str(details_path)
            row["bundle_text"] = str(text_path)
        with lock:
            summary_rows.append(dict(row))
            details_by_host[h] = details
        rc = core.EC_OK if row.get("health_status") == "OK" else core.EC_FAIL if row.get("health_status") == "Failed" else core.EC_PARTIAL
        if core.ART:
            core.ART.write_json(h, "rf-health.json", {"summary": row, **details})
            core.ART.append_event(h, {"event": "rf-health", "ok": rc == core.EC_OK, "status": row.get("health_status")})
        if args.format == "json":
            return rc, core.print_format("json", {"host": h, "summary": row, "details": details}), ""
        return rc, core.print_format(args.format, [row]), ""

    rc = fanout(args, hosts, worker, args.parallel, op="rf-health")
    if out_dir:
        summary_rows.sort(key=lambda r: str(r.get("host", "")))
        import csv
        (out_dir / "summary.json").write_text(json.dumps(summary_rows, indent=2, sort_keys=True), encoding="utf-8")
        if summary_rows:
            headers = []
            for r in summary_rows:
                headers = _extend_headers(headers, list(r.keys()))
            headers, cooked = core.auto_hide_empty_columns(headers, summary_rows)
            with (out_dir / "summary.csv").open("w", newline="", encoding="utf-8") as f:
                w = csv.DictWriter(f, fieldnames=headers)
                w.writeheader()
                for r in cooked:
                    w.writerow({h: r.get(h, "") for h in headers})
        (out_dir / "README.txt").write_text("rf health bundle\n\nsummary.csv and summary.json contain one row per host. per-host/ contains detailed JSON and skim-friendly text reports.\n", encoding="utf-8")
    return rc


# Checks dimm socket counts without leaking extra details to callers.
def _dimm_socket_counts(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {"p0": 0, "p1": 0, "unknown": 0}
    for r in rows:
        if str(r.get("category", "")).lower() != "dimm":
            continue
        sock = str(r.get("Socket") or "").strip()
        loc = (str(r.get("DeviceLocator") or "") + " " + str(r.get("Id") or "")).lower()

        if sock in ("0", "p0", "cpu0", "socket0"):
            counts["p0"] += 1
        elif sock in ("1", "p1", "cpu1", "socket1"):
            counts["p1"] += 1
        elif "p0" in loc or "cpu0" in loc or "socket0" in loc:
            counts["p0"] += 1
        elif "p1" in loc or "cpu1" in loc or "socket1" in loc:
            counts["p1"] += 1
        else:
            counts["unknown"] += 1
    return counts


# Command handler for rf hardware.
def cmd_rf_hardware(args: argparse.Namespace, hosts: List[str]) -> int:
    """Hardware inventory via Redfish.

    why: this is the 'what parts are in the box?' command so builds + RMA triage go faster.
    """
    _apply_hw_mode(args)

    inc_th = bool(getattr(args, "with_thermal", False) or getattr(args, "all", False))
    inc_pw = bool(getattr(args, "with_power", False) or getattr(args, "all", False))

    only_set = {s.strip().lower() for s in _parse_csv_set(getattr(args, "only", None)) if s.strip()}
    id_set = _parse_csv_set(getattr(args, "id", None))
    needles = [s.strip() for s in (getattr(args, "match", None) or []) if str(s).strip()]
    exp = _parse_expect(getattr(args, "expect", None))

    combined_hw_rows: List[Dict[str, Any]] = []
    combined_lock = threading.Lock()

    # Runs cats for summary without leaking extra details to callers.
    def _cats_for_summary(counts: Dict[str, int]) -> List[str]:
        if only_set:
            return sorted({c for c in only_set if c in counts or c in exp})
        return sorted(set(counts.keys()) | set(exp.keys()))

    # Runs one host for cmd_rf_hardware during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            rows_all = core.rf_hardware_flat(h, args, inc_th, inc_pw)


            rows_view = rows_all
            if only_set:
                rows_view = [r for r in rows_view if str(r.get("category", "")).lower() in only_set]
            if id_set or needles:
                rows_view = [r for r in rows_view if _row_matches(r, id_set, needles)]

            fan_mode = str(getattr(args, "mode", "") or "").lower() == "fans" or (only_set == {"fan"} and inc_th)
            if fan_mode:
                fan_rows = [r for r in rows_view if str(r.get("category", "")).lower() == "fan"]
                summary_row = core.fan_check_summary_row(
                    h,
                    fan_rows,
                    expected_fans=getattr(args, "expect_fans", None),
                    min_rpm=getattr(args, "fan_min_rpm", 0),
                    fail_on_warning=bool(getattr(args, "fan_fail_on_warning", False)),
                )
                detail_rows = core.fan_check_rows_for_tabular(
                    h,
                    fan_rows,
                    min_rpm=getattr(args, "fan_min_rpm", 0),
                    fail_on_warning=bool(getattr(args, "fan_fail_on_warning", False)),
                )
                fan_out_rows = [summary_row] if bool(getattr(args, "counts_only", False) or getattr(args, "fan_summary_only", False)) else [summary_row] + detail_rows
                saved = core.save_hardware_artifacts(h, rows_all)
                if core.ART:
                    core.ART.write_json(h, "rf-fan-check.json", {"summary": summary_row, "rows": detail_rows, "saved": saved})
                    core.ART.append_event(h, {"event": "rf-fan-check", "ok": summary_row.get("command_status") == "OK", "summary": summary_row})
                rc = core.EC_OK if str(summary_row.get("command_status", "")).lower() == "ok" else core.EC_FAIL
                if args.format == "json":
                    payload = {"host": h, "summary": summary_row, "rows": detail_rows, "saved": saved}
                    return rc, core.print_format("json", payload), ""
                return rc, core.print_format(args.format, fan_out_rows), ""

            psu_mode = str(getattr(args, "mode", "") or "").lower() == "psus" or (only_set == {"psu"} and inc_pw)
            if psu_mode:
                psu_rows = [r for r in rows_view if str(r.get("category", "")).lower() == "psu"]
                summary_row = core.psu_check_summary_row(
                    h,
                    psu_rows,
                    expected_psus=getattr(args, "expect_psus", None),
                    fail_on_warning=bool(getattr(args, "psu_fail_on_warning", False)),
                )
                detail_rows = core.psu_check_rows_for_tabular(
                    h,
                    psu_rows,
                    fail_on_warning=bool(getattr(args, "psu_fail_on_warning", False)),
                )
                psu_out_rows = [summary_row] if bool(getattr(args, "counts_only", False) or getattr(args, "psu_summary_only", False)) else [summary_row] + detail_rows
                saved = core.save_hardware_artifacts(h, rows_all)
                if core.ART:
                    core.ART.write_json(h, "rf-psu-check.json", {"summary": summary_row, "rows": detail_rows, "saved": saved})
                    core.ART.append_event(h, {"event": "rf-psu-check", "ok": summary_row.get("command_status") == "OK", "summary": summary_row})
                rc = core.EC_OK if str(summary_row.get("command_status", "")).lower() == "ok" else core.EC_FAIL
                if args.format == "json":
                    payload = {"host": h, "summary": summary_row, "rows": detail_rows, "saved": saved}
                    return rc, core.print_format("json", payload), ""
                return rc, core.print_format(args.format, psu_out_rows), ""

            temp_mode = str(getattr(args, "mode", "") or "").lower() == "temps" or (only_set == {"temp"} and inc_th)
            if temp_mode:
                temp_rows = [r for r in rows_view if str(r.get("category", "")).lower() == "temp"]
                summary_row = core.temp_check_summary_row(
                    h,
                    temp_rows,
                    temp_max_c=getattr(args, "temp_max_c", 0),
                    fail_on_warning=bool(getattr(args, "temp_fail_on_warning", False)),
                )
                detail_rows = core.temp_check_rows_for_tabular(
                    h,
                    temp_rows,
                    temp_max_c=getattr(args, "temp_max_c", 0),
                    fail_on_warning=bool(getattr(args, "temp_fail_on_warning", False)),
                )
                temp_out_rows = [summary_row] if bool(getattr(args, "counts_only", False) or getattr(args, "temp_summary_only", False)) else [summary_row] + detail_rows
                saved = core.save_hardware_artifacts(h, rows_all)
                if core.ART:
                    core.ART.write_json(h, "rf-temp-check.json", {"summary": summary_row, "rows": detail_rows, "saved": saved})
                    core.ART.append_event(h, {"event": "rf-temp-check", "ok": summary_row.get("command_status") == "OK", "summary": summary_row})
                rc = core.EC_OK if str(summary_row.get("command_status", "")).lower() == "ok" else core.EC_FAIL
                if args.format == "json":
                    payload = {"host": h, "summary": summary_row, "rows": detail_rows, "saved": saved}
                    return rc, core.print_format("json", payload), ""
                return rc, core.print_format(args.format, temp_out_rows), ""

            health_mode = bool(getattr(args, "hardware_health_check", False)) or str(getattr(args, "mode", "") or "").lower() == "health-check"
            if health_mode:
                health_rows = core.hardware_health_check_rows(
                    h,
                    rows_all,
                    expected_fans=getattr(args, "expect_fans", None),
                    fan_min_rpm=getattr(args, "fan_min_rpm", 0),
                    expect_psus=getattr(args, "expect_psus", None),
                    temp_max_c=getattr(args, "temp_max_c", 0),
                    fail_on_warning=bool(getattr(args, "hardware_fail_on_warning", False)),
                )
                out_rows = [health_rows[0]] if bool(getattr(args, "counts_only", False)) else health_rows
                saved = core.save_hardware_artifacts(h, rows_all)
                if core.ART:
                    core.ART.write_json(h, "rf-hardware-health-check.json", {"rows": health_rows, "saved": saved})
                    core.ART.append_event(h, {"event": "rf-hardware-health-check", "ok": health_rows[0].get("command_status") == "OK", "summary": health_rows[0]})
                rc = core.EC_OK if str(health_rows[0].get("command_status", "")).lower() == "ok" else core.EC_FAIL
                if args.format == "json":
                    payload = {"host": h, "summary": health_rows[0], "rows": health_rows[1:], "saved": saved}
                    return rc, core.print_format("json", payload), ""
                return rc, core.print_format(args.format, out_rows), ""


            counts_all = core.hardware_counts(rows_all)
            counts_view = core.hardware_counts(rows_view)
            dimm_socks = _dimm_socket_counts(rows_all)
            total_memory_gib_all = core.dimm_total_memory_gib(rows_all)
            total_memory_gib_view = core.dimm_total_memory_gib(rows_view)

            if bool(getattr(args, "hardware_summary", False)):
                summary_row = core.hardware_summary_row(h, rows_all)
                if args.format == "json":
                    return core.EC_OK, core.print_format("json", summary_row), ""
                return core.EC_OK, core.print_format(args.format, [summary_row]), ""

            cats = _cats_for_summary(counts_view)
            summary_rows: List[Dict[str, Any]] = []
            for c in cats:
                row = {
                    "host": h,
                    "category": c,
                    "count": counts_view.get(c, 0),
                    "expected": exp.get(c, ""),
                    "ok": ((counts_view.get(c, 0) == exp.get(c)) if c in exp else ""),
                }
                if c == "dimm":
                    row["p0_dimms"] = dimm_socks.get("p0", "")
                    row["p1_dimms"] = dimm_socks.get("p1", "")
                    row["unknown_dimms"] = dimm_socks.get("unknown", "")
                    row["total_memory_gib"] = total_memory_gib_view
                summary_rows.append(row)

            hw_rows_tab = core.hw_rows_for_tabular(h, rows_view, dimm_full_info=bool(getattr(args, "full_info", False)))
            if len(hosts) > 1:
                with combined_lock:
                    combined_hw_rows.extend(hw_rows_tab)

            saved = core.save_hardware_artifacts(h, rows_all)

            if core.ART:
                core.ART.write_json(h, "rf-hardware.json", {"counts": counts_all, "rows": rows_all})
                core.ART.append_event(h, {"event": "rf-hardware", "ok": True, "counts": counts_all})


            if args.format == "json":
                payload = {
                    "host": h,
                    "counts": counts_view,
                    "counts_all": counts_all,
                    "total_memory_gib": total_memory_gib_view,
                    "total_memory_gib_all": total_memory_gib_all,
                    "expected": exp,
                    "summary": summary_rows,
                    "rows": ([] if getattr(args, "counts_only", False) else (rows_view if getattr(args, "full_info", False) else hw_rows_tab)),
                    "saved": saved,
                }
                return core.EC_OK, core.print_format("json", payload), ""

            parts: List[str] = []

            show_summary = bool(getattr(args, "summary", False) or exp or getattr(args, "counts_only", False))
            counts_only = bool(getattr(args, "counts_only", False))


            if not counts_only:
                parts.append(core.print_format(args.format, hw_rows_tab))

            if show_summary:

                if args.format == "csv" and not counts_only:
                    pass
                else:
                    parts.append(core.print_format(args.format, summary_rows))

            show_artifact_row = bool(saved) and str(getattr(args, "view", "full") or "full").lower() in {"", "full", "all"}
            if show_artifact_row:
                if args.format == "table":
                    parts.append("")
                parts.append(core.print_format(args.format, [{"host": h, **saved}]))


            joiner = "\n\n" if args.format == "table" else "\n"
            return core.EC_OK, joiner.join([p for p in parts if p != ""]), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-hardware", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(args.format, [{"host": h, "ok": False, "error": str(e)}]), ""

    rc = fanout(args, hosts, worker, args.parallel, op="rf-hardware")


    if core.ART and len(hosts) > 1 and combined_hw_rows:
        combined_hw_rows.sort(
            key=lambda r: (str(r.get("Hostname", "")), str(r.get("category", "")), str(r.get("Id", "")))
        )
        core.ART.write_run_csv("hardware-all", combined_hw_rows)

    return rc


# Command handler for fetch.
def cmd_fetch(args: argparse.Namespace) -> int:
    """Fetch a file into the local cache.

    why: firmware blobs and config dumps tend to live in random places. this keeps
         "grab that file" reproducible and puts it under the same cache dir rules.
    """
    try:
        out = core.fetch_source(args, args.source, args.alias, args.sha256, args.out_dir)
        _emit(core.print_format(args.format, [out]))
        return core.EC_OK if out.get("ok") else core.EC_FAIL
    except Exception as e:
        _emit(core.print_format(args.format, [{"ok": False, "error": str(e)}]))
        return core.EC_FAIL


# Command handler for plan create.
def cmd_plan_create(args: argparse.Namespace) -> int:
    out_path = Path(args.out) if getattr(args, "out", None) else Path("examples/plan-new.json")
    name = input("Plan name (example: bmc-triage): ").strip() or "plan"
    plan: Dict[str, Any] = {"name": name, "steps": []}

    print("\nInteractive plan creator")
    print("  - Keep it simple. Add steps in the order you want them to run.")
    print("  - Use plan validate after if you want a second set of eyes.\n")

    while True:
        print("Add step: 1) rf-info  2) rf-firmware-list  3) rf-logs  4) rf-hardware  5) fetch  6) rf-boot-order  7) cmd-snap  d) done")
        ch = input("Selection: ").strip().lower()

        if ch in ("d", "done", "q", "quit"):
            break

        if ch == "1":
            plan["steps"].append({"action": "rf-info"})
            continue

        if ch == "2":
            plan["steps"].append({"action": "rf-firmware-list"})
            continue

        if ch == "3":
            plan["steps"].append({"action": "rf-logs"})
            continue

        if ch == "4":
            th = input("  include thermal? [Y/n]: ").strip().lower()
            pw = input("  include power? [Y/n]: ").strip().lower()
            plan["steps"].append(
                {
                    "action": "rf-hardware",
                    "with_thermal": th in ("", "y", "yes"),
                    "with_power": pw in ("", "y", "yes"),
                }
            )
            continue

        if ch == "5":
            source = input("  source (url or local path): ").strip()
            alias = input("  alias (filename to store under artifacts): ").strip() or "fw.bin"
            sha = input("  sha256 (optional): ").strip()
            out_dir = input("  out_dir (optional, default plan/artifacts): ").strip()
            step: Dict[str, Any] = {"action": "fetch", "source": source, "alias": alias}
            if sha:
                step["sha256"] = sha
            if out_dir:
                step["out_dir"] = out_dir
            plan["steps"].append(step)
            continue

        if ch == "6":
            match = input("  match string (example: M.2 or NVMe): ").strip() or "M.2"
            plan["steps"].append({"action": "rf-boot-order", "set_first_match": match})
            continue

        if ch == "7":
            title = input("  title for combined screenshot (optional): ").strip() or "cmd-snap"
            cmds_list: List[str] = []
            while True:
                cmd = input("  linux cmd to run on BMC (blank to finish): ").strip()
                if not cmd:
                    break
                cmds_list.append(cmd)
                more = input("  add another command? [y/N]: ").strip().lower()
                if more not in ("y", "yes"):
                    break

            if not cmds_list:
                print("  no commands entered; skipping\n")
            else:
                ie = input("  ignore errors (still screenshot everything)? [y/N]: ").strip().lower() in ("y","yes")
                ss = input("  single SSH session? [Y/n]: ").strip().lower() not in ("n","no")
                plan["steps"].append({"action": "cmd-snap", "cmds": cmds_list, "title": title, "ignore_errors": ie, "single_session": ss})
            continue

        print("Unknown selection.\n")

    ok, errs = orch.validate_plan(plan)
    if not ok:
        print("Plan validation warnings (still writing plan so you can fix it):")
        for e in errs:
            print(" -", e)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    if core.ART:
        core.ART.write_run_json("plan-created", {"path": str(out_path), "plan": plan})

    _emit(f"Wrote plan: {out_path}")
    return core.EC_OK


# Command handler for plan apply.
def cmd_plan_apply(args: argparse.Namespace) -> int:
    hosts = orch.read_hosts(args)
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    policy = json.loads(Path(args.policy).read_text(encoding="utf-8")) if getattr(args, "policy", None) else None
    return orch.run_apply(hosts, args, plan, policy)


# Command handler for plan validate.
def cmd_plan_validate(args: argparse.Namespace) -> int:
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))
    ok, errs = orch.validate_plan(plan)

    pok, perrs = True, []
    if args.policy:
        policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
        pok, perrs = orch.validate_policy(policy)

    if args.format == "json":
        _emit(core.print_format("json", {"plan_ok": ok, "plan_errors": errs, "policy_ok": pok, "policy_errors": perrs}))
    else:
        _emit(core.print_format(args.format, [{"plan_ok": ok, "plan_errors": "; ".join(errs), "policy_ok": pok, "policy_errors": "; ".join(perrs)}]))

    return core.EC_OK if ok and pok else core.EC_VALID


# Applies truncate without leaking extra details to callers.
def _truncate(s: str, max_len: int) -> str:
    """Truncate a string for table display.

    why: tables are for eyeballs. if you want the whole thing, use --cmd-full or --format json.
    """
    if max_len <= 0:
        return s
    if len(s) <= max_len:
        return s
    return s[: max_len - 1] + "…"


# Command handler for plan actions list.
def cmd_plan_actions_list(args: argparse.Namespace) -> int:
    rows = orch.list_actions(prog=args.prog)
    _emit(core.print_format(args.format, rows))
    return core.EC_OK


# Command handler for plan actions show.
def cmd_plan_actions_show(args: argparse.Namespace) -> int:
    defs = {r["action"]: r for r in orch.list_actions(prog=args.prog)}
    a = getattr(args, "action", "") or ""
    if a not in defs:
        _emit(core.print_format(args.format, [{"ok": False, "error": f"Unknown action: {a!r}"}]))
        return core.EC_VALID

    row = defs[a]

    skel: Dict[str, Any] = {"action": a}
    for k in str(row.get("required") or "").split(","):
        k = k.strip()
        if k:
            skel[k] = f"<{k}>"
    for k in str(row.get("optional") or "").split(","):
        k = k.strip()
        if k and k not in skel:
            skel[k] = "(optional)"

    payload = {"action": a, "desc": row.get("desc"), "required": row.get("required"), "optional": row.get("optional"), "manual": row.get("manual"), "example_step": skel}

    if args.format == "json":
        _emit(core.print_format("json", payload))
    else:
        _emit(core.print_format(args.format, [payload]))
    return core.EC_OK


# Command handler for plan render.
def cmd_plan_render(args: argparse.Namespace) -> int:
    plan = json.loads(Path(args.plan).read_text(encoding="utf-8"))


    if getattr(args, "hosts", None) or getattr(args, "hosts_file", None):
        hosts = orch.read_hosts(args)
    else:
        hosts = [orch.HostIdentity(host="bmc01.example.net", serial=None)]

    rendered = orch.render_plan_for_hosts(hosts, plan, prog=args.prog)


    rows: List[Dict[str, Any]] = []
    for h in rendered.get("hosts", []) or []:
        host = h.get("host", "")
        for st in h.get("steps", []) or []:
            cmd = str(st.get("manual_cmd") or "")
            if args.format == "table" and not getattr(args, "cmd_full", False):
                cmd = _truncate(cmd, int(getattr(args, "cmd_max", 120) or 120))
            rows.append({"host": host, "step": st.get("_index"), "action": st.get("action"), "valid": st.get("valid"), "manual_cmd": cmd})

    if args.format == "json":
        _emit(core.print_format("json", rendered))
    else:
        _emit(core.print_format(args.format, rows))

    if core.ART:
        core.ART.write_run_json("plan-render", rendered)
        core.ART.write_run_csv("plan-render", rows)

    return core.EC_OK




# Builds a best-effort action-key Namespace from raw command tokens.
def _config_action_namespace(tokens: List[str], parent_args: argparse.Namespace) -> argparse.Namespace:
    """Infer output action key from command tokens without executing the command."""
    ns = argparse.Namespace(cmd="", rf_cmd="", fw_cmd="", task_cmd="", power_cmd="", bmc_cmd="", identify_cmd="", boot_cmd="", cmd_cmd="", console_cmd="", plan_cmd="", actions_cmd="", mode="", view=getattr(parent_args, "view", "full"), columns=getattr(parent_args, "columns", ""))
    toks = [t for t in tokens if t and not str(t).startswith("--")]
    if not toks:
        return ns
    ns.cmd = toks[0]
    if ns.cmd == "rf" and len(toks) > 1:
        ns.rf_cmd = toks[1]
        if ns.rf_cmd == "firmware" and len(toks) > 2:
            ns.fw_cmd = toks[2]
            if ns.fw_cmd == "task" and len(toks) > 3:
                ns.task_cmd = toks[3]
            if ns.fw_cmd == "compat" and len(toks) > 3:
                ns.compat_cmd = toks[3]
        elif ns.rf_cmd == "hardware":
            if "--mode" in tokens:
                try:
                    ns.mode = tokens[tokens.index("--mode") + 1]
                except Exception:
                    pass
        elif ns.rf_cmd == "power" and len(toks) > 2:
            ns.power_cmd = toks[2]
        elif ns.rf_cmd == "bmc" and len(toks) > 2:
            ns.bmc_cmd = toks[2]
        elif ns.rf_cmd == "identify" and len(toks) > 2:
            ns.identify_cmd = toks[2]
        elif ns.rf_cmd == "boot" and len(toks) > 2:
            ns.boot_cmd = toks[2]
    elif ns.cmd == "cmd" and len(toks) > 1:
        ns.cmd_cmd = toks[1]
    elif ns.cmd == "console" and len(toks) > 1:
        ns.console_cmd = toks[1]
    elif ns.cmd == "plan" and len(toks) > 1:
        ns.plan_cmd = toks[1]
        if ns.plan_cmd == "actions" and len(toks) > 2:
            ns.actions_cmd = toks[2]
    elif ns.cmd == "config" and len(toks) > 1:
        ns.config_cmd = toks[1]
    return ns


# Command handler for config inspection.
def cmd_config(args: argparse.Namespace) -> int:
    """Inspect and validate active config, view sections, and action keys."""
    action = str(getattr(args, "config_cmd", "") or "show").lower()
    cfg = core.load_config(getattr(args, "config", None), getattr(args, "profile", None))
    config_path = str(cfg.get("__config_path", getattr(args, "config", "") or "~/.obmc_api.ini"))
    if action == "show":
        rows: List[Dict[str, Any]] = []
        include_secrets = bool(getattr(args, "include_secrets", False))
        for k, v in sorted(cfg.items()):
            if k.startswith("__"):
                continue
            val = v
            if not include_secrets and any(word in k.lower() for word in ("pass", "password", "token", "secret")):
                val = "<redacted>" if str(v) else ""
            rows.append({"section": "defaults/profile", "key": k, "value": val, "source": config_path})
        if not rows:
            rows = [{"section": "", "key": "", "value": "", "source": config_path, "command_status": "OK", "note": "No config file or defaults loaded."}]
        _emit(core.print_format(getattr(args, "format", "table"), rows))
        return core.EC_OK

    if action == "views":
        configured: Dict[str, str] = {}
        cp = configparser.ConfigParser()
        if Path(config_path).exists():
            cp.read(config_path)
            for sec in cp.sections():
                if sec.lower().startswith("view:"):
                    parts = sec.split(":")
                    if len(parts) >= 3:
                        configured[":".join(parts[1:])] = cp.get(sec, "columns", fallback="")
        rows = []
        action_filter = str(getattr(args, "action_key", "") or "").strip()
        if not bool(getattr(args, "configured_only", False)):
            for key, cols in sorted(core.BUILTIN_VIEW_COLUMNS.items()):
                action_key, view_name = key.rsplit(":", 1)
                if action_filter and action_key != action_filter:
                    continue
                rows.append({"action_key": action_key, "view_name": view_name, "columns": cols, "source": "built-in"})
        for key, cols in sorted(configured.items()):
            action_key, view_name = key.rsplit(":", 1)
            if action_filter and action_key != action_filter:
                continue
            rows.append({"action_key": action_key, "view_name": view_name, "columns": cols, "source": config_path})
        if not rows:
            rows = [{"command_status": "OK", "action_key": action_filter, "view_name": "", "columns": "", "source": config_path, "note": "No matching views."}]
        _emit(core.print_format(getattr(args, "format", "table"), rows))
        return core.EC_OK

    if action == "validate":
        rows: List[Dict[str, Any]] = []
        cp = configparser.ConfigParser()
        if not Path(config_path).exists():
            rows.append({"command_status": "Warning", "section": "", "key": "", "severity": "warning", "issue": f"Config file does not exist: {config_path}"})
        else:
            cp.read(config_path)
            for sec in cp.sections():
                if sec.lower().startswith("view:"):
                    parts = sec.split(":")
                    cols = cp.get(sec, "columns", fallback="").strip()
                    if len(parts) < 3:
                        rows.append({"command_status": "Failed", "section": sec, "key": "", "severity": "error", "issue": "View section must look like [view:<action-key>:<view-name>]"})
                    if not cols:
                        rows.append({"command_status": "Failed", "section": sec, "key": "columns", "severity": "error", "issue": "View section has no columns value"})
            for key in ("rf_timeout", "parallel", "timeout", "sol_port", "sol_ssh_port"):
                val = cp.get("defaults", key, fallback="") if cp.has_section("defaults") else ""
                if val:
                    try:
                        if int(str(val)) <= 0:
                            raise ValueError()
                    except Exception:
                        rows.append({"command_status": "Failed", "section": "defaults", "key": key, "severity": "error", "issue": f"Expected positive integer, got {val!r}"})
        if not rows:
            rows = [{"command_status": "OK", "section": "", "key": "", "severity": "ok", "issue": "Config validation passed", "source": config_path}]
        _emit(core.print_format(getattr(args, "format", "table"), rows))
        return core.EC_OK if all(str(r.get("severity", "")).lower() != "error" for r in rows) else core.EC_VALID

    if action == "action-key":
        raw_tokens = list(getattr(args, "action", []) or [])
        ns = _config_action_namespace(raw_tokens, args)
        key = core.infer_action_key(ns)
        view_name = str(getattr(args, "view", "full") or "full")
        columns_spec = str(getattr(args, "columns", "") or "")
        if "--view" in raw_tokens:
            try:
                view_name = raw_tokens[raw_tokens.index("--view") + 1]
            except Exception:
                pass
        if "--columns" in raw_tokens:
            try:
                columns_spec = raw_tokens[raw_tokens.index("--columns") + 1]
            except Exception:
                pass
        cols = core.resolve_output_columns(key, view_name, columns_spec)
        row = {"command_status": "OK", "action_key": key, "view_name": view_name, "columns": ",".join(cols), "source": "config/built-in" if cols else "full output"}
        _emit(core.print_format(getattr(args, "format", "table"), [row]))
        return core.EC_OK

    row = {"command_status": "Failed", "error": f"Unknown config action: {action}"}
    _emit(core.print_format(getattr(args, "format", "table"), [row]))
    return core.EC_USAGE


# Command handler for interactive SOL attach.
def cmd_console_sol(args: argparse.Namespace, hosts: List[str]) -> int:
    """Attach the local terminal to one host SOL session."""
    if len(hosts) != 1:
        row = {"command_status": "Failed", "error": "console sol is interactive and requires exactly one -H host"}
        _emit(core.print_format(getattr(args, "format", "table"), [row]))
        return core.EC_USAGE
    return core.sol_interactive(hosts[0], args)


# Command handler for SOL transport probing.
def cmd_console_sol_probe(args: argparse.Namespace, hosts: List[str]) -> int:
    """Probe SOL reachability for one or more BMCs."""
    def worker(h: str) -> Tuple[int, str, str]:
        row = core.sol_probe(h, args)
        rc = core.EC_OK if row.get("command_status") == "OK" else core.EC_SSH
        return rc, core.print_format(getattr(args, "format", "table"), [row] if getattr(args, "format", "table") != "json" else row), ""
    return fanout(args, hosts, worker, args.parallel, op="console-sol-probe")


# Command handler for SOL capture.
def cmd_console_sol_capture(args: argparse.Namespace, hosts: List[str]) -> int:
    """Capture live SOL output to per-host log files."""
    def worker(h: str) -> Tuple[int, str, str]:
        row = core.sol_capture(h, args, title=str(getattr(args, "title", "sol") or "sol"), method=str(getattr(args, "sol_method", "auto") or "auto"), save=True)
        rc = core.EC_OK if row.get("command_status") == "OK" else core.EC_SSH
        if core.ART:
            core.ART.write_json(h, "console-sol-capture.json", row)
            core.ART.append_event(h, {"event": "console-sol-capture", "ok": rc == core.EC_OK, "log_file": row.get("log_file", "")})
        return rc, core.print_format(getattr(args, "format", "table"), [row] if getattr(args, "format", "table") != "json" else row), ""
    return fanout(args, hosts, worker, args.parallel, op="console-sol-capture")


# Command handler for sending text/keys to SOL.
def cmd_console_sol_send(args: argparse.Namespace, hosts: List[str]) -> int:
    """Send requested input to SOL and capture the immediate response."""
    if not (getattr(args, "send_enter", False) or getattr(args, "send_text", None) or getattr(args, "send_line", None) or getattr(args, "send_key", None)):
        row = {"command_status": "Failed", "error": "No input requested. Use --send-enter, --send-text, --send-line, or --send-key."}
        _emit(core.print_format(getattr(args, "format", "table"), [row]))
        return core.EC_USAGE
    def worker(h: str) -> Tuple[int, str, str]:
        row = core.sol_capture(h, args, title=str(getattr(args, "title", "sol-send") or "sol-send"), method=str(getattr(args, "sol_method", "auto") or "auto"), save=True)
        rc = core.EC_OK if row.get("command_status") == "OK" else core.EC_SSH
        if core.ART:
            core.ART.write_json(h, "console-sol-send.json", row)
            core.ART.append_event(h, {"event": "console-sol-send", "ok": rc == core.EC_OK, "sent_count": row.get("sent_count", 0), "log_file": row.get("log_file", "")})
        return rc, core.print_format(getattr(args, "format", "table"), [row] if getattr(args, "format", "table") != "json" else row), ""
    return fanout(args, hosts, worker, args.parallel, op="console-sol-send")


# Command handler for SOL pattern watch.
def cmd_console_sol_watch(args: argparse.Namespace, hosts: List[str]) -> int:
    """Watch live SOL output for regex/literal patterns."""
    if not getattr(args, "pattern", None):
        row = {"command_status": "Failed", "error": "No watch pattern requested. Use --pattern REGEX."}
        _emit(core.print_format(getattr(args, "format", "table"), [row]))
        return core.EC_USAGE
    def worker(h: str) -> Tuple[int, str, str]:
        row = core.sol_capture(h, args, title=str(getattr(args, "title", "sol-watch") or "sol-watch"), method=str(getattr(args, "sol_method", "auto") or "auto"), save=True)
        if getattr(args, "fail_on_pattern", False) and int(row.get("match_count", 0) or 0) > 0:
            rc = core.EC_FAIL
        else:
            rc = core.EC_OK if row.get("command_status") == "OK" else core.EC_SSH
        if core.ART:
            core.ART.write_json(h, "console-sol-watch.json", row)
            core.ART.append_event(h, {"event": "console-sol-watch", "ok": rc == core.EC_OK, "match_count": row.get("match_count", 0), "log_file": row.get("log_file", "")})
        return rc, core.print_format(getattr(args, "format", "table"), [row] if getattr(args, "format", "table") != "json" else row), ""
    return fanout(args, hosts, worker, args.parallel, op="console-sol-watch")


# Command handler for replaying saved SOL logs.
def cmd_console_sol_replay(args: argparse.Namespace) -> int:
    """Replay a saved SOL log, optionally using line timestamps for timing."""
    row = core.sol_replay_file(args)
    # Replay writes the log to stdout directly. The summary goes to stderr unless JSON/table was explicitly requested.
    if getattr(args, "format", "table") == "json":
        print(core.print_format("json", row), file=sys.stderr)
    elif getattr(args, "format", "table") in {"table", "csv"}:
        print(core.print_format(getattr(args, "format", "table"), [row]), file=sys.stderr)
    return core.EC_OK if row.get("command_status") == "OK" else core.EC_FAIL


# Command handler for graphical KVM discovery only.
def cmd_console_kvm_info(args: argparse.Namespace, hosts: List[str]) -> int:
    """Discover likely BMC graphical KVM/websocket endpoints without trying to drive them."""
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            rows = core.kvm_info(h, args)
            if not bool(getattr(args, "full", False)):
                for r in rows:
                    r.pop("response_hint", None)
            ok = any(str(r.get("kvm_status", "")).lower() in {"candidate", "authrequired", "info", "unknown"} for r in rows)
            if core.ART:
                core.ART.write_json(h, "console-kvm-info.json", {"rows": rows})
                core.ART.append_event(h, {"event": "console-kvm-info", "ok": ok, "candidates": len(rows)})
            return (core.EC_OK if ok else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), rows), ""
        except Exception as e:
            row = {"host": h, "command_status": "Failed", "kvm_status": "Failed", "error": str(e)}
            return core.EC_FAIL, core.print_format(getattr(args, "format", "table"), [row]), ""
    return fanout(args, hosts, worker, args.parallel, op="console-kvm-info")


# Loads cmd snap one without leaking extra details to callers.
def _cmd_snap_one(host: str, args: argparse.Namespace) -> Dict[str, Any]:
    """Run one/many SSH commands and save output under artifacts.

    why: cmd-snap is used by plans, so it needs a manual path too.
    """

    title = str(getattr(args, "title", "") or "cmd-snap").strip() or "cmd-snap"
    ignore_errors = bool(getattr(args, "ignore_errors", False))
    single_session = bool(getattr(args, "single_session", True))

    cmds = getattr(args, "snap_cmds", None) or getattr(args, "cmd", None) or []
    if isinstance(cmds, str):
        cmds = [c.strip() for c in cmds.splitlines() if c.strip()]
    cmds = [str(c).strip() for c in (cmds or []) if str(c).strip()]

    if not cmds:
        return {"host": host, "command_status": "Failed", "error": "No --cmd provided"}

    parts: List[str] = []
    overall_ok = True

    if single_session and len(cmds) > 1:
        try:
            results = core.ssh_run_many(host, args, cmds)
        except Exception as e:
            return False, [{
                "host": host,
                "command_status": "Failed",
                "command_index": 1,
                "command_count": len(cmds),
                "exit_code": -1,
                "command": "; ".join(cmds),
                "stdout": "",
                "stderr": "",
                "error": str(e),
            }]
        for r in results:
            idx = int(r.get("index", 0) or 0)
            cmd = str(r.get("cmd") or "")
            rc = int(r.get("rc", -1) or -1)
            out = str(r.get("out") or "")

            parts.append(f"## ({idx}/{len(cmds)}) $ {cmd}\n")
            parts.append(f"[rc={rc}]\n")
            if out:
                parts.append(out.rstrip() + "\n")
            if rc != 0:
                overall_ok = False
    else:
        for idx, c in enumerate(cmds, start=1):
            rc, out, serr = core.ssh_run(host, args, c)

            parts.append(f"## ({idx}/{len(cmds)}) $ {c}\n")
            parts.append(f"[rc={rc}]\n")
            if out:
                parts.append(out.rstrip() + "\n")
            if serr:
                parts.append("[stderr]\n" + serr.rstrip() + "\n")
            if rc != 0:
                overall_ok = False

    body = "\n".join(parts).rstrip() + "\n"

    if core.ART:
        png = core.ART.snap_path(host, title)
        core.ART.write_text(host, f"snaps/{png.stem}.txt", body)
        try:
            core.text_to_png(f"{title} ({host})", body, png)
        except Exception as e:
            core.ART.append_event(host, {"event": "snap-warn", "ok": False, "error": str(e), "title": title})
        core.ART.append_event(
            host,
            {
                "event": "cmd-snap",
                "ok": overall_ok or ignore_errors,
                "cmd_count": len(cmds),
                "title": title,
                "ignore_errors": ignore_errors,
                "single_session": single_session,
                "png": str(png.name),
            },
        )

    if not overall_ok and not ignore_errors:
        return {"host": host, "command_status": "Failed", "cmd_count": len(cmds), "title": title, "error": "One or more commands returned non-zero"}

    return {"host": host, "command_status": "OK", "cmd_count": len(cmds), "title": title}


# Command handler for snap.
def cmd_cmd_snap(args: argparse.Namespace) -> int:
    hosts = orch.read_hosts(args)

    # Runs one host for cmd_cmd_snap during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            out = _cmd_snap_one(h, args)
            rc = core.EC_OK if str(out.get("command_status", "")).lower() == "ok" else core.EC_FAIL
            return rc, core.print_format(args.format, [out]), ""
        except Exception as e:
            return core.EC_FAIL, core.print_format(args.format, [{"host": h, "command_status": "Failed", "error": str(e)}]), ""

    return fanout(args, [hi.host for hi in hosts], worker, args.parallel, op="cmd-snap")


# Keeps SSH command output readable in terminal blocks without making JSON sad.
def _cmd_run_block(host: str, rows: List[Dict[str, Any]]) -> str:
    """Render per-host SSH command output as readable blocks.

    why: command stdout can be huge; tables turn that into lasagna.
    """
    parts: List[str] = []
    for row in rows:
        idx = row.get("command_index", "")
        total = row.get("command_count", "")
        status = row.get("command_status", "")
        rc = row.get("exit_code", "")
        cmd = row.get("command", "")
        parts.append(f"===== {host} | command {idx}/{total} | rc={rc} | {status} =====")
        parts.append(f"$ {cmd}")
        stdout = str(row.get("stdout") or "")
        stderr = str(row.get("stderr") or "")
        if stdout:
            parts.append("----- stdout -----")
            parts.append(stdout.rstrip())
        if stderr:
            parts.append("----- stderr -----")
            parts.append(stderr.rstrip())
        if not stdout and not stderr:
            parts.append("(no output)")
        if row.get("error") and str(row.get("error")) != stderr:
            parts.append("----- error -----")
            parts.append(str(row.get("error")))
        parts.append("")
    return "\n".join(parts).rstrip()


# Trims long command output only when the caller asks for it.
def _cmd_maybe_trim(text: str, limit: int) -> str:
    """Trim table/json output without hiding full block output by default."""
    if not limit or limit <= 0:
        return text
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n[trimmed to {limit} chars]"


# Runs SSH commands for one host and returns one row per command.
def _cmd_run_rows(host: str, args: argparse.Namespace) -> Tuple[bool, List[Dict[str, Any]]]:
    """Run one/many SSH commands and capture stdout/stderr per host.

    why: this is the clean interactive runner; cmd snap is for artifacts/screenshots.
    """
    cmds = getattr(args, "run_cmds", None) or getattr(args, "cmd", None) or []
    if isinstance(cmds, str):
        cmds = [c.strip() for c in cmds.splitlines() if c.strip()]
    cmds = [str(c).strip() for c in (cmds or []) if str(c).strip()]
    if not cmds:
        return False, [{"host": host, "command_status": "Failed", "error": "No --cmd provided"}]

    single_session = bool(getattr(args, "single_session", True))
    rows: List[Dict[str, Any]] = []
    overall_ok = True

    if single_session and len(cmds) > 1:
        try:
            results = core.ssh_run_many(host, args, cmds)
        except Exception as e:
            return False, [{
                "host": host,
                "command_status": "Failed",
                "command_index": 1,
                "command_count": len(cmds),
                "exit_code": -1,
                "command": "; ".join(cmds),
                "stdout": "",
                "stderr": "",
                "error": str(e),
            }]
        for r in results:
            idx = int(r.get("index", 0) or 0)
            rc = int(r.get("rc", -1) or -1)
            ok = (rc == 0)
            overall_ok = overall_ok and ok
            stdout = str(r.get("out") or "")
            stderr = str(r.get("ssh_err") or "")
            rows.append({
                "host": host,
                "command_status": "OK" if ok else "Failed",
                "command_index": idx,
                "command_count": len(cmds),
                "exit_code": rc,
                "command": str(r.get("cmd") or (cmds[idx - 1] if 0 < idx <= len(cmds) else "")),
                "stdout": _cmd_maybe_trim(stdout, int(getattr(args, "stdout_max_chars", 0) or 0)),
                "stderr": _cmd_maybe_trim(stderr, int(getattr(args, "stderr_max_chars", 0) or 0)),
                "error": stderr if rc != 0 and not stdout else "",
            })
    else:
        for idx, c in enumerate(cmds, start=1):
            try:
                rc, stdout, stderr = core.ssh_run(host, args, c)
            except Exception as e:
                rc, stdout, stderr = -1, "", str(e)
            ok = (int(rc) == 0)
            overall_ok = overall_ok and ok
            rows.append({
                "host": host,
                "command_status": "OK" if ok else "Failed",
                "command_index": idx,
                "command_count": len(cmds),
                "exit_code": int(rc),
                "command": c,
                "stdout": _cmd_maybe_trim(str(stdout or ""), int(getattr(args, "stdout_max_chars", 0) or 0)),
                "stderr": _cmd_maybe_trim(str(stderr or ""), int(getattr(args, "stderr_max_chars", 0) or 0)),
                "error": str(stderr or "") if int(rc) != 0 and not stdout else "",
            })

    return overall_ok, rows


# Command handler for clean SSH command execution.
def cmd_cmd_run(args: argparse.Namespace) -> int:
    hosts = orch.read_hosts(args)

    def worker(h: str) -> Tuple[int, str, str]:
        try:
            ok, rows = _cmd_run_rows(h, args)
            if getattr(args, "ignore_errors", False):
                ok = True
            if getattr(args, "as_table", False) or str(getattr(args, "format", "table")).lower() in {"json", "csv"}:
                return (core.EC_OK if ok else core.EC_FAIL), core.print_format(args.format, rows), ""
            return (core.EC_OK if ok else core.EC_FAIL), _cmd_run_block(h, rows), ""
        except Exception as e:
            row = {"host": h, "command_status": "Failed", "error": str(e)}
            if getattr(args, "as_table", False) or str(getattr(args, "format", "table")).lower() in {"json", "csv"}:
                return core.EC_FAIL, core.print_format(args.format, [row]), ""
            return core.EC_FAIL, _cmd_run_block(h, [row]), ""

    return fanout(args, [hi.host for hi in hosts], worker, args.parallel, op="cmd-run")


# Marks BMC status as online when Redfish answered, even if the specific command failed.
def _bmc_status_from_error(error: str) -> str:
    msg = str(error or "")
    if "rc=0" in msg:
        return "Offline"
    if " rc=" in msg or "rc=" in msg or "HTTP Error" in msg or "No Systems members" in msg:
        return "Online"
    return "Offline"


# Presents host power state with names that explain what each status actually means.
def _power_state_display_row(res: Dict[str, Any]) -> Dict[str, Any]:
    command_ok = _cell_bool(res.get("command_status", res.get("ok")))
    return {
        "host": res.get("host", ""),
        "command_status": "OK" if command_ok else "Failed",
        "bmc_status": res.get("bmc_status") or ("Online" if command_ok else _bmc_status_from_error(str(res.get("error", "")))),
        "error": res.get("error", ""),
        "host_power_state": res.get("host_power_state", ""),
        "system_health": res.get("system_health", ""),
        "system_state": res.get("system_state", ""),
    }


# Keeps JSON rich while making table/csv output readable for power state.
def _power_state_output_rows(args: argparse.Namespace, res: Dict[str, Any]) -> List[Dict[str, Any]]:
    if str(getattr(args, "format", "table") or "table").lower() == "json":
        return [res]
    return [_power_state_display_row(res)]


# Renders power reset type without leaking extra details to callers.
def _power_reset_type(args: argparse.Namespace) -> str:
    """Map friendly CLI words to Redfish ResetType values.

    why: humans say "power on"; Redfish wants an enum. Of course it does.
    """
    override = getattr(args, "reset_type", None)
    if override:
        return str(override)
    cmd = str(getattr(args, "power_cmd", "") or "").lower()
    if cmd in ("on", "bringup"):
        return "On"
    if cmd == "off":
        return "ForceOff" if getattr(args, "force", False) else "GracefulShutdown"
    if cmd == "graceful-restart":
        return "GracefulRestart"
    if cmd in ("cycle", "reset"):
        return "ForceRestart"
    return "On"


# Command handler for rf power.
def cmd_rf_power(args: argparse.Namespace, hosts: List[str]) -> int:
    """Server/OS power controls through Redfish ComputerSystem.Reset.

    why: this powers the host side. It is deliberately separate from any BMC/NMC reboot action.
    """
    action = str(getattr(args, "power_cmd", "") or "").lower()
    non_post_actions = {"state", "wait", "boot-check"}
    confirm_required = action in {"off", "cycle", "reset", "graceful-restart"}
    reset_override = str(getattr(args, "reset_type", "") or "").strip().lower()
    if action in {"on", "bringup"} and reset_override and reset_override not in {"on", "forceon"}:
        confirm_required = True
    if confirm_required and not getattr(args, "dry_run", False) and not getattr(args, "confirm", False):
        row = {
            "command_status": "Failed",
            "error": "Refusing a disruptive power action without --confirm. Power-on/bringup do not require confirmation.",
            "example": "rf power off --confirm",
        }
        _emit(core.print_format(getattr(args, "format", "table"), [row]))
        return core.EC_USAGE

    # Runs one host for cmd_rf_power during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            if action == "state":
                res = core.rf_power_state(h, args)
                if core.ART:
                    core.ART.write_json(h, "rf-power-state.json", res)
                    core.ART.append_event(h, {"event": "rf-power-state", "ok": True, "host_power_state": res.get("host_power_state", "")})
                return core.EC_OK, core.print_format(getattr(args, "format", "table"), _power_state_output_rows(args, res)), ""

            if action == "wait":

                res = core.rf_power_wait(
                    h,
                    args,
                    desired_state=str(getattr(args, "state", "On") or "On"),
                    timeout_s=int(getattr(args, "timeout", 300) or 300),
                    interval_s=int(getattr(args, "interval", 5) or 5),
                )
                command_ok = _cell_bool(res.get("command_status"))
                if core.ART:
                    core.ART.write_json(h, "rf-power-wait.json", res)
                    core.ART.append_event(h, {"event": "rf-power-wait", "ok": command_ok, "host_power_state": res.get("host_power_state", "")})
                return (core.EC_OK if command_ok else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), [res]), ""

            if action == "boot-check":

                res = core.rf_power_boot_check(h, args)
                command_ok = _cell_bool(res.get("command_status"))
                if core.ART:
                    core.ART.write_json(h, "rf-power-boot-check.json", res)
                    core.ART.append_event(h, {"event": "rf-power-boot-check", "ok": command_ok, "os_host": res.get("os_host", "")})
                return (core.EC_OK if command_ok else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), [res]), ""

            if action == "bringup":


                seq_args = core._clone_args(
                    args,
                    power_cmd="on",
                    wait_bmc=True,
                    wait=(not bool(getattr(args, "no_wait", False))),
                    boot_check=bool(getattr(args, "boot_check", False)),
                )
                reset_type = _power_reset_type(seq_args)
                res = core.rf_power_sequence(
                    h,
                    seq_args,
                    power_action="on",
                    reset_type=reset_type,
                    target_path=str(getattr(args, "target_path", "") or ""),
                    dry_run=bool(getattr(args, "dry_run", False)),
                )
                res["action"] = "bringup"
                command_ok = _cell_bool(res.get("command_status"))
                if core.ART:
                    core.ART.write_json(h, "rf-power-bringup.json", res)
                    core.ART.append_event(h, {"event": "rf-power-bringup", "ok": command_ok, "reset_type": reset_type})
                return (core.EC_OK if command_ok else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), [res]), ""

            reset_type = _power_reset_type(args)
            sequence_requested = any(
                bool(getattr(args, attr, False))
                for attr in ("wait_bmc", "wait", "boot_check")
            )
            if sequence_requested:

                res = core.rf_power_sequence(
                    h,
                    args,
                    power_action=action,
                    reset_type=reset_type,
                    target_path=str(getattr(args, "target_path", "") or ""),
                    dry_run=bool(getattr(args, "dry_run", False)),
                )
            else:
                res = core.rf_power_action(
                    h,
                    args,
                    reset_type=reset_type,
                    target_path=str(getattr(args, "target_path", "") or ""),
                    dry_run=bool(getattr(args, "dry_run", False)),
                )
            command_ok = _cell_bool(res.get("command_status"))
            if core.ART:
                core.ART.write_json(h, f"rf-power-{action}.json", res)
                core.ART.append_event(h, {"event": f"rf-power-{action}", "ok": command_ok, "reset_type": reset_type})
            return (core.EC_OK if command_ok else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), [res]), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": f"rf-power-{action}", "ok": False, "error": str(e)})
            err_res = {"host": h, "command_status": "Failed", "error": str(e)}
            if action == "state":
                return core.EC_FAIL, core.print_format(getattr(args, "format", "table"), _power_state_output_rows(args, err_res)), ""
            return core.EC_FAIL, core.print_format(getattr(args, "format", "table"), [err_res]), ""

    return fanout(args, hosts, worker, args.parallel, op=f"rf-power-{action}")


# Command handler for rf bmc.
def cmd_rf_bmc(args: argparse.Namespace, hosts: List[str]) -> int:
    """BMC/Manager controls through Redfish Manager.Reset."""
    action = str(getattr(args, "bmc_cmd", "") or "").lower()
    if action == "reboot" and not getattr(args, "dry_run", False) and not getattr(args, "confirm", False):
        row = {
            "ok": False,
            "error": "Refusing to reboot a BMC without --confirm. Use --dry-run to preview.",
            "example": "rf bmc reboot --confirm",
        }
        _emit(core.print_format(getattr(args, "format", "table"), [row]))
        return core.EC_USAGE

    # Runs one host for cmd_rf_bmc during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            if action == "reboot":
                res = core.rf_bmc_reboot(
                    h,
                    args,
                    reset_type=str(getattr(args, "reset_type", "ForceRestart") or "ForceRestart"),
                    target_path=str(getattr(args, "target_path", "") or ""),
                    dry_run=bool(getattr(args, "dry_run", False)),
                )
                if core.ART:
                    core.ART.write_json(h, "rf-bmc-reboot.json", res)
                    core.ART.append_event(h, {"event": "rf-bmc-reboot", "ok": bool(res.get("ok")), "reset_type": res.get("reset_type", "")})
                return (core.EC_OK if res.get("ok") else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), [res]), ""

            if action == "wait-online":
                res = core.rf_bmc_wait_online(h, args)
                if core.ART:
                    core.ART.write_json(h, "rf-bmc-wait-online.json", res)
                    core.ART.append_event(h, {"event": "rf-bmc-wait-online", "ok": bool(res.get("ok")), "http_status": res.get("http_status", res.get("rc", ""))})
                return (core.EC_OK if res.get("ok") else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), [res]), ""

            return core.EC_USAGE, core.print_format(getattr(args, "format", "table"), [{"host": h, "ok": False, "error": f"Unknown rf bmc action: {action}"}]), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": f"rf-bmc-{action}", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(getattr(args, "format", "table"), [{"host": h, "ok": False, "error": str(e)}]), ""

    return fanout(args, hosts, worker, args.parallel, op=f"rf-bmc-{action}")


# Command handler for rf identify.
def cmd_rf_identify(args: argparse.Namespace, hosts: List[str]) -> int:
    """Set, read, or probe system/chassis locator LED state."""
    action = str(getattr(args, "identify_cmd", "") or "").lower()

    # Runs one host for cmd_rf_identify during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            if action == "probe":
                rows = core.rf_identify_probe(
                    h,
                    args,
                    scope=str(getattr(args, "scope", "both") or "both"),
                    try_patch=bool(getattr(args, "try_patch", False)),
                    restore=not bool(getattr(args, "no_restore", False)),
                    include_missing=bool(getattr(args, "include_missing", False)),
                    check_legacy=not bool(getattr(args, "no_legacy", False)),
                )
                if bool(getattr(args, "try_patch", False)):
                    ok = any(str(r.get("probe_status", "")).lower() == "works" for r in rows)
                else:
                    ok = any(str(r.get("command_status", "")).lower() == "ok" for r in rows)
                if core.ART:
                    core.ART.write_json(h, "rf-identify-probe.json", {"rows": rows})
                    core.ART.append_event(h, {"event": "rf-identify-probe", "ok": ok, "targets": len(rows)})
                return (core.EC_OK if ok else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), rows), ""

            if action == "status":
                rows = core.rf_identify_status(
                    h,
                    args,
                    scope=str(getattr(args, "scope", "both") or "both"),
                    check_legacy=not bool(getattr(args, "no_legacy", False)),
                )
                ok = any(str(r.get("command_status", "")).lower() == "ok" for r in rows)
                if core.ART:
                    core.ART.write_json(h, "rf-identify-status.json", {"rows": rows})
                    core.ART.append_event(h, {"event": "rf-identify-status", "ok": ok, "targets": len(rows)})
                return (core.EC_OK if ok else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), rows), ""

            rows = core.rf_identify_set(
                h,
                args,
                state=action,
                scope=str(getattr(args, "scope", "chassis") or "chassis"),
                dry_run=bool(getattr(args, "dry_run", False)),
            )
            duration = max(0, int(getattr(args, "duration", 0) or 0))
            if duration and action != "off":
                for row in rows:
                    row["duration_s"] = duration
                    row["auto_off"] = True
                if not bool(getattr(args, "dry_run", False)) and all(bool(r.get("ok")) for r in rows):
                    time.sleep(duration)
                    off_rows = core.rf_identify_set(
                        h,
                        args,
                        state="off",
                        scope=str(getattr(args, "scope", "chassis") or "chassis"),
                        dry_run=False,
                    )
                    rows.extend(off_rows)
            ok = all(bool(r.get("ok")) for r in rows)
            if core.ART:
                core.ART.write_json(h, f"rf-identify-{action}.json", {"rows": rows})
                core.ART.append_event(h, {"event": f"rf-identify-{action}", "ok": ok, "targets": len(rows)})
            return (core.EC_OK if ok else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), rows), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": f"rf-identify-{action}", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(getattr(args, "format", "table"), [{"host": h, "ok": False, "error": str(e)}]), ""

    return fanout(args, hosts, worker, args.parallel, op=f"rf-identify-{action}")

# Command handler for rf boot options.
def cmd_rf_boot_options(args: argparse.Namespace, hosts: List[str]) -> int:
    # Runs one host for cmd_rf_boot_options during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            opts = core.rf_boot_options(h, args)
            if core.ART:
                core.ART.write_json(h, "rf-boot-options.json", {"options": opts})
                core.ART.append_event(h, {"event": "rf-boot-options", "ok": True, "count": len(opts)})
            rows = [{"host": h, **o} for o in opts]
            return core.EC_OK, core.print_format(getattr(args, "format", "table"), rows), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-boot-options", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(getattr(args, "format", "table"), [{"host": h, "ok": False, "error": str(e)}]), ""

    return fanout(args, hosts, worker, args.parallel, op="rf-boot-options")


# Command handler for rf boot order.
def cmd_rf_boot_order(args: argparse.Namespace, hosts: List[str]) -> int:
    # Runs one host for cmd_rf_boot_order during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            if getattr(args, "set_first_match", None):
                res = core.rf_boot_reorder_first_match(h, args, args.set_first_match)
                if core.ART:
                    core.ART.write_json(h, "rf-boot-order.json", res)
                    core.ART.append_event(h, {"event": "rf-boot-order", "ok": bool(res.get("ok"))})
                return (core.EC_OK if res.get("ok") else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), [{"host": h, **res}]), ""
            data = core.rf_boot_get(h, args)
            if core.ART:
                core.ART.write_json(h, "rf-boot.json", data)
                core.ART.append_event(h, {"event": "rf-boot-get", "ok": True})
            return core.EC_OK, core.print_format(getattr(args, "format", "table"), [{"host": h, **data}]), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-boot-order", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(getattr(args, "format", "table"), [{"host": h, "ok": False, "error": str(e)}]), ""

    return fanout(args, hosts, worker, args.parallel, op="rf-boot-order")


# Command handler for rf boot once.
def cmd_rf_boot_once(args: argparse.Namespace, hosts: List[str]) -> int:
    # Runs one host for cmd_rf_boot_once during parallel fanout.
    def worker(h: str) -> Tuple[int, str, str]:
        try:
            res = core.rf_boot_once(h, args, args.target, mode=getattr(args, "mode", ""))
            if core.ART:
                core.ART.write_json(h, "rf-boot-once.json", res)
                core.ART.append_event(h, {"event": "rf-boot-once", "ok": bool(res.get("ok")), "target": args.target})
            return (core.EC_OK if res.get("ok") else core.EC_FAIL), core.print_format(getattr(args, "format", "table"), [{"host": h, **res}]), ""
        except Exception as e:
            if core.ART:
                core.ART.append_event(h, {"event": "rf-boot-once", "ok": False, "error": str(e)})
            return core.EC_FAIL, core.print_format(getattr(args, "format", "table"), [{"host": h, "ok": False, "error": str(e)}]), ""

    return fanout(args, hosts, worker, args.parallel, op="rf-boot-once")

# Internal namespace for this section.
cmds = SimpleNamespace(
    FirmwareCheckpoint=FirmwareCheckpoint,
    FirmwareProgressTracker=FirmwareProgressTracker,
    SELFTEST_FIXTURES=SELFTEST_FIXTURES,
    _PRINT_LOCK=_PRINT_LOCK,
    _apply_hw_mode=_apply_hw_mode,
    _apply_row_filters=_apply_row_filters,
    _apply_summary_only=_apply_summary_only,
    _bmc_status_from_error=_bmc_status_from_error,
    _cell_bool=_cell_bool,
    _cmd_maybe_trim=_cmd_maybe_trim,
    _cmd_run_block=_cmd_run_block,
    _cmd_run_rows=_cmd_run_rows,
    _cmd_snap_one=_cmd_snap_one,
    _config_action_namespace=_config_action_namespace,
    _count_bad_firmware=_count_bad_firmware,
    _default_firmware_checkpoint_path=_default_firmware_checkpoint_path,
    _dimm_socket_counts=_dimm_socket_counts,
    _emit=_emit,
    _extend_headers=_extend_headers,
    _firmware_component_selectors=_firmware_component_selectors,
    _firmware_key=_firmware_key,
    _firmware_snapshot_for_host=_firmware_snapshot_for_host,
    _firmware_versions_text=_firmware_versions_text,
    _format_rows=_format_rows,
    _load_firmware_baseline=_load_firmware_baseline,
    _order_headers_for_display=_order_headers_for_display,
    _parse_csv_output=_parse_csv_output,
    _parse_csv_set=_parse_csv_set,
    _parse_expect=_parse_expect,
    _parse_table_output=_parse_table_output,
    _pick_fw_version=_pick_fw_version,
    _power_reset_type=_power_reset_type,
    _power_state_display_row=_power_state_display_row,
    _power_state_output_rows=_power_state_output_rows,
    _rank_label=_rank_label,
    _row_matches=_row_matches,
    _row_success_value=_row_success_value,
    _selftest_check=_selftest_check,
    _selftest_firmware=_selftest_firmware,
    _selftest_hardware=_selftest_hardware,
    _selftest_identify=_selftest_identify,
    _selftest_jobs=_selftest_jobs,
    _selftest_output=_selftest_output,
    _selftest_row=_selftest_row,
    _selftest_sol=_selftest_sol,
    _sort_key_for_row=_sort_key_for_row,
    _sort_rows=_sort_rows,
    _status_rank=_status_rank,
    _summary_headers=_summary_headers,
    _truncate=_truncate,
    _write_health_text=_write_health_text,
    _write_selftest_fixtures=_write_selftest_fixtures,
    cmd_cmd_run=cmd_cmd_run,
    cmd_cmd_snap=cmd_cmd_snap,
    cmd_config=cmd_config,
    cmd_console_kvm_info=cmd_console_kvm_info,
    cmd_console_sol=cmd_console_sol,
    cmd_console_sol_capture=cmd_console_sol_capture,
    cmd_console_sol_probe=cmd_console_sol_probe,
    cmd_console_sol_replay=cmd_console_sol_replay,
    cmd_console_sol_send=cmd_console_sol_send,
    cmd_console_sol_watch=cmd_console_sol_watch,
    cmd_doctor=cmd_doctor,
    cmd_fetch=cmd_fetch,
    cmd_plan_actions_list=cmd_plan_actions_list,
    cmd_plan_actions_show=cmd_plan_actions_show,
    cmd_plan_apply=cmd_plan_apply,
    cmd_plan_create=cmd_plan_create,
    cmd_plan_render=cmd_plan_render,
    cmd_plan_validate=cmd_plan_validate,
    cmd_rf_bmc=cmd_rf_bmc,
    cmd_rf_boot_once=cmd_rf_boot_once,
    cmd_rf_boot_options=cmd_rf_boot_options,
    cmd_rf_boot_order=cmd_rf_boot_order,
    cmd_rf_collect=cmd_rf_collect,
    cmd_rf_firmware_compare=cmd_rf_firmware_compare,
    cmd_rf_firmware_compat=cmd_rf_firmware_compat,
    cmd_rf_firmware_full=cmd_rf_firmware_full,
    cmd_rf_firmware_list=cmd_rf_firmware_list,
    cmd_rf_firmware_preflight=cmd_rf_firmware_preflight,
    cmd_rf_firmware_summary=cmd_rf_firmware_summary,
    cmd_rf_firmware_targets=cmd_rf_firmware_targets,
    cmd_rf_firmware_task_list=cmd_rf_firmware_task_list,
    cmd_rf_firmware_task_watch=cmd_rf_firmware_task_watch,
    cmd_rf_firmware_update=cmd_rf_firmware_update,
    cmd_rf_firmware_update_info=cmd_rf_firmware_update_info,
    cmd_rf_hardware=cmd_rf_hardware,
    cmd_rf_health=cmd_rf_health,
    cmd_rf_identify=cmd_rf_identify,
    cmd_rf_info=cmd_rf_info,
    cmd_rf_logs=cmd_rf_logs,
    cmd_rf_power=cmd_rf_power,
    cmd_self_test=cmd_self_test,
    fanout=fanout
)

# =============================================================================
# Section: CLI parser and main entrypoint
# =============================================================================
"""
OpenBMC helper CLI (Redfish-first, SSH/IPMI as needed).

If you're building a pile of servers, the goal is:
- fewer clicks
- fewer flags
- fewer "wait... what did I run last time?" moments

Yes, password auth is annoying. No, we don't get to fix that today.
"""
import argparse
import json
import os
import subprocess
import sys
import threading
import time
from argparse import RawTextHelpFormatter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


# Collects safe add argument without leaking extra details to callers.
def safe_add_argument(pp: argparse.ArgumentParser, *args, **kwargs) -> None:
    """Add an argparse option only if it isn't already registered."""
    for a in args:
        if isinstance(a, str) and a.startswith("-"):
            if a in getattr(pp, "_option_string_actions", {}):
                return
    pp.add_argument(*args, **kwargs)


# Writes add output args without leaking extra details to callers.
def add_output_args(pp: argparse.ArgumentParser) -> None:
    safe_add_argument(
        pp,
        "--format",
        choices=["table", "csv", "json"],
        default=argparse.SUPPRESS,
        help="Output format. Can be placed before or after the subcommand.",
    )
    safe_add_argument(
        pp,
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Alias for --format json. Can be placed before or after the subcommand.",
    )
    safe_add_argument(
        pp,
        "--no-flatten",
        action="store_true",
        help="Keep nested objects raw (table/csv). Default flattens nested dicts into columns.",
    )

    safe_add_argument(
        pp,
        "--summary-only",
        action="store_true",
        default=argparse.SUPPRESS,
        help="For aggregated table/csv fanout, print only the short scan columns.",
    )
    safe_add_argument(
        pp,
        "--failed-only",
        action="store_true",
        default=argparse.SUPPRESS,
        help="For aggregated fanout, print only failed command rows.",
    )
    safe_add_argument(
        pp,
        "--ok-only",
        action="store_true",
        default=argparse.SUPPRESS,
        help="For aggregated fanout, print only successful command rows.",
    )
    safe_add_argument(
        pp,
        "--sort",
        default=argparse.SUPPRESS,
        metavar="FIELD",
        help="For aggregated fanout, sort by a column. Use input for host-file order or -FIELD for descending.",
    )
    safe_add_argument(
        pp,
        "--columns",
        default=argparse.SUPPRESS,
        metavar="COLS",
        help="Comma-separated output columns for table/csv. Overrides --view.",
    )
    safe_add_argument(
        pp,
        "--view",
        default=argparse.SUPPRESS,
        metavar="NAME",
        help="Named table/csv column view from config, e.g. full, compact, custom1.",
    )
    safe_add_argument(
        pp,
        "--show-empty-columns",
        action="store_false",
        dest="hide_empty_columns",
        default=argparse.SUPPRESS,
        help="Show table columns even when every row is blank. Default hides empty table columns.",
    )


# Adds shared Serial-over-LAN connection options.
def add_sol_connection_args(pp: argparse.ArgumentParser) -> None:
    """Add common SOL transport options to a parser."""
    pp.add_argument("--sol-method", choices=["auto", "ssh2200", "obmc-console-client"], default=None, help="SOL method: direct SSH port 2200, SSH+obmc-console-client, or auto.")
    pp.add_argument("--sol-port", type=int, default=None, help="Direct SOL SSH port. Default from config: 2200.")
    pp.add_argument("--sol-ssh-port", type=int, default=None, help="BMC shell SSH port for obmc-console-client. Default: 22.")
    pp.add_argument("--sol-console-command", default=None, help="Command to run over BMC SSH for console-client mode. Default: obmc-console-client.")
    pp.add_argument("--sol-connect-timeout", type=int, default=None, help="Seconds to wait for SOL SSH authentication/attach.")


# Adds shared Serial-over-LAN capture/input options.
def add_sol_capture_args(pp: argparse.ArgumentParser) -> None:
    """Add common SOL capture and send options to a parser."""
    add_sol_connection_args(pp)
    pp.add_argument("--seconds", type=int, default=60, help="Capture seconds. Default: 60.")
    pp.add_argument("--idle-timeout", type=int, default=0, help="Stop after N seconds with no console output. Default: disabled.")
    pp.add_argument("--output-dir", default=None, help="Directory for SOL logs. Default from config: ./sol-logs.")
    pp.add_argument("--title", default="sol", help="Title used in saved SOL log filename.")
    pp.add_argument("--send-enter", action="store_true", help="Send Enter immediately after attaching.")
    pp.add_argument("--send-text", action="append", help="Send raw text after attaching. Repeatable.")
    pp.add_argument("--send-line", action="append", help="Send a line plus Enter after attaching. Repeatable.")
    pp.add_argument("--send-key", action="append", help="Send friendly key name: enter, esc, tab, ctrl-c, up/down/left/right, f1-f12. Repeatable.")
    pp.add_argument("--send-delay", type=float, default=0.25, help="Delay between send actions in seconds.")
    pp.add_argument("--timestamp-lines", action="store_true", help="Prefix captured lines with local timestamps.")
    pp.add_argument("--strip-ansi", action="store_true", help="Strip ANSI escape sequences from captured text.")
    pp.add_argument("--include-auth", action="store_true", help="Include SSH login banner/auth chatter in the log.")
    pp.add_argument("--append", action="store_true", help="Append to the selected log path instead of overwriting.")
    pp.add_argument("--print-output", action="store_true", help="Include captured text in stdout output. Useful for one host; awful for tables, naturally.")


# Adds shared SOL pattern-watch options.
def add_sol_pattern_args(pp: argparse.ArgumentParser) -> None:
    """Add common live console pattern matching options."""
    pp.add_argument("--pattern", action="append", help="Regex pattern to detect in live SOL output. Repeatable.")
    pp.add_argument("--ignore-case", action="store_true", default=True, help="Case-insensitive pattern matching. Default: on.")
    pp.add_argument("--case-sensitive", dest="ignore_case", action="store_false", help="Use case-sensitive pattern matching.")
    pp.add_argument("--fixed-string", action="store_true", help="Treat --pattern as literal text instead of regex.")
    pp.add_argument("--print-matches", action="store_true", help="Print matched SOL lines to stderr as they happen.")
    pp.add_argument("--stop-on-match", action="store_true", help="Stop capture after the first pattern match.")
    pp.add_argument("--fail-on-pattern", action="store_true", help="Return failed status if any pattern matches.")


# Builds the CLI parser and keeps shared options consistent.
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="obmc.py",
        description="OpenBMC helper CLI (Redfish-first; SSH/IPMI as needed).",
        formatter_class=RawTextHelpFormatter,
    )


    p.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {core.OBMC_TARBALL} ({core.OBMC_SEMVER})",
    )


    p.add_argument("--config", default=None, help="INI config path (default: ~/.obmc_api.ini).")
    p.add_argument("--profile", default=None, help="INI profile overlay, e.g. [profile:lab].")
    p.add_argument("-H", "--host", action="append", dest="hosts", help="BMC hostname/IP. Repeatable.")
    p.add_argument("--hosts-file", default=None, help="File with one host per line (optional ,serial=...).")
    p.add_argument("-p", "--parallel", type=int, default=8, help="Max concurrent hosts.")
    p.add_argument("--timeout", type=int, default=120, help="Generic timeout seconds for CLI actions.")
    p.add_argument("--art-root", default=None, help=argparse.SUPPRESS)
    p.add_argument("--debug", action="store_true", help="Debug mode: extra stderr + stack traces on errors.")
    p.add_argument("--debug-http", action="store_true", help="Debug Redfish HTTP: print method/url/status to stderr (no bodies).")
    p.add_argument("--write-artifacts", action="store_true", help="Write per-host JSON/summaries/snaps. Default is stdout only.")
    p.add_argument("--log-events", action="store_true", help="Write run-events.jsonl/events.jsonl breadcrumbs. Implies --write-artifacts.")
    p.add_argument("--artifacts-root", default=None, help="Artifact root folder. Implies --write-artifacts.")
    p.add_argument("--cache-dir", default=None, help="Cache dir for fetch (default from config).")
    p.add_argument("--identify-cache-file", default=None, help="Identify compatibility cache JSON path (default: <cache-dir>/identify_compat.json).")
    p.add_argument("--firmware-cache-file", default=None, help="Firmware update compatibility cache JSON path (default: <cache-dir>/firmware_compat.json).")
    p.add_argument("--no-firmware-cache", action="store_true", help="Do not read/write firmware update compatibility cache for this run.")


    p.add_argument("--batch-checkpoint", default="", help="Generic fanout checkpoint JSON path for resumable multi-host runs.")
    p.add_argument("--batch-resume", action="store_true", help="Resume a generic fanout run from --batch-checkpoint or the default checkpoint path.")
    p.add_argument("--batch-reset-checkpoint", action="store_true", help="Clear the generic fanout checkpoint before starting.")
    p.add_argument("--stop-file", default="", help="Cooperative stop file. If it appears, no new host work is scheduled.")
    p.add_argument("--output", default="", help="Write normal stdout to this file instead of the terminal.")
    p.add_argument("--error-output", default="", help="Write stderr/progress to this file instead of the terminal.")
    p.add_argument("--background", action="store_true", help="Start this run as a background job and return job paths.")
    p.add_argument("--background-wait", action="store_true", help="With --background, keep a foreground watcher until the job completes.")
    p.add_argument("--job-dir", default="", help="Directory for --background job metadata/logs, or for job commands.")
    p.add_argument("--job-name", default="", help="Friendly name for a background job directory.")


    p.add_argument("--rf-user", default=None, help="Redfish username (INI/env default root).")
    p.add_argument("--rf-pass", default=None, help="Redfish password.")
    p.add_argument("--rf-timeout", type=int, default=None, help="Redfish HTTP timeout seconds.")
    p.add_argument("--rf-verify", action="store_true", default=None, help="Verify HTTPS certs (default false).")


    p.add_argument("--ssh-user", default=None, help="SSH username.")
    p.add_argument("--ssh-pass", default=None, help="SSH password.")


    p.add_argument("--ipmi-user", default=None, help="IPMI username.")
    p.add_argument("--ipmi-pass", default=None, help="IPMI password.")
    p.add_argument("--ipmi-if", default=None, help="ipmitool interface (lanplus).")
    p.add_argument("--ipmi-priv", default=None, help="IPMI privilege (OPERATOR).")
    p.add_argument("--ipmi-cipher", default=None, help="IPMI cipher suite (17).")


    safe_add_argument(p, "--help-all", action="store_true", help="Print every help topic and exit. Add --with-examples for examples.")
    safe_add_argument(p, "--with-examples", action="store_true", help=argparse.SUPPRESS)
    add_output_args(p)

    sub = p.add_subparsers(dest="cmd")


    pjob = sub.add_parser("job", help="Background job helpers (list/status/wait/stop).", formatter_class=RawTextHelpFormatter)
    add_output_args(pjob)
    jobsub = pjob.add_subparsers(dest="job_cmd")

    pjl = jobsub.add_parser("list", help="List known background jobs.", formatter_class=RawTextHelpFormatter)
    add_output_args(pjl)

    pjs = jobsub.add_parser("status", help="Show one background job status.", formatter_class=RawTextHelpFormatter)
    add_output_args(pjs)
    pjs.add_argument("--job-dir", required=True, help="Job directory printed when the job was started.")

    pjw = jobsub.add_parser("wait", help="Wait for one background job to finish.", formatter_class=RawTextHelpFormatter)
    add_output_args(pjw)
    pjw.add_argument("--job-dir", required=True, help="Job directory printed when the job was started.")
    pjw.add_argument("--interval", type=int, default=5, help="Seconds between status checks.")

    pjstop = jobsub.add_parser("stop", help="Request a clean stop for a background/resumable job.", formatter_class=RawTextHelpFormatter)
    add_output_args(pjstop)
    pjstop.add_argument("--job-dir", required=True, help="Job directory printed when the job was started.")


    pst = sub.add_parser("self-test", help="Run offline fixture self-tests for parser/output/regression checks.", formatter_class=RawTextHelpFormatter)
    add_output_args(pst)
    pst.add_argument("--suite", action="append", choices=["all", "firmware", "hardware", "identify", "sol", "output", "jobs"], default=None, help="Self-test suite to run. Repeatable. Default: all.")
    pst.add_argument("--list-suites", action="store_true", help="List available self-test suites and exit.")
    pst.add_argument("--keep-going", action="store_true", help="Continue after a suite-level exception.")
    pst.add_argument("--write-fixtures", metavar="DIR", default="", help="Write bundled fake Redfish/SOL fixtures to DIR.")


    pc = sub.add_parser("init-config", help="Create/update default config file.", formatter_class=RawTextHelpFormatter)
    add_output_args(pc)
    pc.add_argument("--force", action="store_true", help="Overwrite config instead of merging.")


    pcfg = sub.add_parser("config", help="Inspect and validate the active INI config/views.", formatter_class=RawTextHelpFormatter)
    add_output_args(pcfg)
    cfgsub = pcfg.add_subparsers(dest="config_cmd")

    pcfg_show = cfgsub.add_parser("show", help="Print active config values after profile overlay.", formatter_class=RawTextHelpFormatter)
    add_output_args(pcfg_show)
    pcfg_show.add_argument("--include-secrets", action="store_true", help="Show password/token values instead of redacting them.")

    pcfg_val = cfgsub.add_parser("validate", help="Validate config sections, views, and obvious bad values.", formatter_class=RawTextHelpFormatter)
    add_output_args(pcfg_val)

    pcfg_views = cfgsub.add_parser("views", help="List configured and built-in named table views.", formatter_class=RawTextHelpFormatter)
    add_output_args(pcfg_views)
    pcfg_views.add_argument("--action-key", default="", help="Only show views for this action key, e.g. rf.hardware.dimms.")
    pcfg_views.add_argument("--configured-only", action="store_true", help="Only show views from the INI file.")

    pcfg_akey = cfgsub.add_parser("action-key", help="Show the action key and selected columns for a command.", formatter_class=RawTextHelpFormatter)
    add_output_args(pcfg_akey)
    pcfg_akey.add_argument("action", nargs=argparse.REMAINDER, help="Command tokens to inspect, e.g. rf hardware --mode dimms --view compact")


    pd = sub.add_parser("doctor", help="Preflight checks & dependency sanity.", formatter_class=RawTextHelpFormatter)
    add_output_args(pd)


    pcmd = sub.add_parser("cmd", help="Manual command helpers (also used by plans).", formatter_class=RawTextHelpFormatter)
    add_output_args(pcmd)
    cmdsub = pcmd.add_subparsers(dest="cmd_cmd")

    psnap = cmdsub.add_parser("snap", help="Run one/many SSH commands and save output under artifacts.", formatter_class=RawTextHelpFormatter)
    add_output_args(psnap)
    psnap.add_argument("--title", default="cmd-snap", help="Title used for snap filename (no spaces recommended).")
    psnap.add_argument("--cmd", action="append", dest="snap_cmds", help="Command to run on the host (repeatable).")
    psnap.add_argument("--ignore-errors", action="store_true", help="Do not fail the command if any cmd returns non-zero.")
    psnap.add_argument("--single-session", action="store_true", default=True, help="Run all --cmd in one SSH session when possible (faster).")
    psnap.add_argument("--no-single-session", dest="single_session", action="store_false", help="Force one SSH session per command.")

    prun = cmdsub.add_parser("run", help="Run one/many SSH commands and print per-host results.", formatter_class=RawTextHelpFormatter)
    add_output_args(prun)
    prun.add_argument("--cmd", action="append", dest="run_cmds", help="Command to run on the host (repeatable).")
    prun.add_argument("--ignore-errors", action="store_true", help="Return success even when remote commands exit non-zero.")
    prun.add_argument("--single-session", action="store_true", default=True, help="Run repeated --cmd values in one SSH session when possible.")
    prun.add_argument("--no-single-session", dest="single_session", action="store_false", help="Force one SSH session per command.")
    prun.add_argument("--as-table", action="store_true", help="Print table/csv/json rows instead of readable per-host blocks.")
    prun.add_argument("--stdout-max-chars", type=int, default=0, help="Trim stdout in table/json/csv output. 0 means no trim.")
    prun.add_argument("--stderr-max-chars", type=int, default=0, help="Trim stderr in table/json/csv output. 0 means no trim.")


    prf = sub.add_parser("rf", help="Redfish group (info/firmware/health/logs/hardware/boot/power/bmc/identify).", formatter_class=RawTextHelpFormatter)
    add_output_args(prf)
    rfsub = prf.add_subparsers(dest="rf_cmd")

    pri = rfsub.add_parser("info", help="Redfish ServiceRoot/Manager info.", formatter_class=RawTextHelpFormatter)
    add_output_args(pri)


    pfw = rfsub.add_parser("firmware", help="Firmware inventory and update via Redfish UpdateService.", formatter_class=RawTextHelpFormatter)
    add_output_args(pfw)
    fwsub = pfw.add_subparsers(dest="fw_cmd")

    pfwl = fwsub.add_parser("list", help="List firmware inventory items.", formatter_class=RawTextHelpFormatter)
    add_output_args(pfwl)

    pfwf = fwsub.add_parser("full", help="Fetch full JSON for each firmware inventory member.", formatter_class=RawTextHelpFormatter)
    add_output_args(pfwf)

    pfws = fwsub.add_parser("summary", help="One compact firmware summary row per host.", formatter_class=RawTextHelpFormatter)
    add_output_args(pfws)
    pfws.add_argument("--component", action="append", help="Limit summary to component aliases/Ids/Refs, repeatable or comma-separated.")

    pfwc = fwsub.add_parser("compare", help="Compare firmware versions across hosts.", formatter_class=RawTextHelpFormatter)
    add_output_args(pfwc)
    pfwc.add_argument("--component", action="append", help="Limit compare to component aliases/Ids/Refs, repeatable or comma-separated.")
    pfwc.add_argument("--baseline-host", default="", help="Use this host as the baseline version source.")
    pfwc.add_argument("--baseline-file", default="", help="JSON baseline file from rf firmware summary/list/compare output.")
    pfwc.add_argument("--show-matches", action="store_true", help="Show components that match the baseline/common version too.")

    pfwt = fwsub.add_parser("targets", help="List updateable firmware targets and friendly component aliases.", formatter_class=RawTextHelpFormatter)
    add_output_args(pfwt)

    pfwi = fwsub.add_parser("update-info", help="Show firmware update methods exposed by UpdateService.", formatter_class=RawTextHelpFormatter)
    add_output_args(pfwi)
    pfwi.add_argument("--target-path", default="", help="Override UpdateService path (default: /redfish/v1/UpdateService).")

    pfwp = fwsub.add_parser("preflight", help="Non-destructive firmware update plan and compatibility check.", formatter_class=RawTextHelpFormatter)
    add_output_args(pfwp)
    pfwp.add_argument("--file", default="", help="Local firmware image to inspect/hash.")
    pfwp.add_argument("--image-uri", default="", help="URI the BMC can pull for SimpleUpdate.")
    pfwp.add_argument("--method", choices=["auto", "multipart", "http-push", "simple"], default="auto", help="Requested update method. auto can use firmware compatibility cache.")
    pfwp.add_argument("--update-uri", default="", help="Override upload/action URI if discovery is wrong.")
    pfwp.add_argument("--target-path", default="", help="Override UpdateService path.")
    pfwp.add_argument("--targets", action="append", help="Target URI(s), repeatable or comma-separated.")
    pfwp.add_argument("--target-format", choices=["auto", "inventory-uri", "related-uri", "inventory-id", "none"], default="auto", help="Planned UpdateParameters Targets style.")
    pfwp.add_argument("--component", action="append", help="Friendly component alias: bmc,bios,hpm-fpga,retimer.")
    pfwp.add_argument("--allow-nonupdateable-target", action="store_true", help="Allow FirmwareInventory targets reporting Updateable=false.")
    pfwp.add_argument("--apply-time", default="", help="Apply time to include in the planned parameters.")
    pfwp.add_argument("--transfer-protocol", default="", help="SimpleUpdate transfer protocol for --image-uri.")
    pfwp.add_argument("--sha256", default="", help="Expected SHA256 for --file.")
    pfwp.add_argument("--check-sol", action="store_true", help="Also probe SOL reachability for firmware-watch planning.")
    pfwp.add_argument("--save-compat", action="store_true", help="Save the selected method/target format into the firmware compatibility cache without flashing.")

    pfwcompat = fwsub.add_parser("compat", help="Firmware update compatibility cache commands.", formatter_class=RawTextHelpFormatter)
    add_output_args(pfwcompat)
    compsub = pfwcompat.add_subparsers(dest="compat_cmd")

    pcpl = compsub.add_parser("list", help="List firmware compatibility cache records.", formatter_class=RawTextHelpFormatter)
    add_output_args(pcpl)
    pcpl.add_argument("--component", default="", help="Only show this component cache key.")
    pcpl.add_argument("--host", dest="compat_host", default="", help="Only show this host.")

    pcpc = compsub.add_parser("clear", help="Clear firmware compatibility cache records.", formatter_class=RawTextHelpFormatter)
    add_output_args(pcpc)
    pcpc.add_argument("--all", action="store_true", help="Clear the entire firmware compatibility cache.")
    pcpc.add_argument("--host", dest="compat_host", default="", help="Clear records for this host.")
    pcpc.add_argument("--signature-key", default="", help="Clear records for this BMC signature.")
    pcpc.add_argument("--component", default="", help="Only clear this component cache key.")

    pcpp = compsub.add_parser("probe", help="Run preflight and optionally save selected compatibility.", formatter_class=RawTextHelpFormatter)
    add_output_args(pcpp)
    pcpp.add_argument("--file", default="", help="Local firmware image to inspect/hash.")
    pcpp.add_argument("--image-uri", default="", help="URI the BMC can pull for SimpleUpdate.")
    pcpp.add_argument("--method", choices=["auto", "multipart", "http-push", "simple"], default="auto", help="Requested update method.")
    pcpp.add_argument("--update-uri", default="", help="Override upload/action URI.")
    pcpp.add_argument("--target-path", default="", help="Override UpdateService path.")
    pcpp.add_argument("--targets", action="append", help="Target URI(s), repeatable or comma-separated.")
    pcpp.add_argument("--target-format", choices=["auto", "inventory-uri", "related-uri", "inventory-id", "none"], default="auto", help="Planned target format.")
    pcpp.add_argument("--component", action="append", help="Friendly component alias.")
    pcpp.add_argument("--allow-nonupdateable-target", action="store_true", help="Allow non-updateable target rows.")
    pcpp.add_argument("--apply-time", default="", help="Planned apply time.")
    pcpp.add_argument("--transfer-protocol", default="", help="SimpleUpdate transfer protocol.")
    pcpp.add_argument("--sha256", default="", help="Expected SHA256 for --file.")
    pcpp.add_argument("--check-sol", action="store_true", help="Also probe SOL reachability.")
    pcpp.add_argument("--save", action="store_true", help="Save successful preflight selection into compatibility cache.")

    pfwtask = fwsub.add_parser("task", help="List or watch Redfish TaskService tasks.", formatter_class=RawTextHelpFormatter)
    add_output_args(pfwtask)
    tasksub = pfwtask.add_subparsers(dest="task_cmd")

    ptaskl = tasksub.add_parser("list", help="List Redfish tasks, newest first by default.", formatter_class=RawTextHelpFormatter)
    add_output_args(ptaskl)
    ptaskl.add_argument("--active-only", action="store_true", help="Only show tasks that are not in a terminal state.")
    ptaskl.add_argument("--all", dest="active_only", action="store_false", help="Show completed and active tasks.")
    ptaskl.add_argument("--limit", type=int, default=20, help="Maximum tasks to print. Use 0 for all.")
    ptaskl.add_argument("--task-collection", default="", help="Override task collection URI. Default discovers TaskService/Tasks.")
    ptaskl.set_defaults(active_only=False, latest_first=True)

    ptaskw = tasksub.add_parser("watch", help="Watch a task URI, or the newest active task with --latest.", formatter_class=RawTextHelpFormatter)
    add_output_args(ptaskw)
    ptaskw.add_argument("--task-uri", default="", help="Task URI or task monitor URI to poll.")
    ptaskw.add_argument("--latest", action="store_true", help="Watch the newest active task from TaskService.")
    ptaskw.add_argument("--active-only", action="store_true", default=True, help="When using --latest, prefer tasks that are not terminal.")
    ptaskw.add_argument("--task-collection", default="", help="Override task collection URI. Default discovers TaskService/Tasks.")
    ptaskw.add_argument("--task-timeout", type=int, default=1800, help="Max seconds to wait for task completion.")
    ptaskw.add_argument("--task-interval", type=int, default=10, help="Seconds between task polls.")
    ptaskw.set_defaults(latest_first=True, limit=1)

    pfwu = fwsub.add_parser("update", help="Upload/start a firmware update via Redfish UpdateService.", formatter_class=RawTextHelpFormatter)
    add_output_args(pfwu)
    pfwu.add_argument("--file", default="", help="Local firmware image to upload, e.g. path/to/file.zip. Uses multipart/http-push methods.")
    pfwu.add_argument("--image-uri", default="", help="URI the BMC can pull for SimpleUpdate, e.g. tftp://server/file.bin.")
    pfwu.add_argument("--method", choices=["auto", "multipart", "http-push", "simple"], default="auto", help="Update method. auto prefers MultipartHttpPushUri for --file.")
    pfwu.add_argument("--update-uri", default="", help="Override upload/action URI if discovery is wrong.")
    pfwu.add_argument("--target-path", default="", help="Override UpdateService path (default: /redfish/v1/UpdateService).")
    pfwu.add_argument("--targets", action="append", help="Target resource URI(s), repeatable or comma-separated.")
    pfwu.add_argument("--target-format", choices=["auto", "inventory-uri", "related-uri", "inventory-id", "none"], default="auto", help="How to send UpdateParameters Targets. auto retries safe alternate forms when Redfish rejects Targets formatting.")
    pfwu.add_argument("--component", action="append", help="Friendly component alias to update, repeatable or comma-separated. Examples: bmc,bios,hpm-fpga,retimer.")
    pfwu.add_argument("--allow-nonupdateable-target", action="store_true", help="Allow targeting inventory that reports Updateable=false. Default refuses it.")
    pfwu.add_argument("--apply-time", default="", help="Apply time, e.g. Immediate or OnReset, if the platform supports it.")
    pfwu.add_argument("--transfer-protocol", default="", help="SimpleUpdate transfer protocol when using --image-uri, e.g. TFTP/HTTP/HTTPS.")
    pfwu.add_argument("--sha256", default="", help="Expected SHA256 for --file before upload.")
    pfwu.add_argument("--file-field", default="UpdateFile", help="Multipart file field name. Default: UpdateFile.")
    pfwu.add_argument("--params-field", default="UpdateParameters", help="Multipart JSON parameters field name. Default: UpdateParameters.")
    pfwu.add_argument("--dry-run", action="store_true", help="Discover target/method and hash file, but do not POST.")
    pfwu.add_argument("--confirm", action="store_true", help="Actually start the firmware update. Required unless --dry-run is used.")
    pfwu.add_argument("--wait-task", action="store_true", help="If Redfish returns a task/monitor URI, wait for completion.")
    pfwu.add_argument("--watch-latest-task", action="store_true", help="If --wait-task gets no task URI, watch newest active TaskService task.")
    pfwu.add_argument("--task-timeout", type=int, default=1800, help="Max seconds to wait for firmware task when --wait-task is used.")
    pfwu.add_argument("--task-interval", type=int, default=10, help="Seconds between firmware task polls.")
    pfwu.add_argument("--snapshot-before", action="store_true", help="Capture firmware inventory before the update.")
    pfwu.add_argument("--snapshot-after", action="store_true", help="Capture firmware inventory after the update/wait.")
    pfwu.add_argument("--snapshot-after-delay", type=int, default=0, help="Seconds to wait before post-update snapshot.")
    pfwu.add_argument("--bmc-wait-online", action="store_true", help="After update/task, wait for Redfish to answer again.")
    pfwu.add_argument("--bmc-wait-timeout", type=int, default=300, help="Max seconds for --bmc-wait-online.")
    pfwu.add_argument("--bmc-wait-interval", type=int, default=5, help="Seconds between BMC reachability checks.")
    pfwu.add_argument("--bmc-require-offline", action="store_true", help="For --bmc-wait-online, require seeing the BMC drop offline first.")
    pfwu.add_argument("--post-check-version", default="", help="Expected firmware version after update.")
    pfwu.add_argument("--post-check-component", action="append", help="Component/target to check for --post-check-version. Defaults to --component/--targets.")
    pfwu.add_argument("--progress", action="store_true", help="Print firmware phase progress to stderr during update runs.")
    pfwu.add_argument("--no-progress", action="store_true", help="Disable firmware phase progress output.")
    pfwu.add_argument("--progress-interval", type=int, default=5, help="Minimum seconds between repeated progress lines per host/phase.")
    pfwu.add_argument("--upload-stall-seconds", type=int, default=60, help="Mark/report a local upload as stalled after this many seconds without sent bytes.")
    pfwu.add_argument("--checkpoint-file", default="", help="Firmware update checkpoint JSON path. Default is based on image filename/component.")
    pfwu.add_argument("--resume", action="store_true", help="Skip hosts already marked successful in the checkpoint file.")
    pfwu.add_argument("--reset-checkpoint", action="store_true", help="Delete the checkpoint before starting this run.")
    pfwu.add_argument("--no-checkpoint", action="store_true", help="Disable checkpoint writes for this firmware run.")
    pfwu.add_argument("--no-firmware-cache", action="store_true", help="Do not read/write firmware update compatibility cache for this run.")
    pfwu.add_argument("--watch-sol", action="store_true", help="Capture SOL output while firmware update runs.")
    pfwu.add_argument("--sol-log-dir", default=None, help="Directory for firmware SOL logs. Default from config: ./sol-logs.")
    pfwu.add_argument("--sol-method", choices=["auto", "ssh2200", "obmc-console-client"], default=None, help="SOL capture method for --watch-sol.")
    pfwu.add_argument("--sol-port", type=int, default=None, help="Direct SOL SSH port for --watch-sol. Default: 2200.")
    pfwu.add_argument("--sol-ssh-port", type=int, default=None, help="BMC SSH port for obmc-console-client mode. Default: 22.")
    pfwu.add_argument("--sol-connect-timeout", type=int, default=None, help="Seconds to wait for SOL attach during --watch-sol.")
    pfwu.add_argument("--sol-capture-seconds", type=int, default=86400, help="Safety maximum seconds for each SOL capture thread.")
    pfwu.add_argument("--sol-post-seconds", type=int, default=30, help="Keep SOL capture running this many seconds after firmware command returns.")
    pfwu.add_argument("--sol-send-enter", action="store_true", help="Send Enter after SOL attaches for --watch-sol.")
    pfwu.add_argument("--sol-strip-ansi", action="store_true", help="Strip ANSI escapes from firmware SOL logs.")
    pfwu.add_argument("--fail-on-sol-pattern", action="append", help="Regex pattern in watched SOL logs that marks the firmware run failed. Repeatable.")
    pfwu.add_argument("--sol-watch-stop-on-match", dest="stop_on_match", action="store_true", help="Stop SOL capture after the first --fail-on-sol-pattern match.")
    pfwu.add_argument("--sol-watch-print-matches", dest="print_matches", action="store_true", help="Print matching SOL lines to stderr during --watch-sol.")

    pall = rfsub.add_parser(
        "collect",
        help="Run rf info + firmware list + logs + hardware (multi-host friendly).",
        formatter_class=RawTextHelpFormatter,
    )
    add_output_args(pall)
    pall.add_argument("--skip-info", action="store_true", help="Skip rf info.")
    pall.add_argument("--skip-firmware", action="store_true", help="Skip firmware inventory collection.")
    pall.add_argument("--skip-logs", action="store_true", help="Skip rf logs.")
    pall.add_argument("--skip-hardware", action="store_true", help="Skip rf hardware.")
    pall.add_argument("--mode", choices=["summary", "full"], default="summary", help="Hardware mode: summary or full.")
    pall.add_argument("--with-thermal", action="store_true", help="Include thermal details (hardware).")
    pall.add_argument("--with-power", action="store_true", help="Include PSU details if available (hardware).")
    pall.add_argument("--all", action="store_true", help="Include cpu/dimm/nic/drive + thermal + power (hardware).")
    pall.add_argument("--only", action="append", help="Limit categories for hardware (repeatable or comma-separated).")
    pall.add_argument("--id", action="append", help="Limit component id(s) for hardware (repeatable or comma-separated).")
    pall.add_argument("--match", action="append", help="Substring match against Id/Name/Model/Serial/Part (repeatable).")
    pall.add_argument("--summary", action="store_true", help="Print counts summary table (hardware).")
    pall.add_argument("--expect", action="append", help="Expected counts like cpu=2,dimm=32 (repeatable).")
    pall.add_argument("--counts-only", action="store_true", help="Only print counts summary (hardware).")
    pall.add_argument("--full-info", action="store_true", help="Do not compact DIMM rows; print the raw/full DIMM fields.")
    pall.add_argument("--consolidated", action="store_true", help="Print one combined output table (one row per host).")
    pall.add_argument("--totals-row", action="store_true", help="(consolidated) Add a final totals row (counts + item totals).")
    pall.add_argument("--json-array", action="store_true", help="(consolidated,json) Force one big JSON array instead of JSONL.")

    prfh = rfsub.add_parser("health", help="One-pass Redfish health bundle summary.", formatter_class=RawTextHelpFormatter)
    add_output_args(prfh)
    prfh.add_argument("--output-dir", default="", help="Write a bundle directory with summary CSV/JSON and per-host JSON/text files.")
    prfh.add_argument("--expect-fans", type=int, default=None, help="Fail if discovered fan count does not match this number.")
    prfh.add_argument("--fan-min-rpm", type=float, default=0, help="Fail fans below this RPM. Default: disabled.")
    prfh.add_argument("--expect-psus", type=int, default=None, help="Fail if discovered PSU count does not match this number.")
    prfh.add_argument("--temp-max-c", type=float, default=0, help="Fail sensors at or above this Celsius value. Default: disabled.")
    prfh.add_argument("--hardware-fail-on-warning", action="store_true", help="Treat Warning/Degraded hardware categories as failed.")
    prfh.add_argument("--include-logs", action="store_true", help="Include BMC log count/severity summary in the bundle.")
    prfh.add_argument("--include-console", action="store_true", help="Include SOL probe status in the health row/bundle.")
    prfh.add_argument("--include-kvm", action="store_true", help="Include KVM/WebSocket discovery status in the health row/bundle.")
    prfh.add_argument("--skip-info", action="store_true", help="Skip rf info collection.")
    prfh.add_argument("--skip-firmware", action="store_true", help="Skip firmware summary collection.")
    prfh.add_argument("--skip-hardware", action="store_true", help="Skip hardware health collection.")
    prfh.add_argument("--skip-power", action="store_true", help="Skip host power-state collection.")

    prfl = rfsub.add_parser("logs", help="BMC logs via Redfish LogServices.", formatter_class=RawTextHelpFormatter)
    add_output_args(prfl)
    prfl.add_argument("--since", default=None, help="Filter logs since ISO time or relative duration like 24h, 7d, 90m.")
    prfl.add_argument("--last", type=int, default=None, help="Keep only the last N log entries after filtering.")
    prfl.add_argument("--severity", action="append", help="Filter severity (repeatable or comma-separated), e.g. Warning,Critical.")
    prfl.add_argument("--contains", action="append", help="Substring filter across message fields (repeatable).")

    phw = rfsub.add_parser("hardware", help="Full hardware inventory via Redfish.", formatter_class=RawTextHelpFormatter)
    add_output_args(phw)
    phw.add_argument(
        "--mode",
        choices=["full", "counts", "summary", "cpu", "dimms", "storage", "network", "fans", "psus", "temps", "thermal", "health-check"],
        default=None,
        help=(
            "Preset modes to reduce flags: "
            "full=--all --summary, counts=--counts-only, summary=one-row all-hardware summary, "
            "cpu=--only cpu, dimms=--only dimm, storage=--only drive, network=--only nic, "
            "fans=fan health/RPM check, psus=power supply check, temps=temperature check, thermal=fans+temps, health-check=combined hardware triage"
        ),
    )
    phw.add_argument("--with-thermal", action="store_true", help="Include fans/temps if available.")
    phw.add_argument("--expect-fans", type=int, default=None, help="For --mode fans, fail if the discovered fan count does not match this number.")
    phw.add_argument("--fan-min-rpm", type=float, default=0, help="For --mode fans, fail fans below this RPM. Default: 0 disables the custom floor.")
    phw.add_argument("--fan-fail-on-warning", action="store_true", help="For --mode fans, treat Redfish Warning/Degraded fan health as Failed.")
    phw.add_argument("--fan-summary-only", action="store_true", help="For --mode fans, print one summary row per host instead of per-fan details.")
    phw.add_argument("--expect-psus", type=int, default=None, help="For --mode psus or health-check, fail if discovered PSU count does not match this number.")
    phw.add_argument("--psu-fail-on-warning", action="store_true", help="For --mode psus, treat Redfish Warning/Degraded PSU health as Failed.")
    phw.add_argument("--psu-summary-only", action="store_true", help="For --mode psus, print one summary row per host instead of per-PSU details.")
    phw.add_argument("--temp-max-c", type=float, default=0, help="For --mode temps or health-check, fail sensors at or above this Celsius value. Default: 0 disables the custom ceiling.")
    phw.add_argument("--temp-fail-on-warning", action="store_true", help="For --mode temps, treat Redfish Warning/Degraded temperature status as Failed.")
    phw.add_argument("--temp-summary-only", action="store_true", help="For --mode temps, print one summary row per host instead of per-sensor details.")
    phw.add_argument("--hardware-fail-on-warning", action="store_true", help="For --mode health-check, treat warning/degraded hardware categories as Failed.")
    phw.add_argument("--with-power", action="store_true", help="Include PSU details if available.")
    phw.add_argument("--all", action="store_true", help="Include cpu/dimm/nic/drive + thermal + power.")
    phw.add_argument("--only", action="append", help="Limit categories (repeatable or comma-separated). e.g. --only cpu --only dimm")
    phw.add_argument("--id", action="append", help="Limit component id(s) (repeatable or comma-separated). e.g. --id P0 --id DIMM_A1")
    phw.add_argument("--match", action="append", help="Substring match against Id/Name/Model/Serial/Part (repeatable).")
    phw.add_argument("--summary", action="store_true", help="Print counts summary table (cpu/dimm/nic/drive/etc).")
    phw.add_argument("--expect", action="append", help="Expected counts like cpu=2,dimm=32 (repeatable). Also prints summary.")
    phw.add_argument("--counts-only", action="store_true", help="Only print counts summary (no component rows).")
    phw.add_argument("--full-info", action="store_true", help="Do not compact DIMM rows; print the raw/full DIMM fields.")


    pcon = sub.add_parser("console", help="Live SOL console attach/capture/send helpers.", formatter_class=RawTextHelpFormatter)
    add_output_args(pcon)
    consub = pcon.add_subparsers(dest="console_cmd")

    psol = consub.add_parser("sol", help="Interactively attach to one host Serial-over-LAN console.", formatter_class=RawTextHelpFormatter)
    add_output_args(psol)
    add_sol_connection_args(psol)

    psolp = consub.add_parser("sol-probe", help="Probe SOL SSH 2200 and BMC SSH console-client reachability.", formatter_class=RawTextHelpFormatter)
    add_output_args(psolp)
    add_sol_connection_args(psolp)
    psolp.add_argument("--port-timeout", type=int, default=2, help="TCP port probe timeout in seconds.")
    psolp.add_argument("--try-auth", action="store_true", help="Actually attach briefly to verify authentication/console behavior.")
    psolp.add_argument("--auth-seconds", type=int, default=2, help="Seconds to hold the auth test open.")

    psolc = consub.add_parser("sol-capture", help="Capture SOL output to per-host log files.", formatter_class=RawTextHelpFormatter)
    add_output_args(psolc)
    add_sol_capture_args(psolc)

    psols = consub.add_parser("sol-send", help="Send text/keys to SOL and optionally capture the response.", formatter_class=RawTextHelpFormatter)
    add_output_args(psols)
    add_sol_capture_args(psols)
    psols.set_defaults(seconds=5, title="sol-send")

    psolw = consub.add_parser("sol-watch", help="Capture SOL and detect live regex/literal patterns.", formatter_class=RawTextHelpFormatter)
    add_output_args(psolw)
    add_sol_capture_args(psolw)
    add_sol_pattern_args(psolw)
    psolw.set_defaults(title="sol-watch")

    psolr = consub.add_parser("sol-replay", help="Replay a captured SOL log, preserving timestamp delays when available.", formatter_class=RawTextHelpFormatter)
    add_output_args(psolr)
    psolr.add_argument("file", help="SOL log file to replay.")
    psolr.add_argument("--speed", type=float, default=1.0, help="Replay speed multiplier. 2.0 is twice as fast.")
    psolr.add_argument("--max-delay", type=float, default=5.0, help="Maximum delay between replayed lines. Default: 5 seconds.")
    psolr.add_argument("--no-timing", action="store_true", help="Print lines immediately instead of using timestamps.")
    psolr.add_argument("--strip-timestamps", action="store_true", help="Do not print leading ISO timestamps during replay.")

    pkvm = consub.add_parser("kvm-info", help="Discover likely graphical KVM/websocket endpoints.", formatter_class=RawTextHelpFormatter)
    add_output_args(pkvm)
    pkvm.add_argument("--full", action="store_true", help="Keep extra hint fields in table/csv output.")


    pf = sub.add_parser("fetch", help="Fetch a file into local cache (URL/path).", formatter_class=RawTextHelpFormatter)
    add_output_args(pf)
    pf.add_argument("--source", required=True, help="Source URL or local path to fetch.")
    pf.add_argument("--alias", required=True, help="Cache filename to store under.")
    pf.add_argument("--sha256", required=False, default=None, help="Optional SHA256 to verify.")
    pf.add_argument("--out-dir", required=False, default=None, help="Override output dir (defaults to cache dir).")


    ppl = sub.add_parser("plan", help="Plan group (create/validate/apply).", formatter_class=RawTextHelpFormatter)
    add_output_args(ppl)
    plsub = ppl.add_subparsers(dest="plan_cmd")

    pcr = plsub.add_parser("create", help="Interactive plan creator.", formatter_class=RawTextHelpFormatter)
    add_output_args(pcr)
    pcr.add_argument("--out", required=True, help="Output plan JSON path.")
    pcr.add_argument("--template", choices=["blank", "hw-snapshot", "triage"], default="blank", help="Starting template.")
    pcr.add_argument("--overwrite", action="store_true", help="Overwrite --out if it exists.")
    pcr.add_argument("--non-interactive", action="store_true", help="Write template and exit (no prompts).")

    pv = plsub.add_parser("validate", help="Validate plan file (and policy).", formatter_class=RawTextHelpFormatter)
    add_output_args(pv)
    pv.add_argument("--plan", required=True, help="Plan JSON file to validate.")
    pv.add_argument("--policy", default=None, help="Optional policy JSON file to validate.")

    pa = plsub.add_parser("apply", help="Apply a plan to hosts.", formatter_class=RawTextHelpFormatter)
    add_output_args(pa)
    pa.add_argument("--plan", required=True, help="Plan JSON file to apply.")
    pa.add_argument("--policy", default=None, help="Optional policy JSON file.")
    pa.add_argument("--resume", action="store_true", help="Resume from per-host checkpoints (skip completed steps).")
    pa.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and render the plan per-host, but do not execute steps. Add --write-artifacts to save files.",
    )

    pr = plsub.add_parser("render", help="Render/expand a plan and show per-host step + manual cmd mapping.", formatter_class=RawTextHelpFormatter)
    add_output_args(pr)
    pr.add_argument("--plan", required=True, help="Plan JSON file to render.")
    pr.add_argument("--cmd-max", type=int, default=120, help="(table) Truncate manual_cmd to this length.")
    pr.add_argument("--cmd-full", action="store_true", help="(table) Do not truncate manual_cmd.")

    pact = plsub.add_parser("actions", help="List/show plan action definitions.", formatter_class=RawTextHelpFormatter)
    add_output_args(pact)
    actsub = pact.add_subparsers(dest="actions_cmd")
    pal = actsub.add_parser("list", help="List actions supported by plans.", formatter_class=RawTextHelpFormatter)
    add_output_args(pal)
    pas = actsub.add_parser("show", help="Show one action's schema + manual equivalent.", formatter_class=RawTextHelpFormatter)
    add_output_args(pas)
    pas.add_argument("--action", required=True, help="Action name to show.")


    ppow = rfsub.add_parser(
        "power",
        help="Server/OS power controls via Redfish ComputerSystem.Reset.",
        formatter_class=RawTextHelpFormatter,
    )
    add_output_args(ppow)
    powsub = ppow.add_subparsers(dest="power_cmd")

    ppstate = powsub.add_parser("state", help="Show current server power state.", formatter_class=RawTextHelpFormatter)
    add_output_args(ppstate)


    for _name in ("on", "off", "cycle", "reset", "graceful-restart"):
        pa = powsub.add_parser(_name, help=f"Power {_name} via Redfish ComputerSystem.Reset.", formatter_class=RawTextHelpFormatter)
        add_output_args(pa)
        pa.add_argument("--confirm", action="store_true", help="Actually POST the power action. Required only for disruptive actions; not needed for plain power-on.")
        pa.add_argument("--dry-run", action="store_true", help="Show target/payload without POSTing.")
        pa.add_argument("--reset-type", default=None, help="Override ResetType (example: On, ForceOn, GracefulRestart, GracefulShutdown, ForceOff, ForceRestart).")
        pa.add_argument("--target-path", default="", help="Override Redfish reset action target path if discovery is wrong.")
        pa.add_argument("--wait-bmc", action="store_true", help="Wait for the BMC/Redfish service to answer before POSTing the host power action.")
        pa.add_argument("--bmc-timeout", type=int, default=300, help="Max seconds to wait for BMC before POSTing when --wait-bmc is used.")
        pa.add_argument("--bmc-interval", type=int, default=5, help="Seconds between BMC reachability checks when --wait-bmc is used.")
        pa.add_argument("--wait", action="store_true", help="After POSTing, wait for the expected PowerState (On for on/restart, Off for off).")
        pa.add_argument("--wait-timeout", type=int, default=300, help="Max seconds to wait for expected PowerState when --wait is used.")
        pa.add_argument("--wait-interval", type=int, default=5, help="Seconds between PowerState checks when --wait is used.")
        pa.add_argument("--boot-check", action="store_true", help="After POSTing, wait for PowerState=On plus OS ping/SSH reachability.")
        pa.add_argument("--boot-timeout", type=int, default=600, help="Max seconds for --boot-check.")
        pa.add_argument("--boot-interval", type=int, default=5, help="Seconds between --boot-check attempts.")
        pa.add_argument("--probe-timeout", type=int, default=2, help="Seconds for each ping/TCP probe during --boot-check.")
        pa.add_argument("--ping", action="store_true", help="During --boot-check, require ping to the OS host. Default: ping + SSH when neither --ping nor --ssh is given.")
        pa.add_argument("--ssh", action="store_true", help="During --boot-check, require SSH TCP port to open on the OS host. Default: ping + SSH when neither --ping nor --ssh is given.")
        pa.add_argument("--ssh-port", type=int, default=22, help="SSH TCP port to check during --boot-check.")
        pa.add_argument("--os-host", default="", help="OS hostname/IP for single-host --boot-check. Default: same as BMC host.")
        pa.add_argument("--os-host-map", default="", help="CSV/map file for --boot-check: bmc,os-host or bmc=os-host.")
        pa.add_argument("--os-host-prefix", default="", help="Prefix applied to BMC host when deriving OS host for --boot-check.")
        pa.add_argument("--os-host-suffix", default="", help="Suffix applied to BMC host when deriving OS host for --boot-check.")
        if _name == "off":
            pa.add_argument("--force", action="store_true", help="Use ForceOff instead of GracefulShutdown.")

    ppbring = powsub.add_parser(
        "bringup",
        help="Bus-bar workflow: wait for BMC, power on host, then optionally verify OS.",
        formatter_class=RawTextHelpFormatter,
    )
    add_output_args(ppbring)


    ppbring.add_argument("--confirm", action="store_true", help="Actually POST the power-on action. Power-on/bringup do not require --confirm.")
    ppbring.add_argument("--dry-run", action="store_true", help="Show target/payload without POSTing.")
    ppbring.add_argument("--reset-type", default=None, help="Override ResetType for power-on if a platform is being weird.")
    ppbring.add_argument("--target-path", default="", help="Override Redfish reset action target path if discovery is wrong.")
    ppbring.add_argument("--bmc-timeout", type=int, default=300, help="Max seconds to wait for BMC/Redfish before POSTing power-on.")
    ppbring.add_argument("--bmc-interval", type=int, default=5, help="Seconds between BMC reachability checks.")
    ppbring.add_argument("--no-wait", action="store_true", help="Do not wait for PowerState=On after POSTing power-on.")
    ppbring.add_argument("--wait-timeout", type=int, default=300, help="Max seconds to wait for PowerState=On.")
    ppbring.add_argument("--wait-interval", type=int, default=5, help="Seconds between PowerState checks.")
    ppbring.add_argument("--boot-check", action="store_true", help="After PowerState=On, verify OS ping/SSH reachability.")
    ppbring.add_argument("--boot-timeout", type=int, default=600, help="Max seconds for --boot-check.")
    ppbring.add_argument("--boot-interval", type=int, default=5, help="Seconds between --boot-check attempts.")
    ppbring.add_argument("--probe-timeout", type=int, default=2, help="Seconds for each ping/TCP probe during --boot-check.")
    ppbring.add_argument("--ping", action="store_true", help="During --boot-check, require ping to the OS host. Default: ping + SSH when neither --ping nor --ssh is given.")
    ppbring.add_argument("--ssh", action="store_true", help="During --boot-check, require SSH TCP port to open on the OS host. Default: ping + SSH when neither --ping nor --ssh is given.")
    ppbring.add_argument("--ssh-port", type=int, default=22, help="SSH TCP port to check during --boot-check.")
    ppbring.add_argument("--os-host", default="", help="OS hostname/IP for single-host --boot-check. Default: same as BMC host.")
    ppbring.add_argument("--os-host-map", default="", help="CSV/map file for --boot-check: bmc,os-host or bmc=os-host.")
    ppbring.add_argument("--os-host-prefix", default="", help="Prefix applied to BMC host when deriving OS host for --boot-check.")
    ppbring.add_argument("--os-host-suffix", default="", help="Suffix applied to BMC host when deriving OS host for --boot-check.")

    ppwait = powsub.add_parser("wait", help="Wait until Redfish reports PowerState On/Off.", formatter_class=RawTextHelpFormatter)
    add_output_args(ppwait)
    ppwait.add_argument("--state", choices=["On", "Off"], default="On", help="PowerState to wait for.")
    ppwait.add_argument("--timeout", type=int, default=300, help="Max seconds to wait.")
    ppwait.add_argument("--interval", type=int, default=5, help="Seconds between polls.")

    ppbc = powsub.add_parser("boot-check", help="Wait for PowerState=On plus OS ping/SSH reachability.", formatter_class=RawTextHelpFormatter)
    add_output_args(ppbc)
    ppbc.add_argument("--timeout", type=int, default=600, help="Max seconds to wait.")
    ppbc.add_argument("--interval", type=int, default=5, help="Seconds between attempts.")
    ppbc.add_argument("--probe-timeout", type=int, default=2, help="Seconds for each ping/TCP probe.")
    ppbc.add_argument("--ping", action="store_true", help="Require ping to the OS host. Default: ping + SSH when neither --ping nor --ssh is given.")
    ppbc.add_argument("--ssh", action="store_true", help="Require SSH TCP port to open on the OS host. Default: ping + SSH when neither --ping nor --ssh is given.")
    ppbc.add_argument("--ssh-port", type=int, default=22, help="SSH TCP port to check.")
    ppbc.add_argument("--os-host", default="", help="OS hostname/IP for single-host checks. Default: same as BMC host.")
    ppbc.add_argument("--os-host-map", default="", help="CSV/map file: bmc,os-host or bmc=os-host.")
    ppbc.add_argument("--os-host-prefix", default="", help="Prefix applied to BMC host when deriving OS host.")
    ppbc.add_argument("--os-host-suffix", default="", help="Suffix applied to BMC host when deriving OS host.")


    pbmc = rfsub.add_parser("bmc", help="BMC/Manager controls via Redfish Manager.Reset.", formatter_class=RawTextHelpFormatter)
    add_output_args(pbmc)
    bmcsub = pbmc.add_subparsers(dest="bmc_cmd")

    pbr = bmcsub.add_parser("reboot", help="Reboot the BMC/Manager, not the host OS.", formatter_class=RawTextHelpFormatter)
    add_output_args(pbr)
    pbr.add_argument("--confirm", action="store_true", help="Actually POST the BMC reboot. Required unless --dry-run is used.")
    pbr.add_argument("--dry-run", action="store_true", help="Show target/payload without POSTing.")
    pbr.add_argument("--reset-type", default="ForceRestart", help="Manager ResetType (default: ForceRestart).")
    pbr.add_argument("--target-path", default="", help="Override Manager.Reset target path if discovery is wrong.")

    pbw = bmcsub.add_parser("wait-online", help="Wait until the BMC Redfish service is reachable.", formatter_class=RawTextHelpFormatter)
    add_output_args(pbw)
    pbw.add_argument("--timeout", type=int, default=180, help="Max seconds to wait.")
    pbw.add_argument("--interval", type=int, default=5, help="Seconds between polls.")
    pbw.add_argument("--require-offline", action="store_true", help="Do not report success until the BMC has first gone offline.")


    pid = rfsub.add_parser("identify", help="Set locator/identify LED state on chassis/system resources.", formatter_class=RawTextHelpFormatter)
    add_output_args(pid)
    idsub = pid.add_subparsers(dest="identify_cmd")
    pprobe = idsub.add_parser("probe", help="Discover and optionally test locator/identify support.", formatter_class=RawTextHelpFormatter)
    add_output_args(pprobe)
    pprobe.add_argument("--scope", choices=["chassis", "system", "both"], default="both", help="Resource scope to inspect.")
    pprobe.add_argument("--try-patch", action="store_true", help="Actually PATCH candidate locator properties to prove what works.")
    pprobe.add_argument("--include-missing", action="store_true", help="With --try-patch, test common properties even if GET does not advertise them.")
    pprobe.add_argument("--no-restore", action="store_true", help="Do not restore previous locator state after a successful probe PATCH.")
    pprobe.add_argument("--no-legacy", action="store_true", help="Skip older OpenBMC /xyz LED group probe.")

    pstatus = idsub.add_parser("status", help="Read current locator/identify state without changing it.", formatter_class=RawTextHelpFormatter)
    add_output_args(pstatus)
    pstatus.add_argument("--scope", choices=["chassis", "system", "both"], default="both", help="Resource scope to inspect.")
    pstatus.add_argument("--no-legacy", action="store_true", help="Skip older OpenBMC /xyz LED group status check.")

    for _name in ("on", "blink", "off"):
        pia = idsub.add_parser(_name, help=f"Set identify LED {_name}.", formatter_class=RawTextHelpFormatter)
        add_output_args(pia)
        pia.add_argument("--scope", choices=["chassis", "system", "both"], default="chassis", help="Target resource scope.")
        pia.add_argument("--identify-method", choices=["auto", "location", "indicator", "legacy"], default="auto", help="Locator method: auto probe/cache, LocationIndicatorActive, IndicatorLED, or OpenBMC legacy Asserted.")
        pia.add_argument("--no-identify-cache", action="store_true", help="Do not read/write the identify compatibility cache for this run.")
        pia.add_argument("--dry-run", action="store_true", help="Show target/payload without PATCHing.")
        pia.add_argument("--duration", type=int, default=0, help="Seconds to leave on/blink before automatically turning it off.")


    pboot = rfsub.add_parser(
        "boot",
        help="Boot controls via Redfish (best effort; platform dependent).",
        formatter_class=RawTextHelpFormatter,
    )
    bsub = pboot.add_subparsers(dest="boot_cmd")

    pbopt = bsub.add_parser("options", help="List BootOptions if exposed.", formatter_class=RawTextHelpFormatter)
    add_output_args(pbopt)

    pborder = bsub.add_parser("order", help="Get/set BootOrder (best effort).", formatter_class=RawTextHelpFormatter)
    add_output_args(pborder)
    pborder.add_argument("--get", action="store_true", help="Show Boot override fields + BootOrder.")
    pborder.add_argument("--set-first-match", dest="set_first_match", default=None, help="Move first matching boot entry to top and PATCH.")

    pbonce = bsub.add_parser("once", help="Set one-time boot override.", formatter_class=RawTextHelpFormatter)
    add_output_args(pbonce)
    pbonce.add_argument("--target", required=True, help="Override target enum (e.g. Pxe, Hdd, Cd, BiosSetup).")
    pbonce.add_argument("--mode", default="", help="Optional mode (UEFI/Legacy) if supported.")
    p.set_defaults(prog=p.prog)
    return p


# Reads job status JSON without making callers parse files by hand.
def _read_job_status(job_dir: str) -> Dict[str, Any]:
    """Read one background job status file."""
    p = Path(os.path.expanduser(job_dir)) / "job.json"
    if not p.exists():
        return {"command_status": "Failed", "error": f"No job.json found in {job_dir}"}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        return {"command_status": "Failed", "job_dir": job_dir, "error": str(e)}


# Writes job status JSON for shell-launched background jobs.
def _write_job_status(path: Path, payload: Dict[str, Any]) -> None:
    """Write background job status metadata."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    tmp.replace(path)


# Portable shell quoting helper for background run scripts.
def shlex_join(parts: List[str]) -> str:
    """Join shell arguments safely."""
    import shlex
    return " ".join(shlex.quote(str(p)) for p in parts)


# Removes background-only options before launching the real child command.
def _argv_without_background(argv: List[str]) -> List[str]:
    """Return argv with launcher-only flags removed."""
    remove_value_opts = {"--job-dir", "--job-name", "--output", "--error-output"}
    remove_bool_opts = {"--background", "--background-wait"}
    out: List[str] = [argv[0]]
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in remove_bool_opts:
            i += 1
            continue
        if a in remove_value_opts:
            i += 2
            continue
        if any(a.startswith(x + "=") for x in remove_value_opts):
            i += 1
            continue
        out.append(a)
        i += 1
    return out


# Launches the current command as a background job with logs and checkpointing.
def _launch_background(args: argparse.Namespace) -> int:
    """Start a detached run and print where its receipts live."""
    root = Path(os.path.expanduser(str(getattr(args, "job_dir", "") or "~/.obmc_jobs"))).resolve()
    if root.name != ".obmc_jobs" and str(getattr(args, "job_dir", "") or ""):
        job_dir = root
    else:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        name = core.sanitize(str(getattr(args, "job_name", "") or core.infer_action_key(args) or "obmc-job"))
        job_dir = root / f"{stamp}-{name}"
    job_dir.mkdir(parents=True, exist_ok=True)

    fmt = str(getattr(args, "format", "table") or "table").lower()
    ext = "json" if fmt == "json" else ("csv" if fmt == "csv" else "txt")
    stdout_path = job_dir / f"stdout.{ext}"
    stderr_path = job_dir / "stderr.log"
    checkpoint_path = job_dir / "checkpoint.json"
    stop_path = job_dir / "STOP"
    status_path = job_dir / "job.json"
    run_script = job_dir / "run.sh"

    child_argv = _argv_without_background(list(sys.argv))
    injected: List[str] = []
    if "--batch-checkpoint" not in child_argv and not any(x.startswith("--batch-checkpoint=") for x in child_argv):
        injected.extend(["--batch-checkpoint", str(checkpoint_path)])
    if "--stop-file" not in child_argv and not any(x.startswith("--stop-file=") for x in child_argv):
        injected.extend(["--stop-file", str(stop_path)])
    if injected:
        cmd_names = {"job", "init-config", "config", "doctor", "cmd", "rf", "fetch", "plan", "console"}
        insert_at = next((i for i, x in enumerate(child_argv[1:], start=1) if x in cmd_names), len(child_argv))
        child_argv = child_argv[:insert_at] + injected + child_argv[insert_at:]

    initial = {
        "command_status": "Running",
        "job_dir": str(job_dir),
        "pid": None,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "command": child_argv,
        "stdout": str(stdout_path),
        "stderr": str(stderr_path),
        "checkpoint": str(checkpoint_path),
        "stop_file": str(stop_path),
    }
    _write_job_status(status_path, initial)

    # Shell wrapper lets the job update status after the Python process exits.
    script = """#!/bin/sh
cd {cwd}
python3 - <<'PYJOB1'
import json, os, time
p = {status!r}
with open(p, "r", encoding="utf-8") as f:
    data = json.load(f)
data["command_status"] = "Running"
data["pid"] = os.getpid()
data["started_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
with open(p, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
PYJOB1
{cmd} > {stdout} 2> {stderr}
rc=$?
export OBMC_JOB_RC="$rc"
python3 - <<'PYJOB2'
import json, os, time
p = {status!r}
with open(p, "r", encoding="utf-8") as f:
    data = json.load(f)
rc = int(os.environ.get("OBMC_JOB_RC", "1"))
data["command_status"] = "OK" if rc == 0 else "Failed"
data["exit_code"] = rc
data["exit_meaning"] = {meanings!r}.get(rc, "unknown exit code")
data["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
with open(p, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
PYJOB2
exit $rc
""".format(
        cwd=shlex_join([str(Path.cwd())]),
        status=str(status_path),
        cmd=shlex_join(child_argv),
        stdout=shlex_join([str(stdout_path)]),
        stderr=shlex_join([str(stderr_path)]),
        meanings=getattr(core, "EXIT_CODE_MEANINGS", {}),
    )
    run_script.write_text(script, encoding="utf-8")
    run_script.chmod(0o755)

    proc = subprocess.Popen(["/bin/sh", str(run_script)], start_new_session=True)
    status = _read_job_status(str(job_dir))
    status["pid"] = proc.pid
    _write_job_status(status_path, status)

    print(core.print_format(getattr(args, "format", "table"), [{
        "command_status": "Started",
        "job_dir": str(job_dir),
        "pid": proc.pid,
        "stdout": str(stdout_path),
        "stderr": str(stderr_path),
        "checkpoint": str(checkpoint_path),
        "stop_file": str(stop_path),
    }]))
    if getattr(args, "background_wait", False):
        return _cmd_job_wait_path(str(job_dir), interval=5, fmt=getattr(args, "format", "table"))
    return core.EC_OK


# Lists known job status files.
def _cmd_job_list(args: argparse.Namespace) -> int:
    """List background jobs under ~/.obmc_jobs."""
    root = Path(os.path.expanduser(str(getattr(args, "job_dir", "") or "~/.obmc_jobs")))
    rows = []
    for p in sorted(root.glob("*/job.json"), reverse=True):
        rec = _read_job_status(str(p.parent))
        rows.append({
            "command_status": rec.get("command_status", "Unknown"),
            "job_dir": str(p.parent),
            "pid": rec.get("pid", ""),
            "exit_code": rec.get("exit_code", ""),
            "started_at": rec.get("started_at", ""),
            "finished_at": rec.get("finished_at", ""),
            "stdout": rec.get("stdout", ""),
            "stderr": rec.get("stderr", ""),
        })
    print(core.print_format(getattr(args, "format", "table"), rows))
    return core.EC_OK


# Prints one job status.
def _cmd_job_status(args: argparse.Namespace) -> int:
    """Print one background job status."""
    rec = _read_job_status(getattr(args, "job_dir", ""))
    print(core.print_format(getattr(args, "format", "table"), [rec]))
    return core.EC_OK if rec.get("command_status") != "Failed" or "exit_code" in rec else core.EC_FAIL


# Waits for a job status to become terminal.
def _cmd_job_wait_path(job_dir: str, interval: int = 5, fmt: str = "table") -> int:
    """Wait for a background job to complete and print a final notification."""
    while True:
        rec = _read_job_status(job_dir)
        status = str(rec.get("command_status", "")).lower()
        if status in {"ok", "failed", "stopped", "completed"} or "exit_code" in rec:
            print(core.print_format(fmt, [rec]))
            return int(rec.get("exit_code", core.EC_OK if status == "ok" else core.EC_FAIL))
        time.sleep(max(1, int(interval)))


# Waits for a background job from the CLI.
def _cmd_job_wait(args: argparse.Namespace) -> int:
    """CLI wrapper for waiting on a background job."""
    return _cmd_job_wait_path(getattr(args, "job_dir", ""), getattr(args, "interval", 5), getattr(args, "format", "table"))


# Requests a cooperative stop for a job.
def _cmd_job_stop(args: argparse.Namespace) -> int:
    """Touch the job stop file so fanout stops scheduling new hosts."""
    job_dir = Path(os.path.expanduser(str(getattr(args, "job_dir", "")))).resolve()
    stop = job_dir / "STOP"
    stop.write_text("stop requested\n", encoding="utf-8")
    rec = _read_job_status(str(job_dir))
    rec["command_status"] = "StopRequested"
    rec["stop_requested_at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    _write_job_status(job_dir / "job.json", rec)
    print(core.print_format(getattr(args, "format", "table"), [{"command_status": "StopRequested", "job_dir": str(job_dir), "stop_file": str(stop)}]))
    return core.EC_OK

_PRINT_LOCK = threading.Lock()


# Formats emit without leaking extra details to callers.
def _emit(txt: str) -> None:
    with _PRINT_LOCK:
        print(txt, flush=True)


# Loads arguments, applies config, dispatches the command, and exits.
def main() -> int:
    help_keys = [
        "quickstart",
        "help index",
        "doctor",
        "init-config",
        "config",
        "config show",
        "config validate",
        "config views",
        "config action-key",
        "job",
        "job list",
        "job status",
        "job wait",
        "job stop",
        "self-test",
        "exit-codes",
        "fetch",
        "cmd",
        "cmd snap",
        "cmd run",
        "console",
        "console sol",
        "console sol-probe",
        "console sol-capture",
        "console sol-send",
        "console sol-watch",
        "console sol-replay",
        "console kvm-info",
        "rf",
        "rf info",
        "rf firmware",
        "rf firmware list",
        "rf firmware full",
        "rf firmware summary",
        "rf firmware compare",
        "rf firmware targets",
        "rf firmware update-info",
        "rf firmware preflight",
        "rf firmware compat",
        "rf firmware compat list",
        "rf firmware compat clear",
        "rf firmware compat probe",
        "rf firmware task",
        "rf firmware task list",
        "rf firmware task watch",
        "rf firmware update",
        "rf collect",
        "rf health",
        "rf logs",
        "rf hardware",
        "rf power",
        "rf power state",
        "rf power on",
        "rf power off",
        "rf power cycle",
        "rf power reset",
        "rf power graceful-restart",
        "rf power bringup",
        "rf power wait",
        "rf power boot-check",
        "rf bmc",
        "rf bmc reboot",
        "rf bmc wait-online",
        "rf identify",
        "rf identify probe",
        "rf identify status",
        "rf identify on",
        "rf identify blink",
        "rf identify off",
        "rf boot",
        "rf boot options",
        "rf boot order",
        "rf boot once",
        "plan",
        "plan create",
        "plan validate",
        "plan render",
        "plan actions",
        "plan actions list",
        "plan actions show",
        "plan apply",
    ]


    argv = list(sys.argv)


    if len(argv) == 1:
        helptext.print_quickstart(prog=argv[0])
        return core.EC_OK
    if "-h" in argv[1:] or "--help" in argv[1:]:
        argv = [argv[0]] + [a for a in argv[1:] if a not in ("-h", "--help")]
        argv.append("help")


    if helptext.maybe_contextual_help_anywhere(argv, help_keys):
        return core.EC_OK

    parser = build_parser()
    args = parser.parse_args()
    if not hasattr(args, "format"):
        args.format = "table"
    if not hasattr(args, "columns"):
        args.columns = ""
    if not hasattr(args, "view"):
        args.view = "full"
    if not hasattr(args, "hide_empty_columns"):
        args.hide_empty_columns = True
    if getattr(args, "json", False):
        args.format = "json"

    if getattr(args, "background", False):
        return _launch_background(args)

    # Simple foreground file redirection for large CSV/JSON/table output.
    if getattr(args, "output", ""):
        Path(os.path.expanduser(args.output)).parent.mkdir(parents=True, exist_ok=True)
        sys.stdout = open(os.path.expanduser(args.output), "w", encoding="utf-8")
    if getattr(args, "error_output", ""):
        Path(os.path.expanduser(args.error_output)).parent.mkdir(parents=True, exist_ok=True)
        sys.stderr = open(os.path.expanduser(args.error_output), "w", encoding="utf-8")

    if args.help_all:
        helptext.print_all_help(sys.argv[0], help_keys, with_examples=bool(getattr(args, "with_examples", False)))
        return core.EC_OK
    if getattr(args, "with_examples", False) and not getattr(args, "cmd", None):
        helptext.print_quickstart(sys.argv[0], with_examples=True)
        return core.EC_OK

    try:
        cfg = core.load_config(args.config, profile=getattr(args, "profile", None))
        core.apply_settings(args, cfg)
        core.set_debug(bool(getattr(args, "debug", False)))
        core.set_debug_http(bool(getattr(args, "debug_http", False)))


        if args.cmd == "self-test":
            return cmds.cmd_self_test(args)

        if args.cmd == "job":
            job_cmd = getattr(args, "job_cmd", None) or "list"
            if job_cmd == "list":
                return _cmd_job_list(args)
            if job_cmd == "status":
                return _cmd_job_status(args)
            if job_cmd == "wait":
                return _cmd_job_wait(args)
            if job_cmd == "stop":
                return _cmd_job_stop(args)
            _emit(helptext.render("job", sys.argv[0]))
            return core.EC_USAGE

        if args.cmd == "init-config":
            return core.cmd_init_config(args)

        if args.cmd == "config":
            return cmds.cmd_config(args)


        if args.cmd == "doctor":
            hosts = []
            try:

                if getattr(args, "hosts", None) or getattr(args, "hosts_file", None):
                    hosts = core.read_hosts(args)
            except Exception:
                hosts = []
            return cmds.cmd_doctor(args, hosts)


        if args.cmd == "rf":
            if not args.rf_cmd:
                _emit(helptext.render("rf", sys.argv[0]))
                return core.EC_USAGE
            if args.rf_cmd == "firmware" and getattr(args, "fw_cmd", "") == "compat" and getattr(args, "compat_cmd", "list") in {"list", "clear"}:
                hosts = []
            else:
                hosts = core.read_hosts(args)
            if args.rf_cmd == "info":
                return cmds.cmd_rf_info(args, hosts)
            if args.rf_cmd == "firmware":
                fw_cmd = getattr(args, "fw_cmd", None) or "list"
                if fw_cmd == "list":
                    return cmds.cmd_rf_firmware_list(args, hosts)
                if fw_cmd == "full":
                    return cmds.cmd_rf_firmware_full(args, hosts)
                if fw_cmd == "summary":
                    return cmds.cmd_rf_firmware_summary(args, hosts)
                if fw_cmd == "compare":
                    return cmds.cmd_rf_firmware_compare(args, hosts)
                if fw_cmd == "targets":
                    return cmds.cmd_rf_firmware_targets(args, hosts)
                if fw_cmd == "update-info":
                    return cmds.cmd_rf_firmware_update_info(args, hosts)
                if fw_cmd == "preflight":
                    return cmds.cmd_rf_firmware_preflight(args, hosts)
                if fw_cmd == "compat":
                    return cmds.cmd_rf_firmware_compat(args, hosts)
                if fw_cmd == "task":
                    task_cmd = getattr(args, "task_cmd", None) or "list"
                    if task_cmd == "list":
                        return cmds.cmd_rf_firmware_task_list(args, hosts)
                    if task_cmd == "watch":
                        return cmds.cmd_rf_firmware_task_watch(args, hosts)
                    _emit(helptext.render("rf firmware task", sys.argv[0]))
                    return core.EC_USAGE
                if fw_cmd == "update":
                    return cmds.cmd_rf_firmware_update(args, hosts)
                _emit(helptext.render("rf firmware", sys.argv[0]))
                return core.EC_USAGE
            if args.rf_cmd == "logs":
                return cmds.cmd_rf_logs(args, hosts)
            if args.rf_cmd == "hardware":
                return cmds.cmd_rf_hardware(args, hosts)
            if args.rf_cmd == "collect":
                return cmds.cmd_rf_collect(args, hosts)
            if args.rf_cmd == "health":
                return cmds.cmd_rf_health(args, hosts)

            if args.rf_cmd == "power":

                if not getattr(args, "power_cmd", None):
                    _emit(helptext.render("rf power", sys.argv[0]))
                    return core.EC_USAGE
                return cmds.cmd_rf_power(args, hosts)

            if args.rf_cmd == "bmc":

                if not getattr(args, "bmc_cmd", None):
                    _emit(helptext.render("rf bmc", sys.argv[0]))
                    return core.EC_USAGE
                return cmds.cmd_rf_bmc(args, hosts)

            if args.rf_cmd == "identify":
                if not getattr(args, "identify_cmd", None):
                    _emit(helptext.render("rf identify", sys.argv[0]))
                    return core.EC_USAGE
                return cmds.cmd_rf_identify(args, hosts)

            if args.rf_cmd == "boot":


                if not getattr(args, "boot_cmd", None):
                    _emit(helptext.render("rf boot", sys.argv[0]))
                    return core.EC_USAGE
                if args.boot_cmd == "options":
                    return cmds.cmd_rf_boot_options(args, hosts)
                if args.boot_cmd == "order":
                    return cmds.cmd_rf_boot_order(args, hosts)
                if args.boot_cmd == "once":
                    return cmds.cmd_rf_boot_once(args, hosts)

                _emit(helptext.render(f"rf boot {args.boot_cmd}", sys.argv[0]))
                return core.EC_USAGE

            _emit(helptext.render(f"rf {args.rf_cmd}", sys.argv[0]))
            return core.EC_USAGE


        if args.cmd == "cmd":
            if not getattr(args, "cmd_cmd", None):
                _emit(helptext.render("cmd", sys.argv[0]))
                return core.EC_USAGE
            if args.cmd_cmd == "snap":
                return cmds.cmd_cmd_snap(args)
            if args.cmd_cmd == "run":
                return cmds.cmd_cmd_run(args)

            _emit(helptext.render(f"cmd {args.cmd_cmd}", sys.argv[0]))
            return core.EC_USAGE


        if args.cmd == "console":
            if not getattr(args, "console_cmd", None):
                _emit(helptext.render("console", sys.argv[0]))
                return core.EC_USAGE
            if args.console_cmd == "sol-replay":
                return cmds.cmd_console_sol_replay(args)
            hosts = core.read_hosts(args)
            if args.console_cmd == "sol":
                return cmds.cmd_console_sol(args, hosts)
            if args.console_cmd == "sol-probe":
                return cmds.cmd_console_sol_probe(args, hosts)
            if args.console_cmd == "sol-capture":
                return cmds.cmd_console_sol_capture(args, hosts)
            if args.console_cmd == "sol-send":
                return cmds.cmd_console_sol_send(args, hosts)
            if args.console_cmd == "sol-watch":
                return cmds.cmd_console_sol_watch(args, hosts)
            if args.console_cmd == "kvm-info":
                return cmds.cmd_console_kvm_info(args, hosts)
            _emit(helptext.render(f"console {args.console_cmd}", sys.argv[0]))
            return core.EC_USAGE

        if args.cmd == "fetch":
            return cmds.cmd_fetch(args)


        if args.cmd == "plan":
            if not args.plan_cmd:
                _emit(helptext.render("plan", sys.argv[0]))
                return core.EC_USAGE
            if args.plan_cmd == "create":
                return cmds.cmd_plan_create(args)
            if args.plan_cmd == "validate":
                return cmds.cmd_plan_validate(args)
            if args.plan_cmd == "render":
                return cmds.cmd_plan_render(args)
            if args.plan_cmd == "actions":
                ac = getattr(args, "actions_cmd", None) or "list"
                if ac == "list":
                    return cmds.cmd_plan_actions_list(args)
                if ac == "show":
                    return cmds.cmd_plan_actions_show(args)
                _emit(helptext.render(f"plan actions {ac}", sys.argv[0]))
                return core.EC_USAGE
            if args.plan_cmd == "apply":
                return cmds.cmd_plan_apply(args)

            _emit(helptext.render(f"plan {args.plan_cmd}", sys.argv[0]))
            return core.EC_USAGE

    except KeyboardInterrupt:

        return core.EC_INT


if __name__ == "__main__":
    raise SystemExit(main())
