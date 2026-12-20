# Task runner recipes for goose-etch

set windows-shell := ["powershell.exe", "-NoLogo", "-ExecutionPolicy", "Bypass", "-Command"]

default:
    @just --list

check target=".":
    goose-lit check "{{ target }}"

[unix]
test pattern="tests" *args:
    #!/usr/bin/env sh
    set -eu
    if [ -z "${CLUTCH_DISABLE:-}" ] || [ "${CLUTCH_DISABLE:-}" = "0" ]; then
        if command -v clutch >/dev/null 2>&1; then
            export GOOSE_CC=clutch
        fi
    fi
    goose-lit "{{ pattern }}" {{ args }}

[windows]
test pattern="tests" *args:
    $env:GOOSE_CC = (Resolve-Path tools/gcc_noavx.cmd).Path; goose-lit "{{ pattern }}" {{ args }}

[unix]
lit pattern="tests" *args:
    #!/usr/bin/env sh
    set -eu
    if [ -z "${CLUTCH_DISABLE:-}" ] || [ "${CLUTCH_DISABLE:-}" = "0" ]; then
        if command -v clutch >/dev/null 2>&1; then
            export GOOSE_CC=clutch
        fi
    fi
    goose-lit "{{ pattern }}" {{ args }}

[windows]
lit pattern="tests" *args:
    $env:GOOSE_CC = (Resolve-Path tools/gcc_noavx.cmd).Path; goose-lit "{{ pattern }}" {{ args }}

crap target="." threshold="25.0":
    goose-lit crap "{{ target }}" --threshold {{ threshold }}

fmt:
    goose format .

fmt-check:
    goose format --check .

[unix]
bloat target="--last" top="10" sort="text":
    clutch bloat "{{ target }}" --top "{{ top }}" --sort "{{ sort }}"

[windows]
bloat target="--last" top="10" sort="text":
    $clutch = (Get-Command clutch.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source); if (-not $clutch -and (Test-Path 'C:\dev\tools\bin\clutch.exe')) { $clutch = 'C:\dev\tools\bin\clutch.exe' }; if (-not $clutch) { throw 'clutch.exe not found on PATH or C:\dev\tools\bin\clutch.exe' }; & $clutch bloat "{{ target }}" --top "{{ top }}" --sort "{{ sort }}"

[unix]
clutch-doctor:
    clutch doctor

[windows]
clutch-doctor:
    $clutch = (Get-Command clutch.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source); if (-not $clutch -and (Test-Path 'C:\dev\tools\bin\clutch.exe')) { $clutch = 'C:\dev\tools\bin\clutch.exe' }; if (-not $clutch) { throw 'clutch.exe not found on PATH or C:\dev\tools\bin\clutch.exe' }; & $clutch doctor

license-check:
    python tools/licensing.py --check

license-fix:
    python tools/licensing.py --fix

lint:
    ruff check tools/

logbook:
    python tools/logbook.py

logbook-check:
    python tools/logbook.py --check

sloc target=".":
    goose-lit sloc "{{ target }}" --smells --bce

sloc-ratchet:
    goose-lit sloc . --baseline .lit/sloc-baseline --bce --check-packing --check-smells --sloc-delta 0

sloc-save:
    goose-lit sloc . --bce --check-packing --save-baseline .lit/sloc-baseline

bench *args:
    goose-lit profile benches/etch_bench.goose {{ args }}

fuzz mode="debug" max_iters="2048" *args:
    python tools/fuzz_etch.py --mode "{{ mode }}" --max-iters "{{ max_iters }}" {{ args }}

# Requires exiftool on PATH unless --allow-missing-exiftool is passed.
oracle *args:
    python tools/diff_oracle.py {{ args }}

wasm32 *args:
    python tools/verify_wasm32.py {{ args }}
