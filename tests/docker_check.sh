#!/bin/sh
# Builds the image locally and checks that a saved vault never mixes documents.
# Nothing is pushed. Usage: sh tests/docker_check.sh
set -eu
cd "$(dirname "$0")/.."
img=saferelay-release-check vol=saferelay-release-check
trap 'docker volume rm -f $vol >/dev/null 2>&1; docker image rm -f $img >/dev/null 2>&1' EXIT
docker volume rm -f $vol >/dev/null 2>&1 || true
docker build -q -t $img . >/dev/null
run() { docker run --rm -i -v $vol:/home/saferelay $img "$@"; }
expect() { [ "$2" = "$3" ] && echo "ok   $1" || { echo "FAIL $1: got '$2', want '$3'"; exit 1; }; }
expect version "$(run --version </dev/null)" "saferelay $(sed -n 's/^__version__ = "\(.*\)"/\1/p' saferelay/__main__.py | tr -d '\r')"   # Windows checkouts end lines with CR
expect 'first document' "$(echo 'SSN 234-56-7890' | run --pro --no-emoji)" 'SSN [US_SSN_1]'
expect 'second document' "$(echo 'SSN 345-67-8901' | run --pro --no-emoji)" 'SSN [US_SSN_2]'
expect 'restore first' "$(run --unmask '[US_SSN_1]' </dev/null)" 234-56-7890
expect 'restore second' "$(run --unmask '[US_SSN_2]' </dev/null)" 345-67-8901
echo 'docker check passed'
