#!/usr/bin/env python3
"""Run rocky-sdk's catch-up simulation in a release build and record it.

  run.py [--out FILE] [--arrival invited|returning|both] [--seed N]
         [--scopes N] [--servers N] [--eras N] [--races N] [--rows N]
         [--spread N] [--churn N] [--rounds N]

Each run appends one `environment` line and the simulation's `catch_up`,
`stage` and `phase` lines to --out (default results/<rev>.jsonl), and prints
the per-phase tables. Options left out keep the production shape of
`Shape::PRODUCTION` in crates/rocky-sdk/src/simulation/catch_up.rs; inherited
ROCKY_CATCH_UP_* variables are ignored.
"""

import argparse
import datetime
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SHAPE = {'seed': 0, 'scopes': 1, 'servers': 1, 'eras': 1, 'races': 0, 'rows': 1, 'spread': 1,
         'churn': 0, 'rounds': 1}
TEST = 'simulation::catch_up::tests::catch_up_bench'


def output(*command):
    try:
        return subprocess.run(command, capture_output=True, text=True, cwd=ROOT,
                              check=False).stdout.strip()
    except OSError:
        return ''


def environment(rev):
    if sys.platform == 'darwin':
        cpu = output('sysctl', '-n', 'machdep.cpu.brand_string')
        memory = int(output('sysctl', '-n', 'hw.memsize') or 0) / 1024 ** 3
        system = f"macOS {output('sw_vers', '-productVersion')}"
    else:
        cpu = next((line.split(':', 1)[1].strip() for line in output('lscpu').splitlines()
                    if line.startswith('Model name')), platform.processor())
        memory = next((int(line.split()[1]) / 1024 ** 2
                       for line in Path('/proc/meminfo').read_text().splitlines()
                       if line.startswith('MemTotal')), 0)
        system = next((line.split('=', 1)[1].strip('"')
                       for line in Path('/etc/os-release').read_text().splitlines()
                       if line.startswith('PRETTY_NAME=')), platform.system())
    return {
        'kind': 'environment',
        'rev': rev,
        'cpu': cpu,
        'cores': os.cpu_count(),
        'memory_gib': round(memory, 1),
        'os': system,
        'kernel': platform.release(),
        'rustc': output('rustc', '-V'),
        'load_before': os.getloadavg()[0],
        'date': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
    }


def at_least(least):
    def parse(text):
        value = int(text)
        if value < least:
            raise argparse.ArgumentTypeError(f'{value} is below {least}')
        return value
    return parse


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--out', type=Path)
    parser.add_argument('--arrival', choices=('invited', 'returning', 'both'), default='both')
    for name, least in SHAPE.items():
        parser.add_argument(f'--{name}', type=at_least(least))
    args = parser.parse_args()
    if args.races is not None and args.eras is not None and args.races > args.eras:
        parser.error('--races exceeds --eras')
    rev = output('git', 'rev-parse', '--short=12', 'HEAD')
    if output('git', 'status', '--porcelain', '--', 'crates', 'Cargo.toml', 'Cargo.lock'):
        rev += '-dirty'
    out = (args.out or HERE / 'results' / f'{rev}.jsonl').resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    env = {name: value for name, value in os.environ.items()
           if not name.startswith('ROCKY_CATCH_UP_')}
    env.update(ROCKY_CATCH_UP_OUT=str(out), ROCKY_CATCH_UP_ARRIVAL=args.arrival)
    for name in SHAPE:
        if getattr(args, name) is not None:
            env[f'ROCKY_CATCH_UP_{name.upper()}'] = str(getattr(args, name))
    with out.open('a') as file:
        file.write(json.dumps(environment(rev)) + '\n')
    command = ['cargo', 'test', '--release', '--locked', '-p', 'rocky-sdk', '--lib', TEST,
               '--', '--ignored', '--exact', '--nocapture']
    status = subprocess.run(command, cwd=ROOT, env=env, check=False).returncode
    print(f'recorded in {out}', file=sys.stderr)
    return status


if __name__ == '__main__':
    sys.exit(main())
