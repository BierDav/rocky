#!/usr/bin/env python3
"""Build rocky-sdk-perf, seed its fixtures and run the scenario matrix.

  run.py run [--out FILE] [--repeats N] [--scenarios a,b] [--quick]   this checkout
  run.py rev REV [same options]                                       any git revision

`rev` checks REV out in a reusable worktree, copies this harness into it and
builds it there against REV's crates, so base and branch run the same harness.
"""
import argparse
import datetime
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent.parent
CACHE = Path(os.environ.get('XDG_CACHE_HOME', Path.home() / '.cache')) / 'rocky-sdk-perf'
SMALL, LARGE = 10_000, 200_000
QUICK_SMALL, QUICK_LARGE = 1_000, 5_000
MATRIX = (
    ('commit_small', 'small'),
    ('commit_small', 'large'),
    ('commit_to_event', 'small'),
    ('read', 'small'),
    ('read', 'large'),
    ('read_import', 'small'),
    ('writes_sustained', 'small'),
    ('open', 'large'),
    ('sync', 'small'),
    ('bootstrap', 'large'),
)


def output(*command, cwd=None):
    try:
        return subprocess.run(command, cwd=cwd, capture_output=True, text=True,
                              check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ''


def environment(rev, work):
    cpu = next((line.split(':', 1)[1].strip() for line in output('lscpu').splitlines()
                if line.startswith('Model name')), platform.processor())
    virtualization = next((line.split(':', 1)[1].strip() for line in output('lscpu').splitlines()
                           if line.startswith('Hypervisor vendor')), 'none')
    memory = next((int(line.split()[1]) for line in Path('/proc/meminfo').read_text().splitlines()
                   if line.startswith('MemTotal')), 0)
    release = dict(line.split('=', 1) for line in Path('/etc/os-release').read_text().splitlines()
                   if '=' in line)
    filesystem = output('df', '--output=fstype', str(work)).splitlines()[-1:]
    return {
        'kind': 'environment',
        'rev': rev,
        'cpu': cpu,
        'cores': os.cpu_count(),
        'memory_gib': round(memory / 1024 / 1024, 1),
        'os': release.get('PRETTY_NAME', '').strip('"'),
        'kernel': platform.release(),
        'virtualization': virtualization,
        'rustc': output('rustc', '-V', cwd=HERE),
        'filesystem': filesystem[0] if filesystem else '',
        'load_before': os.getloadavg()[0],
        'date': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
    }


def describe(checkout):
    rev = output('git', 'rev-parse', 'HEAD', cwd=checkout)
    dirty = output('git', 'status', '--porcelain', '--', 'crates', 'vendor', 'Cargo.lock',
                   cwd=checkout)
    return rev[:12] + ('-dirty' if dirty else '')


def build(locked):
    command = ['cargo', 'build', '--release'] + (['--locked'] if locked else [])
    subprocess.run(command, cwd=HERE, check=True)
    return HERE / 'target' / 'release' / 'rocky-sdk-perf'


def run(arguments):
    binary = build(locked=not arguments.unlocked)
    rev = arguments.rev or describe(REPOSITORY)
    work = Path(arguments.work)
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    small, large = (QUICK_SMALL, QUICK_LARGE) if arguments.quick else (SMALL, LARGE)
    fixtures = {'small': (work / 'fixture-small', small), 'large': (work / 'fixture-large', large)}
    selected = [entry for entry in MATRIX
                if not arguments.scenarios or entry[0] in arguments.scenarios.split(',')]
    out = Path(arguments.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open('a') as results:
        results.write(json.dumps(environment(rev, work)) + '\n')
    for size in sorted({size for _, size in selected}):
        directory, rows = fixtures[size]
        subprocess.run([binary, 'seed', '--dir', directory, '--rows', str(rows),
                        '--seed', str(arguments.seed)], check=True)
    flags = ['--quick'] if arguments.quick else []
    if not arguments.no_drop_caches:
        flags.append('--drop-caches')
    failures = []
    for repeat in range(1, arguments.repeats + 1):
        for scenario, size in selected:
            print(f'== run {repeat}/{arguments.repeats}: {scenario} ({size})', file=sys.stderr,
                  flush=True)
            with out.open('a') as results:
                finished = subprocess.run([binary, 'run', '--scenario', scenario,
                                           '--fixture', fixtures[size][0],
                                           '--work', work / 'scenario',
                                           '--seed', str(arguments.seed), '--run', str(repeat),
                                           '--rev', rev, *flags], stdout=results)
            if finished.returncode:
                failures.append(f'{scenario} run {repeat}')
    if not arguments.keep_fixtures:
        shutil.rmtree(work, ignore_errors=True)
    print(f'results appended to {out}', file=sys.stderr)
    if failures:
        raise SystemExit('failed: ' + ', '.join(failures))


def rev(arguments):
    sha = output('git', 'rev-parse', '--verify', f'{arguments.rev}^{{commit}}', cwd=REPOSITORY)
    if not sha:
        raise SystemExit(f'unknown revision {arguments.rev}')
    worktree = Path(arguments.worktrees) / sha[:12]
    if not worktree.exists():
        worktree.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(['git', 'worktree', 'add', '--detach', worktree, sha], cwd=REPOSITORY,
                       check=True)
    harness = worktree / 'benchmarks' / 'sdk-perf'
    harness.mkdir(parents=True, exist_ok=True)
    for name in ('Cargo.toml', 'Cargo.lock', 'run.py', 'summarize.py', 'src'):
        source, target = HERE / name, harness / name
        if target.is_dir():
            shutil.rmtree(target)
        (shutil.copytree if source.is_dir() else shutil.copy2)(source, target)
    out = Path(arguments.out).resolve()
    command = [sys.executable, harness / 'run.py', 'run', '--rev', sha[:12], '--out', out,
               '--repeats', str(arguments.repeats), '--seed', str(arguments.seed),
               '--work', arguments.work, '--unlocked']
    for switch in ('quick', 'no_drop_caches', 'keep_fixtures'):
        if getattr(arguments, switch):
            command.append('--' + switch.replace('_', '-'))
    if arguments.scenarios:
        command += ['--scenarios', arguments.scenarios]
    subprocess.run(command, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('run', 'rev'):
        command = commands.add_parser(name)
        if name == 'rev':
            command.add_argument('rev')
            command.add_argument('--worktrees', default=str(CACHE / 'worktrees'))
        command.add_argument('--out', default=str(HERE / 'results' / 'local.jsonl'))
        command.add_argument('--repeats', type=int, default=3)
        command.add_argument('--scenarios', default='')
        command.add_argument('--seed', type=int, default=1)
        command.add_argument('--work', default=str(Path(os.environ.get('TMPDIR', '/tmp'))
                                                   / 'rocky-sdk-perf'))
        command.add_argument('--quick', action='store_true')
        command.add_argument('--no-drop-caches', action='store_true')
        command.add_argument('--keep-fixtures', action='store_true')
        if name == 'run':
            command.add_argument('--rev', default='')
            command.add_argument('--unlocked', action='store_true')
        command.set_defaults(handler=globals()[name])
    arguments = parser.parse_args()
    arguments.handler(arguments)


if __name__ == '__main__':
    sys.exit(main())
