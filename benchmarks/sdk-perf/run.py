#!/usr/bin/env python3
"""Build rocky-sdk-perf, seed its fixtures and run the scenario matrix.

  run.py run [--out FILE] [--repeats N] [--scenarios a,b] [--quick]   this checkout
  run.py rev REV [same options]                                       any git revision
  run.py compare BASE [HEAD] [same options]                           A/B, HEAD defaults to this checkout

Each side builds with `cargo build --release --locked`, runs the executable
Cargo reports from a copy of its own, seeds a 10k and a 200k row fixture with
seed 1 and syncs them to disk, runs every selected scenario once unrecorded as
a warm-up, then repeats the selection --repeats times, each scenario in its own
process on a copy of its fixture. `open_cold` drops the page cache with
`sudo -n`; --no-drop-caches skips that.

`rev` checks REV out in a worktree under ~/.cache/rocky-sdk-perf/worktrees/,
copies this harness into it and builds it there against REV's crates, so base
and branch run the same harness; sccache shares compiled dependencies. It
refuses a cached worktree that is not a clean checkout of REV and records
`cargo_lock: re-resolved` when the copied lockfile does not fit REV.

`compare` builds both sides, runs them in ABBA order scenario by scenario with
an even number of repeats (default 6) and prints `summarize.py compare`. That
takes each side's median over runs and the paired per-run deltas, from one
invocation per side with the same seed, settings, warm-up and resolved
lockfile, and none for a process and fixture that failed on either side,
warm-up included, or for files that predate those fields. A delta
is within noise when it is no larger than the bigger p50 spread
((max - min) / median of the per-run values), when the per-run ranges overlap,
or when the pairs disagree in sign. Verdicts from fewer than 5 pairs are marked
exploratory. At 6 repeats an A/A comparison of one revision with itself is in
results/harness-ea289a098f50.md. `recheck_to_event` gets no verdict when the
sides missed or left unconfirmed different numbers of notifications. `observe`
events are coalesced per table, so any later event counts as delivering a row
the 20 ms recheck found first; a dropped event shows as a longer delay there.
`sync_converge/per_change` pools 3 correlated bursts per run, so gate sync on
`total` or the `per_change` p50, not its tail.
"""
import argparse
import datetime
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent.parent
CACHE = Path(os.environ.get('XDG_CACHE_HOME', Path.home() / '.cache')) / 'rocky-sdk-perf'
SMALL, LARGE = 10_000, 200_000
QUICK_SMALL, QUICK_LARGE = 1_000, 5_000
REBOOTSTRAP, QUICK_REBOOTSTRAP = 40_000, 2_000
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
    ('bootstrap_tables', 'small'),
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
    if sys.platform == 'darwin':
        cpu = output('sysctl', '-n', 'machdep.cpu.brand_string') or cpu
        memory = int(output('sysctl', '-n', 'hw.memsize') or 0) // 1024
        release = {'PRETTY_NAME': f"macOS {output('sw_vers', '-productVersion')}"}
        device = (output('df', str(Path(work).parent)).splitlines()[-1:] or [''])[0].split(' ')[0]
        filesystem = [line.split('(', 1)[1].split(',')[0] for line in output('mount').splitlines()
                      if device and line.startswith(device + ' ')][:1]
    else:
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
    dirty = output('git', 'status', '--porcelain', '--', 'crates', 'vendor', 'Cargo.toml',
                   'Cargo.lock', cwd=checkout)
    return rev[:12] + ('-dirty' if dirty else '')


# Scenarios that drive Rocky through its test-support probes (seal, renew). They build rocky-sdk
# with that feature, so they run apart from the rest of the matrix.
PROBED = (
    ('commit_rebootstrap', 'small'),
    ('open_rebootstrap', 'rebootstrap'),
    ('rebootstrap_steady', 'small'),
)


def features(arguments):
    selected = {scenario for scenario, _ in selection(arguments)}
    probed = selected & {scenario for scenario, _ in PROBED}
    if probed and selected - probed:
        raise SystemExit(f'run {", ".join(sorted(probed))} on its own: it builds rocky-sdk with '
                         'test-support')
    return ['--features', 'probes'] if probed else []


def build(harness, locked, arguments):
    attempts = [['--locked']] if locked else [['--locked'], []]
    for flags in attempts:
        finished = subprocess.run(['cargo', 'build', '--release', '--message-format=json-render-diagnostics',
                                   *features(arguments), *flags], cwd=harness,
                                  stdout=subprocess.PIPE, text=True)
        if finished.returncode == 0:
            break
        if flags:
            print('Cargo.lock does not fit this revision; re-resolving it', file=sys.stderr)
    else:
        raise SystemExit(f'build failed in {harness}')
    executables = [message['executable'] for message in map(json.loads, finished.stdout.splitlines())
                   if message.get('reason') == 'compiler-artifact' and message.get('executable')
                   and message['target']['name'] == 'rocky-sdk-perf']
    if not executables:
        raise SystemExit(f'cargo reported no rocky-sdk-perf executable in {harness}')
    binary = Path(tempfile.mkdtemp(prefix='rocky-sdk-perf-bin-')) / 'rocky-sdk-perf'
    shutil.copy2(executables[-1], binary)
    lockfile = hashlib.sha256((Path(harness) / 'Cargo.lock').read_bytes()).hexdigest()[:16]
    return binary, 'locked' if flags else 're-resolved', lockfile


def checkout(revision, worktrees):
    sha = output('git', 'rev-parse', '--verify', f'{revision}^{{commit}}', cwd=REPOSITORY)
    if not sha:
        raise SystemExit(f'unknown revision {revision}')
    worktree = Path(worktrees) / sha[:12]
    if not worktree.exists():
        worktree.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(['git', 'worktree', 'add', '--detach', worktree, sha], cwd=REPOSITORY,
                       check=True)
    if output('git', 'rev-parse', 'HEAD', cwd=worktree) != sha:
        subprocess.run(['git', 'checkout', '--quiet', '--detach', sha], cwd=worktree, check=True)
    dirty = output('git', 'status', '--porcelain', '--', '.', ':!benchmarks/sdk-perf', cwd=worktree)
    if output('git', 'rev-parse', 'HEAD', cwd=worktree) != sha or dirty:
        raise SystemExit(f'{worktree} is not a clean checkout of {sha}; remove it with '
                         f'git worktree remove --force {worktree}')
    harness = worktree / 'benchmarks' / 'sdk-perf'
    harness.mkdir(parents=True, exist_ok=True)
    for name in ('Cargo.toml', 'Cargo.lock', 'run.py', 'summarize.py', 'src'):
        source, target = HERE / name, harness / name
        if target.is_dir():
            shutil.rmtree(target)
        (shutil.copytree if source.is_dir() else shutil.copy2)(source, target)
    return sha[:12], harness


class Side:
    def __init__(self, rev, build, work, out, arguments):
        (self.binary, self.lock, self.lockfile), self.rev = build, rev
        self.work, self.out = Path(work), Path(out)
        if self.out.exists() and not arguments.append:
            raise SystemExit(f'{self.out} exists; pass --append to add runs to it')
        small, large = (QUICK_SMALL, QUICK_LARGE) if arguments.quick else (SMALL, LARGE)
        rebootstrap = QUICK_REBOOTSTRAP if arguments.quick else REBOOTSTRAP
        self.fixtures = {'small': (self.work / 'fixture-small', small),
                         'large': (self.work / 'fixture-large', large),
                         'rebootstrap': (CACHE / 'fixtures' /
                                         f'rebootstrap-{rebootstrap}-seed{arguments.seed}',
                                         rebootstrap)}

    def seed(self, selected, arguments):
        shutil.rmtree(self.work, ignore_errors=True)
        self.work.mkdir(parents=True)
        self.out.parent.mkdir(parents=True, exist_ok=True)
        with self.out.open('a') as results:
            results.write(json.dumps({**environment(self.rev, self.work),
                                      'cargo_lock': self.lock, 'lockfile': self.lockfile,
                                      'warmup': arguments.warmup, 'seed': arguments.seed,
                                      'invocation': uuid.uuid4().hex}) + '\n')
        for size in sorted({size for _, size in selected}):
            directory, rows = self.fixtures[size]
            if size == 'rebootstrap':
                self.seed_shared(directory, rows, arguments)
                continue
            subprocess.run([self.binary, 'seed', '--dir', directory, '--rows', str(rows),
                            '--seed', str(arguments.seed)], check=True)
        os.sync()

    def seed_shared(self, directory, rows, arguments):
        if (directory / 'fixture.json').exists():
            return
        staging = directory.with_name(directory.name + '.seeding')
        shutil.rmtree(staging, ignore_errors=True)
        staging.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([self.binary, 'seed', '--dir', staging, '--rows', str(rows),
                        '--seed', str(arguments.seed), '--shape', 'rebootstrap'], check=True)
        staging.rename(directory)

    def execute(self, scenario, size, repeat, arguments):
        flags = ['--quick'] if arguments.quick else []
        if not arguments.no_drop_caches:
            flags.append('--drop-caches')
        label = f'run {repeat}/{arguments.repeats}' if repeat else 'warm-up'
        print(f'== {label}: {scenario} ({size}) at {self.rev}', file=sys.stderr, flush=True)
        finished = subprocess.run([self.binary, 'run', '--scenario', scenario,
                                   '--fixture', self.fixtures[size][0],
                                   '--work', self.work / 'scenario',
                                   '--seed', str(arguments.seed), '--run', str(repeat),
                                   '--rev', self.rev, *flags], stdout=subprocess.PIPE, text=True)
        with self.out.open('a') as results:
            if finished.returncode == 0:
                if repeat:
                    results.write(finished.stdout)
                return None
            errors = [record.get('error', '') for record in map(json.loads, (
                line for line in finished.stdout.splitlines() if '"failure"' in line))]
            results.write(json.dumps({'kind': 'failure', 'rev': self.rev, 'run': repeat,
                                      'scenario': scenario, 'fixture': size,
                                      'rows': self.fixtures[size][1],
                                      'error': '; '.join(errors) or f'exit {finished.returncode}'})
                          + '\n')
        return f'{scenario} ({size}) {label} at {self.rev}'

    def clean(self, arguments):
        shutil.rmtree(self.binary.parent, ignore_errors=True)
        if not arguments.keep_fixtures:
            shutil.rmtree(self.work, ignore_errors=True)


def selection(arguments):
    if not arguments.scenarios:
        return MATRIX
    requested = set(arguments.scenarios.split(','))
    return [entry for entry in (*MATRIX, *PROBED) if entry[0] in requested]


def measure(sides, arguments):
    selected = selection(arguments)
    for side in sides:
        side.seed(selected, arguments)
    failures = []
    for repeat in range(0 if arguments.warmup else 1, arguments.repeats + 1):
        for scenario, size in selected:
            order = sides if repeat % 4 in (0, 1) else sides[::-1]
            failures += [failure for side in order
                         if (failure := side.execute(scenario, size, repeat, arguments))]
    for side in sides:
        side.clean(arguments)
        print(f'results appended to {side.out}', file=sys.stderr)
    if failures:
        raise SystemExit('failed: ' + ', '.join(failures))


def this_checkout(arguments):
    return arguments.rev or describe(REPOSITORY), build(HERE, locked=not arguments.unlocked, arguments=arguments)


def run(arguments):
    rev, built = this_checkout(arguments)
    measure([Side(rev, built, arguments.work, arguments.out, arguments)], arguments)


def rev(arguments):
    rev, harness = checkout(arguments.rev, arguments.worktrees)
    measure([Side(rev, build(harness, locked=False, arguments=arguments), arguments.work, arguments.out, arguments)],
            arguments)


def compare(arguments):
    if arguments.repeats < 4 or arguments.repeats % 2:
        raise SystemExit('compare needs an even --repeats of 4 or more for its ABBA order')
    base_rev, base_harness = checkout(arguments.base, arguments.worktrees)
    base_build = build(base_harness, locked=False, arguments=arguments)
    if arguments.head:
        head_rev, head_harness = checkout(arguments.head, arguments.worktrees)
        head_build = build(head_harness, locked=False, arguments=arguments)
    else:
        head_rev, head_build = this_checkout(arguments)
    out = Path(arguments.out_dir)
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    base = Side(base_rev, base_build, Path(arguments.work) / 'base',
                out / f'{stamp}-base-{base_rev}.jsonl', arguments)
    head = Side(head_rev, head_build, Path(arguments.work) / 'head',
                out / f'{stamp}-head-{head_rev}.jsonl', arguments)
    measure([base, head], arguments)
    subprocess.run([sys.executable, HERE / 'summarize.py', 'compare', base.out, head.out],
                   check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('run', 'rev', 'compare'):
        command = commands.add_parser(name)
        if name == 'rev':
            command.add_argument('rev')
        if name == 'compare':
            command.add_argument('base')
            command.add_argument('head', nargs='?', default='')
            command.add_argument('--out-dir', default=str(HERE / 'results' / 'compare'))
            command.set_defaults(append=False)
        else:
            command.add_argument('--out', default=str(
                HERE / 'results' / f"local-{datetime.datetime.now().strftime('%Y%m%dT%H%M%S')}.jsonl"))
            command.add_argument('--append', action='store_true')
        if name != 'run':
            command.add_argument('--worktrees', default=str(CACHE / 'worktrees'))
        command.add_argument('--repeats', type=int, default=6 if name == 'compare' else 3)
        command.add_argument('--no-warmup', dest='warmup', action='store_false')
        command.add_argument('--scenarios', default='')
        command.add_argument('--seed', type=int, default=1)
        command.add_argument('--work', default=str(Path(os.environ.get('TMPDIR', '/tmp'))
                                                   / 'rocky-sdk-perf'))
        command.add_argument('--quick', action='store_true')
        command.add_argument('--no-drop-caches', action='store_true')
        command.add_argument('--keep-fixtures', action='store_true')
        if name != 'rev':
            command.add_argument('--rev', default='')
            command.add_argument('--unlocked', action='store_true')
        command.set_defaults(handler=globals()[name])
    arguments = parser.parse_args()
    arguments.handler(arguments)


if __name__ == '__main__':
    sys.exit(main())
