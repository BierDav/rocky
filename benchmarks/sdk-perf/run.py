#!/usr/bin/env python3
"""Build rocky-sdk-perf, seed its fixtures and run the scenario matrix.

  run.py run [--out FILE] [--repeats N] [--scenarios a,b] [--quick]   this checkout
  run.py rev REV [same options]                                       any git revision
  run.py compare BASE [HEAD] [same options] [--require s/m,...]       A/B, HEAD defaults to this checkout
  run.py screen BASE [HEAD] --scenarios a,b [same options]            exploratory 4-repeat ABBA screen

Each side builds with `cargo build --release --locked`, runs the executable
Cargo reports from a copy of its own, seeds a 10k and a 200k row fixture with
seed 1 and syncs them to disk, runs every selected scenario once unrecorded as
a warm-up, then repeats the selection --repeats times, each scenario in its own
process on a copy of its fixture. `open_cold` drops the page cache with
`sudo -n`; --no-drop-caches skips that.

`rev` checks REV out in a worktree under ~/.cache/rocky-sdk-perf/worktrees/,
copies this harness into it and builds it there against REV's crates, so base
and branch run the same harness; sccache shares compiled dependencies. Clean
commits cache their built binary under ~/.cache/rocky-sdk-perf/bin/<key>/
(pass --rebuild to bypass the cache). It refuses a cached worktree that is not
a clean checkout of REV and records `cargo_lock: re-resolved` when the copied
lockfile does not fit REV.

`measure` holds an exclusive flock on ~/.cache/rocky-sdk-perf/bench.lock
during seeding and measurement; builds take a shared flock on the same file
and wait for an active measurement.

`compare` builds both sides, runs them in ABBA order scenario by scenario with
an even number of repeats (default 6, minimum 6) and prints `summarize.py compare`.
`screen` is a cheaper exploratory ABBA run (default 4 repeats, requires
--scenarios) that marks every verdict exploratory; full `compare` gates
finalists. `--require scenario/metric,...` fails if a required metric is
missing, unpaired, or has no decided verdict (better, worse, or within noise). That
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
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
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


def file_digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def harness_source(harness):
    digest = hashlib.sha256()
    sources = [harness / 'Cargo.toml', *(path for path in (harness / 'src').rglob('*') if path.is_file())]
    for path in sorted(sources):
        digest.update(str(path.relative_to(harness)).encode() + b'\0')
        digest.update(file_digest(path).encode())
    return digest.hexdigest()


def cargo_configs(harness):
    home = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo'))
    directories = [harness.resolve(), *harness.resolve().parents]
    paths = [*(directory / '.cargo' for directory in directories), home]
    return {str(path / name): file_digest(path / name) for path in paths
            for name in ('config', 'config.toml') if (path / name).is_file()}


VOLATILE_ENV = {
    'PWD', 'OLDPWD', 'SHLVL', '_', 'TMPDIR', 'TEMP', 'TMP', 'RUST_LOG', 'RUST_BACKTRACE',
    'CARGO_BUILD_JOBS', 'CARGO_TARGET_DIR', 'CARGO_TERM_COLOR', 'PATH', 'HOME', 'USER',
    'LOGNAME', 'SHELL', 'LANG', 'DISPLAY', 'EDITOR', 'VISUAL', 'PAGER', 'MANPATH', 'INFOPATH',
    'COLORTERM', 'FORCE_COLOR', 'NO_COLOR', 'CLICOLOR', 'CLICOLOR_FORCE', 'XDG_RUNTIME_DIR',
    'XDG_SESSION_ID', 'DBUS_SESSION_BUS_ADDRESS', 'GPG_TTY', 'HISTFILE', 'HISTSIZE',
}
VOLATILE_PREFIXES = (
    'TERM', 'SSH_', 'LC_', 'XPC_', 'Apple_', 'ITERM_', 'TMUX', 'KITTY_', 'VSCODE_',
    'T3_', 'ANTIGRAVITY_', 'CLAUDE_', 'CODEX_', 'GITHUB_', 'GH_', 'AWS_', 'GOOGLE_',
    'OPENAI_', 'ANTHROPIC_', 'GEMINI_', 'NIX_SSL_', 'LESS',
)
SECRET_PARTS = ('TOKEN', 'SECRET', 'PASSWORD', 'PASSWD', 'API_KEY', 'APIKEY', 'PRIVATE_KEY', 'CREDENTIAL', 'AUTH')
CACHE_MAX_ENTRIES = 20
STAGING_MAX_AGE_S = 86_400
EMITTED = {
    'read': ('read_point', 'read_list_50'),
    'read_import': ('read_point', 'read_list_50', 'sync_import'),
    'open': ('reopen', 'open_cold'),
    'sync': ('sync_converge', 'sync_latency'),
}


def build_env():
    return sorted(
        (name, value) for name, value in os.environ.items()
        if name not in VOLATILE_ENV
        and not name.startswith(VOLATILE_PREFIXES)
        and not any(part in name.upper() for part in SECRET_PARTS)
    )


def build_key(sha, harness, command):
    cc = os.environ.get('CC', 'cc')
    toolchain = (output('rustc', '-vV', cwd=harness),
                 output('cargo', '-V', cwd=harness),
                 output(cc, '--version', cwd=harness))
    if not sha or not all(toolchain):
        return None
    inputs = {
        'rev': sha,
        'harness': harness_source(harness),
        'toolchain': toolchain,
        'command': command,
        'lockfile': file_digest(harness / 'Cargo.lock'),
        'environment': hashlib.sha256(json.dumps(build_env()).encode()).hexdigest(),
        'cargo_config': cargo_configs(harness),
    }
    return hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()[:32], inputs


def entry_valid(entry):
    try:
        record = json.loads((entry / 'build.json').read_text())
        return file_digest(entry / 'rocky-sdk-perf') == record['binary']
    except (OSError, ValueError, KeyError):
        return False


def cached(key, rev):
    entry = CACHE / 'bin' / key
    binary = Path(tempfile.mkdtemp(prefix='rocky-sdk-perf-bin-')) / 'rocky-sdk-perf'
    try:
        shutil.copy2(entry / 'rocky-sdk-perf', binary)
        record = json.loads((entry / 'build.json').read_text())
        if file_digest(binary) != record['binary']:
            raise ValueError('binary does not match its record')
    except (OSError, ValueError, KeyError):
        shutil.rmtree(binary.parent, ignore_errors=True)
        return None
    try:
        os.utime(entry, None)
    except OSError:
        pass
    print(f'reusing cached build {key} of {rev}, which took {record["seconds"]:.0f} s to build',
          file=sys.stderr, flush=True)
    return binary, record['cargo_lock'], record['lockfile'], 'cached', key


def prune_cache(entries, keep=CACHE_MAX_ENTRIES, max_staging_age=STAGING_MAX_AGE_S):
    now = time.time()
    cached_entries = []
    for path in entries.iterdir():
        if not path.is_dir():
            continue
        try:
            mtime = path.stat().st_mtime
        except OSError:
            continue
        if path.name.startswith('.'):
            if now - mtime > max_staging_age:
                shutil.rmtree(path, ignore_errors=True)
        else:
            cached_entries.append((mtime, path))
    cached_entries.sort(key=lambda item: item[0])
    for _, path in cached_entries[:-keep] if len(cached_entries) > keep else ():
        shutil.rmtree(path, ignore_errors=True)


def store(key, inputs, built, seconds, replace=False):
    executable, lock, lockfile = built
    entries = CACHE / 'bin'
    entries.mkdir(parents=True, exist_ok=True)
    target = entries / key
    if target.exists() and not replace and entry_valid(target):
        prune_cache(entries)
        return
    staging = Path(tempfile.mkdtemp(prefix=f'.{key}-', dir=entries))
    shutil.copy2(executable, staging / 'rocky-sdk-perf')
    (staging / 'build.json').write_text(json.dumps({
        **inputs, 'cargo_lock': lock, 'lockfile': lockfile, 'seconds': round(seconds, 1),
        'binary': file_digest(staging / 'rocky-sdk-perf'),
        'date': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
    }, indent=1) + '\n')
    if target.exists():
        shutil.rmtree(target, ignore_errors=True)
    try:
        staging.rename(target)
    except OSError:
        shutil.rmtree(staging, ignore_errors=True)
    prune_cache(entries)


def compile_harness(harness, attempts, command):
    for flags in attempts:
        finished = subprocess.run([*command, *flags], cwd=harness, stdout=subprocess.PIPE, text=True)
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
    return Path(executables[-1]), 'locked' if flags else 're-resolved', file_digest(harness / 'Cargo.lock')[:16]


def tree_clean(repo, sha):
    return (output('git', 'rev-parse', 'HEAD', cwd=repo) == sha
            and not output('git', 'status', '--porcelain', '--', '.', ':!benchmarks/sdk-perf', cwd=repo))


def build_lock_path(harness):
    digest = hashlib.sha256(str(Path(harness).resolve()).encode()).hexdigest()[:16]
    return CACHE / 'locks' / f'build-{digest}.lock'


def build(harness, sha, rev, locked, arguments, repo):
    harness = Path(harness)
    attempts = [['--locked']] if locked else [['--locked'], []]
    command = ['cargo', 'build', '--release', '--message-format=json-render-diagnostics', *features(arguments)]
    keyed = build_key(sha, harness, [*command, *map(' '.join, attempts)])
    if keyed is None:
        print(f'building {rev} without the binary cache', file=sys.stderr, flush=True)
    hit = keyed and not arguments.rebuild and cached(keyed[0], rev)
    if hit:
        return hit
    with host_lock(build_lock_path(harness), exclusive=True, role='before building this checkout'):
        with host_lock(CACHE / 'bench.lock', exclusive=False, role='before building'):
            started = time.monotonic()
            built = compile_harness(harness, attempts, command)
            seconds = time.monotonic() - started
        print(f'built {rev} in {seconds:.0f} s', file=sys.stderr, flush=True)
        executable, lock, lockfile = built
        binary = Path(tempfile.mkdtemp(prefix='rocky-sdk-perf-bin-')) / 'rocky-sdk-perf'
        shutil.copy2(executable, binary)
        key = keyed[0] if keyed else ''
        if keyed:
            if harness_source(harness) == keyed[1]['harness'] and tree_clean(repo, sha):
                store(*keyed, (binary, lock, lockfile), seconds, replace=arguments.rebuild)
            else:
                print(f'tree or harness changed while building {rev}; skipping binary cache store',
                      file=sys.stderr, flush=True)
                key = ''
    return binary, lock, lockfile, 'fresh', key


def checkout(sha, worktrees):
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
    return sha, harness


class Side:
    def __init__(self, rev, build, work, out, arguments):
        (self.binary, self.lock, self.lockfile, self.build_source, self.build_key), self.rev = build, rev
        self.work, self.out = Path(work), Path(out)
        if not arguments.append:
            self.out.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.close(os.open(self.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644))
            except FileExistsError:
                hint = '; pass --append to add runs to it' if arguments.command in ('run', 'rev') else ''
                raise SystemExit(f'{self.out} exists{hint}')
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
                                      'build_source': self.build_source, 'build_key': self.build_key,
                                      'mode': arguments.command,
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


@contextlib.contextmanager
def host_lock(path, exclusive=True, role=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
    role = role or ('before measuring' if exclusive else 'before building')
    with os.fdopen(os.open(path, os.O_RDWR | os.O_CREAT, 0o644), 'r+') as lock:
        try:
            fcntl.flock(lock, mode | fcntl.LOCK_NB)
        except BlockingIOError:
            holder = lock.read().strip() or 'another process'
            print(f'== waiting for the lock {path} {role}, held by {holder}',
                  file=sys.stderr, flush=True)
            started = time.monotonic()
            fcntl.flock(lock, mode)
            print(f'== took the lock {role} after {time.monotonic() - started:.0f} s',
                  file=sys.stderr, flush=True)
        if exclusive:
            lock.seek(0)
            lock.truncate()
            lock.write(f'pid {os.getpid()} since '
                       f'{datetime.datetime.now().isoformat(timespec="seconds")}: {" ".join(sys.argv)}\n')
            lock.flush()
        try:
            yield
        finally:
            if exclusive:
                lock.seek(0)
                lock.truncate()
                lock.flush()
            fcntl.flock(lock, fcntl.LOCK_UN)


def measure(sides, arguments):
    selected = selection(arguments)
    failures = []
    with host_lock(CACHE / 'bench.lock', exclusive=True):
        for side in sides:
            side.seed(selected, arguments)
        for repeat in range(0 if arguments.warmup else 1, arguments.repeats + 1):
            for scenario, size in selected:
                order = sides if repeat % 4 in (0, 1) else sides[::-1]
                failures += [failure for side in order
                             if (failure := side.execute(scenario, size, repeat, arguments))]
        for side in sides:
            side.clean(arguments)
    for side in sides:
        print(f'results appended to {side.out}', file=sys.stderr)
    if failures:
        raise SystemExit('failed: ' + ', '.join(failures))


def this_checkout(arguments):
    sha = output('git', 'rev-parse', 'HEAD', cwd=REPOSITORY)
    if output('git', 'status', '--porcelain', '--', '.', ':!benchmarks/sdk-perf', cwd=REPOSITORY):
        print('this checkout has uncommitted changes outside the harness; its build is not cached',
              file=sys.stderr)
        sha = ''
    rev = arguments.rev or describe(REPOSITORY)
    return rev, build(HERE, sha, rev, locked=not arguments.unlocked, arguments=arguments, repo=REPOSITORY)


def revision(name, arguments):
    sha = output('git', 'rev-parse', '--verify', f'{name}^{{commit}}', cwd=REPOSITORY)
    if not sha:
        raise SystemExit(f'unknown revision {name}')
    sha, harness = checkout(sha, arguments.worktrees)
    built = build(harness, sha, sha[:12], locked=False, arguments=arguments, repo=harness.parent.parent)
    return sha[:12], built


def run(arguments):
    rev, built = this_checkout(arguments)
    measure([Side(rev, built, arguments.work, arguments.out, arguments)], arguments)


def rev(arguments):
    rev, built = revision(arguments.rev, arguments)
    measure([Side(rev, built, arguments.work, arguments.out, arguments)], arguments)


def validate_required(arguments):
    required = [spec.strip() for spec in arguments.require.split(',') if spec.strip()]
    selected = {scenario for scenario, _ in selection(arguments)}
    allowed = {emitted for scenario in selected for emitted in EMITTED.get(scenario, (scenario,))}
    if arguments.no_drop_caches:
        allowed.discard('open_cold')
    for spec in required:
        parts = spec.split('/')
        if len(parts) not in (2, 3) or '' in parts:
            raise SystemExit('--require takes scenario/metric or scenario/variant/metric, comma separated')
        if parts[0] not in allowed:
            raise SystemExit(f'--require {spec}: scenario {parts[0]} is not in the selected scenarios')
    return required


def compare(arguments):
    least = 4 if arguments.command == 'screen' else 6
    if arguments.repeats < least or arguments.repeats % 2:
        raise SystemExit(f'{arguments.command} needs an even --repeats of {least} or more for its ABBA order')
    if arguments.command == 'screen' and not arguments.scenarios:
        raise SystemExit('screen needs --scenarios: it measures only the scenarios a change targets')
    required = validate_required(arguments)
    base_rev, base_build = revision(arguments.base, arguments)
    head_rev, head_build = revision(arguments.head, arguments) if arguments.head else this_checkout(arguments)
    out = Path(arguments.out_dir)
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    prefix = f'{stamp}-screen' if arguments.command == 'screen' else stamp
    base = Side(base_rev, base_build, Path(arguments.work) / 'base',
                out / f'{prefix}-base-{base_rev}.jsonl', arguments)
    head = Side(head_rev, head_build, Path(arguments.work) / 'head',
                out / f'{prefix}-head-{head_rev}.jsonl', arguments)
    measure([base, head], arguments)
    summary = [sys.executable, HERE / 'summarize.py', 'compare', base.out, head.out]
    if arguments.command == 'screen':
        summary.append('--exploratory')
    if required:
        summary += ['--require', ','.join(required)]
    return subprocess.run(summary).returncode



def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    for name in ('run', 'rev', 'compare', 'screen'):
        command = commands.add_parser(name)
        if name == 'rev':
            command.add_argument('rev')
        if name in ('compare', 'screen'):
            command.add_argument('base')
            command.add_argument('head', nargs='?', default='')
            command.add_argument('--out-dir', default=str(HERE / 'results' / 'compare'))
            command.add_argument('--require', default='')
            command.set_defaults(append=False)
        else:
            command.add_argument('--out', default=str(
                HERE / 'results' / f"local-{datetime.datetime.now().strftime('%Y%m%dT%H%M%S')}.jsonl"))
            command.add_argument('--append', action='store_true')
        if name != 'run':
            command.add_argument('--worktrees', default=str(CACHE / 'worktrees'))
        command.add_argument('--repeats', type=int, default={'compare': 6, 'screen': 4}.get(name, 3))
        command.add_argument('--no-warmup', dest='warmup', action='store_false')
        command.add_argument('--scenarios', default='')
        command.add_argument('--seed', type=int, default=1)
        command.add_argument('--work', default=str(Path(os.environ.get('TMPDIR', '/tmp'))
                                                   / 'rocky-sdk-perf'))
        command.add_argument('--quick', action='store_true')
        command.add_argument('--no-drop-caches', action='store_true')
        command.add_argument('--keep-fixtures', action='store_true')
        command.add_argument('--rebuild', action='store_true')
        if name != 'rev':
            command.add_argument('--rev', default='')
            command.add_argument('--unlocked', action='store_true')
        command.set_defaults(handler=compare if name == 'screen' else globals()[name])
    arguments = parser.parse_args()
    return arguments.handler(arguments)


if __name__ == '__main__':
    sys.exit(main())
