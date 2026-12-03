#!/usr/bin/env python3
"""Turn rocky-sdk-perf JSON lines into markdown tables.

  summarize.py table RESULTS.jsonl...        median of runs per scenario
  summarize.py compare BASE.jsonl HEAD.jsonl  deltas, flagged against run-to-run noise

compare --require scenario/metric,... (or scenario/variant/metric) exits nonzero when a
named metric is missing from either file, any of its runs lacks a pair, or no requested
stat reaches a decided verdict (better, worse, or within noise); --exploratory marks
every verdict exploratory.
"""
import argparse
import json
import os
import statistics
import sys
from collections import defaultdict

STATS = ('p50', 'p95', 'p99', 'max')
HIGHER_IS_BETTER = ('ops_per_s',)
MIN_RUNS = 3
MIN_SAMPLES = {'p95': 20, 'p99': 100}
SETTINGS = ('interval_us', 'changes', 'import_rows', 'page_cache', 'seed', 'cargo_lock',
            'lockfile', 'warmup')
INVOCATION = ('seed', 'cargo_lock', 'lockfile', 'warmup', 'build_source', 'mode')
DECIDED = ('better', 'worse', 'within noise')
NOTICES = ('never_notified', 'unconfirmed')
NOTIFIED = ('recheck_to_event',)
RECORDED = ('lockfile', 'warmup')


def load(paths):
    environments, results, failures = [], [], []
    resolved = [os.path.realpath(path) for path in paths]
    if len(set(resolved)) != len(resolved):
        raise SystemExit('the same result file was given twice')
    for path in paths:
        with open(path) as lines:
            for line in lines:
                if not line.strip():
                    continue
                record = json.loads(line)
                if record.get('kind') == 'environment':
                    environments.append(record)
                    continue
                environment = environments[-1] if environments else {}
                record['invocation'] = environment.get('invocation') or (path, len(environments))
                for field in INVOCATION:
                    record[field] = environment.get(field)
                if record.get('kind') == 'failure':
                    failures.append(record)
                elif record.get('kind') == 'result':
                    results.append(record)
    groups, seen = defaultdict(list), set()
    for record in results:
        key = (record['scenario'], record['variant'], record.get('rows', 0), record['metric'])
        identity = (key, record['invocation'], record['rev'], record['run'])
        if identity in seen:
            raise SystemExit(f'{"/".join(map(str, key))} has run {record["run"]} twice in one '
                             'invocation; keep one result file per invocation')
        seen.add(identity)
        groups[key].append(record)
    return environments, groups, failures


def sparse(records, stat):
    return not usable(records, stat)


def settings(records):
    return {tuple(record.get(field) for field in SETTINGS) for record in records}


def usable(records, stat):
    return [record for record in records
            if stat in record and record.get('n', 0) >= max(1, MIN_SAMPLES.get(stat, 0))]


def median(records, stat):
    values = [record[stat] for record in usable(records, stat)]
    return statistics.median(values) if values else None


def spread(records, stat):
    values = [record[stat] for record in usable(records, stat)]
    if len(values) < 2:
        return None
    middle = statistics.median(values)
    return (max(values) - min(values)) / middle if middle else None


def duration(microseconds):
    if microseconds is None:
        return ''
    if microseconds >= 1e6:
        return f'{microseconds / 1e6:.2f} s'
    if microseconds >= 1e3:
        return f'{microseconds / 1e3:.2f} ms'
    return f'{microseconds:.0f} µs'


def number(value):
    if value is None:
        return ''
    return f'{value:,.0f}'


def percent(value):
    return '' if value is None else f'{value * 100:.0f}%'


def environment_lines(environments):
    lines = []
    for environment in environments[:1]:
        fields = ('rev', 'cpu', 'cores', 'memory_gib', 'os', 'kernel', 'virtualization',
                  'rustc', 'filesystem', 'load_before', 'date')
        lines.append(' · '.join(f'{field}: {environment[field]}' for field in fields
                                if environment.get(field) not in (None, '')))
    return lines


def table(arguments):
    environments, groups, failures = load(arguments.results)
    for line in environment_lines(environments):
        print(line)
        print()
    print('| scenario | variant | rows | metric | runs | n | p50 | p95 | p99 | max | ops/s | p50 spread |')
    print('| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |')
    for key in sorted(groups):
        records = groups[key]
        scenario, variant, rows, metric = key
        print('| ' + ' | '.join([
            scenario, variant, number(rows), metric, str(len(records)),
            number(median(records, 'n')),
            *('–' if sparse(records, stat) else duration(median(records, stat))
              for stat in STATS),
            number(median(records, 'ops_per_s')),
            percent(spread(records, 'p50')),
        ]) + ' |')
    print_failures(failures)


def print_failures(failures):
    if failures:
        print()
        for failure in failures:
            print(f"Failed: {failure['scenario']} run {failure['run']}: {failure['error']}")


def overlap(base, head, stat):
    before = [record[stat] for record in usable(base, stat)]
    after = [record[stat] for record in usable(head, stat)]
    return max(before) >= min(after) and max(after) >= min(before)


def paired(base, head, stat):
    before = {record['run']: record[stat] for record in usable(base, stat) if record[stat]}
    after = {record['run']: record[stat] for record in usable(head, stat)}
    return [(after[run] - before[run]) / before[run] for run in sorted(before.keys() & after.keys())]


def notices(records):
    if any(field not in record for record in records for field in NOTICES):
        return None
    return tuple(sum(record[field] for record in records) for field in NOTICES)


def unrecorded(records):
    return any(record.get(field) is None for record in records for field in RECORDED)


def failed(records, failures):
    return any(record.get('process') == failure['scenario']
               and failure.get('rows', record.get('rows', 0)) == record.get('rows', 0)
               for record in records for failure in failures)


def gate(key, base, head, failures):
    if unrecorded(base) or unrecorded(head):
        return 'settings not recorded'
    if settings(base) != settings(head):
        return 'settings differ'
    if invocations(base) > 1 or invocations(head) > 1:
        return 'several invocations'
    if failed(base + head, failures):
        return 'a run failed'
    if key[3] in NOTIFIED:
        before, after = notices(base), notices(head)
        if before is None or after is None:
            return 'notifications not recorded'
        if before != after:
            return f'missed notifications {sum(before)} → {sum(after)}'
    return None


def invocations(records):
    return len({record['invocation'] for record in records})


def verdict(delta, noise, overlapping, pairs, better_when_higher, exploratory):
    if len(pairs) < MIN_RUNS:
        return f'fewer than {MIN_RUNS} paired runs'
    consistent = all(pair > 0 for pair in pairs) or all(pair < 0 for pair in pairs)
    if noise is None or abs(delta) <= noise or overlapping or not consistent:
        found = 'within noise'
    else:
        improved = delta > 0 if better_when_higher else delta < 0
        found = 'better' if improved else 'worse'
    return found + (' (exploratory)' if exploratory or len(pairs) < 5 else '')


def requirement_gaps(required, base, head, verdicts):
    gaps = []
    for spec in required:
        parts = tuple(spec.split('/'))
        if len(parts) not in (2, 3) or '' in parts:
            raise SystemExit(f'--require {spec}: use scenario/metric or scenario/variant/metric')
        keys = sorted(key for key in base.keys() | head.keys()
                      if parts == ((key[0], key[3]) if len(parts) == 2 else (key[0], key[1], key[3])))
        if not keys:
            gaps.append(f'{spec} is on neither side')
        for key in keys:
            name = '/'.join(map(str, key))
            runs = [sorted({record['run'] for record in side.get(key, [])}) for side in (base, head)]
            if not runs[0] or not runs[1]:
                gaps.append(f'{name} is missing from {"base" if not runs[0] else "head"}')
            elif runs[0] != runs[1]:
                gaps.append(f'{name} is unpaired: base runs {runs[0]}, head runs {runs[1]}')
            else:
                row_verdicts = verdicts.get(key, [])
                if not any(v.startswith(DECIDED) for v in row_verdicts):
                    reason = ', '.join(sorted(set(row_verdicts))) or 'no stats'
                    gaps.append(f'{name} has no verdict ({reason})')
    return gaps


def compare(arguments):
    base_envs, base, base_failures = load([arguments.base])
    head_envs, head, head_failures = load([arguments.head])
    for name, side in (('base', base), ('head', head)):
        revs = {record['rev'] for records in side.values() for record in records}
        if len(revs) > 1:
            raise SystemExit(f'{name} mixes revisions {sorted(revs)}')
    required = [spec.strip() for spec in arguments.require.split(',') if spec.strip()]
    exploratory = arguments.exploratory or any(env.get('mode') == 'screen' for env in base_envs + head_envs)
    print(f'base: {arguments.base} · head: {arguments.head}')
    if exploratory:
        print('Screen: every verdict is exploratory; a full compare gates finalists.')
    for field in INVOCATION:
        values = [sorted({str(record.get(field)) for records in side.values() for record in records})
                  for side in (base, head)]
        if values[0] != values[1]:
            print(f'{field} differs: base {", ".join(values[0])}, head {", ".join(values[1])}')
    print()
    print('| scenario | variant | rows | metric | stat | base | head | delta | paired | noise | verdict |')
    print('| --- | --- | ---: | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |')
    failures = base_failures + head_failures
    verdicts = defaultdict(list)
    for key in sorted(base.keys() & head.keys()):
        scenario, variant, rows, metric = key
        for stat in arguments.stats.split(','):
            if sparse(base[key], stat) and sparse(head[key], stat):
                continue
            if sparse(base[key], stat) or sparse(head[key], stat):
                verdicts[key].append('too few samples')
                print(f'| {scenario} | {variant} | {number(rows)} | {metric} | {stat} '
                      '|  |  |  |  |  | too few samples |')
                continue
            before, after = median(base[key], stat), median(head[key], stat)
            if not before or after is None:
                continue
            delta = (after - before) / before
            noises = [value for value in (spread(base[key], stat), spread(head[key], stat))
                      if value is not None]
            noise = max(noises) if noises else None
            pairs = paired(base[key], head[key], stat)
            shown = number if stat in HIGHER_IS_BETTER else duration
            row_verdict = (gate(key, base[key], head[key], failures)
                           or verdict(delta, noise, overlap(base[key], head[key], stat), pairs,
                                      stat in HIGHER_IS_BETTER, exploratory))
            verdicts[key].append(row_verdict)
            print('| ' + ' | '.join([
                scenario, variant, number(rows), metric, stat, shown(before), shown(after),
                f'{delta * 100:+.1f}%',
                f'{min(pairs) * 100:+.0f}…{max(pairs) * 100:+.0f}%' if pairs else '',
                percent(noise),
                row_verdict,
            ]) + ' |')
    missing = sorted(base.keys() ^ head.keys())
    if missing:
        print()
        print('Only in one file: ' + ', '.join('/'.join(map(str, key)) for key in missing))
    print_failures(failures)
    gaps = requirement_gaps(required, base, head, verdicts)
    if gaps:
        raise SystemExit('required metrics missing: ' + '; '.join(gaps))


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    table_parser = commands.add_parser('table')
    table_parser.add_argument('results', nargs='+')
    table_parser.set_defaults(handler=table)
    compare_parser = commands.add_parser('compare')
    compare_parser.add_argument('base')
    compare_parser.add_argument('head')
    compare_parser.add_argument('--stats', default='p50,p99,ops_per_s')
    compare_parser.add_argument('--exploratory', action='store_true')
    compare_parser.add_argument('--require', default='')
    compare_parser.set_defaults(handler=compare)
    arguments = parser.parse_args()
    arguments.handler(arguments)


if __name__ == '__main__':
    sys.exit(main())
