#!/usr/bin/env python3
"""Turn rocky-sdk-perf JSON lines into markdown tables.

  summarize.py table RESULTS.jsonl...        median of runs per scenario
  summarize.py compare BASE.jsonl HEAD.jsonl  deltas, flagged against run-to-run noise
"""
import argparse
import json
import statistics
import sys
from collections import defaultdict

STATS = ('p50', 'p95', 'p99', 'max')
HIGHER_IS_BETTER = ('ops_per_s',)
MIN_RUNS = 3


def load(paths):
    environments, groups, failures = [], defaultdict(list), []
    for path in paths:
        with open(path) as lines:
            for line in lines:
                if not line.strip():
                    continue
                record = json.loads(line)
                if record.get('kind') == 'environment':
                    environments.append(record)
                elif record.get('kind') == 'failure':
                    failures.append(record)
                elif record.get('kind') == 'result':
                    key = (record['scenario'], record['variant'], record.get('rows', 0),
                           record['metric'])
                    groups[key].append(record)
    return environments, groups, failures


def median(records, stat):
    values = [record[stat] for record in records if stat in record]
    return statistics.median(values) if values else None


def spread(records, stat):
    values = [record[stat] for record in records if stat in record]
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
            *(duration(median(records, stat)) for stat in STATS),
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
    before = [record[stat] for record in base if stat in record]
    after = [record[stat] for record in head if stat in record]
    return max(before) >= min(after) and max(after) >= min(before)


def verdict(delta, noise, overlapping, runs, better_when_higher):
    if runs < MIN_RUNS:
        return f'fewer than {MIN_RUNS} runs'
    if noise is None or abs(delta) <= noise or overlapping:
        return 'within noise'
    improved = delta > 0 if better_when_higher else delta < 0
    return 'better' if improved else 'worse'


def compare(arguments):
    _, base, base_failures = load([arguments.base])
    _, head, head_failures = load([arguments.head])
    print(f'base: {arguments.base} · head: {arguments.head}')
    print()
    print('| scenario | variant | rows | metric | stat | base | head | delta | noise | verdict |')
    print('| --- | --- | ---: | --- | --- | ---: | ---: | ---: | ---: | --- |')
    for key in sorted(base.keys() & head.keys()):
        scenario, variant, rows, metric = key
        for stat in arguments.stats.split(','):
            before, after = median(base[key], stat), median(head[key], stat)
            if not before or after is None:
                continue
            delta = (after - before) / before
            noises = [value for value in (spread(base[key], stat), spread(head[key], stat))
                      if value is not None]
            noise = max(noises) if noises else None
            runs = min(len(base[key]), len(head[key]))
            shown = number if stat in HIGHER_IS_BETTER else duration
            print('| ' + ' | '.join([
                scenario, variant, number(rows), metric, stat, shown(before), shown(after),
                f'{delta * 100:+.1f}%', percent(noise),
                verdict(delta, noise, overlap(base[key], head[key], stat), runs,
                        stat in HIGHER_IS_BETTER),
            ]) + ' |')
    missing = sorted(base.keys() ^ head.keys())
    if missing:
        print()
        print('Only in one file: ' + ', '.join('/'.join(map(str, key)) for key in missing))
    print_failures(base_failures + head_failures)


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
    compare_parser.set_defaults(handler=compare)
    arguments = parser.parse_args()
    arguments.handler(arguments)


if __name__ == '__main__':
    sys.exit(main())
