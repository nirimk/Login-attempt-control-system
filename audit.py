
"""audit.py: the security audit log, and the summary an administrator reads.

Each event is one line of JSON (the JSON Lines format).
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

MAX_TEXT = 100


def utc_text(when: datetime) -> str:
    """Convert a time to UTC text."""
    return when.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


class NullLog:
    """A log that keeps nothing, for a guard made without one."""

    def write(self, time: datetime, event: str, **fields) -> dict:
        return {}


class AuditLog:
    def __init__(self, path, fresh: bool = False):
        """Create an audit log."""
        self.path = Path(path)
        if fresh:
            self.path.write_text('', encoding='utf-8')

    # TODO 5: write an event
    def write(self, time: datetime, event: str, **fields) -> dict:
        """Write one JSON event per line."""

        # Never allow password information in the log
        for name in fields:
            if 'pass' in name.casefold():
                raise ValueError('Password fields cannot be logged')

        record = {
            'time': utc_text(time),
            'event': event
        }

        # Add the remaining event information
        for name, value in fields.items():
            if isinstance(value, datetime):
                value = utc_text(value)
            elif isinstance(value, str):
                value = value[:MAX_TEXT]

            record[name] = value

        # Convert to JSON and append one line
        line = json.dumps(record)

        with self.path.open('a', encoding='utf-8') as file:
            file.write(line + '\n')

        return record


def read_events(path) -> list[dict]:
    """Read all events from an audit log."""
    text = Path(path).read_text(encoding='utf-8')
    return [json.loads(line) for line in text.splitlines() if line.strip()]


@dataclass
class Summary:
    events: int = 0
    first: str = ''
    last: str = ''
    failures: int = 0
    lockouts: Counter = field(default_factory=Counter)
    blocks: Counter = field(default_factory=Counter)
    refused: Counter = field(default_factory=Counter)
    addresses_per_account: dict = field(default_factory=dict)
    accounts_per_address: dict = field(default_factory=dict)


# TODO 6: the summary
def summarise(events: list[dict]) -> Summary:
    """Count events for the administrator's report."""

    summary = Summary()

    summary.events = len(events)

    if events:
        summary.first = events[0].get('time', '')
        summary.last = events[-1].get('time', '')

    for event in events:
        event_type = event.get('event')

        # Count wrong passwords
        if event_type == 'failure':
            summary.failures += 1

            user = event.get('user')
            ip = event.get('ip')

            if user is not None and ip is not None:
                summary.addresses_per_account.setdefault(
                    user, set()
                ).add(ip)

                summary.accounts_per_address.setdefault(
                    ip, set()
                ).add(user)

        # Count account lockouts
        elif event_type == 'lockout':
            user = event.get('user')

            if user is not None:
                summary.lockouts[user] += 1

        # Count blocked IP addresses
        elif event_type == 'ip_block':
            ip = event.get('ip')

            if ip is not None:
                summary.blocks[ip] += 1

        # Count refused login attempts
        elif event_type == 'refused':
            reason = event.get('reason')

            if reason is not None:
                summary.refused[reason] += 1

    return summary


def plural(n: int, word: str) -> str:
    """Return a correctly pluralised count."""
    if n == 1:
        return f'{n:,} {word}'
    return f'{n:,} {word}' + ('es' if word.endswith(('s', 'sh', 'ch', 'x')) else 's')


def report(summary: Summary, name: str) -> str:
    """The summary as text, for the terminal and for a file."""
    refused = ', '.join(
        f'{reason} {n:,}'
        for reason, n in summary.refused.most_common()
    )

    lines = [
        f'Audit summary of {name}',
        f'  {plural(summary.events, "event")}, from {summary.first} to {summary.last}',
        '',
        f'  Wrong passwords   {summary.failures:>6,}',
        f'  Lockouts          {sum(summary.lockouts.values()):>6,}   on {plural(len(summary.lockouts), "account")}',
        f'  Address blocks    {sum(summary.blocks.values()):>6,}',
        f'  Tries refused     {sum(summary.refused.values()):>6,}   {refused}',
        ''
    ]

    if summary.lockouts:
        lines.append('Accounts locked out')

        for user, n in sorted(
            summary.lockouts.items(),
            key=lambda item: (-item[1], item[0])
        ):
            sources = len(summary.addresses_per_account.get(user, ()))

            lines.append(
                f'  {user:<18}{plural(n, "lockout"):<14}'
                f'wrong passwords from {plural(sources, "address")}'
            )

        lines.append('')

    if summary.blocks:
        lines.append('Addresses blocked')

        for ip, n in sorted(
            summary.blocks.items(),
            key=lambda item: (-item[1], item[0])
        ):
            accounts = len(summary.accounts_per_address.get(ip, ()))

            lines.append(
                f'  {ip:<18}{plural(n, "block"):<14}'
                f'wrong passwords on {plural(accounts, "account")}'
            )

        lines.append('')

    return '\n'.join(lines).rstrip('\n') + '\n'


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Summarise a Login Guard audit log.'
    )

    parser.add_argument(
        'log',
        help='the audit log, such as audit.jsonl'
    )

    parser.add_argument(
        '--out',
        help='also save the summary to this file'
    )

    args = parser.parse_args(argv)

    try:
        events = read_events(args.log)

    except FileNotFoundError:
        print(
            f'There is no audit log at {args.log}: '
            'run login.py or attack.py first.'
        )
        return 1

    except json.JSONDecodeError:
        print(
            f'{args.log} has a line that is not JSON: '
            'is it an audit log?'
        )
        return 1

    text = report(
        summarise(events),
        Path(args.log).name
    )

    print(text, end='')

    if args.out:
        Path(args.out).write_text(text, encoding='utf-8')
        print(f'Saved to {args.out}')

    return 0


if __name__ == '__main__':
    if hasattr(sys.stdout, 'reconfigure'):
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')

    sys.exit(main())
