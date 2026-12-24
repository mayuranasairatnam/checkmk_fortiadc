"""
Select an idempotent release version from stable vMAJOR.MINOR.PATCH tags.
"""
from pathlib import Path
import re
import runpy
import subprocess


def versions(tags):
    """
    Parse stable release tags.

    Input:
        tags: Newline-separated Git tag names.

    Output:
        List of numeric version tuples.

    """
    return [tuple(map(int, tag[1:].split('.'))) for tag in tags.splitlines()
            if re.fullmatch(r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', tag)]


def release_version():
    """
    Select the existing version for this commit or the next release version.

    Input:
        Git tags and the baseline version from the package builder.

    Output:
        Version string in MAJOR.MINOR.PATCH format.

    """
    builder = Path(__file__).resolve().parents[2] / 'build_mkp.py'
    baseline = tuple(map(int, runpy.run_path(str(builder))['VERSION'].split('.')))
    current = versions(subprocess.check_output(
        ['git', 'tag', '--points-at', 'HEAD'], text=True))
    if current:
        version = max(current)
    else:
        existing = versions(subprocess.check_output(['git', 'tag', '--list'], text=True))
        if existing:
            major, minor, patch = max(existing)
            version = max(baseline, (major, minor, patch + 1))
        else:
            version = baseline
    return '.'.join(map(str, version))


if __name__ == '__main__':
    print(release_version())
