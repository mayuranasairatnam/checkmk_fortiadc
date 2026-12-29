# Development, tests and releases

[← README](../README.md) · [Installation](installation.md) · [Authentication](authentication.md) · [Monitoring](monitoring.md)

## Source layout, tests and reproducible package build

The sources are in `cmk_addons_plugins/fortiadc/`. The `cmk_addons/plugins`
symlink supports the local import layout. The `tests/` directory contains
offline tests.

Run these commands from the project root using Python 3.12 to match CI.
Create a virtual environment once and activate it in each new shell.

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -B -m unittest discover -s tests -v
python3 -B build_mkp.py
```

The builder produces `check_fortiadc-1.0.1.mkp`. Use `--version MAJOR.MINOR.PATCH`
to build another version. The builder includes the FortiADC plug-in files and license and
preserves executable permissions on the special agent.

The package test compares the built MKP with `tests/expected_package.json`.
When adding, renaming or removing packaged files, review the file list and
update the expected paths and executable in the same change.

To check reproducibility, compare the default build above with a second build
using the same sources and Python environment. A silent `cmp` with exit code 0
means the files are identical.

```sh
first=$(mktemp) &&
  cp check_fortiadc-1.0.1.mkp "$first" &&
  python3 -B build_mkp.py &&
  cmp "$first" check_fortiadc-1.0.1.mkp &&
  rm "$first"
```

## Check the installed package

As the Checkmk site user, replace `HOST` with the configured host name.
Run `cmk -D HOST` to inspect the data source and `cmk -d HOST` to verify the
`<<<fortiadc:sep(0)>>>` section. Run `cmk -I HOST` for discovery and
`cmk -nv HOST` to inspect check results. Compare service names and metrics
with the [monitoring guide](monitoring.md). Keep the output private.

## CI and releases

`.github/workflows/ci.yml` runs on pull requests and pushes to `main`.
Changes limited to Markdown files (`**/*.md`) and documentation paths
(`**/docs/**`) skip the workflow. CI runs lint checks and offline tests,
builds the MKP and uploads it as an artifact.

Only a successful push build on `main` triggers publication of the versioned
MKP as a GitHub Release asset. `.github/scripts/release_version.py` reuses
the highest stable `vMAJOR.MINOR.PATCH` tag on the current commit.
Otherwise it increments the highest stable tag's patch number, using the
version in `build_mkp.py` as a minimum and as the first release version.

## Lint checks

Run the workflow commands from the project root with the virtual environment
active. Ruff checks Python files and the extensionless script pattern shown
below. yamllint checks YAML files.

```sh
python3 -m pip install ruff==0.17.4 yamllint==1.38.0
python3 -m ruff check --isolated --target-version py311 --select E4,E7,E9,F --config 'extend-include = ["**/libexec/agent_*"]' .
yamllint -d '{extends: default, ignore: [".git/", ".venv/", ".ansible/", "dist/"]}' .
```
