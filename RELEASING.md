# Releasing the Python package

The distribution name is `dwellir-juju-access-broker`; it contains the server,
`jab`, and `dwellir-juju-access-broker-client`. The PyPI project belongs to
the `juju-contrib` organization.

1. Bump `project.version` in `pyproject.toml` and `__version__` in `src/`, then
   run `uv lock`. Commit and push the change to `main`.
2. Wait for the main-branch CI run to pass. Tag that exact commit `vX.Y.Z` and
   push the tag. `.github/workflows/publish-pypi.yml` checks the tag against
   package metadata, runs tests, builds the wheel and source archive, and
   uploads both to PyPI.
3. Check the workflow result and the PyPI release. Install the exact version
   in a clean Python 3.12 environment and run `jab --help` and the full client
   `--help` command.

The publish job uses the `pypi` GitHub environment and its `PYPI_API_TOKEN`
secret. The token must be scoped to this PyPI project. Rotate it in PyPI and
replace the GitHub secret if exposed. Never put it in a release command,
workflow file, or Git repository. PyPI versions are immutable: fix a failed
release by publishing a new version, not by replacing files.
