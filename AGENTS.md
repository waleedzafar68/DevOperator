# Repository Guidelines

## Project Structure

DevOperator is a Flask console for Docker VM and Airflow connectors. Start in `devoperator/__init__.py` for web routes and `devoperator/worker.py` for scheduled collection. Connector access lives in `connectors.py`, `managed_ssh.py`, and the runtime adapters. Edit Jinja templates in `devoperator/templates/` and browser assets in `devoperator/static/`. The root `compose.yaml` runs the app, worker, PostgreSQL, and HolmesGPT. The separate `drills/noodleflow/compose.yaml` defines the test workload.

## Local Development and Testing

Run commands from the repository root. Follow the README for first-time database credentials and operator password setup.

- `docker compose up -d --build --wait` builds and starts the stack. Use `docker compose ps` to check health.
- `.\.venv\Scripts\python -m unittest discover -s tests -v` runs the local Python suite. Put regression cases in `tests/test_<feature>.py` and name test methods `test_<behavior>`.
- With Compose running, use the following PowerShell command to exercise PostgreSQL persistence in a temporary schema.

```powershell
docker compose run --rm --no-deps --volume "${PWD}/tests:/checks:ro" -e DEVOPERATOR_TEST_POSTGRES=1 app python -m unittest discover -s /checks -v
```

## Investigation Workflow

Keep automatic investigations and automatic log collection independently configurable per environment. In `investigation.py`, preserve flow scope, container approvals, and duplicate suppression across repeated unhealthy observations. Operator steering reuses the evidence collected for the run. Render findings through `findings.py` so model output is escaped consistently across console and email. In `report_delivery.py`, check the connector, team, and flow environment before offering or sending to a destination. Use mocked transports in delivery tests.

## Style and Review

Use four-space Python indentation, snake_case functions and modules, and PascalCase classes. Follow nearby Jinja and JavaScript conventions. Keep credentials, webhook URLs, and local instance data out of Git. Run `git diff --cached --check` before committing.

Use short imperative commit subjects such as `Select AI log containers from Docker inventory`. In pull requests, describe the operator-visible change, link any related issue, and list the checks run. Include screenshots for visible UI changes.
