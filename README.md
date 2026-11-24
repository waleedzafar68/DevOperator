# DevOperator

A self-hosted operator console for named Docker VM and Airflow connectors. Connector owners can configure access, schedule inventory collection, and see the last successful result when a target goes offline.

## Run with Docker Compose

The stack runs the web app, an inventory worker, PostgreSQL 17, and HolmesGPT 0.47.0. The app listens on localhost. PostgreSQL and HolmesGPT are reachable only through Compose networking. The app and worker share the PostgreSQL data and the credential-key mount. The worker collects eligible connectors every 60 seconds by default. Change `DEVOPERATOR_COLLECTION_INTERVAL` to adjust the interval or set it to `0` for on-demand collection.

1. Copy `.env.example` to `.env` if you do not already have one. Set `POSTGRES_PASSWORD` and `DEVOPERATOR_DB_PASSWORD` to distinct random passwords.
2. Build the application image and generate your operator passphrase hash.

   ```powershell
   docker compose build app
   docker compose run --rm --no-deps app python -m devoperator --hash-password
   ```

   Paste the generated hash into `DEVOPERATOR_PASSWORD_HASH` in `.env`, keeping the single quotes so dollar signs are preserved.

3. Start the stack and sign in as `operator` at [localhost:8080](http://127.0.0.1:8080) with the passphrase you chose.

   ```powershell
   docker compose up -d --wait
   docker compose ps
   ```

   Change `DEVOPERATOR_PORT` in `.env` if port 8080 is busy. Use `docker compose down` to stop the stack while keeping the database volume.

### Import the existing SQLite connectors

With the stack running, import the original registry from the repository root in PowerShell:

```powershell
docker compose run --rm --no-deps --volume "${PWD}/instance/connectors.sqlite3:/legacy.sqlite3:ro" app python -m devoperator --import-sqlite /legacy.sqlite3
```

Matching connector names are skipped and the source file stays intact. Imported records receive PostgreSQL IDs. A pending SSH alias stays pending.

## Run the demo locally

Use Python 3.11 or later. From the repository root in PowerShell, run:

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m devoperator --demo
```

Choose a passphrase when prompted. Open [the local console](http://127.0.0.1:8080) and sign in as `operator` with that passphrase. Demo mode uses labeled sample inventory. Use `--port 8081` if port 8080 is busy. Sessions are kept in memory and expire after eight hours or when the process stops.

To reuse a passphrase across starts, run `python -m devoperator --hash-password` with the virtual environment's Python and supply its output as `DEVOPERATOR_PASSWORD_HASH` through your environment or secret store. To change the username, set `DEVOPERATOR_USER`.

## Connect a Docker VM from the console

1. Sign in to the Compose stack. Choose **Add connector**, or open an existing connector such as **Noodleflow VM** and select **Edit connector**. Enter the name, VM hostname or IP, SSH port, and SSH username.
2. Choose **SSH password** to enter the existing account password, then save. The server must allow password authentication and the SSH user must be able to run `docker container ls`. For **DevOperator-generated key**, save the connector and have the VM owner add its generated **Restricted authorized_keys entry** to that user's `~/.ssh/authorized_keys`. The key's forced command runs `/usr/bin/docker container ls`. [Docker list command](https://docs.docker.com/reference/cli/docker/container/ls/)
3. Select **Read SSH fingerprint**. DevOperator reads the host key before authenticating. Compare it with your team's expected fingerprint if available, then select **Trust host and test connection**. DevOperator pins the selected key for future connections. If you already have a trusted fingerprint, you can enter it in the connector form and use **Test connection** directly. [OpenSSH key scanning and verification](https://man.openbsd.org/ssh-keyscan)
4. When the test succeeds, DevOperator shows the current container inventory. **Refresh inventory** queues another check. If the latest check fails, the last successful snapshot stays visible with the connection error. Set the owner, team, environment, and optional HTTPS links to logs and metrics in **Edit connector**. Disabling a connector stops new collections and preserves its latest snapshot.

The app stores connector configuration and encrypted SSH credentials in PostgreSQL. The encryption key lives in a separate `connector-keys` volume. Preserve both volumes when moving or restoring the stack. To rotate a password, edit the connector, enter the replacement password, and test again. If the hostname, port, or SSH username changes, supply the password again or authorize the newly generated key on the VM.

Older SSH alias connectors can still use their configured aliases. To move one to console-managed access, edit it and supply the hostname and SSH username. Local Python runs can use SQLite for the registry and need OpenSSH's `ssh` and `ssh-keyscan` on PATH for live connections.

## Connect Airflow 3

Set `DEVOPERATOR_AIRFLOW_ORIGINS` to approved HTTPS origins separated by commas. Recreate the app and worker after changing the allowlist. In **Add connector**, select **Airflow**, enter the approved endpoint and a scoped API bearer token, and test the connection. Update the stored token before it expires. This connector reads DAG inventory through the Airflow v2 API. [Airflow API authentication](https://airflow.apache.org/docs/apache-airflow/stable/security/api.html)

## Enable team sign-in

Configure the corporate OIDC client and HTTPS callback `/auth/callback`. Set these variables together in `.env` before recreating the stack:

- `DEVOPERATOR_OIDC_METADATA_URL`, `DEVOPERATOR_OIDC_CLIENT_ID`, and `DEVOPERATOR_OIDC_CLIENT_SECRET`
- `DEVOPERATOR_SECRET_KEY`, a stable random value of at least 32 characters
- `DEVOPERATOR_OIDC_REDIRECT_URI`, `DEVOPERATOR_PUBLIC_HOSTS`, and `DEVOPERATOR_SECURE_COOKIES=1` for the app’s HTTPS address
- `DEVOPERATOR_OIDC_GROUP_ROLES` as JSON, for example `{"platform-viewers":[{"team":"platform","environment":"staging","role":"viewer"}]}`
- `DEVOPERATOR_ALLOWED_SSH_NETWORKS` as approved network CIDRs, separated by commas

Roles are `viewer`, `operator`, `admin`, and `approver`. Grant access to the relevant team and environment. Map separate operators and approvers for staging recovery. Existing connectors without a team need an administrator with access to their current unassigned scope to adopt them. Set `DEVOPERATOR_OIDC_SCOPE` or `DEVOPERATOR_OIDC_GROUPS_CLAIM` if your provider requires a custom scope or claim.

## Local HolmesGPT and optional staging recovery

- **Bundled HolmesGPT.** Compose starts the official image on the worker’s private network at `http://holmes:5050`. The settings page uses that address by default. The container has no Docker socket or host cloud credential mounts, and starts with built-in tools and telemetry disabled. Add only the credentials for your chosen provider to the ignored `instance/holmes.env` file. Set up named models by copying `docker/holmes-models.example.yaml` to `instance/holmes/model_list.yaml` and keeping the entries you use. Apply provider changes with `docker compose up -d --force-recreate --wait holmes`.
- **Investigations.** Open **Settings → HolmesGPT** and use **Test connection** to discover model aliases. In **AI configuration**, enable investigations and choose the allowed environments. Use **AI workflow** on each connector to pause runs locally, inherit the global model or choose a discovered alias. Docker investigations start manually and require fresh inventory. Airflow has per-connector settings and awaits an investigation evidence adapter. [HolmesGPT model configuration](https://holmesgpt.dev/0.47.0/ai-providers/using-multiple-providers/)
- **Scoped Docker logs.** In the connector’s **AI workflow**, select up to five containers from the Docker inventory and choose limits. Refresh the connector’s inventory to pick up recent container changes. This requires a verified managed SSH password connection, bundled HolmesGPT, and a named model. The SSH account needs permission to list containers, inspect the approved containers, and read their Docker logs. The generated restricted SSH key remains inventory-only. The default is a 15-minute window and a 200-line budget split across the approved containers. Saving approves sharing redacted excerpts with that model. Review the scope again after changing the SSH connection, HolmesGPT destination, or effective model.
- **Activity.** Choose **Analyze inventory** or **Analyze inventory and logs**. The connector shows live collection and analysis status, the redacted evidence and the findings. Evidence is visible to connector operators for up to one hour and the next run replaces it. For an external HolmesGPT integration, use an HTTPS endpoint that supports `/api/investigate` and is configured for evidence-only analysis. External integrations receive normalized inventory.
- **Managed DeepSeek.** In **Settings → AI configuration → DeepSeek provider**, enter the API endpoint, model ID, and API key. The bundled stack accepts `https://api.deepseek.com` and applies saved settings immediately. The key is encrypted in PostgreSQL and used by the private model gateway. Choose `devoperator-deepseek` as the global alias or on an individual connector. Model or key changes require reviewing any log approval for that alias again.
- OpenAI, Anthropic Claude, AWS Bedrock, and LiteLLM aliases can be configured in HolmesGPT. Cursor is listed separately because its supported API runs agents. [Cursor SDK documentation](https://prod.cursor.com/docs/sdk/python)
- In team mode, a platform-wide admin grant is required for these pages. Set `DEVOPERATOR_HOLMES_ALLOWED_ORIGINS` to approved HTTPS origins. An existing deployment URL and token set through `DEVOPERATOR_HOLMES_URL` and `DEVOPERATOR_HOLMES_TOKEN` remain available as defaults until saved settings override them. For direct local Python deployments, start `python -m devoperator --worker` as a separate process and set `DEVOPERATOR_BACKGROUND=1` to run investigations.
- **Staging restart.** Enable team sign-in first. Set `DEVOPERATOR_RUNDECK_URL`, `DEVOPERATOR_RUNDECK_TOKEN`, and a server-side mapping in `DEVOPERATOR_RECOVERY_TARGETS`. The mapping keys are connector IDs. Each value sets `job_id`, `job_version`, `project`, `service`, and the independent `probe_url`. Provision one Rundeck job that validates `operation_id`, `connector_id`, `compose_project`, `compose_service`, and `job_version`; it must run only the fixed service restart on its configured staging host and reject duplicate operation IDs. The app requires a second person’s approval, fresh matching Docker inventory, and post-run Docker readiness and HTTPS probe checks. If the submission outcome is unknown, the connector holds further restart requests for reconciliation in Rundeck. [Rundeck job API](https://docs.rundeck.com/docs/api/#running-a-job)

HolmesGPT is distributed under the [Apache License 2.0](https://github.com/HolmesGPT/holmesgpt/blob/0.47.0/LICENSE).

## Backup and recovery

Create a PostgreSQL dump and back up the credential master key separately with restricted access. Restore both to a separate staging stack and test a connector before replacing a running stack. The key is created the first time a managed credential is saved.

```powershell
docker compose exec -T db pg_dump -U postgres -Fc -d devoperator -f /tmp/devoperator.dump
docker compose cp db:/tmp/devoperator.dump ./instance/devoperator.dump
docker compose cp app:/home/devoperator/keys/master.key ./instance/connector-master.key
```

## Development

- `devoperator/` contains the Flask routes, connector registry, SSH adapter, templates, and browser assets.
- `tests/` covers authentication, connector persistence, alias validation, and the SSH inventory contract.
- Run `.\.venv\Scripts\python -m unittest discover -s tests -v` from the repository root.
- With Compose running, test against PostgreSQL in a temporary schema:

  ```powershell
  docker compose run --rm --no-deps --volume "${PWD}/tests:/checks:ro" -e DEVOPERATOR_TEST_POSTGRES=1 app python -m unittest discover -s /checks -v
  ```
