# Noodleflow Dev log collection

Copy this directory to the Docker VM and run `bash setup.sh` with the deployment identity. The script resolves the four Dev containers by Compose project and service labels. It expects one container per service using Docker's json-file driver. It can bind the PostgreSQL log directory while PostgreSQL is stopped. Re-run the script after a workload container is recreated so Alloy follows the new container identity.

Alloy tails new lines and persists file positions. The initial field policy publishes the service, stream, environment, project, event time and a fixed message category. Categories are `log_activity`, `connection_refused`, `application_error` and `shutdown`. Original messages remain on the VM. Connection errors can originate from any peer. Extend the policy with approved peer and operation fields before using these records for dependency tracing.

Loki keeps seven days on a named Docker volume. Its HTTP endpoint is bound to VM loopback and is accessible to local processes. From the VM, check `curl -fsS http://127.0.0.1:3100/ready`, then query fresh records after application activity:

```bash
curl -fsSG http://127.0.0.1:3100/loki/api/v1/query_range \
  --data-urlencode 'query={project="noodleflow",environment="development"}' \
  --data-urlencode 'limit=10'
```

A stopped or silent service appears after it emits a new record. Grafana on a separate machine will need an authenticated private route to Loki.
