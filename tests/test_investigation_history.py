import unittest
from contextlib import closing
from datetime import datetime, timezone
from time import time
from unittest.mock import patch

from devoperator.connectors import ConnectorRegistry
from devoperator.investigation import InvestigationStore, RESULT_SECONDS
from devoperator.operations import ConnectorOperations
from test_connectors import ConnectorFixture


class InvestigationHistoryTests(ConnectorFixture, unittest.TestCase):
    def test_legacy_pending_job_remains_claimable_after_storage_upgrade(self):
        path = self.save('Legacy connector').location
        connector = int(path.rsplit('/', 1)[-1])
        registry = ConnectorRegistry(self.config['CONNECTOR_DB'])
        revision = ConnectorOperations(registry).metadata(connector)['revision']
        now = time()
        with closing(registry.connect()) as db, db:
            db.execute("""
                CREATE TABLE connector_investigations (
                    connector_id BIGINT PRIMARY KEY, id TEXT, revision TEXT, actor TEXT,
                    payload TEXT, status TEXT, summary TEXT, error TEXT, created_at REAL,
                    fresh_until REAL, expires_at REAL, lease_until REAL, finished_at REAL
                )""")
            db.execute("""INSERT INTO connector_investigations VALUES
                          (?, 'legacy', ?, 'operator', '{}', 'queued', NULL, NULL, ?, ?, ?, NULL, NULL)""",
                       (connector, revision, now, now + 300, now + RESULT_SECONDS))
        store = InvestigationStore(registry)
        self.assertEqual(store.history(connector, revision)[0]['id'], 'legacy')
        job = dict(store.claim())
        self.assertEqual(job['id'], 'legacy')
        store.finish(job, summary='Legacy run finished.')
        reopened = InvestigationStore(registry)
        self.assertEqual(reopened.get(connector, revision, 'legacy')['summary'], 'Legacy run finished.')

    def test_previous_run_has_an_operator_page_and_expires_to_metadata(self):
        path = self.save('Staging').location
        self.seed_legacy_flow(path)
        other = self.save('Another connector').location
        connector = int(path.rsplit('/', 1)[-1])
        registry = ConnectorRegistry(self.config['CONNECTOR_DB'])
        store = InvestigationStore(registry)
        revision = ConnectorOperations(registry).metadata(connector)['revision']
        snapshot = {'last_success': datetime.now(timezone.utc).isoformat(), 'inventory': {'containers': []}}
        first = store.enqueue(connector, revision, 'operator', snapshot)
        job = dict(store.claim())
        store.finish(job, summary='## Findings\n\n**Fixture finding on the first run.**\n\n<script>alert(1)</script>')
        second = store.enqueue(connector, revision, 'operator', snapshot)
        detail = f"{path}/investigations/{first['id']}"
        feed = f"/api{path}/investigation?run={first['id']}"
        self.assertEqual(self.client.get(detail).status_code, 200)
        rendered = self.client.get(detail).data
        self.assertIn(b'<h2>Findings</h2>', rendered)
        self.assertIn(b'<strong>Fixture finding on the first run.</strong>', rendered)
        self.assertIn(b'&lt;script&gt;', rendered)
        self.assertNotIn(b'<script>alert(1)</script>', rendered)
        live = self.client.get(feed + '&activity_only=1').json
        self.assertIn('<strong>Fixture finding on the first run.</strong>', live['summary_html'])
        self.assertEqual([step['state'] for step in live['workflow_steps']], ['Complete'] * 4)
        self.assertIn(detail.encode(), self.client.get(path).data)
        self.assertIn(second['id'].encode(), self.client.get(path).data)
        self.assertEqual(self.client.get(feed).json['id'], first['id'])
        self.assertEqual(self.client.application.test_client().get(detail).status_code, 302)
        self.assertEqual(self.client.get(detail.replace(path, other, 1)).status_code, 404)
        with patch('devoperator.investigation.time', return_value=time() + RESULT_SECONDS + 1):
            before_cleanup = self.client.get(feed).json
            self.assertIn('Fixture finding', before_cleanup['summary'])
            self.assertIsNone(before_cleanup['evidence'])
            store.claim()
            expired = self.client.get(detail)
            self.assertEqual(expired.status_code, 200)
            self.assertIn(b'expired', expired.data)
            self.assertIn(b'Fixture finding', expired.data)
