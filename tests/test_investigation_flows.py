import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from threading import Barrier

from devoperator.connectors import ConnectorRegistry
from devoperator.investigation import InvestigationStore, log_line_limits


class InvestigationFlowTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.registry = ConnectorRegistry(Path(directory.name) / 'registry.db')
        self.connector = self.registry.save('Docker')
        self.store = InvestigationStore(self.registry)
        self.rows = [{'id': char * 64, 'project': project, 'name': name}
                     for char, project, name in [('a', 'app', 'api'), ('b', 'app2', 'worker')]]
        self.snapshot = {'last_success': datetime.now(timezone.utc).isoformat(),
                         'inventory': {'containers': self.rows}}

    def save(self, **changes):
        options = dict(paused=False, model='', log_containers=['api'], log_minutes=15, log_lines=200,
                       per_container_lines=250, flow_id='new', name='API', project='app', environment='staging')
        return self.store.save_settings(self.connector, **{**options, **changes})

    def enqueue(self, flow, **selection):
        return self.store.enqueue(self.connector, 'revision', 'operator', self.snapshot, settings=flow, **selection)

    def test_flows_persist_independently(self):
        first = self.save()
        second = self.save(project='app2', environment='production', log_containers=['worker'])
        store = InvestigationStore(self.registry)
        self.assertEqual({v['flow_id'] for v in store.flows(self.connector)},
                         {first['flow_id'], second['flow_id']})
        self.assertEqual(store.settings(self.connector, first['flow_id']), first)
        with self.assertRaises(ValueError):
            store.settings(self.connector)
        for change in [dict(environment='unknown'), dict(project=None), dict(name=''), dict(per_container_lines=240)]:
            with self.assertRaises(ValueError):
                self.save(**change)

    def test_default_rename_keeps_project_exclusions_and_run_history(self):
        self.save()
        self.store.save_settings(self.connector, paused=False, model='', log_containers=[], log_minutes=15, log_lines=200)
        before = self.store.settings(self.connector)
        run = self.enqueue(before, selected_ids=['b' * 64])
        renamed = self.save(flow_id='default', name='Shared services', project='', log_containers=[])
        self.assertEqual(renamed['excluded_projects'], before['excluded_projects'])
        self.assertEqual(self.store.history(self.connector, 'revision', 'default')[0]['id'], run['id'])
        saved = self.store.save_settings(self.connector, paused=True, model='', log_containers=[],
                                         log_minutes=15, log_lines=200)
        self.assertEqual(saved['name'], 'Shared services')

    def test_project_scope_and_persistent_run_history(self):
        flow = self.save()
        for selection in [{}, {'selected_ids': []}, {'selected_ids': ['b' * 64]},
                          {'selected_ids': ['a' * 64], 'selected_logs': ['worker']}]:
            with self.assertRaises(ValueError):
                self.enqueue(flow, **selection)
        run = self.enqueue(flow, selected_ids=['a' * 64], selected_logs=['api'])
        job = self.store.claim()
        payload = json.loads(job['payload'])
        self.assertEqual(payload['subject']['flow_id'], flow['flow_id'])
        self.assertEqual(payload['log_scopes'][0]['limit'], 250)
        self.assertEqual(self.store.history(self.connector, 'revision'), [])
        self.assertEqual(self.store.latest(self.connector, 'revision', flow['flow_id'])['id'], run['id'])
        with self.store._write() as db:
            db.execute("UPDATE investigation_runs SET payload='{}', expires_at=0")
        expired = self.store.get(self.connector, 'revision', run['id'])
        self.assertEqual((expired['flow_id'], expired['flow_environment']), (flow['flow_id'], 'staging'))

    def test_named_assignment_invalidates_default_and_excludes_claimed_project(self):
        self.store.save_settings(self.connector, paused=False, model='', log_containers=[], log_minutes=15, log_lines=200)
        previous = self.store.settings(self.connector)
        self.save()
        with self.assertRaisesRegex(ValueError, 'flow changed'):
            self.enqueue(previous)
        with self.assertRaisesRegex(ValueError, 'same environment'):
            self.save(environment='production')
        default = self.store.settings(self.connector)
        self.assertEqual(default['excluded_projects'], ['app'])
        with self.assertRaises(ValueError):
            self.enqueue(default, selected_ids=['a' * 64])
        result = self.enqueue(default)
        self.assertEqual(result['evidence']['container_total'], 1)
        self.assertEqual(result['evidence']['containers'][0]['id'], 'b' * 12)

    def test_fifty_container_inventory_and_legacy_budget_limit(self):
        self.rows[:] = [{'project': 'app', 'id': f'{i:064x}', 'name': f'container-{i}'} for i in range(51)]
        flow = self.save()
        identities = [row['id'] for row in self.rows]
        with self.assertRaisesRegex(ValueError, '50 distinct'):
            self.enqueue(flow, selected_ids=identities)
        result = self.enqueue(flow, selected_ids=identities[:50])
        self.assertEqual(len(result['evidence']['containers']), 50)
        with self.assertRaises(ValueError):
            self.save(log_lines=501, per_container_lines=None)

    def test_competing_edits_reject_stale_revision(self):
        flow = self.save()
        ready = Barrier(2)

        def rename(name):
            ready.wait(timeout=10)
            return self.save(flow_id=flow['flow_id'], name=name, expected_flow_revision=flow['revision'])

        with ThreadPoolExecutor(max_workers=2) as executor:
            edits = [executor.submit(rename, name) for name in ('API workflow', 'Web workflow')]
        saved = [edit.result() for edit in edits if edit.exception() is None]
        rejected = [edit.exception() for edit in edits if edit.exception() is not None]
        self.assertEqual((len(saved), len(rejected)), (1, 1))
        self.assertIsInstance(rejected[0], ValueError)
        self.assertIn('flow changed', str(rejected[0]))
        self.assertEqual(self.store.settings(self.connector, flow['flow_id']), saved[0])

    def test_line_budget_uses_selected_approved_containers(self):
        names = [f'container-{i}' for i in range(50)]
        flow = self.save(log_containers=names, per_container_lines=500)
        subset = log_line_limits(flow, names[:13] + ['other'])
        self.assertEqual(set(subset), set(names[:13]))
        self.assertEqual(sum(subset.values()), 5000)
        self.assertEqual(max(subset.values()) - min(subset.values()), 1)
        self.assertEqual(log_line_limits(flow, names[:1]), {names[0]: 500})
        legacy = {'log_lines': 200, 'log_containers': ['api', 'worker']}
        self.assertEqual(log_line_limits(legacy, ['api']), {'api': 100})
