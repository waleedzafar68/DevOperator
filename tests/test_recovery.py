import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch

from devoperator.connectors import ConnectorRegistry
from devoperator.recovery import Recovery, RecoveryConflict, RecoveryTarget, Rundeck, RunnerUnavailable


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.registry = ConnectorRegistry(Path(self.directory.name) / 'test.sqlite3')
        self.connector = self.registry.save('test staging host')
        self.target = RecoveryTarget(
            '550e8400-e29b-41d4-a716-446655440000', 'v1', 'pilot', 'checkout',
            'https://probe.example.test/ready', 'https://runner.example.test',
        )
        self.recovery = Recovery(self.registry)
        self.runner = Mock()
        self.operations = Mock()
        self.operations.snapshot.return_value = self.observation()
        self.step = lambda: self.recovery.step(
            self.operations, runner=self.runner, target_for=lambda _: self.target,
            revision_for=lambda _: 'rev-1',
        )

    def requested(self):
        return self.recovery.request(self.connector, 'rev-1', 'engineer', self.target)

    def approved(self):
        action = self.requested()
        self.recovery.approve(action, self.connector, 'rev-1', 'duty-manager')
        return action

    def observation(self, *, age_seconds=0, error=None):
        return {
            'last_success': (datetime.now(timezone.utc) - timedelta(seconds=age_seconds)).isoformat(),
            'error': error,
            'inventory': {'containers': [{'project': 'pilot', 'service': 'checkout',
                                          'state': 'running', 'health': 'healthy'}]},
        }

    def state(self):
        return self.recovery.list(self.connector)[0]['state']

    def test_action_requires_two_actors_and_the_same_revision(self):
        action = self.requested()
        with self.assertRaises(RecoveryConflict):
            self.recovery.approve(action, self.connector, 'rev-1', 'engineer')
        with self.assertRaises(RecoveryConflict):
            self.recovery.approve(action, self.connector, 'rev-2', 'duty-manager')
        self.assertEqual(self.state(), 'awaiting_approval')
        with self.assertRaises(RecoveryConflict):
            self.requested()
        self.runner.run.assert_not_called()

    def test_ambiguous_dispatch_is_never_resubmitted(self):
        self.approved()
        self.runner.run.side_effect = TimeoutError
        self.assertTrue(self.step())
        self.assertEqual(self.state(), 'execution_unknown')
        self.assertFalse(self.step())
        self.runner.run.assert_called_once()
        with self.assertRaises(RecoveryConflict):
            self.requested()

    @patch('devoperator.recovery.service_probe', return_value=True)
    def test_job_status_and_two_independent_checks_required(self, probe):
        self.approved()
        self.runner.run.return_value = 42
        self.runner.status.return_value = 'succeeded'
        self.assertTrue(self.step())
        self.assertEqual(self.state(), 'running')
        self.assertTrue(self.step())
        self.assertEqual(self.state(), 'verifying')

        self.operations.snapshot.return_value = self.observation(age_seconds=300)
        self.assertTrue(self.step())
        self.assertEqual(self.state(), 'verifying')
        probe.assert_not_called()
        now = datetime.now().timestamp()
        self.operations.snapshot.return_value = self.observation()
        with patch('devoperator.recovery.time', return_value=now + 6):
            self.assertTrue(self.step())
        self.assertEqual(self.state(), 'verifying')
        probe.assert_called_once_with(self.target.probe_url)
        with patch('devoperator.recovery.time', return_value=now + 12):
            self.assertTrue(self.step())
        self.assertEqual(self.state(), 'verifying')
        probe.assert_called_once_with(self.target.probe_url)
        self.operations.snapshot.return_value = self.observation()
        with patch('devoperator.recovery.time', return_value=now + 18):
            self.assertTrue(self.step())
        self.assertEqual(self.state(), 'verified')
        self.assertEqual(probe.call_count, 2)

    def test_dispatch_is_blocked_without_current_successful_inventory(self):
        self.approved()
        self.operations.snapshot.return_value = self.observation(age_seconds=121)
        self.assertTrue(self.step())
        self.assertEqual(self.state(), 'blocked')
        self.runner.run.assert_not_called()

    def test_rundeck_confirmation_must_match_this_approved_operation(self):
        runner = Rundeck(self.target.runner_url, 'test-api-token')
        payload = {
            'id': 42, 'job': {'id': self.target.job_id, 'options': {
                'operation_id': 'earlier-operation', 'connector_id': str(self.connector),
                'job_version': self.target.job_version, 'compose_project': self.target.project,
                'compose_service': self.target.service,
            }},
            'status': 'succeeded',
        }
        with patch.object(runner, '_api', return_value=payload):
            with self.assertRaises(RunnerUnavailable):
                runner.status(42, self.target, 'approved-operation', self.connector)
            payload['job']['options']['operation_id'] = 'approved-operation'
            self.assertEqual(runner.status(42, self.target, 'approved-operation', self.connector), 'succeeded')
