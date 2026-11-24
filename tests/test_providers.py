import io
import json
import unittest
from unittest.mock import patch

from devoperator.providers import (
    CONNECTOR_TYPES,
    ProviderUnavailable,
    airflow_inventory,
    validate_airflow_endpoint,
)


ORIGINS = ('https://scheduler.example.test',)


def dag(dag_id, *, paused=False, stale=False):
    return {
        'dag_id': dag_id, 'dag_display_name': dag_id.upper(), 'is_paused': paused,
        'is_stale': stale, 'owners': ['pipeline-team'], 'description': 'Daily data refresh.',
        'fileloc': '/private/airflow/pipelines.py', 'file_token': 'ignored-private-token',
    }


def response(value, status=200):
    body = io.BytesIO(json.dumps(value).encode())
    body.status = status
    return body


class ConnectorProviderTests(unittest.TestCase):
    def test_catalog_describes_each_connector(self):
        self.assertIn('inventory', CONNECTOR_TYPES['docker_ssh'].capabilities)
        self.assertIn('inventory', CONNECTOR_TYPES['airflow'].capabilities)
        self.assertEqual(CONNECTOR_TYPES['airflow'].inventory_label, 'DAGs')

    def test_origin_comparison_canonicalizes_default_port_and_host_case(self):
        endpoint = validate_airflow_endpoint(
            'https://Scheduler.Example.Test:443/platform/airflow/',
            allowed_origins=ORIGINS,
        )
        self.assertEqual(endpoint, 'https://scheduler.example.test/platform/airflow')

    def test_disallows_ambiguous_and_unapproved_endpoints(self):
        for endpoint in (
            'http://scheduler.example.test',
            'https://scheduler.example.test:8443',
            'https://scheduler.example.test.attacker.test',
            'https://scheduler.example.test@other.test',
            'https://scheduler.example.test:',
            'https://[::1].example.test/',
            'https://scheduler.example.test/../other',
            'https://scheduler.example.test/%2e%2e',
            'https://scheduler.example.test/?query=1',
            'https://scheduler.example.test/#fragment',
        ):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                validate_airflow_endpoint(endpoint, allowed_origins=ORIGINS)

    @patch('devoperator.providers.HTTPSConnection')
    def test_inventory_reads_fixed_path_and_paginates_a_scoped_response(self, connect):
        connection = connect.return_value
        connection.getresponse.side_effect = [
            response({'dags': [dag('orders'), dag('inventory', paused=True)], 'total_entries': 3}),
            response({'dags': [dag('retired', stale=True)], 'total_entries': 3}),
        ]
        result = airflow_inventory(
            'https://scheduler.example.test/airflow', 'test-token', allowed_origins=ORIGINS,
        )
        self.assertEqual(result, [
            {'id': 'orders', 'name': 'ORDERS', 'state': 'active', 'owners': ['pipeline-team'],
             'description': 'Daily data refresh.'},
            {'id': 'inventory', 'name': 'INVENTORY', 'state': 'paused', 'owners': ['pipeline-team'],
             'description': 'Daily data refresh.'},
            {'id': 'retired', 'name': 'RETIRED', 'state': 'inactive', 'owners': ['pipeline-team'],
             'description': 'Daily data refresh.'},
        ])
        requests = connection.request.call_args_list
        self.assertEqual(len(requests), 2)
        self.assertEqual(requests[0].args, (
            'GET', '/airflow/api/v2/dags?limit=50&offset=0&order_by=dag_id&exclude_stale=false',
        ))
        self.assertIn('offset=2', requests[1].args[1])
        self.assertEqual(requests[0].kwargs['headers']['Authorization'], 'Bearer test-token')
        connection.close.assert_called()

    @patch('devoperator.providers.HTTPSConnection')
    def test_redirect_issues_no_second_request(self, connect):
        connection = connect.return_value
        connection.getresponse.return_value = response({'location': 'https://different.test/'}, 302)
        with self.assertRaisesRegex(ProviderUnavailable, 'redirect'):
            airflow_inventory('https://scheduler.example.test', 'test-token', allowed_origins=ORIGINS)
        connection.request.assert_called_once()
        connection.close.assert_called_once()

    @patch('devoperator.providers.HTTPSConnection')
    def test_large_response_is_aborted(self, connect):
        connect.return_value.getresponse.return_value = response({'dags': [], 'other': 'x' * 524288})
        with self.assertRaisesRegex(ProviderUnavailable, 'size limit'):
            airflow_inventory('https://scheduler.example.test', 'test-token', allowed_origins=ORIGINS)

    @patch('devoperator.providers.HTTPSConnection')
    def test_oversized_inventory_fails_without_saving_partial_results(self, connect):
        connect.return_value.getresponse.return_value = response({'dags': [dag('orders')], 'total_entries': 251})
        with self.assertRaisesRegex(ProviderUnavailable, '250'):
            airflow_inventory('https://scheduler.example.test', 'test-token', allowed_origins=ORIGINS)

    @patch('devoperator.providers.HTTPSConnection')
    def test_unapproved_destination_cannot_receive_token(self, connect):
        with self.assertRaises(ProviderUnavailable):
            airflow_inventory('https://untrusted.example.test', 'test-token', allowed_origins=ORIGINS)
        connect.assert_not_called()

    @patch('devoperator.providers.HTTPSConnection')
    def test_errors_do_not_include_credentials_or_a_response_body(self, connect):
        connect.return_value.getresponse.return_value = response({'error': 'private details'}, 401)
        with self.assertRaisesRegex(ProviderUnavailable, 'rejected') as failure:
            airflow_inventory('https://scheduler.example.test', 'test-token', allowed_origins=ORIGINS)
        self.assertNotIn('private details', str(failure.exception))
        self.assertNotIn('test-token', str(failure.exception))
