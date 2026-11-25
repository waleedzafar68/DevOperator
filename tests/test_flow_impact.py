import unittest
from unittest.mock import patch

from devoperator import dependencies
from devoperator.findings import cause_bullets, incident_report, incident_report_sections


class FlowImpactTest(unittest.TestCase):
    def test_trace_callers_of_postgres_only(self):
        context = dict(evidence_id='docker-inventory', containers=[
            dict(name='db', service='postgres', state='exited', health='unknown')],
            dependencies=dict(services=['backend', 'frontend', 'postgres', 'redis'], edges=[]),
            service_links=[['frontend','backend'], ['backend','postgres'], ['backend','redis']])
        report = incident_report('', context)
        self.assertEqual([row['service'] for row in report['impact']['confirmed']], ['backend', 'postgres'])
        self.assertEqual([row['service'] for row in report['impact']['possible']], ['frontend'])
        impact = dict(incident_report_sections(report))['Impacted Services']
        self.assertIn('frontend → backend → postgres', impact)
        self.assertNotIn('redis', impact)

    def test_check_each_configured_provider_once(self):
        with patch.object(dependencies, 'read_status_indicator', return_value='operational', create=True) as fetch:
            rows = dependencies.flow_provider_status({'square':'https://square.test/',
                'plaid':'https://plaid.test/', 'smtp':''}, '')
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual({row['peer']: row['component_status'] for row in rows},
                         {'square':'operational', 'plaid':'operational', 'smtp':'unavailable'})

    def test_gmail_checks_only_open_gmail_incidents(self):
        gmail = {'id': 'prPt2Yra2CbGsbEm9cpC'}
        closed = {'end': '2026-11-24T20:22:23Z', 'affected_products': [gmail], 'status_impact': 'SERVICE_OUTAGE'}
        other = {'affected_products': [{'id': 'drive'}], 'status_impact': 'SERVICE_OUTAGE'}
        active = {'affected_products': [gmail], 'status_impact': 'SERVICE_DISRUPTION'}
        self.assertEqual(dependencies.gmail_indicator([closed, other]), 'operational')
        self.assertEqual(dependencies.gmail_indicator([closed, other, active]), 'degraded_performance')
        with self.assertRaises(ValueError):
            dependencies.gmail_indicator({'error': 'invalid feed'})

    def test_cause_moves_provider_roll_call_to_existing_table(self):
        report = {'cause': 'Unknown. Evidence is missing [docker-inventory]. Provider snapshots all showed operational '
                          '[provider-status-a, provider-status-b].', 'provider_status': [{'peer': 'a'}, {'peer': 'b'}]}
        self.assertEqual(cause_bullets(report), '- Unknown.\n- Evidence is missing [docker-inventory].')
