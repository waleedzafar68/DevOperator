import unittest
from contextlib import closing
from datetime import datetime, timezone
from time import time
from unittest.mock import patch

from test_connectors import ConnectorFixture
from devoperator.investigation import InvestigationStore, RESULT_SECONDS
from devoperator.operations import ConnectorOperations


class ReportDeliveryTests(ConnectorFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        path = self.save('Staging connector').location
        self.seed_legacy_flow(path)
        self.connector = int(path.rsplit('/', 1)[1])
        self.registry = self.client.application.extensions['connector_services']['registry']
        self.metadata = ConnectorOperations(self.registry).metadata(self.connector)
        store = InvestigationStore(self.registry)
        run = store.enqueue(self.connector, self.metadata['revision'], 'operator', {
            'last_success': datetime.now(timezone.utc).isoformat(), 'inventory': {'containers': []},
        })
        store.finish(dict(store.claim()), summary='The worker ran out of memory.')
        self.report = f"{path}/investigations/{run['id']}/report"
        self.url = 'https://hooks.slack.com/services/test/fixed/secret'

    def configure(self, **updates):
        data = dict(csrf=self.csrf(self.client), connector_id=self.connector, environment=self.metadata['environment'],
                    channel='slack', label='On-call', webhook=self.url)
        return self.client.post('/settings/reports', data={**data, **updates})

    def test_structured_preview_shows_actions_without_duplicate_model_narrative(self):
        store = InvestigationStore(self.registry)
        run = store.enqueue(self.connector, self.metadata['revision'], 'operator', {
            'last_success': datetime.now(timezone.utc).isoformat(), 'inventory': {'containers': []},
        })
        store.finish(dict(store.claim()), payload={'context': {'evidence_id': 'docker-inventory'}}, summary=(
            '## Issue\nCheckout calls failed [docker-inventory].\n\n'
            '## Potential Cause\nUnknown. No upstream timestamps.\n\n'
            '## Remediation Suggestions\n1. Check the upstream health probe.\n2. Verify checkout end to end.\n\n'
            '## Observed Evidence\nModel-only working notes.'
        ))
        path = self.report.rsplit('/', 2)[0] + f"/{run['id']}/report"
        preview = self.client.get(path)
        self.assertEqual(preview.status_code, 200)
        self.assertIn(b'Checkout calls failed', preview.data)
        self.assertIn(b'<li>Verify checkout end to end.</li>', preview.data)
        self.assertNotIn(b'Model-only working notes.', preview.data)
        self.assertTrue(self.client.get(path + '.pdf').data.startswith(b'%PDF'))

    def test_settings_and_scoped_report(self):
        self.assertEqual(self.configure().status_code, 303)
        self.assertEqual(self.configure(environment='production', label='Prod').status_code, 303)
        with closing(self.registry.connect()) as db:
            rows = db.execute('SELECT * FROM report_destinations ORDER BY label').fetchall()
            self.assertNotIn('hooks.slack', str([dict(row) for row in rows]))
        page = self.client.get(self.report)
        self.assertIn(b'On-call', page.data)
        self.assertNotIn(b'>Prod<', page.data)
        self.assertNotIn(self.url.encode(), self.client.get('/settings/reports').data)
        post = dict(csrf=self.csrf(self.client), destination=rows[0]['id'], attempt='a' * 32, webhook='https://example.org')
        with patch('devoperator.report_delivery.requests.post') as send:
            send.return_value.__enter__.return_value.status_code = 200
            self.assertEqual(self.client.post(self.report, data={**post, 'csrf': ''}).status_code, 400)
            self.assertEqual(self.client.post(self.report, data={**post, 'destination': rows[1]['id']}).status_code, 404)
            send.assert_not_called()
            self.assertEqual(self.client.post(self.report, data=post).status_code, 303)
            self.assertEqual(send.call_args.args[0], self.url)
            self.assertIn('ran out of memory', str(send.call_args.kwargs['json']))
            self.assertFalse(send.call_args.kwargs['allow_redirects'])
            send.return_value.__enter__.return_value.status_code = 500
            self.assertEqual(self.client.post(self.report, data=post).status_code, 303)
            self.assertEqual(send.call_count, 1)
            self.assertEqual(self.client.post(self.report, data={**post, 'attempt': 'b' * 32}).status_code, 502)
            with patch('devoperator.investigation.time', return_value=time() + RESULT_SECONDS + 1):
                self.assertEqual(self.client.post(self.report, data=post).status_code, 303)
            self.assertEqual(send.call_count, 2)

    def test_config_requires_csrf_and_valid_endpoint(self):
        self.assertEqual(self.configure(csrf='').status_code, 400)
        self.assertEqual(self.configure(webhook='https://elsewhere.example/services/no').status_code, 400)

    def test_worker_sends_new_success_once_to_enabled_matching_destinations(self):
        self.assertEqual(self.configure().status_code, 303)
        self.assertEqual(self.configure(label='Production', environment='production', auto_send='1').status_code, 303)
        with closing(self.registry.connect()) as db:
            dest = db.execute("SELECT id FROM report_destinations WHERE label='On-call'").fetchone()['id']
        form = {'csrf': self.csrf(self.client), 'update': dest}
        self.assertEqual(self.client.post('/settings/reports', data={**form, 'auto_send': '1'}).status_code, 303)
        tick = self.client.application.extensions['connector_services']['extra_tick']
        store = InvestigationStore(self.registry)
        def finish(actor):
            store.enqueue(self.connector, self.metadata['revision'], actor, {
                'last_success': datetime.now(timezone.utc).isoformat(), 'inventory': {'containers': []}})
            store.finish(dict(store.claim()), summary='New findings')
        with patch('devoperator.report_delivery.requests.post') as send:
            send.return_value.__enter__.return_value.status_code = 202
            self.assertFalse(tick())  # Existing result predates opt-in.
            finish('operator')
            self.assertTrue(tick())
            self.assertFalse(tick())
            finish('Automatic investigation')
            send.return_value.__enter__.return_value.status_code = 503
            self.assertTrue(tick())
            self.assertFalse(tick())
            self.assertEqual(self.client.post('/settings/reports', data=form).status_code, 303)
            finish('operator')
            self.assertFalse(tick())
            self.assertEqual(send.call_count, 2)
        with closing(self.registry.connect()) as db:
            deliveries = db.execute('SELECT label,status FROM report_deliveries').fetchall()
        self.assertCountEqual([tuple(row) for row in deliveries], [('On-call','accepted'), ('On-call','unconfirmed')])

    def test_teams_card_and_email_alternative(self):
        teams = 'https://test.environment.api.powerplatform.com/powerautomate/workflows/test/triggers/manual'
        self.assertEqual(self.configure(channel='teams', webhook=teams, label='Teams').status_code, 303)
        self.assertEqual(self.configure(channel='email', label='Mail', host='mail.example.org', port='587',
                                       sender='bot@example.org', recipient='oncall@example.org',
                                       username='bot', password='secret').status_code, 303)
        with closing(self.registry.connect()) as db:
            ids = {row['channel']: row['id'] for row in db.execute('SELECT id, channel FROM report_destinations')}
        post = dict(csrf=self.csrf(self.client), attempt='a' * 32)
        with patch('devoperator.report_delivery.requests.post') as send:
            send.return_value.__enter__.return_value.status_code = 202
            self.assertEqual(self.client.post(self.report, data={**post, 'destination': ids['teams']}).status_code, 303)
            self.assertEqual(send.call_args.args[0], teams)
            self.assertEqual(send.call_args.kwargs['json']['attachments'][0]['content']['type'], 'AdaptiveCard')
        with patch('devoperator.report_delivery.smtplib.SMTP') as transport:
            self.assertEqual(self.client.post(self.report, data={
                **post, 'destination': ids['email'], 'attempt': 'b' * 32, 'recipient': 'bad@example.org',
            }).status_code, 303)
            transport.assert_called_once_with('mail.example.org', 587, timeout=10)
            smtp = transport.return_value.__enter__.return_value
            smtp.starttls.assert_called_once()
            smtp.login.assert_called_once_with('bot', 'secret')
            message = smtp.send_message.call_args.args[0]
            attachment = next(message.iter_attachments())
            self.assertEqual(attachment.get_content_type(), 'application/pdf')
            stored = self.client.get(self.report + '.pdf')
            self.assertEqual(stored.data, attachment.get_payload(decode=True))
            self.assertTrue(stored.data.startswith(b'%PDF-'))
            self.assertEqual(message['To'], 'oncall@example.org')
            self.assertIn('ran out of memory', message.get_body(('plain',)).get_content())
            self.assertIn('<p>The worker ran out of memory.</p>', message.get_body(('html',)).get_content())
        audit = ConnectorOperations(self.registry).history(self.connector)
        self.assertEqual(sum(event['event'] == 'report_delivery_accepted' for event in audit), 2)
        self.assertNotIn('secret', str(audit))

    def test_oidc_roles_control_configuration_and_delivery(self):
        from devoperator import create_app
        from devoperator.identity import Grant, Principal

        with patch('devoperator.configure_identity') as setup:
            client = create_app(self.config).test_client()
            principal = setup.return_value.principal
            for env, role, expected in [(self.metadata['environment'], 'operator', 200),
                                        (self.metadata['environment'], 'viewer', 404),
                                        ('production', 'operator', 404)]:
                principal.return_value = Principal('op', 'Operator', (Grant(self.metadata['team'], env, role),))
                self.assertEqual(client.get('/settings/reports').status_code, 403)
                self.assertEqual(client.get(self.report).status_code, expected)
            principal.return_value = Principal('admin', 'Admin', (Grant('*', '*', 'admin'),))
            self.assertEqual(client.get('/settings/reports').status_code, 200)
