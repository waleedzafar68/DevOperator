import unittest
from devoperator.dependencies import service_dependencies, catalog_url, dependency_map


class CatalogTests(unittest.TestCase):
    def test_client_api_url_on_backend_maps_frontend_without_disclosing_url(self):
        import json
        import subprocess
        import sys
        from devoperator.managed_ssh import URL_MATCH_SCRIPT
        from devoperator.dependencies import inferred_connections
        rows = [dict(name=name, service=name, ports='') for name in ('frontend','backend')]
        def resolve(api):
            result = subprocess.run([sys.executable, '-c', URL_MATCH_SCRIPT, json.dumps([rows, 'vm'])],
                                    input='\n'.join(map(json.dumps, ['APP_URL=https://example.test',
                                        'VITE_API_URL=' + api])) + '\n\n', text=True, capture_output=True, check=True)
            return result.stdout.strip()
        self.assertEqual(resolve('https://example.test/api/v1?token=private'), 'VITE_API_URL backend')
        self.assertEqual(resolve('https://elsewhere.test/api'), '')
        self.assertEqual(resolve('https://user:private@backend/api'), '')
        log = dict(container='backend', status='collected', since='2026-01-01T00:00:00Z',
                   until='2026-01-01T01:00:00Z', lines=[], evidence_id='source', url_targets={'VITE_API_URL':'backend'})
        signals = service_dependencies({'containers': rows}, [log], [], discover=True)['signals']
        links = inferred_connections(signals, {}, ['frontend','backend'])
        self.assertEqual([(x['caller'], x['provider'], x['signal']) for x in links],
                         [('frontend', 'backend', 'VITE_API_URL on backend')])

    def test_configured_endpoint_without_log_lines(self):
        log = dict(container='web-1', status='collected', since='2026-01-01T00:00:00Z',
                   until='2026-01-01T01:00:00Z', lines=[], environment_keys=['SHOPIFY_API_URL'],
                   evidence_id='docker-logs-1')
        context = {'containers': [{'name': 'web-1', 'service': 'web'}]}
        result = service_dependencies(context, [log], [], discover=True)
        self.assertEqual(result['signals'][0]['signal'], 'SHOPIFY_API_URL')
        self.assertFalse(result['edges'])
        self.assertFalse(service_dependencies(context, [log], [])['signals'])

    def test_graph_shares_internal_nodes_and_keeps_external_provider(self):
        observations = [dict(caller='frontend', peer='backend', external=False, calls=3, failures=0),
                        dict(caller='backend', peer='postgres', external=False, calls=2, failures=1)]
        topology = dependency_map([dict(caller='backend', provider='shopify', signal='SHOPIFY_API_URL')], observations)
        self.assertEqual(set(topology['services']), {'frontend', 'backend', 'postgres'})
        self.assertEqual(set(topology['providers']), {'shopify'})
        self.assertEqual({edge['state'] for edge in topology['edges']}, {'observed', 'failed', 'configured'})

    def test_idle_internal_services_have_nodes_without_invented_edges(self):
        graph = dependency_map([], services=['frontend', 'backend'])
        self.assertEqual(set(graph['services']), {'frontend', 'backend'})
        self.assertFalse(graph['edges'])

    def test_planner_can_identify_new_vendors_and_internal_services(self):
        from devoperator.investigation import validate_brief
        from devoperator.dependencies import inferred_connections
        signals = [dict(id=f'signal-{i}', caller='api', kind='container environment key', signal=key,
                        evidence_id='log', line=None) for i, key in enumerate(
                        ['ACME_CLIENT_SECRET', 'PLAID_ENV', 'SMTP_PORT', 'REDIS_HOST'])]
        brief = dict(questions=[dict(question='Check?', evidence_ids=['inv'])], window_gaps=[], uncertainties=[],
                     dependency_candidates=[dict(peer='acme', scope='external', signal_ids=['signal-0'])])
        result = validate_brief(brief, {'evidence_id':'inv'}, signals)
        links = inferred_connections(signals, result, ['api','redis'])
        self.assertEqual({(row['provider'],row['scope']) for row in links},
                         {('acme','external'),('plaid','external'),('smtp','unresolved'),('redis','internal')})
        brief['dependency_candidates'][0]['signal_ids'] = ['invented']
        with self.assertRaises(ValueError):
            validate_brief(brief, {'evidence_id':'inv'}, signals)

    def test_layout_follows_calls_and_cache_ignores_log_traffic(self):
        from devoperator.topology import diagram_signature, layout
        graph = dependency_map([], [
            dict(caller='frontend', peer='backend', external=False, calls=1, failures=0),
            dict(caller='backend', peer='postgres', external=False, calls=1, failures=0)])
        layout(graph)
        nodes = {n['name']: n for n in graph['nodes']}
        self.assertLess(nodes['frontend']['x'], nodes['backend']['x'])
        self.assertLess(nodes['backend']['x'], nodes['postgres']['x'])
        key = dict(caller='backend', kind='container environment key', signal='PLAID_SECRET')
        original = diagram_signature(nodes, [key])
        self.assertEqual(original, diagram_signature(reversed(nodes), [key, dict(key, kind='hostname')]))
        self.assertNotEqual(original, diagram_signature(nodes, [key, dict(key, signal='SMTP_HOST')]))

    def test_catalog_status_link(self):
        self.assertEqual(catalog_url('https://status.example.org/'), 'https://status.example.org/')
        for url in ['javascript:alert(1)', 'https://user:pass@example.org', 'https://example.org/?token=secret']:
            with self.assertRaises(ValueError):
                catalog_url(url)

from datetime import datetime, timezone
from test_connectors import ConnectorFixture
from devoperator.investigation import InvestigationStore


class CatalogJourneyTests(ConnectorFixture, unittest.TestCase):
    def test_create_and_match_across_connectors(self):
        services = self.client.application.extensions['connector_services']
        store = InvestigationStore(services['registry'])
        def discover(name, target):
            path = self.save(name, target).location
            cid = int(path.rsplit('/', 1)[1])
            meta = services['operations'].save_metadata(cid, team='shop')
            store.save_settings(cid, paused=False, model='', log_containers=[], log_minutes=15,
                                log_lines=200, project='', environment='staging')
            snapshot = dict(status='healthy', last_success=datetime.now(timezone.utc).isoformat(), error=None,
                            inventory={'containers': []})
            run = store.enqueue(cid, meta['revision'], 'operator', snapshot, check_metadata=True)
            job = store.claim()
            import json
            payload = json.loads(job['payload'])
            payload['dependency_signals'] = [dict(id='signal-1', caller='api', kind='container environment key',
                                                  signal='SHOPIFY_API_URL', evidence_id='docker-logs-1', line=None)]
            for signal, caller in [('SHOPIFY_WEBHOOK_URL', 'worker'), ('DATABASE_URL', 'api'), ('REDIS_HOST', 'api')]:
                index = len(payload['dependency_signals']) + 1
                payload['dependency_signals'].append(dict(payload['dependency_signals'][0], id=f'signal-{index}',
                                                          signal=signal, caller=caller))
            store.finish(job, summary='Checked.', payload=payload)
            return path + '/investigations/' + run['id'], path + '/ai?flow_id=default'
        path, editor = discover('First VM', 'noodleflow')
        data = dict(csrf=self.csrf(self.client), signal='signal-1', provider='+', name='Shopify',
                    status_url='https://www.shopifystatus.com/')
        page = self.client.get(path).data
        self.assertEqual(page.count(b'name="signal"'), 1)
        self.assertIn(b'SHOPIFY_WEBHOOK_URL', page)
        self.assertNotIn(b'REDIS_HOST', page)
        self.assertNotIn(b'Shopify API status peer', self.client.get(editor).data)
        self.assertEqual(self.client.post(path + '/dependency', data=data).status_code, 303)
        self.assertNotIn(b'data-dependency-review', self.client.get(path).data)
        self.assertIn(b'https://www.shopifystatus.com/', self.client.get(editor).data)
        other, editor = discover('Other VM', 'other-vm')
        self.assertIn(b'value="shopify" selected', self.client.get(other).data)
        self.assertEqual(self.client.post(other + '/dependency', data={**data, 'provider': 'shopify',
                                                                      'status_url': ''}).status_code, 303)
        editor_page = self.client.get(editor).data
        self.assertIn(b'SHOPIFY_API_URL', editor_page)
        self.assertIn(b'SHOPIFY_WEBHOOK_URL', editor_page)
        for page in (editor_page, self.client.get(other).data):
            self.assertIn(b'<svg class="dependency-map"', page)
            self.assertEqual(page.count(b'class="map-provider"'), 1)
            self.assertEqual(page.count(b'class="map-service"'), 2)
        self.assertIn(b'name="service_role:provider:shopify"', editor_page)
        changed = self.client.post(editor, data={'csrf': self.csrf(self.client), 'service_role:provider:shopify': 'Payments'})
        self.assertEqual(changed.status_code, 303)
        self.assertIn(b'data-role="payments"', self.client.get(editor).data)

        third, editor = discover('Third VM', 'other-vm')
        self.assertEqual(self.client.post(third + '/dependency', data={**data, 'action': 'dismiss'}).status_code, 303)
        self.assertNotIn(b'data-dependency-review', self.client.get(third).data)
        self.assertNotIn(b'SHOPIFY_WEBHOOK_URL', self.client.get(editor).data)
