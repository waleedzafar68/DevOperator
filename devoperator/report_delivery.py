"""Environment-scoped investigation report destinations and operator delivery."""

import json
import re
import smtplib
import ssl
from contextlib import closing
from email.message import EmailMessage
from urllib.parse import urlsplit
from uuid import uuid4

import requests
from cryptography.fernet import InvalidToken
from flask import abort, redirect, render_template, request, url_for

from .ai_settings import ENVIRONMENTS
from .managed_ssh import cipher


CHANNELS = {'teams': 'Microsoft Teams', 'slack': 'Slack', 'email': 'Email'}


def destination_config(channel, form):
    if channel == 'email':
        settings = {key: form.get(key, '').strip() for key in ('host', 'port', 'sender', 'recipient', 'username')}
        if not re.fullmatch(r'[a-zA-Z0-9.-]+', settings['host']):
            raise ValueError('Enter the SMTP server hostname.')
        if not settings['port'].isdigit() or not 1 <= int(settings['port']) <= 65535:
            raise ValueError('Enter a valid SMTP port.')
        for field in ('sender', 'recipient'):
            if not re.fullmatch(r"[\w.+%-]+@[\w.-]+\.[\w-]+", settings[field], re.ASCII):
                raise ValueError(f'Enter one valid {field} email address.')
        settings['password'] = form.get('password', '')
        if bool(settings['username']) != bool(settings['password']):
            raise ValueError('Enter both SMTP credentials, or leave both empty.')
        return settings

    url = form.get('webhook', '').strip()
    try:
        parts = urlsplit(url)
        host = parts.hostname or ''
        valid = (parts.scheme == 'https' and parts.port in (None, 443) and not parts.username
                 and not parts.password and not parts.fragment and all(32 < ord(c) < 127 for c in url)
                 and '\\' not in url)
    except ValueError:
        valid = False
    if not valid:
        raise ValueError('Enter a valid HTTPS webhook URL.')
    if channel == 'slack' and host == 'hooks.slack.com' and parts.path.startswith('/services/'):
        return {'webhook': url}
    if channel == 'teams' and host.endswith(('.logic.azure.com', '.environment.api.powerplatform.com')):
        return {'webhook': url}
    raise ValueError('Enter the webhook URL issued by the selected service.')


def deliver(channel, config, title, body, report_context):
    if channel == 'email':
        message = EmailMessage()
        message['Subject'] = title
        message['From'] = config['sender']
        message['To'] = config['recipient']
        message.set_content(body)
        message.add_alternative(render_template('report_findings.html', **report_context), subtype='html')
        with smtplib.SMTP(config['host'], int(config['port']), timeout=10) as client:
            client.starttls(context=ssl.create_default_context())
            if config['username']:
                client.login(config['username'], config['password'])
            client.send_message(message)
        return

    text = f'{title}\n\n{body}'
    if channel == 'slack':
        payload = {'text': 'DevOperator investigation report', 'unfurl_links': False, 'unfurl_media': False,
                   'blocks': [{'type': 'section', 'text': {'type': 'plain_text', 'text': text[i:i+2900]}}
                              for i in range(0, len(text), 2900)]}
    else:
        payload = {'type': 'message', 'attachments': [{'contentType': 'application/vnd.microsoft.card.adaptive',
                   'content': {'type': 'AdaptiveCard', 'version': '1.2', 'body': [
                       {'type': 'TextBlock', 'text': text, 'wrap': True}]}}]}
    with requests.post(config['webhook'], json=payload, timeout=(5, 10), allow_redirects=False,
                       stream=True) as response:
        if not 200 <= response.status_code < 300:
            raise OSError('Webhook declined report.')


def register_reports(app, registry, key_path, investigations, operations, authorized, can_manage_ai,
                     active_connector, flow_allowed, require_csrf, audit):
    if registry:
        p = registry.param
        with closing(registry.connect()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS report_destinations (
                id TEXT PRIMARY KEY, connector_id BIGINT NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
                team TEXT NOT NULL, environment TEXT NOT NULL, label TEXT NOT NULL,
                channel TEXT NOT NULL, sealed_config TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS report_deliveries (
                id TEXT PRIMARY KEY, run_id TEXT NOT NULL, destination_id TEXT NOT NULL,
                label TEXT NOT NULL, status TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)""")

    @app.route('/settings/reports', methods=['GET', 'POST'])
    def report_settings():
        if not authorized():
            return redirect(url_for('login'))
        if not can_manage_ai():
            abort(403)
        error = None
        if request.method == 'POST':
            require_csrf()
            with closing(registry.connect()) as db, db:
                if request.form.get('remove'):
                    row = db.execute(f'SELECT * FROM report_destinations WHERE id={p}',
                                     (request.form['remove'],)).fetchone()
                    if not row:
                        abort(404)
                    db.execute(f'DELETE FROM report_destinations WHERE id={p}', (row['id'],))
                    audit(row['connector_id'], 'report_destination_removed', {'label': row['label']}, db=db)
                    return redirect(url_for('report_settings'), code=303)
                connector = active_connector(request.form.get('connector_id', 0, type=int), 'admin')
                label = request.form.get('label', '').strip()
                channel = request.form.get('channel')
                environment = request.form.get('environment')
                try:
                    if not 1 <= len(label) <= 80 or not label.isprintable():
                        raise ValueError('Enter a destination name of up to 80 characters.')
                    if channel not in CHANNELS or environment not in ENVIRONMENTS:
                        raise ValueError('Choose a delivery channel and environment.')
                    config = destination_config(channel, request.form)
                    sealed = cipher(key_path).encrypt(json.dumps(config).encode()).decode()
                    team = operations.metadata(connector['id'])['team']
                    db.execute(f"INSERT INTO report_destinations VALUES ({', '.join([p] * 7)})",
                               (uuid4().hex, connector['id'], team, environment, label, channel, sealed))
                    audit(connector['id'], 'report_destination_added',
                          {'label': label, 'channel': channel, 'environment': environment}, db=db)
                    return redirect(url_for('report_settings'), code=303)
                except ValueError as exc:
                    error = str(exc)
        with closing(registry.connect()) as db:
            destinations = db.execute("""SELECT d.id, c.name, d.team, d.environment, d.label, d.channel
                FROM report_destinations d JOIN connectors c ON c.id=d.connector_id ORDER BY c.name, d.label""").fetchall()
        return render_template('report_settings.html', destinations=destinations, connectors=registry.list(),
                               channels=CHANNELS, environments=ENVIRONMENTS, error=error), 400 if error else 200

    @app.route('/connectors/<int:connector_id>/investigations/<run_id>/report', methods=['GET', 'POST'])
    def investigation_report(connector_id, run_id):
        if not authorized():
            return redirect(url_for('login'))
        record = active_connector(connector_id, 'operate')
        meta = operations.metadata(connector_id)
        run = investigations.get(connector_id, meta['revision'], run_id)
        if not run or not flow_allowed('operate', meta, {'environment': run['flow_environment']}):
            abort(404)
        if request.method == 'POST':
            require_csrf()
        if run['expired'] or run['status'] != 'succeeded' or not run['summary']:
            abort(409, 'Only completed investigations with retained findings can be sent.')
        environment = run['flow_environment'] or meta['environment']
        report_context = dict(record=record, run=run, environment=environment)
        scope = (connector_id, meta['team'], environment)
        where = f'connector_id={p} AND team={p} AND environment={p}'
        title = f"Investigation report · {record['name']}"
        body = f"Environment: {environment}\nFlow: {run['flow_name'] or run['flow_id']}\nRun: {run_id}\nFinished: {run['finished_at']}\n\n{run['summary']}"
        error = None
        if request.method == 'POST':
            attempt = request.form.get('attempt', '')
            if not re.fullmatch('[a-f0-9]{32}', attempt):
                abort(400)
            with closing(registry.connect()) as db, db:
                dest = db.execute(f'SELECT * FROM report_destinations WHERE {where} AND id={p}',
                                  (*scope, request.form.get('destination'))).fetchone()
                if not dest:
                    abort(404)
                created = db.execute(f"""INSERT INTO report_deliveries (id, run_id, destination_id, label, status)
                    VALUES ({p}, {p}, {p}, {p}, 'pending') ON CONFLICT (id) DO NOTHING""",
                                     (attempt, run_id, dest['id'], dest['label'])).rowcount
                details = {'run_id': run_id, 'destination': dest['label'], 'channel': dest['channel'],
                           'environment': environment, 'attempt': attempt}
                if created:
                    audit(connector_id, 'report_delivery_requested', details, db=db)
            if created:
                try:
                    config = json.loads(cipher(key_path).decrypt(dest['sealed_config'].encode()))
                    deliver(dest['channel'], config, title, body, report_context)
                    status = 'accepted'
                except (OSError, requests.RequestException, smtplib.SMTPException, InvalidToken, ValueError):
                    status = 'unconfirmed'
                    error = 'Delivery could not be confirmed. Check the destination before sending again.'
                with closing(registry.connect()) as db, db:
                    db.execute(f'UPDATE report_deliveries SET status={p} WHERE id={p}', (status, attempt))
                    audit(connector_id, f'report_delivery_{status}', details, db=db)
            if not error:
                return redirect(url_for('investigation_report', connector_id=connector_id, run_id=run_id), code=303)
        with closing(registry.connect()) as db:
            destinations = db.execute(f'SELECT id, label, channel FROM report_destinations WHERE {where} ORDER BY label',
                                      scope).fetchall()
            history = db.execute(f'SELECT label, status, created_at FROM report_deliveries WHERE run_id={p} '
                                 'ORDER BY created_at DESC LIMIT 20', (run_id,)).fetchall()
        return render_template('investigation_report.html', **report_context, attempt=uuid4().hex,
                               channels=CHANNELS, destinations=destinations, history=history, error=error,
                               can_configure=can_manage_ai()), 502 if error else 200
