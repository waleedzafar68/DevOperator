"""Environment-scoped investigation report destinations and operator delivery."""

import json
import os
from io import BytesIO
from xml.sax.saxutils import escape
import re
import smtplib
import ssl
from contextlib import closing
from email.message import EmailMessage
from time import time
from urllib.parse import urlsplit
from uuid import uuid4

import requests
from cryptography.fernet import InvalidToken
from flask import abort, redirect, render_template, request, send_file, url_for
from markdown_it import MarkdownIt
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.pagesizes import A4
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .ai_settings import ENVIRONMENTS
from .findings import incident_report_sections
from .managed_ssh import cipher


CHANNELS = {'teams': 'Microsoft Teams', 'slack': 'Slack', 'email': 'Email'}


def report_pdf(context):
    run = context['run']
    styles = getSampleStyleSheet()
    styles['Title'].alignment = 0
    styles['Title'].fontSize = 24
    styles['Title'].leading = 28
    styles['Title'].textColor = colors.HexColor('#122434')
    styles['Heading2'].textColor = colors.HexColor('#12574c')
    styles['Heading2'].spaceBefore = 18
    styles['BodyText'].leading = 15
    metadata = ParagraphStyle('Report metadata', parent=styles['BodyText'], textColor=colors.HexColor('#53627a'))
    lead = ParagraphStyle('Incident issue', parent=styles['BodyText'], fontSize=13, leading=18,
                          textColor=colors.HexColor('#122434'))
    stream = BytesIO()
    title = run['flow_name'] or f"{context['record']['name']} investigation"
    report = run.get('report') or {}
    def report_table(rows, widths):
        cells = []
        for index, row in enumerate(rows):
            style = ParagraphStyle('table-cell', fontName='Helvetica-Bold' if index == 0 else 'Helvetica',
                                   fontSize=9, leading=12, textColor=colors.HexColor(
                                       '#ffffff' if index == 0 else '#172d40'))
            cells.append([Paragraph(escape(str(value)), style) for value in row])
        grid = Table(cells, colWidths=widths, repeatRows=1, hAlign='LEFT')
        grid.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#193449')),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.HexColor('#eef5f4'), colors.white]),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('TOPPADDING', (0, 0), (-1, -1), 8),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8), ('LEFTPADDING', (0, 0), (-1, -1), 9),
            ('LINEBELOW', (0, 1), (-1, -1), 0.4, colors.HexColor('#cedbdc'))]))
        return grid

    story = [Paragraph(escape(title), styles['Title']), Spacer(1, 8),
             report_table([['Environment', 'Connector', 'Run', 'Priority'],
                           [context['environment'], context['record']['name'], run['id'][:8],
                            report.get('priority', 'Unassigned')]], [92, 158, 92, 104]),
             Spacer(1, 5), Paragraph(escape('Investigation completed ' + str(run['finished_at'])), metadata)]
    sections = incident_report_sections(report) if report else ()
    if not report.get('structured_findings'):
        sections += (('Findings', run['summary']),)
    parser = MarkdownIt().enable('table')
    for label, markdown in sections:
        story.append(Paragraph(label, styles['Heading2']))
        if markdown.startswith('| '):
            rows = []
            for token in parser.parse(markdown):
                if token.type == 'tr_open':
                    rows.append([])
                elif token.type == 'inline' and rows:
                    rows[-1].append(token.content)
            if rows and all(len(row) == 4 for row in rows):
                widths = [58, 138, 122, 128] if label == 'Impacted Services' else [62, 82, 174, 128]
                story.append(report_table(rows, widths))
                continue
        heading = False
        lists = []
        bullet = ''
        for token in parser.parse(markdown):
            if token.type == 'heading_open':
                heading = True
            elif token.type in ('ordered_list_open', 'bullet_list_open'):
                lists.append(int(token.attrGet('start') or 1) if token.type == 'ordered_list_open' else None)
            elif token.type in ('ordered_list_close', 'bullet_list_close'):
                lists.pop()
            elif token.type == 'list_item_open':
                number = lists[-1]
                bullet = '•' if number is None else f'{number}.'
                if number is not None:
                    lists[-1] += 1
            elif token.type == 'list_item_close':
                bullet = ''
            elif token.type in ('inline', 'fence', 'code_block'):
                value = ''.join(child.content if child.type not in ('softbreak', 'hardbreak') else '\n'
                                for child in token.children) if token.children else token.content
                style = styles['Heading3'] if heading else lead if label == 'Issue' else styles['BodyText']
                content = escape(value).replace('\n', '<br/>')
                story.append(Paragraph(f'{escape(bullet)} {content}' if bullet else content, style))
                heading = False
                bullet = ''
    def page_frame(canvas, doc):
        width, height = A4
        canvas.saveState()
        canvas.setFillColor(colors.HexColor('#111c2d'))
        canvas.rect(0, height - 48, width, 48, fill=1, stroke=0)
        canvas.setFillColor(colors.HexColor('#ace6d1'))
        canvas.setFont('Helvetica-Bold', 12)
        canvas.drawString(doc.leftMargin, height - 29, 'DevOperator')
        canvas.setFillColor(colors.white)
        canvas.setFont('Helvetica', 10)
        canvas.drawRightString(width - doc.rightMargin, height - 29, 'Investigation report')
        canvas.setStrokeColor(colors.HexColor('#bfd9ce'))
        canvas.line(doc.leftMargin, 43, width - doc.rightMargin, 43)
        canvas.setFillColor(colors.HexColor('#53627a'))
        canvas.drawString(doc.leftMargin, 29, f"Run {run['id'][:8]}")
        canvas.drawRightString(width - doc.rightMargin, 29, f'Page {doc.page}')
        canvas.restoreState()

    document = SimpleDocTemplate(stream, pagesize=A4, title=title, topMargin=74, bottomMargin=61)
    document.build(story, onFirstPage=page_frame, onLaterPages=page_frame)
    return stream.getvalue()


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
        message.add_alternative(render_template('report_findings.html', **report_context, email_report=True), subtype='html')
        message.add_attachment(report_context['pdf'], maintype='application', subtype='pdf',
                               filename=f"investigation-{report_context['run']['id']}.pdf")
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
    if report_context.get('pdf_url'):
        if channel == 'teams':
            payload['attachments'][0]['content']['actions'] = [
                {'type': 'Action.OpenUrl', 'title': 'Download PDF', 'url': report_context['pdf_url']}]
        else:
            payload['blocks'].append({'type': 'actions', 'elements': [{'type': 'button',
                'text': {'type': 'plain_text', 'text': 'Download PDF'}, 'url': report_context['pdf_url']}]})
    with requests.post(config['webhook'], json=payload, timeout=(5, 10), allow_redirects=False,
                       stream=True) as response:
        if not 200 <= response.status_code < 300:
            raise OSError('Webhook declined report.')


def register_reports(app, registry, key_path, investigations, operations, authorized, can_manage_ai,
                     active_connector, flow_allowed, require_csrf, audit):
    if registry:
        p = registry.param
        with closing(registry.connect()) as db, db:
            if p == '?':
                db.execute('BEGIN IMMEDIATE')
            db.execute("""CREATE TABLE IF NOT EXISTS report_destinations (
                id TEXT PRIMARY KEY, connector_id BIGINT NOT NULL REFERENCES connectors(id) ON DELETE CASCADE,
                team TEXT NOT NULL, environment TEXT NOT NULL, label TEXT NOT NULL,
                channel TEXT NOT NULL, sealed_config TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS report_deliveries (
                id TEXT PRIMARY KEY, run_id TEXT NOT NULL, destination_id TEXT NOT NULL,
                label TEXT NOT NULL, status TEXT NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
            if p != '?' or 'auto_since' not in {col[0] for col in db.execute('SELECT * FROM report_destinations LIMIT 0').description}:
                optional = 'IF NOT EXISTS ' if p != '?' else ''
                db.execute(f'ALTER TABLE report_destinations ADD COLUMN {optional}auto_since DOUBLE PRECISION NOT NULL DEFAULT 0')
            db.execute('CREATE INDEX IF NOT EXISTS report_delivery_run_dest ON report_deliveries(run_id, destination_id)')
            db.execute("""CREATE TABLE IF NOT EXISTS investigation_pdfs (
                       run_id TEXT PRIMARY KEY REFERENCES investigation_runs(id) ON DELETE CASCADE,
                       document BYTEA NOT NULL)""")

            if p != '?' or 'layout_version' not in {col[0] for col in db.execute('SELECT * FROM investigation_pdfs LIMIT 0').description}:
                optional = 'IF NOT EXISTS ' if p != '?' else ''
                db.execute(f'ALTER TABLE investigation_pdfs ADD COLUMN {optional}layout_version INTEGER NOT NULL DEFAULT 1')

    def stored_pdf(context):
        run_id = context['run']['id']
        with closing(registry.connect()) as db, db:
            query = f'SELECT document FROM investigation_pdfs WHERE run_id={p} AND layout_version=2'
            row = db.execute(query, (run_id,)).fetchone()
            if not row:
                document = report_pdf(context)
                db.execute(f'INSERT INTO investigation_pdfs (run_id,document,layout_version) VALUES ({p},{p},2) ON CONFLICT(run_id) DO UPDATE SET document=excluded.document, layout_version=2',
                           (run_id, document))
                row = db.execute(query, (run_id,)).fetchone()
            return bytes(row['document'])

    def send(dest, attempt, context, record_audit):
        run, record, environment = context['run'], context['record'], context['environment']
        title = f"Investigation report · {record['name']}"
        body = f"Environment: {environment}\nFlow: {run['flow_name'] or run['flow_id']}\nRun: {run['id']}\nFinished: {run['finished_at']}"
        report = run.get('report') or {}
        if report:
            body += f"\nPriority: {report['priority']}"
            body += ''.join(f'\n\n{label}\n{value}' for label, value in incident_report_sections(run['report']))
        if not report.get('structured_findings'):
            body += f"\n\nFindings\n{run['summary']}"
        try:
            context['pdf'] = stored_pdf(context)
            base = os.environ.get('DEVOPERATOR_PUBLIC_URL', '').rstrip('/')
            if base and dest['channel'] != 'email':
                context['pdf_url'] = f"{base}/connectors/{record['id']}/investigations/{run['id']}/report.pdf"
            config = json.loads(cipher(key_path).decrypt(dest['sealed_config'].encode()))
            with app.app_context():
                deliver(dest['channel'], config, title, body, context)
            status = 'accepted'
        except (OSError, requests.RequestException, smtplib.SMTPException, InvalidToken, ValueError):
            status = 'unconfirmed'
        with closing(registry.connect()) as db, db:
            db.execute(f'UPDATE report_deliveries SET status={p} WHERE id={p}', (status, attempt))
            record_audit(record['id'], f'report_delivery_{status}', {
                'run_id': run['id'], 'destination': dest['label'], 'channel': dest['channel'],
                'environment': environment, 'attempt': attempt}, db=db)
        return status

    def send_next():
        # Archive one completed run per tick even when it has no delivery destination.
        with closing(registry.connect()) as reader:
            pending = reader.execute("""SELECT r.id,r.connector_id,r.revision,c.name,m.environment
                FROM investigation_runs r JOIN connectors c ON c.id=r.connector_id
                JOIN connector_metadata m ON m.connector_id=c.id AND m.revision=r.revision
                LEFT JOIN investigation_pdfs pdf ON pdf.run_id=r.id
                WHERE pdf.run_id IS NULL AND r.status='succeeded' AND r.summary<>''
                ORDER BY r.finished_at DESC LIMIT 1""").fetchone()
        if pending:
            run = investigations.get(pending['connector_id'], pending['revision'], pending['id'])
            if run and run['summary']:
                stored_pdf(dict(record=pending, run=run, environment=run['flow_environment'] or pending['environment']))
        with closing(registry.connect()) as db, db:
            if p == '?':
                db.execute('BEGIN IMMEDIATE')
            row = db.execute(f"""SELECT d.*, r.id AS run_id, r.revision, c.name
                FROM report_destinations d JOIN connectors c ON c.id=d.connector_id
                JOIN connector_metadata m ON m.connector_id=c.id AND m.team=d.team
                JOIN investigation_runs r ON r.connector_id=c.id AND r.revision=m.revision
                WHERE d.auto_since>0 AND r.finished_at>=d.auto_since
                AND r.status='succeeded' AND r.summary<>'' AND d.environment=COALESCE(NULLIF(r.flow_environment,''),m.environment)
                AND NOT EXISTS (SELECT 1 FROM report_deliveries a WHERE a.run_id=r.id AND a.destination_id=d.id)
                ORDER BY r.finished_at,d.id LIMIT 1 {'FOR UPDATE OF d SKIP LOCKED' if p != '?' else ''}""").fetchone()
            if row is None:
                return False
            run = investigations.get(row['connector_id'], row['revision'], row['run_id'])
            if not run or not run['summary']:
                return False
            attempt = f"auto-{row['run_id']}-{row['id']}"
            created = db.execute(f"""INSERT INTO report_deliveries(id,run_id,destination_id,label,status)
                VALUES ({p},{p},{p},{p},'pending') ON CONFLICT(id) DO NOTHING""",
                (attempt, row['run_id'], row['id'], row['label'])).rowcount
            if not created:
                return False
            operations.audit(row['connector_id'], 'Automatic delivery', 'report_delivery_requested',
                             {'run_id': run['id'], 'destination': row['label'], 'attempt': attempt}, db=db)
        context = dict(record={'id': row['connector_id'], 'name': row['name']}, run=run, environment=row['environment'])
        send(row, attempt, context, lambda cid, event, details, db: operations.audit(
            cid, 'Automatic delivery', event, details, db=db))
        return True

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
                if destination_id := request.form.get('update'):
                    row = db.execute(f'SELECT * FROM report_destinations WHERE id={p}', (destination_id,)).fetchone()
                    if not row:
                        abort(404)
                    enabled = request.form.get('auto_send') == '1'
                    db.execute(f'UPDATE report_destinations SET auto_since={p} WHERE id={p}',
                               ((row['auto_since'] or time()) if enabled else 0, destination_id))
                    audit(row['connector_id'], 'report_auto_send_updated', {'label': row['label'], 'enabled': enabled}, db=db)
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
                    db.execute(f"INSERT INTO report_destinations (id,connector_id,team,environment,label,channel,sealed_config,auto_since) VALUES ({', '.join([p] * 8)})",
                               (uuid4().hex, connector['id'], team, environment, label, channel, sealed,
                                time() if request.form.get('auto_send') == '1' else 0))
                    audit(connector['id'], 'report_destination_added',
                          {'label': label, 'channel': channel, 'environment': environment}, db=db)
                    return redirect(url_for('report_settings'), code=303)
                except ValueError as exc:
                    error = str(exc)
        with closing(registry.connect()) as db:
            destinations = db.execute("""SELECT d.id, c.name, d.team, d.environment, d.label, d.channel, d.auto_since
                FROM report_destinations d JOIN connectors c ON c.id=d.connector_id ORDER BY c.name, d.label""").fetchall()
        return render_template('report_settings.html', destinations=destinations, connectors=registry.list(),
                               channels=CHANNELS, environments=ENVIRONMENTS, error=error), 400 if error else 200

    @app.get('/connectors/<int:connector_id>/investigations/<run_id>/report.pdf')
    def investigation_pdf(connector_id, run_id):
        if not authorized():
            return redirect(url_for('login'))
        record = active_connector(connector_id, 'operate')
        meta = operations.metadata(connector_id)
        run = investigations.get(connector_id, meta['revision'], run_id)
        if not run or not flow_allowed('operate', meta, {'environment': run['flow_environment']}):
            abort(404)
        if run['status'] != 'succeeded' or not run['summary']:
            abort(409)
        document = stored_pdf(dict(record=record, run=run, environment=run['flow_environment'] or meta['environment']))
        return send_file(BytesIO(document), mimetype='application/pdf', as_attachment=True,
                         download_name=f'investigation-{run_id}.pdf', max_age=0)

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
        if run['status'] != 'succeeded' or not run['summary']:
            abort(409, 'Only completed investigations with retained findings can be sent.')
        environment = run['flow_environment'] or meta['environment']
        report_context = dict(record=record, run=run, environment=environment)
        scope = (connector_id, meta['team'], environment)
        where = f'connector_id={p} AND team={p} AND environment={p}'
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
                if send(dest, attempt, report_context, audit) == 'unconfirmed':
                    error = 'Delivery could not be confirmed. Check the destination before sending again.'
            if not error:
                return redirect(url_for('investigation_report', connector_id=connector_id, run_id=run_id), code=303)
        with closing(registry.connect()) as db:
            destinations = db.execute(f'SELECT id, label, channel FROM report_destinations WHERE {where} ORDER BY label',
                                      scope).fetchall()
            history = db.execute(f'SELECT id, label, status, created_at FROM report_deliveries WHERE run_id={p} '
                                 'ORDER BY created_at DESC LIMIT 20', (run_id,)).fetchall()
        return render_template('investigation_report.html', **report_context, attempt=uuid4().hex,
                               channels=CHANNELS, destinations=destinations, history=history, error=error,
                               can_configure=can_manage_ai()), 502 if error else 200

    def has_destination(connector_id, team, environment):
        with closing(registry.connect()) as db:
            return db.execute(f'SELECT 1 FROM report_destinations WHERE connector_id={p} AND team={p} AND environment={p} LIMIT 1',
                              (connector_id, team, environment)).fetchone() is not None

    return send_next, has_destination
