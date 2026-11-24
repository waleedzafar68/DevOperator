import hashlib
import json
import os
import secrets
from contextlib import closing
from dataclasses import dataclass
from time import time
from urllib.parse import urlsplit

from authlib.integrations.base_client import OAuthError
from authlib.integrations.flask_client import OAuth
from authlib.oidc.core import UserInfo
from flask import Blueprint, abort, g, redirect, session, url_for
from joserfc.errors import JoseError
from requests import RequestException


SESSION_SECONDS = 60 * 60
SESSION_FIELD = 'oidc_session'
ROLE_PERMISSIONS = {
    'viewer': frozenset({'view'}),
    'operator': frozenset({'view', 'operate'}),
    'admin': frozenset({'view', 'operate', 'admin'}),
    'approver': frozenset({'view', 'approve'}),
}


@dataclass(frozen=True)
class Grant:
    team: str
    environment: str
    role: str


@dataclass(frozen=True)
class Principal:
    subject: str
    display_name: str
    grants: tuple[Grant, ...]

    @property
    def can_create(self):
        return any(grant.role == 'admin' for grant in self.grants)

    def allows(self, permission, team, environment):
        return any(
            permission in ROLE_PERMISSIONS[grant.role]
            and grant.team in (team, '*')
            and grant.environment in (environment, '*')
            for grant in self.grants
        )


def _group_roles(source):
    try:
        rules = json.loads(source)
        if not isinstance(rules, dict):
            raise ValueError
        result = {}
        for group, entries in rules.items():
            if not group or not isinstance(entries, list):
                raise ValueError
            grants = []
            for entry in entries:
                grant = Grant(**entry)
                if not all(
                    isinstance(value, str) and value and value.strip() == value
                    for value in (grant.team, grant.environment, grant.role)
                ) or grant.role not in ROLE_PERMISSIONS:
                    raise ValueError
                grants.append(grant)
            result[group] = tuple(grants)
        return result
    except (TypeError, ValueError) as error:
        raise ValueError('DEVOPERATOR_OIDC_GROUP_ROLES must map group names to team, environment, and role grants.') from error


def _session_digest(handle):
    return hashlib.sha256(handle.encode()).hexdigest()


class TeamIdentity:
    def __init__(self, registry, roles):
        self.registry = registry
        self.roles = roles
        self.param = registry.param
        with closing(registry.connect()) as db, db:
            if self.param == '%s':
                db.execute("SELECT pg_advisory_xact_lock(hashtext('devoperator_identity_schema'))")
            else:
                db.execute('BEGIN IMMEDIATE')
            db.execute("""
                CREATE TABLE IF NOT EXISTS oidc_sessions (
                    digest TEXT PRIMARY KEY,
                    subject TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    groups_json TEXT NOT NULL,
                    expires_at BIGINT NOT NULL
                )
            """)

    def grants(self, groups):
        return tuple(grant for name in groups for grant in self.roles.get(name, ()))

    def principal(self):
        if 'devoperator_principal' not in g:
            g.devoperator_principal = self._lookup(session.get(SESSION_FIELD))
        return g.devoperator_principal

    def _lookup(self, handle):
        if not isinstance(handle, str):
            return None
        p = self.param
        with closing(self.registry.connect()) as db:
            row = db.execute(
                f'SELECT subject, display_name, groups_json FROM oidc_sessions WHERE digest = {p} AND expires_at > {p}',
                (_session_digest(handle), int(time())),
            ).fetchone()
        if row is None:
            return None
        grants = self.grants(json.loads(row['groups_json']))
        return Principal(row['subject'], row['display_name'], grants) if grants else None

    def start_session(self, subject, display_name, groups):
        self.logout()
        handle = secrets.token_urlsafe(32)
        now = int(time())
        p = self.param
        with closing(self.registry.connect()) as db, db:
            db.execute(f'DELETE FROM oidc_sessions WHERE expires_at <= {p}', (now,))
            db.execute(
                'INSERT INTO oidc_sessions (digest, subject, display_name, groups_json, expires_at) '
                f'VALUES ({p}, {p}, {p}, {p}, {p})',
                (_session_digest(handle), subject, display_name, json.dumps(groups), now + SESSION_SECONDS),
            )
        session.clear()
        session.update({SESSION_FIELD: handle, 'csrf': secrets.token_urlsafe(32)})
        session.permanent = True

    def logout(self):
        handle = session.pop(SESSION_FIELD, None)
        if isinstance(handle, str):
            with closing(self.registry.connect()) as db, db:
                db.execute(f'DELETE FROM oidc_sessions WHERE digest = {self.param}', (_session_digest(handle),))
        g.devoperator_principal = None


def _validate_url(value, label, allow_dev_loopback=False):
    try:
        url = urlsplit(value)
        local = url.scheme == 'http' and url.hostname in ('localhost', '127.0.0.1', '::1')
        if (
            not url.hostname or url.username is not None or url.password is not None or url.fragment
            or (url.scheme != 'https' and not (allow_dev_loopback and local))
        ):
            raise ValueError
    except ValueError as error:
        raise ValueError(f'{label} must be a valid HTTPS URL.') from error
    return url


def configure_identity(app, registry):
    keys = (
        'DEVOPERATOR_OIDC_METADATA_URL', 'DEVOPERATOR_OIDC_CLIENT_ID',
        'DEVOPERATOR_OIDC_CLIENT_SECRET', 'DEVOPERATOR_OIDC_GROUP_ROLES',
    )
    settings = {name: os.getenv(name, '') for name in keys}
    if not any(settings.values()):
        return None
    for name, value in settings.items():
        if not value:
            raise ValueError(f'{name} is required for OIDC sign-in.')
    secret = os.getenv('DEVOPERATOR_SECRET_KEY', '')
    if len(secret) < 32 or secret != app.secret_key:
        raise ValueError('Configure DEVOPERATOR_SECRET_KEY with a stable key of at least 32 characters for OIDC.')
    if registry is None:
        raise ValueError('OIDC sign-in requires a connector database.')

    discovery = settings['DEVOPERATOR_OIDC_METADATA_URL']
    _validate_url(discovery, 'DEVOPERATOR_OIDC_METADATA_URL')
    redirect_uri = os.getenv('DEVOPERATOR_OIDC_REDIRECT_URI', '')
    if redirect_uri:
        callback_url = _validate_url(redirect_uri, 'DEVOPERATOR_OIDC_REDIRECT_URI', allow_dev_loopback=True)
        if callback_url.scheme == 'https':
            app.config['SESSION_COOKIE_SECURE'] = True
    scope = os.getenv('DEVOPERATOR_OIDC_SCOPE') or 'openid profile email'
    if 'openid' not in scope.split():
        raise ValueError('DEVOPERATOR_OIDC_SCOPE must include openid.')
    group_claim = os.getenv('DEVOPERATOR_OIDC_GROUPS_CLAIM') or 'groups'
    identity = TeamIdentity(registry, _group_roles(settings['DEVOPERATOR_OIDC_GROUP_ROLES']))
    oauth = OAuth(app)
    provider = oauth.register(
        'devoperator_oidc',
        client_id=settings['DEVOPERATOR_OIDC_CLIENT_ID'],
        client_secret=settings['DEVOPERATOR_OIDC_CLIENT_SECRET'],
        server_metadata_url=discovery,
        client_kwargs={'scope': scope, 'code_challenge_method': 'S256', 'default_timeout': 10},
    )
    routes = Blueprint('identity', __name__)

    @routes.get('/auth/sso')
    def login():
        if identity.principal():
            return redirect(url_for('dashboard'), code=303)
        callback = redirect_uri or url_for('identity.callback', _external=True)
        try:
            _validate_url(callback, 'The OIDC callback URL', allow_dev_loopback=True)
        except ValueError:
            abort(500, description='Configure the DevOperator HTTPS sign-in callback.')
        try:
            return provider.authorize_redirect(callback)
        except (OAuthError, RequestException, ValueError, RuntimeError):
            abort(502, description='DevOperator could not start sign-in with the identity provider.')

    @routes.get('/auth/callback')
    def callback():
        try:
            token = provider.authorize_access_token()
        except (OAuthError, JoseError, RequestException, ValueError, RuntimeError):
            abort(403, description='DevOperator could not verify the identity provider response.')
        claims = token.get('userinfo')
        if not token.get('id_token') or not isinstance(claims, UserInfo):
            abort(403, description='The identity provider did not return a verified identity.')
        issuer, sub = claims.get('iss'), claims.get('sub')
        if not isinstance(issuer, str) or not issuer or not isinstance(sub, str) or not sub:
            abort(403, description='The verified identity is incomplete.')
        raw_groups = claims.get(group_claim)
        groups = (
            sorted({group for group in raw_groups if isinstance(group, str) and group in identity.roles})
            if isinstance(raw_groups, (list, tuple)) else []
        )
        if not identity.grants(groups):
            abort(403, description='Your identity is not assigned to a DevOperator team.')
        display_name = claims.get('name') or claims.get('preferred_username') or sub
        if not isinstance(display_name, str):
            display_name = sub
        subject = 'oidc:' + hashlib.sha256(json.dumps([issuer, sub]).encode()).hexdigest()
        identity.start_session(subject, display_name[:160], groups)
        return redirect(url_for('dashboard'), code=303)

    app.register_blueprint(routes)
    return identity
