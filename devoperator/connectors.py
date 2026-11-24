import os
import sqlite3
from contextlib import closing
from pathlib import Path

import psycopg
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row


class DuplicateConnectorName(Exception):
    pass


def database_url():
    url = os.getenv('DEVOPERATOR_DATABASE_URL')
    host = os.getenv('DEVOPERATOR_DB_HOST')
    if url or not host:
        return url
    password = os.environ.get('DEVOPERATOR_DB_PASSWORD')
    if not password:
        raise ValueError('Set DEVOPERATOR_DB_PASSWORD for the PostgreSQL connection.')
    return make_conninfo(
        host=host, dbname='devoperator', user='devoperator', password=password,
    )


class _ConnectorRegistry:
    managed_fields = (
        'host', 'port', 'username', 'fingerprint', 'revision', 'private_key', 'public_key',
        'auth_method', 'sealed_password',
    )

    def initialize(self):
        with closing(self.connect()) as db, db:
            db.execute(f"""
                CREATE TABLE IF NOT EXISTS connectors (
                    id {self.identity} PRIMARY KEY,
                    name TEXT NOT NULL,
                    name_key TEXT NOT NULL UNIQUE,
                    target TEXT
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS managed_ssh (
                    connector_id BIGINT PRIMARY KEY REFERENCES connectors(id) ON DELETE CASCADE,
                    host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    username TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    revision TEXT NOT NULL,
                    private_key TEXT NOT NULL,
                    public_key TEXT NOT NULL,
                    host_key TEXT,
                    last_success TEXT
                )
            """)
            self.ensure_auth_columns(db)

    def check(self):
        with closing(self.connect()) as db:
            db.execute('SELECT 1 FROM managed_ssh LIMIT 1').fetchone()

    def list(self):
        with closing(self.connect()) as db:
            rows = db.execute('SELECT id, name, target FROM connectors ORDER BY id').fetchall()
        return [dict(row) for row in rows]

    def get(self, connector_id):
        with closing(self.connect()) as db:
            row = db.execute(
                f'SELECT id, name, target FROM connectors WHERE id = {self.param}', (connector_id,)
            ).fetchone()
        return dict(row) if row else None

    def managed(self, connector_id):
        with closing(self.connect()) as db:
            record = db.execute(
                f'SELECT * FROM managed_ssh WHERE connector_id = {self.param}', (connector_id,),
            ).fetchone()
        return dict(record) if record else None

    def trust_host(self, record, fingerprint, key):
        p = self.param
        with closing(self.connect()) as db, db:
            updated = db.execute(
                f'UPDATE managed_ssh SET fingerprint = {p}, host_key = {p} '
                f"WHERE connector_id = {p} AND revision = {p} AND fingerprint = '' AND host_key IS NULL",
                (fingerprint, key, record['connector_id'], record['revision']),
            )
            return updated.rowcount == 1

    def record_success(self, record, host_key, clock):
        p = self.param
        with closing(self.connect()) as db, db:
            updated = db.execute(
                f'UPDATE managed_ssh SET host_key = {p}, last_success = {p} WHERE connector_id = {p} AND revision = {p}',
                (host_key, clock, record['connector_id'], record['revision']),
            )
            return updated.rowcount == 1

    def save(self, name, target=None, connector_id=None, managed=None, configure=None):
        name = name.strip()
        if not 1 <= len(name) <= 80 or not name.isprintable():
            raise ValueError('Enter a connector name from 1 to 80 printable characters.')
        values = (name, name.casefold(), target)
        param = self.param
        try:
            with closing(self.connect()) as db, db:
                if connector_id is None:
                    connector_id = db.execute(
                        f'INSERT INTO connectors (name, name_key, target) VALUES ({param}, {param}, {param}) RETURNING id',
                        values,
                    ).fetchone()['id']
                else:
                    db.execute(
                        f'UPDATE connectors SET name = {param}, name_key = {param}, target = {param} WHERE id = {param}',
                        (*values, connector_id),
                    )
                if managed is not None:
                    columns = ', '.join(self.managed_fields)
                    placeholders = ', '.join([param] * (len(self.managed_fields) + 1))
                    updates = ', '.join(f'{field} = excluded.{field}' for field in self.managed_fields)
                    db.execute(
                        f'INSERT INTO managed_ssh (connector_id, {columns}) VALUES ({placeholders}) '
                        f'ON CONFLICT (connector_id) DO UPDATE SET {updates}, host_key = NULL, last_success = NULL',
                        (connector_id, *(managed[field] for field in self.managed_fields)),
                    )
                if configure is not None:
                    configure(db, connector_id)
                return connector_id
        except psycopg.errors.UniqueViolation as error:
            raise DuplicateConnectorName('A connector with this name already exists.') from error
        except sqlite3.IntegrityError as error:
            if error.sqlite_errorname == 'SQLITE_CONSTRAINT_UNIQUE':
                raise DuplicateConnectorName('A connector with this name already exists.') from error
            raise


class ConnectorRegistry(_ConnectorRegistry):
    identity = 'INTEGER'
    param = '?'

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    def connect(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys = ON')
        return db

    def ensure_auth_columns(self, db):
        db.execute('BEGIN IMMEDIATE')
        fields = {column['name'] for column in db.execute('PRAGMA table_info(managed_ssh)')}
        if 'auth_method' not in fields:
            db.execute("ALTER TABLE managed_ssh ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'key'")
        if 'sealed_password' not in fields:
            db.execute('ALTER TABLE managed_ssh ADD COLUMN sealed_password TEXT')


class PostgresConnectorRegistry(_ConnectorRegistry):
    identity = 'BIGINT GENERATED ALWAYS AS IDENTITY'
    param = '%s'

    def __init__(self, url):
        self.url = url
        self.initialize()

    def connect(self):
        return psycopg.connect(self.url, connect_timeout=5, row_factory=dict_row)

    def ensure_auth_columns(self, db):
        db.execute("""
            ALTER TABLE managed_ssh
                ADD COLUMN IF NOT EXISTS auth_method TEXT NOT NULL DEFAULT 'key',
                ADD COLUMN IF NOT EXISTS sealed_password TEXT
        """)

    def import_sqlite(self, path):
        uri = Path(path).resolve().as_uri() + '?mode=ro'
        with closing(sqlite3.connect(uri, uri=True)) as source:
            rows = source.execute('SELECT name, name_key, target FROM connectors ORDER BY id').fetchall()

        with self.connect() as db, db.cursor() as cursor:
            cursor.executemany(
                'INSERT INTO connectors (name, name_key, target) VALUES (%s, %s, %s) '
                'ON CONFLICT (name_key) DO NOTHING',
                rows,
            )
            inserted = cursor.rowcount
        return inserted, len(rows) - inserted
