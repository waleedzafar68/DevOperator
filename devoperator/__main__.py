import argparse
import sys
from getpass import getpass

from waitress import serve
from werkzeug.security import generate_password_hash

from . import create_app
from .connectors import PostgresConnectorRegistry, database_url


def main():
    parser = argparse.ArgumentParser(description='Run the local DevOperator console.')
    parser.add_argument('--demo', action='store_true', help='Use sample Docker inventory.')
    parser.add_argument('--port', type=int, default=8080)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--worker', action='store_true', help='Collect and store connector inventory in the background.')
    parser.add_argument('--hash-password', action='store_true', help='Print a verifier for a password.')
    parser.add_argument('--import-sqlite', metavar='PATH', help='Import an existing connector registry into PostgreSQL.')
    args = parser.parse_args()
    if args.hash_password:
        password = getpass('Operator passphrase: ')
        if not 12 <= len(password) <= 512:
            parser.error('Use a passphrase between 12 and 512 characters.')
        print(generate_password_hash(password))
        return

    if args.import_sqlite:
        url = database_url()
        if not url:
            parser.error('Configure a PostgreSQL connection before importing.')
        inserted, skipped = PostgresConnectorRegistry(url).import_sqlite(args.import_sqlite)
        print(f'Connectors imported: {inserted}; already present: {skipped}.')
        return

    if args.worker and args.demo:
        parser.error('Demo data runs without the background worker.')
    app = create_app({'DEMO': args.demo, 'WORKER_PROCESS': args.worker})
    if args.worker:
        from .worker import run_worker

        run_worker(**app.extensions['connector_services'])
        return

    if not app.config['PASSWORD_HASH'] and not app.config['TEAM_LOGIN']:
        if not sys.stdin.isatty():
            parser.error('Set DEVOPERATOR_PASSWORD_HASH before starting without a terminal.')
        password = getpass('Choose an operator passphrase for this session: ')
        if not 12 <= len(password) <= 512:
            parser.error('Use a passphrase between 12 and 512 characters.')
        app.config['PASSWORD_HASH'] = generate_password_hash(password)

    print(f'DevOperator is listening on http://{args.host}:{args.port}', flush=True)
    serve(app, host=args.host, port=args.port, max_request_body_size=8192)


if __name__ == '__main__':
    main()
