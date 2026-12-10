#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 pockd Contributors
# SPDX-License-Identifier: Apache-2.0

import argparse
from functools import partial
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

BLOCKED_TOP_LEVEL = frozenset({
    'serve.py',
    'package.json',
    '_headers',
    'readme.md',
    'tests',
    '__pycache__',
})

CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self' https://dl.nonbiri.dev; "
    "form-action 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "manifest-src 'self'"
)

PERMISSIONS_POLICY = (
    'accelerometer=(), autoplay=(), camera=(), display-capture=(), '
    'encrypted-media=(), fullscreen=(), geolocation=(), gyroscope=(), '
    'magnetometer=(), microphone=(), midi=(), payment=(), usb=(self)'
)


class PockdInstallerHandler(SimpleHTTPRequestHandler):
    extensions_map = {
        **SimpleHTTPRequestHandler.extensions_map,
        '.mjs': 'text/javascript; charset=utf-8',
        '.js': 'text/javascript; charset=utf-8',
        '.css': 'text/css; charset=utf-8',
        '.html': 'text/html; charset=utf-8',
        '.json': 'application/json; charset=utf-8',
    }

    def list_directory(self, path):
        self.send_error(HTTPStatus.FORBIDDEN, 'Directory listing is disabled')
        return None

    def send_head(self):
        raw_path = unquote(urlsplit(self.path).path)
        if '\\' in raw_path:
            self.send_error(HTTPStatus.FORBIDDEN, 'Forbidden path')
            return None
        parts = [part for part in raw_path.split('/') if part]
        if any(part.startswith('.') or part in ('..',) for part in parts):
            self.send_error(HTTPStatus.FORBIDDEN, 'Forbidden path')
            return None
        if parts and parts[0].lower() in BLOCKED_TOP_LEVEL:
            self.send_error(HTTPStatus.FORBIDDEN, 'Forbidden resource')
            return None
        translated = Path(self.translate_path(self.path)).resolve()
        root = Path(self.directory).resolve()
        if not translated.is_relative_to(root):
            self.send_error(HTTPStatus.FORBIDDEN, 'Path outside document root')
            return None
        return super().send_head()

    def end_headers(self):
        self.send_header('Content-Security-Policy', CSP)
        self.send_header('Permissions-Policy', PERMISSIONS_POLICY)
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Cross-Origin-Opener-Policy', 'same-origin')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        self.send_header('Referrer-Policy', 'strict-origin-when-cross-origin')
        self.send_header('Cache-Control', 'no-store')
        super().end_headers()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description='Serve the pockd WebUSB browser installer locally with strict CSP and usb=(self).'
    )
    parser.add_argument('--host', default='127.0.0.1', help='Bind address (default: 127.0.0.1)')
    parser.add_argument('--port', type=int, default=8788, help='Bind port (default: 8788)')
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parent
    handler = partial(PockdInstallerHandler, directory=str(root))
    server = ThreadingHTTPServer((args.host, args.port), handler)
    print(f'Serving pockd WebUSB Installer at http://{args.host}:{args.port}/ (Ctrl+C to stop)')
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nStopped.')
    finally:
        server.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
