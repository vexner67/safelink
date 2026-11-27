"""Check a running SafeLink/ClamAV stack with harmless standard AV fixtures."""
import argparse
import json
import pathlib
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--url', required=True)
    parser.add_argument('--exercise-outage', action='store_true')
    parser.add_argument('--compose-project', default='safelink-preview')
    parser.add_argument('--env-file', default='work/antivirus-preview.env')
    args = parser.parse_args()
    base = args.url.rstrip('/')
    cleanup = []

    def request(path, data=None, method='GET', headers=None):
        req = urllib.request.Request(base + path, data=data, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=40) as response:
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.read()

    def upload(data, expected):
        status, body = request('/api/v1/files', data, 'POST', {
            'Content-Type': 'application/octet-stream', 'X-File-Name': 'antivirus-check.bin',
        })
        assert status == expected, f'upload expected {expected}, received {status}'
        if status == 201:
            created = json.loads(body)
            cleanup.append(created)
            assert created['file']['scan_status'] == 'clean'
            return created
        assert json.loads(body)['error'] in ('unsafe_file', 'scanner_unavailable')

    def compose(*command):
        subprocess.run(['docker', 'compose', '--env-file', args.env_file, '-p', args.compose_project, *command], check=True)

    try:
        status, body = request('/readyz')
        assert status == 200 and json.loads(body)['antivirus'] == 'ready'
        clean = b'harmless safelink antivirus verification\n'
        created = upload(clean, 201)
        status, body = request('/api/v1/files/' + created['file']['id'] + '/download')
        assert status == 200 and body == clean
        # EICAR is a harmless standardized test string, never an executable payload.
        eicar = b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$' + b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
        assert len(eicar) == 68
        upload(eicar, 422)
        with tempfile.TemporaryDirectory(prefix='safelink-av-check-') as directory:
            folder = pathlib.Path(directory)
            plain = folder / 'inside.txt'
            plain.write_text('harmless encrypted archive')
            archive = folder / 'encrypted.zip'
            subprocess.run(['zip', '-q', '-j', '-P', 'test-password', str(archive), str(plain)], check=True)
            upload(archive.read_bytes(), 422)
        print('official signatures: clean download verified, EICAR and encrypted ZIP rejected')
        if args.exercise_outage:
            compose('stop', 'antivirus')
            try:
                assert request('/readyz')[0] == 503
                upload(clean, 503)
                status, body = request('/api/v1/config')
                config = json.loads(body)
                assert status == 200 and config['antivirus_enabled'] and not config['antivirus_ready']
            finally:
                compose('up', '-d', 'antivirus')
            deadline = time.monotonic() + 180
            while time.monotonic() < deadline:
                if request('/readyz')[0] == 200:
                    break
                time.sleep(2)
            else:
                raise RuntimeError('antivirus did not recover')
            upload(clean, 201)
            print('scanner outage: readiness/upload fail closed, recovery verified')
    finally:
        for created in cleanup:
            request('/api/v1/files/' + created['file']['id'], method='DELETE', headers={
                'Authorization': 'Bearer ' + created['delete_token'],
            })


if __name__ == '__main__':
    main()
