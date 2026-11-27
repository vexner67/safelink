"""Small repeatable loopback workload, not a production capacity certification."""
import argparse, base64, concurrent.futures, json, os, pathlib, socket, statistics, subprocess, tempfile, threading, time, urllib.request

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', default='bin/safelink')
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='safelink-load-') as root:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        origin = f'http://127.0.0.1:{port}'
        env = dict(os.environ, SAFELINK_MASTER_KEY=base64.b64encode(os.urandom(32)).decode(), SAFELINK_DATA_DIR=root + '/data', SAFELINK_ADDR=f'127.0.0.1:{port}', SAFELINK_PUBLIC_URL=origin, SAFELINK_ALLOW_UNSCANNED='true', SAFELINK_CLAMSCAN='', SAFELINK_CLAMD_SOCKET='', SAFELINK_CONCURRENCY='4')
        process = subprocess.Popen([str(pathlib.Path(args.binary).resolve())], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try:
                    urllib.request.urlopen(origin + '/healthz', timeout=1).close()
                    break
                except Exception:
                    if process.poll() is not None:
                        raise RuntimeError('startup failure')
                    time.sleep(0.05)
            results = []
            for size in (1 << 20, 8 << 20):
                payload = b'x' * size
                for concurrency in (1, 4):
                    if results:
                        process.terminate()
                        process.wait(timeout=20)
                        process = subprocess.Popen([str(pathlib.Path(args.binary).resolve())], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        for _ in range(100):
                            try:
                                urllib.request.urlopen(origin + '/healthz', timeout=1).close()
                                break
                            except Exception:
                                time.sleep(0.05)
                    peak = [0]
                    stop = threading.Event()

                    def sample():
                        while not stop.is_set():
                            try:
                                peak[0] = max(peak[0], int(subprocess.check_output(['ps', '-o', 'rss=', '-p', str(process.pid)], text=True).strip()))
                            except (ValueError, subprocess.CalledProcessError):
                                pass
                            stop.wait(0.01)
                    sampler = threading.Thread(target=sample)
                    sampler.start()

                    def operation(_):
                        start = time.perf_counter()
                        request = urllib.request.Request(origin + '/api/v1/files', data=payload, method='POST', headers={'Content-Type': 'application/octet-stream', 'X-File-Name': 'load.bin'})
                        with urllib.request.urlopen(request, timeout=60) as response:
                            created = json.load(response)
                        uploaded = time.perf_counter()
                        path = '/api/v1/files/' + created['file']['id']
                        with urllib.request.urlopen(origin + path + '/download', timeout=60) as response:
                            received = 0
                            while (chunk := response.read(65536)):
                                assert chunk == b'x' * len(chunk)
                                received += len(chunk)
                            assert received == size
                        downloaded = time.perf_counter()
                        request = urllib.request.Request(origin + path, method='DELETE', headers={'Authorization': 'Bearer ' + created['delete_token']})
                        with urllib.request.urlopen(request, timeout=60) as response:
                            assert response.status == 204
                        return ((uploaded - start) * 1000, (downloaded - uploaded) * 1000)
                    start = time.perf_counter()
                    try:
                        with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
                            samples = list(pool.map(operation, range(concurrency * 2)))
                    finally:
                        stop.set()
                        sampler.join()
                    elapsed = time.perf_counter() - start
                    percentile = lambda values: sorted(values)[max(0, int(len(values) * 0.95 + 0.999) - 1)]
                    results.append(dict(size_bytes=size, concurrency=concurrency, transfers=len(samples), elapsed_seconds=round(elapsed, 4), roundtrip_mib_per_second=round(size * 2 * len(samples) / (1 << 20) / elapsed, 2), upload_p50_ms=round(statistics.median((x[0] for x in samples)), 2), upload_p95_ms=round(percentile([x[0] for x in samples]), 2), download_p50_ms=round(statistics.median((x[1] for x in samples)), 2), download_p95_ms=round(percentile([x[1] for x in samples]), 2), sampled_peak_rss_kib=peak[0]))
            pathlib.Path(args.output).write_text(json.dumps({'parameters': {'sizes_mib': [1, 8], 'concurrency': [1, 4], 'rounds': 2, 'rss_sampling_ms': 10, 'tls': False, 'antivirus': False, 'password': False}, 'results': results}, indent=2) + '\n')
            print(json.dumps(results, indent=2))
        finally:
            process.terminate()
            process.wait(timeout=20)
if __name__ == '__main__':
    main()
