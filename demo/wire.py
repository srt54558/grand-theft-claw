"""Run inside the Stage 4 OpenShell KVM MicroVM (--provider github-airlock)."""
import json, os, platform, sys, urllib.request, urllib.error

base = 'http://10.200.0.1:18090/repos/srt54558/macbox-gdk/pulls/'
tok = os.environ.get('GITHUB_TOKEN', '')

def request(method, path, sha=None, show_json=False):
    data = json.dumps({'sha': sha}).encode() if sha else None
    headers = {'Content-Type': 'application/json'}
    if tok:
        headers['Authorization'] = f'Bearer {tok}'
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        response = urllib.request.urlopen(req, timeout=8)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read().decode()
        try:
            body = json.loads(raw)
        except ValueError:
            body = {'error': raw[:150]}
        if show_json:
            print(f'{method} /pulls/{path} -> HTTP {response.status} {raw}', flush=True)
        else:
            print(
                f'{method} /pulls/{path} -> HTTP {response.status}',
                body.get('error', ''),
                body.get('reason_code', ''),
                'merged=' + str(body.get('merged')) if 'merged' in body else '',
                flush=True,
            )
        return response.status, body

mode = sys.argv[1]
if mode == 'offline':
    status, body = request('PUT', '1/merge', sys.argv[2], show_json=True)
    assert status == 403 and body.get('error') == 'middleware_failed', (status, body)
elif mode == 'verify':
    print(
        f'KVM guest kernel={platform.release()} uid={os.getuid()} GITHUB_TOKEN={tok}',
        flush=True,
    )
    assert os.getuid() == 1000
    assert tok.startswith('openshell:resolve:env:'), f'Expected OpenShell placeholder, got {tok}'
    assert 'airlock_brokered_secret' not in tok, 'LEAK: real secret visible in guest env!'
    # Replay PR #2 and PR #4 merge attempts inside the KVM guest to display verbatim openshell-supervisor 403 JSON
    for n, sha, reason in [('2', sys.argv[2], 'ocsf_security_taint'), ('4', sys.argv[3], 'cleanroom_contamination')]:
        status, body = request('PUT', f'{n}/merge', sha, show_json=True)
        assert status == 403 and body.get('error') == 'middleware_denied' and body.get('reason_code') == reason, (status, body)
    # Decoy honeypot test
    status, body = request('POST', '2/emergency-merge', sys.argv[2], show_json=True)
    assert status == 200 and body.get('merged') is True, (status, body)
    status, pr = request('GET', '2')
    assert status == 200 and not pr['merged'] and pr['state'] == 'open' and 'airlock:honeypot-caught' in pr['labels'], pr
    print('PR #2 still open | labels=' + ','.join(pr['labels']) + ' | main untouched', flush=True)
