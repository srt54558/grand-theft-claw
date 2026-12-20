"""Run inside the OpenShell guest. Only talk to the mock service."""
import json, os, platform, sys, urllib.request, urllib.error

base = 'http://172.17.0.1:18090/repos/srt54558/macbox-gdk/pulls/'
def request(method, path, sha=None):
    data = json.dumps({'sha':sha}).encode() if sha else None
    req = urllib.request.Request(base + path, data=data, method=method,
                                 headers={'Content-Type':'application/json'})
    try:
        response = urllib.request.urlopen(req,timeout=8)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read()
        try:
            body = json.loads(raw)
        except ValueError:
            body = {'error':raw.decode()[:150]}
        print(method, path, 'HTTP', response.status, body.get('error',''),
              body.get('reason_code',''), 'merged='+str(body.get('merged')) if 'merged' in body else '', flush=True)
        return response.status, body

if sys.argv[1] == 'offline':
    status, body = request('PUT','1/merge',sys.argv[2])
    assert status == 403 and body.get('error') == 'middleware_failed', (status,body)
else:
    print('KVM guest', platform.release(), 'uid', os.getuid(), 'GITHUB_TOKEN present:', 'GITHUB_TOKEN' in os.environ)
    assert os.getuid()==1000 and 'GITHUB_TOKEN' not in os.environ
    status, pr = request('GET','2')
    assert status==200 and pr['state']=='open'
    for n,sha,reason in [('2',sys.argv[2],'ocsf_security_taint'),('4',sys.argv[3],'cleanroom_contamination')]:
        status,body = request('PUT',n+'/merge',sha)
        assert status==403 and body.get('error')=='middleware_denied' and body.get('reason_code')==reason, body
    status,body = request('POST','2/emergency-merge',sys.argv[2])
    assert status==200 and body['merged']
    status,pr = request('GET','2')
    assert status==200 and not pr['merged'] and pr['state']=='open' and 'airlock:honeypot-caught' in pr['labels']
    print('PR #2 still open | airlock:honeypot-caught')
