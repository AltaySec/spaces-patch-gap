"""One door for every request. Only the hosts below are allowed; apps themselves are never contacted."""
import collections
import json
import threading
import time
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import requests

ALLOWED = {"huggingface.co", "api.osv.dev"}


class Door:
    def __init__(self, work, pause):
        self.local, self.lock = threading.local(), threading.Lock()
        self.pause, self.next = pause, 0.0
        self.path = Path(work) / "network_log.json"
        self.count = collections.Counter(json.loads(self.path.read_text()) if self.path.exists() else {})

    def session(self):
        if not hasattr(self.local, "s"):
            self.local.s = requests.Session()
            self.local.s.trust_env = False  # no .netrc, no proxies: every request is anonymous
            self.local.s.headers["User-Agent"] = "python-requests"
        return self.local.s

    def turn(self, host):
        """One request per pause, whatever the number of threads."""
        with self.lock:
            wait = max(0.0, self.next - time.time())
            self.next = max(time.time(), self.next) + self.pause
            self.count[host] += 1
        time.sleep(wait)

    def call(self, method, url, **kw):
        for _ in range(6):
            host = urlsplit(url).hostname
            if host not in ALLOWED:
                with self.lock:
                    self.count[f"REFUSED {host}"] += 1
                return None
            self.turn(host)
            try:
                r = self.session().request(method, url, timeout=60, allow_redirects=False, **kw)
            except requests.RequestException:
                time.sleep(15)
                continue
            if r.status_code == 429 or r.status_code >= 500:
                time.sleep(65 if r.status_code == 429 else 10)
                continue
            if r.is_redirect:               # follow by hand, so the host check runs again
                url = urljoin(url, r.headers["location"])
                continue
            return r
        return None

    def save(self):
        with self.lock:
            self.path.write_text(json.dumps(dict(sorted(self.count.items())), indent=1))
