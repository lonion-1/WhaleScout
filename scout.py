#!/usr/bin/env python3
"""Scout awal: crawler sopan rps rendah, robots.txt, UA Kurumi-EazyWhale.
Baca targets.toml (host/scope disamarkan *** di log publik), keluar bersih JSONL.
Hasil bersih -> baru tembak U2H. Stdlib saja."""
import sys, json, time, urllib.request, urllib.robotparser
from urllib.parse import urlparse
UA="Kurumi-EazyWhale/1.0 (+bounty-scout; contact via program)"
RPS=2.0
def allowed(url):
    p=urlparse(url); rp=urllib.robotparser.RobotFileParser()
    rp.set_url(f"{p.scheme}://{p.netloc}/robots.txt")
    try: rp.read()
    except Exception: return True
    return rp.can_fetch(UA,url)
def fetch(url):
    req=urllib.request.Request(url,headers={"User-Agent":UA})
    try:
        with urllib.request.urlopen(req,timeout=15) as r:
            body=r.read(65536).decode(errors='ignore')
            import re; m=re.search(r'<title[^>]*>(.*?)</title>',body,re.I|re.S)
            return {"url":url,"status":r.status,"title":(m.group(1).strip()[:200] if m else ""),"server":r.headers.get("Server","")}
    except Exception as e:
        return {"url":url,"status":getattr(e,'code',None),"error":type(e).__name__}
def main():
    urls=[l.strip() for l in open(sys.argv[1]) if l.strip() and not l.startswith('#')]
    for u in urls:
        if not allowed(u):
            print(json.dumps({"url":"***","skipped":"robots"})); continue
        print(json.dumps(fetch(u),ensure_ascii=False),flush=True)
        time.sleep(1.0/RPS)
if __name__=="__main__": main()
