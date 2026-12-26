"""Local-only HTTP interface; does not expose a remote scanning service."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
import json
from .discovery import scan,targets

ROOT=Path(__file__).resolve().parents[1]/"docs"
FILES={"/":("index.html","text/html"),"/index.html":("index.html","text/html"),"/style.css":("style.css","text/css"),"/app.mjs":("app.mjs","text/javascript"),"/demo.json":("demo.json","application/json")}
CSP="default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup();self.connection.settimeout(10)
    def log_message(self,*_):pass
    @property
    def authority(self):return f"127.0.0.1:{self.server.server_port}"
    def valid_host(self):return self.headers.get_all("Host")==[self.authority]
    def respond(self,status,body,kind):
        self.send_response(status)
        for header,value in (("Content-Type",kind+"; charset=utf-8"),("Content-Length",str(len(body))),("Cache-Control","no-store"),("Content-Security-Policy",CSP),("X-Content-Type-Options","nosniff"),("X-Frame-Options","DENY"),("Referrer-Policy","no-referrer")):self.send_header(header,value)
        self.end_headers();self.wfile.write(body)
    def reply(self,status,obj):self.respond(status,json.dumps(obj,ensure_ascii=False).encode(),"application/json")
    def do_GET(self):
        if not self.valid_host():return self.reply(403,{"error":"Invalid host."})
        if self.path=="/api/status":return self.reply(200,{"live":True})
        if self.path not in FILES:return self.reply(404,{"error":"Not found."})
        name,kind=FILES[self.path];self.respond(200,(ROOT/name).read_bytes(),kind)
    def do_POST(self):
        if not self.valid_host() or self.headers.get_all("Origin")!=["http://"+self.authority]:return self.reply(403,{"error":"Same-origin only."})
        if self.path!="/api/scan":return self.reply(404,{"error":"Not found."})
        if self.headers.get_all("Content-Type")!=["application/json"] or self.headers.get("Transfer-Encoding"):return self.reply(415,{"error":"JSON required."})
        try:
            lengths=self.headers.get_all("Content-Length") or []
            if len(lengths)!=1 or not lengths[0].isascii() or not lengths[0].isdigit():raise ValueError
            count=int(lengths[0])
            if not 1<=count<=4096:raise ValueError
            data=json.loads(self.rfile.read(count))
            if not isinstance(data,dict) or data.get("authorized") is not True:raise ValueError
            net=data.get("target");targets(net)
            if any(type(data.get(k)) is not bool for k in ("ports","names")):raise ValueError
        except (ValueError,OSError,UnicodeError):return self.reply(400,{"error":"Enter an authorized RFC1918 IPv4 host or aligned /24–/32 network."})
        if not self.server.scan_lock.acquire(blocking=False):return self.reply(429,{"error":"One scan at a time."})
        try:
            result=scan(net,check_ports=data["ports"],names=data["names"])
        except Exception:return self.reply(500,{"error":"Discovery failed. Check local network access."})
        finally:self.server.scan_lock.release()
        self.reply(200,result)
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--port",type=int,default=8766);a=p.parse_args()
    if not 1<=a.port<=65535:p.error("Invalid port.")
    with ThreadingHTTPServer(("127.0.0.1",a.port),Handler) as server:
        server.scan_lock=Lock();print(f"ROT4 Network Scanner: http://127.0.0.1:{server.server_port}",flush=True)
        try:server.serve_forever()
        except KeyboardInterrupt:pass
if __name__=="__main__":main()
