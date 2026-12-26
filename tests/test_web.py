import http.client,json,threading,unittest
from http.server import ThreadingHTTPServer
from threading import Lock
from unittest.mock import patch
from rot4_netscan.__main__ import Handler

class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=ThreadingHTTPServer(("127.0.0.1",0),Handler);cls.server.scan_lock=Lock()
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
        cls.origin=f"http://127.0.0.1:{cls.server.server_port}"
    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown();cls.server.server_close();cls.thread.join()
    def request(self,method,path,data=None,headers=None):
        c=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=5)
        try:
            c.request(method,path,data,headers or {});r=c.getresponse();return r.status,r.read()
        finally:c.close()
    def post(self,data,origin=None):
        return self.request("POST","/api/scan",json.dumps(data),{"Content-Type":"application/json","Origin":origin or self.origin})
    def test_home(self):self.assertEqual(self.request("GET","/")[0],200)
    def test_status(self):self.assertEqual(json.loads(self.request("GET","/api/status")[1]),{"live":True})
    def test_host(self):self.assertEqual(self.request("GET","/",headers={"Host":"evil.test"})[0],403)
    def test_origin(self):self.assertEqual(self.post({},"https://evil.test")[0],403)
    def test_authorization(self):self.assertEqual(self.post({"target":"10.0.0.1","authorized":False,"ports":False,"names":False})[0],400)
    def test_public(self):self.assertEqual(self.post({"target":"1.1.1.1","authorized":True,"ports":False,"names":False})[0],400)
    @patch("rot4_netscan.__main__.scan",return_value={"mode":"mock"})
    def test_dispatch(self,m):
        self.assertEqual(self.post({"target":"10.0.0.1","authorized":True,"ports":False,"names":True})[0],200)
        m.assert_called_once_with("10.0.0.1",check_ports=False,names=True)
    def test_busy(self):
        with self.server.scan_lock:
            self.assertEqual(self.post({"target":"10.0.0.1","authorized":True,"ports":True,"names":True})[0],429)
