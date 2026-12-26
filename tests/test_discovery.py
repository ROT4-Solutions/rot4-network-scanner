import struct
import unittest
from unittest.mock import patch
from rot4_netscan.discovery import targets,query_packet,parse_nbstat,inspect,scan

def response(tx=123):
    def entry(name,suffix,group):
        return name.encode().ljust(15,b' ')+bytes([suffix])+struct.pack("!H",0x8000 if group else 0)
    record=b"\x02"+entry("LAB-PC",0,False)+entry("LAB",0,True)
    return struct.pack("!6H",tx,0x8000,0,1,0,0)+b"\x00"+struct.pack("!HHIH",0x21,1,0,len(record))+record

class TargetTests(unittest.TestCase):
    def test_private_subnet(self):self.assertEqual(len(targets("192.168.1.0/24")),254)
    def test_single(self):self.assertEqual(targets("10.1.2.3"),["10.1.2.3"])
    def test_31(self):self.assertEqual(len(targets("10.0.0.0/31")),2)
    def test_public(self):
        with self.assertRaises(ValueError):targets("8.8.8.8")
    def test_large(self):
        with self.assertRaises(ValueError):targets("10.0.0.0/16")
    def test_localhost(self):
        with self.assertRaises(ValueError):targets("127.0.0.1")
    def test_misaligned(self):
        with self.assertRaises(ValueError):targets("192.168.0.1/24")
    def test_invalid_type(self):
        with self.assertRaises(ValueError):targets(None)
    def test_ipv6(self):
        with self.assertRaises(ValueError):targets("::1")

class NetbiosTests(unittest.TestCase):
    def test_query(self):
        q=query_packet(123);self.assertEqual(struct.unpack_from("!H",q)[0],123);self.assertEqual(q[-4:],b"\x00\x21\x00\x01")
    def test_names(self):
        data=parse_nbstat(response(),123);self.assertEqual(data["netbios_name"],"LAB-PC");self.assertEqual(data["workgroup"],"LAB")
    def test_transaction(self):
        with self.assertRaises(ValueError):parse_nbstat(response(),124)
    def test_truncated(self):
        with self.assertRaises(ValueError):parse_nbstat(response()[:-1],123)
    def test_bad_pointer(self):
        data=bytearray(response());data[12]=0xC0;data[13]=255
        with self.assertRaises(ValueError):parse_nbstat(bytes(data),123)
    @patch("rot4_netscan.discovery.ping",return_value=None)
    @patch("rot4_netscan.discovery.nbstat",return_value={"netbios_name":"PC","workgroup":"LAB","netbios_entries":[{"name":"PC"}]})
    @patch("rot4_netscan.discovery.tcp",return_value="no response")
    def test_name_observation(self,*_):self.assertEqual(inspect("10.1.1.1",[445])["status"],"observed")
    @patch("rot4_netscan.discovery.ping",return_value=None)
    def test_no_response(self,*_):self.assertEqual(inspect("10.1.1.1",[],False)["status"],"no response")
    @patch("rot4_netscan.discovery.arp_cache",return_value={"10.1.1.1":"02:00:00:00:00:01"})
    @patch("rot4_netscan.discovery.inspect",return_value={"ip":"10.1.1.1","status":"observed","netbios_name":"PC","mac":None})
    def test_scan_summary(self,*_):
        data=scan("10.1.1.1");self.assertEqual(data["summary"]["observed"],1);self.assertEqual(data["devices"][0]["mac"],"02:00:00:00:00:01")
