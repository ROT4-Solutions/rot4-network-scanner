"""Bounded discovery for authorized RFC1918 IPv4 networks."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import ipaddress
import platform
import re
import secrets
import socket
import struct
import subprocess
import time

PRIVATE = tuple(ipaddress.ip_network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
SERVICE_PORTS = {22:"SSH", 80:"HTTP", 443:"HTTPS", 445:"SMB", 3389:"RDP"}
MAX_HOSTS = 256

def targets(value):
    if not isinstance(value,str) or len(value)>50:
        raise ValueError("Enter one IPv4 address or CIDR prefix.")
    try:
        net = ipaddress.IPv4Network(value.strip(), strict=True)
    except ValueError:
        raise ValueError("Enter an IPv4 address or aligned CIDR, such as 192.168.1.0/24.") from None
    if not any(net.subnet_of(block) for block in PRIVATE):
        raise ValueError("Only RFC1918 private IPv4 addresses are supported.")
    if net.num_addresses > MAX_HOSTS:
        raise ValueError("Choose a /24 or smaller network (maximum 256 addresses).")
    return list(map(str,net.hosts()))

def query_packet(transaction):
    name = b"*" + b"\x00"*15
    encoded = bytes(65+n for b in name for n in (b>>4,b&15))
    return struct.pack("!6H",transaction,0,1,0,0,0)+b"\x20"+encoded+b"\x00"+struct.pack("!HH",0x21,1)

def skip_name(data, offset):
    """Skip DNS-format labels, including a terminal compression pointer."""
    for _ in range(128):
        if offset>=len(data): raise ValueError("Truncated name.")
        size=data[offset];offset+=1
        if size==0:return offset
        if size&0xC0==0xC0:
            if offset>=len(data):raise ValueError("Truncated pointer.")
            if ((size&63)<<8|data[offset])>=len(data):raise ValueError("Invalid pointer.")
            return offset+1
        if size>63 or size>len(data)-offset:raise ValueError("Invalid label.")
        offset+=size
    raise ValueError("Too many labels.")

def parse_nbstat(data, transaction):
    if len(data)<12 or len(data)>4096:raise ValueError("Invalid response size.")
    tx,flags,qd,an,ns,ar=struct.unpack_from("!6H",data)
    if tx!=transaction or not flags&0x8000 or flags&15 or qd>4 or an>16:raise ValueError("Invalid NetBIOS response.")
    p=12
    for _ in range(qd):
        p=skip_name(data,p)
        if p+4>len(data):raise ValueError("Truncated question.")
        p+=4
    names=[]
    for _ in range(an):
        p=skip_name(data,p)
        if p+10>len(data):raise ValueError("Truncated answer.")
        typ,cls,ttl,length=struct.unpack_from("!HHIH",data,p);p+=10
        if p+length>len(data):raise ValueError("Truncated record.")
        record=data[p:p+length];p+=length
        if typ!=0x21 or cls!=1 or not record:continue
        count=record[0]
        if count>64 or 1+18*count>len(record):raise ValueError("Invalid NetBIOS name table.")
        for i in range(count):
            start=1+i*18
            raw=record[start:start+15].rstrip(b" \x00")
            suffix=record[start+15]
            flags=struct.unpack_from("!H",record,start+16)[0]
            name=raw.decode("ascii",errors="replace")
            if name and all(32<=ord(c)<127 for c in name):
                names.append({"name":name,"suffix":suffix,"group":bool(flags&0x8000)})
    host=next((n["name"] for n in names if n["suffix"]==0 and not n["group"]),None)
    domain=next((n["name"] for n in names if n["suffix"]==0 and n["group"]),None)
    return {"netbios_name":host,"workgroup":domain,"netbios_entries":names}

def nbstat(ip):
    transaction=secrets.randbelow(65536)
    try:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.settimeout(.65);s.connect((ip,137));s.send(query_packet(transaction))
            return parse_nbstat(s.recv(4097),transaction)
    except (OSError,ValueError,struct.error):
        return {"netbios_name":None,"workgroup":None,"netbios_entries":[]}

def ping(ip):
    windows=platform.system()=="Windows"
    args=["ping","-n","1","-w","650",ip] if windows else ["ping","-c","1","-W","1",ip]
    try:
        res=subprocess.run(args,check=False,capture_output=True,timeout=2,encoding="utf-8",errors="replace")
        if res.returncode!=0 or (windows and not re.search(r"\bTTL\s*=",res.stdout,re.I)):return None
        # Elapsed RTT from ping output; unknown if localized output cannot be parsed.
        m=re.search(r"(?:time|temps|zeit|tiempo)\s*[=<]\s*([\d.,]+)\s*ms",res.stdout,re.I)
        return float(m.group(1).replace(",",".")) if m else -1.0
    except (OSError,subprocess.TimeoutExpired,ValueError):return None

def tcp(ip,port):
    try:
        with socket.create_connection((ip,port),timeout=.4):return "open"
    except (OSError,TimeoutError):return "no response"

def arp_cache():
    try:
        res=subprocess.run(["arp","-a"],capture_output=True,timeout=3,encoding="utf-8",errors="replace")
    except (OSError,subprocess.TimeoutExpired):return {}
    result={}
    for line in res.stdout.splitlines():
        match=re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b[^\n]*?\b([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\b",line)
        if match:
            mac=match.group(2).replace("-",":").upper()
            if mac not in {"00:00:00:00:00:00","FF:FF:FF:FF:FF:FF"} and not int(mac[:2],16)&1:
                result[match.group(1)]=mac
    return result

def inspect(ip, ports, names=True):
    rtt=ping(ip)
    nb=nbstat(ip) if names else {"netbios_name":None,"workgroup":None,"netbios_entries":[]}
    checked={str(p):tcp(ip,p) for p in ports}
    opens=[p for p in ports if checked[str(p)]=="open"]
    observed=rtt is not None or bool(nb["netbios_entries"]) or bool(opens)
    return {"ip":ip,"status":"observed" if observed else "no response","icmp_ms":rtt if rtt is not None and rtt>=0 else None,"icmp_reply":rtt is not None,
            "netbios_name":nb["netbios_name"],"workgroup":nb["workgroup"],"netbios_entries":nb["netbios_entries"],"open_ports":opens,"port_results":checked,"mac":None}

def scan(network, *, check_ports=True, names=True):
    addresses=targets(network)
    started=time.monotonic()
    ports=list(SERVICE_PORTS) if check_ports else []
    with ThreadPoolExecutor(max_workers=12) as pool:
        rows=list(pool.map(lambda ip:inspect(ip,ports,names),addresses))
    arp=arp_cache()
    for row in rows:row["mac"]=arp.get(row["ip"])
    return {"mode":"local scan","target":network,"timestamp":datetime.now(timezone.utc).isoformat(),"elapsed_seconds":round(time.monotonic()-started,2),"checked_ports":ports,
            "summary":{"addresses":len(rows),"observed":sum(x["status"]=="observed" for x in rows),"named":sum(bool(x["netbios_name"]) for x in rows),"no_response":sum(x["status"]=="no response" for x in rows)},"devices":rows,
            "limitations":"No response does not establish that a device is offline. Names are self-reported, MAC addresses are local ARP-cache observations and port results are connection observations, not vulnerability findings."}
