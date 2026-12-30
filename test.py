# Host test: fake ps5debug-NG (from PROTOCOL.md) + the real server code
import socket,struct,threading,subprocess,time,json,urllib.request as U
BASE=0x10000; mem=bytearray(8192); struct.pack_into('<i',mem,400,100)
OK=struct.pack('<I',0x80000000)
def fake(c):
    f=c.makefile('rb')
    while h:=f.read(12):
        _,cmd,n=struct.unpack('<III',h); b=f.read(n); c.sendall(OK)
        if cmd==0xBDAA0001: c.sendall(struct.pack('<I32si',1,b'eboot.bin',7))
        elif cmd==0xBDAA0004: c.sendall(struct.pack('<I32sQQQH',1,b'heap',BASE,BASE+8192,0,3))
        else:
            _,a,l=struct.unpack('<IQI',b); o=a-BASE
            if cmd==0xBDAA0002: c.sendall(mem[o:o+l])
            else: mem[o:o+l]=f.read(l); c.sendall(OK)
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',744)); s.listen()
threading.Thread(target=lambda:[threading.Thread(target=fake,args=(s.accept()[0],),daemon=True).start() for _ in iter(int,1)],daemon=True).start()
subprocess.run('python3 mkui.py && cc -Wall -DSNAP=\'"/tmp/me.snap"\' main.c -o /tmp/me -lm',shell=True,check=True)
p=subprocess.Popen('/tmp/me'); time.sleep(.5)
def api(q):
    return json.load(U.urlopen(U.Request('http://127.0.0.1:8844/api?'+q,headers={'X-Memedit':'1'}),timeout=5))
def wait():
    while (r:=api('c=state'))['busy']: time.sleep(.05)
    return r
def val(): return struct.unpack_from('<i',mem,400)[0]
try:
    assert api('c=procs')==[[7,'eboot.bin']]
    api('c=attach&pid=7&n=eboot.bin')
    api('c=scan&first=1&op=eq&t=4&v=100'); assert wait()['rows']==[['10190','100']]
    struct.pack_into('<i',mem,400,90); api('c=scan&first=0&op=dec&t=4&v='); assert wait()['count']==1
    api('c=scan&first=1&op=unk&t=4&v='); wait()
    struct.pack_into('<i',mem,400,120); api('c=scan&first=0&op=inc&t=4&v='); assert wait()['rows']==[['10190','120']]
    api('c=write&a=10190&v=555'); assert val()==555
    api('c=freeze&a=10190&v=999'); struct.pack_into('<i',mem,400,1); time.sleep(.8); assert val()==999
    assert 'refused' in api('c=write&a=999999&v=1')['msg']
    assert api('c=hex&a=10190')['hex'].startswith('e7030000')
    print('ALL TESTS PASSED')
finally: p.kill()
