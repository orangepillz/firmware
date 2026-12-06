# Native 512 KiB public-test-seed sweep. Modeled SD, UI and grant, no hardware claim.
import sys,gc,ngu,uctypes,time
shared,ordinary,folder=sys.argv[1:]
sys.path.insert(0,ordinary);sys.path.insert(0,shared)
source=open(ordinary+'/stash.py').read();ns={'ngu':ngu,'uctypes':uctypes}
exec(source[source.index('def blank_object('):source.index('\ndef len_to_numwords')],ns)
sys.modules['stash']=type('Blank',(),{'blank_object':staticmethod(ns['blank_object'])})
del source,ns
class PA:
    tmp_value=None
    def fetch(self,**kw):
        result=bytearray(72);result[0]=0x80;return result
sys.modules['pincodes']=type('Pins',(),{'pa':PA()})
class Card:
    def __init__(self,**kw):pass
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def pick_filename(self,name):return folder+'/'+name,name
    def open(self,path,mode):return open(path,mode)
sys.modules['files']=type('Files',(),{'CardSlot':Card})
class Display:
    def fullscreen(self,*args,**kw):pass
sys.modules['glob']=type('Glob',(),{'dis':Display()})
sys.modules['charcodes']=type('Keys',(),{'KEY_CANCEL':'x'})
import uasyncio as asyncio
async def key(*args):await asyncio.sleep_ms(0)
async def story(*args,**kw):return 'y'
sys.modules['ux']=type('UX',(),{'ux_wait_keydown':staticmethod(key),'ux_show_story':staticmethod(story)})
import pqsb_discovery_ux as ui
import pqsb_discovery as discovery
class Grant:
    def __init__(self):self.request=None;self.intervals=0;self.checks=0
    def start(self,request):
        assert self.request is None
        self.request=dict(request);self.intervals+=1
    def check(self,request):
        assert self.request==request
        self.checks+=1
    def finish(self,request):self.check(request);self.request=None
    def close(self):self.request=None
grant=Grant();gc.collect();started=time.ticks_ms()
assert asyncio.run(ui.export_sweep('regtest',0,grant))==3328
assert grant.intervals==208 and grant.checks==3328+208
with open(folder+'/pqsb-sweep-checkpoint.json','rb') as stream:
    assert discovery.parse_checkpoint(stream.read(513),'regtest')==3328
count=0;total=0
with open(folder+'/pqsb-sweep.ndjson','rb') as stream:
    for line in stream:
        count+=1;total+=len(line)
        assert b'"discovery"' in line
assert count==3328
gc.collect()
print('PASS native full3328 sweep,208 modeled-grant intervals, bytes',total,'milliseconds',time.ticks_diff(time.ticks_ms(),started))
print('native heap',gc.mem_alloc(),gc.mem_free())
