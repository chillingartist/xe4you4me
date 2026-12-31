"""Build-time .cube ingestion for the two independent X-E4 hardware slots."""
from pathlib import Path
from itertools import product
from unittest.mock import patch
from math import isfinite
import struct
from isp_overlay import sd,sha
build_slot_a=sd.build_slot_a

def decode(raw,label):
    # DOMAIN_MIN/MAX describe the input coordinates, not the RGB outputs.
    fields={}
    table=[]
    for line_no,line in enumerate(raw.decode('utf-8-sig').splitlines(),1):
        parts=line.partition('#')[0].split()
        if not parts: continue
        key=parts[0].upper()
        if key in ('TITLE','DESCRIPTION','DESC'): continue
        at=f'{label} line {line_no}'
        if key in ('LUT_1D_SIZE','LUT_1D_INPUT_RANGE'):
            raise ValueError(at+' requires a pure 3D LUT, no 1D shaper')
        spec={'DOMAIN_MIN':3,'DOMAIN_MAX':3,'LUT_3D_INPUT_RANGE':2,'LUT_3D_SIZE':1}
        if key in spec:
            if key in fields or table or len(parts)!=spec[key]+1: raise ValueError(at+' invalid header')
            values=tuple(map(float,parts[1:]))
            if not all(map(isfinite,values)): raise ValueError(at+' invalid range')
            fields[key]=values
            if key=='LUT_3D_SIZE':
                n=int(values[0])
                if n<2 or n!=values[0]: raise ValueError(at+' invalid size')
            continue
        if len(parts)!=3 or 'LUT_3D_SIZE' not in fields: raise ValueError(at+' expected RGB triplet')
        try: rgb=tuple(map(float,parts))
        except ValueError as exc: raise ValueError(at+' invalid RGB triplet') from exc
        if not all(map(isfinite,rgb)) or len(table)>=n**3: raise ValueError(at+' invalid data')
        table.append(rgb)
    if 'LUT_3D_SIZE' not in fields or len(table)!=n**3:
        raise ValueError(str(label)+' missing size or incorrect RGB count')
    lo=fields.get('DOMAIN_MIN',(0.,)*3)
    hi=fields.get('DOMAIN_MAX',(1.,)*3)
    if 'LUT_3D_INPUT_RANGE' in fields:
        if 'DOMAIN_MIN' in fields or 'DOMAIN_MAX' in fields:
            raise ValueError(str(label)+' ambiguous input range')
        a,b=fields['LUT_3D_INPUT_RANGE']
        lo,hi=(a,)*3,(b,)*3
    if any(b<=a or not isfinite(b-a) for a,b in zip(lo,hi)):
        raise ValueError(str(label)+' invalid input bounds')
    def axis(i,c):
        t=min(1.,max(0.,(i/15-lo[c])/(hi[c]-lo[c])))*(n-1)
        k=min(int(t),n-2)
        return ((k,1-(t-k)),(k+1,t-k))
    axes=[[axis(i,c) for i in range(16)] for c in range(3)]
    blob=bytearray()
    clipped=0
    for b,g,r in product(range(16),repeat=3):
        v=[0.,0.,0.]
        for (i,u),(j,w),(k,t) in product(axes[2][b],axes[1][g],axes[0][r]):
            pixel=table[(i*n+j)*n+k]
            weight=u*w*t
            for c in range(3): v[c]+=pixel[c]*weight
        clipped+=sum(x< -1e-12 or x>1+1e-12 for x in v)
        blob+=struct.pack('<4H',*(round(4095*max(0.,min(1.,x))) for x in v),0)
    return bytes(blob),dict(size=n,domain_min=list(lo),domain_max=list(hi),
                            clipped_channels=clipped,file_sha256=sha(raw))

def custom_slot(orig5,directory):
    info={}
    if not directory.is_dir():raise ValueError(str(directory)+' LUT directory missing')
    def load(path):
        blob,meta=decode(path.read_bytes(),path)
        info[path.name]=meta
        return blob
    # The shared M2 builder stays read-only. Only its two .cube reads use this parser.
    with patch.object(sd,'LUTS_DIR',directory),patch.object(sd.lut_tools,'load_cube_lut16',load):
        buf,pointers,trans,sources=build_slot_a(orig5)
    for i in (1,2):
        name='custom%d.cube'%i
        file=directory/name
        key='slot%d_custom%d'%(i+3,i)
        part=bytes(buf[0x8000*(i+1):0x8000*(i+2)])
        if name in info:
            assert sha(file.read_bytes())==info[name]['file_sha256']
            sources[key]=dict(path=str(file),**info[name])
        else:
            assert not file.exists()
            assert part==(sd.lut_tools.make_rb_swap_test_lut16() if i==1 else sd.lut_tools.make_identity_lut16())
        sources['slot%d_sha256'%(i+3)]=sha(part)
    return buf,pointers,trans,sources

def fixtures():
    # Analytic asymmetric transforms. A non-unit input range must move the
    # lookup coordinates, even when an output channel is constant.
    def triplets(n):
        for b,g,r in product(range(n),repeat=3):
            yield f'{g/(n-1)} {1-b/(n-1)} {r/(n-1)}'
    for n in (2,17,33,65):
        src=('\ufeffTITLE "cycle"\nLUT_3D_SIZE %d\n'%n+'\n'.join(triplets(n))).encode()
        blob,_=decode(src,'cycle')
        expected=b''.join(struct.pack('<4H',g*273,(15-b)*273,r*273,0)
                          for b,g,r in product(range(16),repeat=3))
        assert expected==blob
    base='LUT_3D_SIZE 2\n'+'\n'.join(triplets(2))+'\n'
    samples=[]
    for header in ('DOMAIN_MIN -1 -1 -1\nDOMAIN_MAX 1 1 1\n','LUT_3D_INPUT_RANGE -1 1\n'):
        blob,_=decode((header+base).encode(),'range')
        assert struct.unpack_from('<4H',blob,0)==(2048,2048,2048,0)
        assert struct.unpack_from('<4H',blob,32760)==(4095,0,4095,0)
        samples.append(blob)
    assert samples[0]==samples[1]
    for bad in ('LUT_1D_SIZE 2',base[:-12],base+'0 0 0\n','DOMAIN_MIN 1 0 0\n'+base,
                base.replace('0.0','NaN',1),base.replace('0.0','Inf',1)):
        try:decode(bad.encode(),'negative')
        except ValueError:continue
        raise AssertionError('invalid .cube accepted')
    print('[PASS] custom LUT 2/17/33/65, input ranges, orientation, clipping format, invalid inputs')
