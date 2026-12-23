"""Constrained least squares projection of a trilinear 17^3 lattice onto 16^3.
Two-point Gauss quadrature integrates the piecewise quadratic products exactly.
Pin corners and the neutral nodes, round to unsigned 12-bit, preserve R-fast order.
"""
from math import sqrt
from itertools import product
import struct,hashlib
def solve(A,B):
 n=len(A); rows=[a+b for a,b in zip(A,B)]
 for i in range(n):
  p=rows[i];rows[i]=p=[v/p[i] for v in p]
  for j,r in enumerate(rows):
   if i!=j and r[i]:rows[j]=[a-r[i]*b for a,b in zip(r,p)]
 return [r[n:] for r in rows]
def basis(x,n):
 a=x*n;i=min(int(a),n-1)
 return [(i,1-(a-i)),(i+1,a-i)]
M=[[0.]*16 for _ in range(16)]
N=[[0.]*17 for _ in range(16)]
knots=sorted({i/n for n in (15,16) for i in range(n+1)})
for a,b in zip(knots,knots[1:]):
 for sign in (-1,1):
  z=(a+b+sign*(b-a)/sqrt(3))/2
  for i,u in basis(z,15):
   for mat,n in [(M,15),(N,16)]:
    for j,v in basis(z,n):mat[i][j]+=u*v*(b-a)/2
P=solve(M,N)
I=solve(M,[[float(i==j) for j in range(16)] for i in range(16)])
anchors=list(product((0,15),repeat=3))+[(q,q,q) for q in range(1,15)]
def K(a,b):return I[a[0]][b[0]]*I[a[1]][b[1]]*I[a[2]][b[2]]
grid=list(product(range(16),repeat=3))
def fit(t):
 out=[]
 for c in range(3):
  f=[t[i*324+j*18+k][c] for i,j,k in product(range(17),repeat=3)]
  for stride in (1,16,256):
   f=[sum(v*f[base+stride*i+off] for i,v in enumerate(row)) for base in range(0,len(f),17*stride) for row in P for off in range(stride)]
  rhs=[]
  for i,j,k in anchors:
   val=i*273 if i==j==k else t[(i*324+j*18+k)*16//15][c]
   rhs.append([val-f[i*256+j*16+k]])
  beta=solve([[K(a,b) for b in anchors] for a in anchors],rhs)
  out.append([max(0,min(4095,round(v+sum(K(a,b)*w[0] for b,w in zip(anchors,beta))))) for a,v in zip(grid,f)])
 return list(zip(*out))
def interp(t,n,s):
 d=[divmod((2*i+1)*n,128) for i in range(64)]
 for (i,a),(j,b),(k,c) in product(d,repeat=3):
  p=i+s*(j+s*k)
  r=g=h=0
  for u,v in [(p,128-c),(p+s*s,c)]:
   for w,z in [(u,128-b),(u+s,b)]:
    l,m,o=t[w];L,H,O=t[w+1]
    r+=v*z*(l*(128-a)+L*a);g+=v*z*(m*(128-a)+H*a);h+=v*z*(o*(128-a)+O*a)
  yield r,g,h

def measure(ref,t):
    total=worst=passed=0
    scale=128**3
    for a,b in zip(ref,interp(t,15,16)):
        delta=[abs(v-w) for v,w in zip(a,b)]
        total+=sum(delta)
        worst=max(worst,max(delta))
        passed+=int(max(delta)*100<=4095*scale)
    return dict(samples=len(ref),mae_12bit=round(total/(len(ref)*3*scale),5),
                max_12bit=round(worst/scale,5),all_channels_within_1pct=passed)

def project(root,slot,sources):
    src=(root/'unpacked_xm5/xm5_slot6.bin').read_bytes()
    assert hashlib.sha256(src).hexdigest()==sources['donor_sha256']=='70086620a48c647ef1dbb55d713e4df37918c5965a85bf367ae9494fa195b788'
    sources['mapping']='X-M5 1.30 ARM64 normal color, enums 21/22 -> classes 12/13 -> LUTs 2/3'
    for j,(name,addr) in enumerate((('nn',0x1e0ce88),('ra',0x1e184c8))):
        a=addr-0x11c1000
        donor=list(struct.iter_unpack('<3H2x',src[a:a+46656]))
        at=j*32768
        prior=list(struct.iter_unpack('<3H2x',slot[at:at+32768]))
        fitted=fit(donor)
        assert len(fitted)==4096
        for i in range(16):
            assert fitted[i*273]==(i*273,)*3
        for b,g,r in product((0,1),repeat=3):
            assert fitted[15*(256*b+16*g+r)]==donor[16*(324*b+18*g+r)]
        data=b''.join(struct.pack('<4H',*v,0) for v in fitted)
        assert all(p==0 and max(r,g,b)<=4095 for r,g,b,p in struct.iter_unpack('<4H',data))
        ref=list(interp(donor,16,18))
        m1=measure(ref,prior)
        m2=measure(ref,list(struct.iter_unpack('<3H2x',data)))
        assert m2['mae_12bit']<m1['mae_12bit'] and m2['all_channels_within_1pct']>m1['all_channels_within_1pct']
        sources['slot%d_%s'%(j+2,name)]='X-M5 v1.30 @ %#x 17^3 -> 16^3 constrained least squares'%addr
        sources['slot%d_sha256'%(j+2)]=hashlib.sha256(data).hexdigest()
        sources[name+'_grid_check']=dict(prior=m1,fitted=m2)
        print('[PASS]',name,'trilinear reference 64^3',m1,'->',m2)
        slot[at:at+32768]=data
