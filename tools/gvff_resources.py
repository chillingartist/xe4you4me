"""Parse exact GVFF subsets consumed by the X-T4 original OpenVG loader."""
import math
import struct

COORDS={0:0,2:2,4:2,6:1,8:1,10:4,12:6,14:2,16:4,18:5,20:5,22:5,24:5}


def parse(blob):
    assert blob[:4]==b'GVFF'
    header=struct.unpack_from('<10I4f',blob)
    assert header[2:5]==(0x10002,0x1902cf,0x38)
    paths,paints,gradients=header[5:8]
    assert 0<paths<100 and 0<paints<100 and gradients==0
    assert all(math.isfinite(v) for v in header[10:])
    position=0x38
    paint_records=[]
    for n in range(paints):
        paint_records.append(blob[position:position+36]);position+=36
    result=[]
    for n in range(paths):
        h=struct.unpack_from('<13I',blob,position)
        flags=h[0]
        assert flags&~3==0
        if flags&1:assert h[3]<paints
        if flags&2:assert h[4]<paints
        assert h[5]==0x29a  # Actual parser skips optional final records.
        segments,coordinate_bytes=h[11:13]
        assert 0<segments<10000 and coordinate_bytes%4==0
        commands=blob[position+0x34:position+0x34+segments]
        coordinate_start=position+0x38+(segments&~3)
        end=coordinate_start+coordinate_bytes
        assert len(commands)==segments and end<=len(blob)
        assert all((v&~1) in COORDS for v in commands)
        assert sum(COORDS[v&~1] for v in commands)*4==coordinate_bytes
        coordinates=struct.unpack_from('<'+'f'*(coordinate_bytes//4),blob,coordinate_start)
        assert all(math.isfinite(v) for v in coordinates)
        result.append(dict(offset=position,end=end,header=list(h),segments=list(commands),coordinates=list(coordinates)))
        position=end
    return dict(bytes=position,path_count=paths,paint_count=paints,gradient_count=gradients,
                bounds=list(header[10:]),paints=[p.hex() for p in paint_records],paths=result,
                optional_records_skipped=True,relative_serialization=True)


def preview_svg(info,width,height):
    # All selected film assets use only close/move/line/cubic/quad. Other legal
    # OpenVG commands remain parsed/validated but are deliberately not rendered.
    paths=[]
    letters={0:'Z',2:'M',4:'L',6:'H',8:'V',10:'Q',12:'C',14:'T',16:'S'}
    for p in info['paths']:
        at=0;commands=[]
        for value in p['segments']:
            op=value&~1
            assert op in letters
            count=COORDS[op]
            command=letters[op].lower() if value&1 else letters[op]
            commands.append(command+' '.join(f'{v:.5g}' for v in p['coordinates'][at:at+count]))
            at+=count
        flags=p['header'][0]
        fill='white' if flags&1 else 'none'
        stroke='white' if flags&2 else 'none'
        paths.append(f'<path d="{" ".join(commands)}" fill="{fill}" stroke="{stroke}"/>')
    x0,y0,x1,y1=info['bounds']
    left=min(x0,x1);top=-max(y0,y1);w=abs(x1-x0);h=abs(y1-y0)
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="{left} {top} {w} {h}"><rect x="{left}" y="{top}" width="{w}" height="{h}" fill="#333"/><g transform="scale(1,-1)">{"".join(paths)}</g></svg>'
