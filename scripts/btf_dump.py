import struct, pathlib, sys

def parse_btf(elf_path):
    data = pathlib.Path(elf_path).read_bytes()
    # Find ELF section headers
    e_shoff = struct.unpack_from('<Q', data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 58)
    shstr_off, shstr_size = struct.unpack_from('<QQ', data, e_shoff + e_shstrndx * e_shentsize + 24)
    shstr = data[shstr_off:shstr_off+shstr_size]
    def get_name(off):
        end = shstr.find(b'\x00', off)
        return shstr[off:end].decode('utf-8', 'replace')
    btf_data = None
    for i in range(e_shnum):
        sh = data[e_shoff + i*e_shentsize : e_shoff + (i+1)*e_shentsize]
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from('<IIQQQQ', sh, 0)
        if get_name(sh_name) == '.BTF':
            btf_data = data[sh_offset:sh_offset+sh_size]
            break
    if not btf_data:
        print("No .BTF section found")
        return
    magic, ver, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from('<HBBIIIII', btf_data, 0)
    print(f"BTF magic={hex(magic)} ver={ver} type_len={type_len} str_len={str_len}")
    strings = btf_data[hdr_len + str_off : hdr_len + str_off + str_len]
    def btf_str(off):
        if off == 0: return ""
        end = strings.find(b'\x00', off)
        return strings[off:end].decode('utf-8', 'replace')
    pos = hdr_len + type_off
    end = pos + type_len
    tid = 1
    types = {}
    while pos < end:
        name_off, info, size_or_type = struct.unpack_from('<III', btf_data, pos)
        pos += 12
        kind = (info >> 24) & 0x1f
        vlen = info & 0xffff
        kflag = (info >> 31) & 1
        name = btf_str(name_off)
        extra = None
        if kind == 1: # INT
            extra = struct.unpack_from('<I', btf_data, pos)[0]; pos += 4
        elif kind == 3: # ARRAY
            extra = struct.unpack_from('<III', btf_data, pos); pos += 12
        elif kind in (4, 5): # STRUCT, UNION
            members = []
            for _ in range(vlen):
                m_name_off, m_type, m_off = struct.unpack_from('<III', btf_data, pos)
                pos += 12
                members.append((btf_str(m_name_off), m_type, m_off))
            extra = members
        elif kind == 6: # ENUM
            pos += vlen * 8
        elif kind == 13: # FUNC_PROTO
            params = []
            for _ in range(vlen):
                p_name_off, p_type = struct.unpack_from('<II', btf_data, pos)
                pos += 8
                params.append((btf_str(p_name_off), p_type))
            extra = params
        elif kind == 14: # VAR
            extra = struct.unpack_from('<I', btf_data, pos)[0]; pos += 4
        elif kind == 15: # DATASEC
            vars_ = []
            for _ in range(vlen):
                v_type, v_off, v_sz = struct.unpack_from('<III', btf_data, pos)
                pos += 12
                vars_.append((v_type, v_off, v_sz))
            extra = vars_
        elif kind == 17: # ENUM64
            pos += vlen * 12
        elif kind == 19: # DECL_TAG
            pos += 4
        types[tid] = (kind, name, size_or_type, extra)
        tid += 1

    def type_desc(t, depth=0):
        if t == 0: return "void"
        if depth > 4 or t not in types: return f"t#{t}"
        k, n, sot, ex = types[t]
        if k == 1: return f"int({n},{sot}B)"
        if k == 2: return f"ptr({type_desc(sot, depth+1)})"
        if k == 3: return f"arr[{ex[2]}]({type_desc(ex[0], depth+1)})"
        if k == 4: return f"struct {n}({sot}B)"
        if k == 5: return f"union {n}({sot}B)"
        if k == 8: return f"typedef {n}->{type_desc(sot, depth+1)}"
        if k in (9, 10, 11): return f"qual({type_desc(sot, depth+1)})"
        return f"k{k}:{n}"

    for t, (k, n, sot, ex) in types.items():
        if k == 15 and n in ('.rodata', '.maps', '.bss', '.data'):
            print(f"\nDATASEC {n} (size={sot}):")
            for vt, vo, vs in ex:
                vk, vn, vsot, vex = types[vt]
                print(f"  off={vo:#x} sz={vs} {vn} -> {type_desc(vsot)}")
        if k == 4 and any(sub in n for sub in ['param', 'Param', 'event_rate', 'EventRate', 'parse_transport', 'lan_ingress']):
            print(f"\nSTRUCT {n} (size={sot}):")
            for mn, mt, mo in ex:
                print(f"  +{mo//8}.{mo%8}: {mn}: {type_desc(mt)}")
        if k == 12 and any(sub in n for sub in ['parse_transport', 'tproxy', 'event', 'rate']):
            print(f"FUNC {n} (id={t}, proto={sot})")

if __name__ == '__main__':
    parse_btf(sys.argv[1])
