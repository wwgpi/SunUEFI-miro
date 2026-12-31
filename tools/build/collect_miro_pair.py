"""Check one fresh firmware build, then export the image and its own symbols."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from product_payload_digest import digest_header
from simpleinit_build_identity import inspect, product_target, sha


def check(ok, message):
    if not ok:
        raise ValueError(message)


def main():
    target = product_target()
    out = ROOT / 'delivery'
    ws = ROOT / 'build/firmware-workspace'
    build = ws / 'build/simpleinit-product-edk2'
    app = ROOT / 'artifacts/simpleinit/product'
    product = ROOT / 'artifacts/product'
    image = product / 'MiroUEFI-product.img'
    fd = product / 'PianoUEFI-product.fd'
    shim = product / 'BootShim.bin'
    efi = app / 'SimpleInit.efi'
    header = ws / 'uefi/platforms/pianoProductPkg/Applications/ProductCore/PianoProductSimpleInitDigest.h'
    manifest = json.loads((product / 'manifest.json').read_text())
    actual = inspect(build, app, True)
    check(actual == manifest['simpleinit'] == json.loads((app / 'build-ok.json').read_text()), 'stale application')
    check(actual['build_target'] == target and actual['product_gui_pump'] is True, 'wrong UI mode')
    check(header.read_text() == digest_header(efi)[0], 'core pin mismatch')
    for path in (image, fd, shim):
        check(sha(path) == manifest['files'][path.name]['sha256'], 'manifest mismatch: '+path.name)
    data = image.read_bytes()
    k, r = struct.unpack_from('<II', data, 8)
    offset = 4096 + ((k+4095)//4096)*4096
    raw = efi.read_bytes()
    payload = struct.pack('<16sIIQ32s', b'SUNUEFI-APPv1', 1, 64, len(raw), hashlib.sha256(raw).digest()) + raw
    check(data[:8] == b'ANDROID!' and len(payload) == r and data[offset:offset+r] == payload, 'ramdisk mismatch')
    gz = zlib.decompressobj(31)
    check(gz.decompress(data[4096:4096+k]) == shim.read_bytes()+fd.read_bytes() and gz.eof, 'firmware mismatch')
    check(gz.unused_data.startswith(bytes.fromhex('d00dfeed')), 'missing device tree')
    for path in (image, fd, shim, efi, header, product/'manifest.json', app/'build-ok.json',
                 app/'source-manifest.json', build/'simpleinit-build-report.txt',
                 ROOT/'build/logs/pianoProduct-build-report.txt'):
        shutil.copyfile(path, out/path.name)
    arch = build/f'Build/SimpleInit/{target}_CLANGDWARF/AARCH64'
    core = ws/'upstream/Mu-Silicium/Build/pianoProductPkg/DEBUG_CLANGPDB'
    for item in ('src/gui/SimpleInitGUI', 'src/main/SimpleInitMain'):
        shutil.copyfile(arch/item/'GNUmakefile', out/(Path(item).name+'.make'))
    for tree in (arch, core):
        for path in tree.rglob('*'):
            if not path.is_file() or path.suffix.lower() not in ('.debug','.map','.pdb','.elf'):
                continue
            if not any(name in path.name.lower() for name in ('simpleinitmain','pianoproductcore','dxecore','cpudxe','fvmain')):
                continue
            dest = out/'symbols'/path.relative_to(ws)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)
    checksums = ''.join(f'{sha(p)}  {p.relative_to(out)}\n' for p in sorted(out.rglob('*')) if p.is_file())
    (out/'SHA256SUMS').write_text(checksums)
    print(checksums)


if __name__ == '__main__':
    main()
