"""Build the phone DTB once, then verify the same bytes at both packaging sites."""
import hashlib
import os
from pathlib import Path
import re
import struct
import tempfile

from compose_piano_dtb import read_fdt, write_fdt
from plan_piano_dram import extract_dt, interval, intersects, no_overlap

ROOT = Path(__file__).resolve().parents[2]
SOC = '/soc@0/'
DISPLAY = SOC + 'display-subsystem@ae00000'
PANEL = DISPLAY + '/dsi@ae94000/panel@0'
TOUCH = SOC + 'geniqup@ac0000/spi@a88000/touchscreen@0'
ADSP = SOC + 'remoteproc@6800000'
CDSP = SOC + 'remoteproc@32300000'
TLMM = SOC + 'pinctrl@f100000'
FB = '/chosen/framebuffer@fc800000'
RAILS = {'l2g': b'vreg_l2g_1p8\0', 'l13b': b'vreg_l13b_3p0\0', 'l12b': b'vreg_l12b_1p8\0'}


def target_name():
    name = os.environ.get('SUNUEFI_TARGET', 'miro')
    if name not in ('miro', 'piano'):
        raise ValueError('Unsupported SUNUEFI_TARGET: ' + name)
    return name


def require(condition, message):
    if not condition:
        raise ValueError('miro Linux DTB: ' + message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def firmware_reference():
    import piano_vendor_inputs as vendor
    require(vendor.TARGET == 'miro', 'expected the miro firmware reference')
    raw = (ROOT / vendor.BOARD_DTB).read_bytes()
    require(digest(raw) == vendor.BOARD_DTB_SHA256, 'firmware reference digest mismatch')
    return raw


def cells(*values):
    return struct.pack('>' + 'I' * len(values), *values)


def prepare_base(raw):
    """Resolve providers in the Kbuild tree, not by scanning subsequent DTS text."""
    parsed = read_fdt(raw)
    tree = parsed['tree']
    require(tree.get('/', {}).get('compatible') == b'xiaomi,piano\0qcom,sm8750\0' and
            tree.get(PANEL, {}).get('compatible') == b'novatek,nt37801\0' and
            tree.get(TOUCH, {}).get('compatible') == b'novatek,NVT-ts-spi\0',
            'use the matching Kbuild sm8750-xiaomi-piano.dtb, not the tablet ESP or Android DTB')
    require(max(parsed['phandles'], default=0) < 0x7f00, 'base conflicts with board phandles')
    for path in ('/reserved-memory/adspslpi@9ee00000', '/reserved-memory/xbl-ramdump@b8000000',
                 SOC + 'ufs@1d84000', SOC + 'usb@a600000', ADSP, CDSP):
        require(path in tree, 'missing base node ' + path)
    # The board id differs from the tablet. Do not import a captured bootargs,
    # memory node, DMA mapping, phandle or live register value from Android.
    stock = read_fdt(firmware_reference())['tree']['/']
    for key in ('qcom,board-id', 'qcom,msm-id'):
        tree['/'][key] = stock[key]
    gpr = ADSP + '/glink-edge/gpr/'
    providers = {'tlmm': TLMM, 'pm8550': SOC + 'spmi@c400000/pmic@1/gpio@8800',
                 'qmp': SOC + 'power-management@c300000', 'usb2': SOC + 'phy@88e3000',
                 'apm': gpr + 'service@1', 'bedais': gpr + 'service@1/bedais',
                 'prm': gpr + 'service@2/clock-controller'}
    for key, name in RAILS.items():
        paths = [path for path, props in tree.items() if props.get('regulator-name') == name]
        require(len(paths) == 1, 'missing or ambiguous regulator ' + key)
        providers[key] = paths[0]
    handles = {}
    next_id = max(parsed['phandles'], default=0) + 1
    for key, path in providers.items():
        require(path in tree, 'missing provider ' + path)
        props = tree[path]
        handle = props.get('phandle', props.get('linux,phandle'))
        if handle is None:
            # Unreferenced regulators (notably L2G) have no phandle in the
            # non-symbol Kbuild DTB. Give the actual provider a fresh one.
            require(next_id < 0x7f00, 'no free provider phandle')
            handle = props['phandle'] = cells(next_id)
            next_id += 1
        handles[key] = int.from_bytes(handle, 'big')
    return write_fdt(parsed), handles


def validate_memory(raw, reference):
    dt = extract_dt(raw)
    # The firmware reads even disabled fixed nodes and the FDT reservation map.
    fixed = dt['fixed'] + dt['fdt_memreserve']
    for row in fixed:
        for heap in ((0xbd930000, 0xd4e23000), (0xd5100000, 0xd8000000)):
            require(not intersects(interval(row), heap), f"{row['path']} overlaps DXE heap at {max(row['base'], heap[0]):#x}")
    no_overlap(fixed, 'miro fixed reservations')
    require(not dt['fdt_memreserve'], 'unexpected extra FDT reservation')
    expected = {interval(r): r['no_map'] for r in extract_dt(reference)['fixed']}
    # Mainline SM8750 keeps QDSS and the trusted UI VM out of the linear
    # map. Preserve that stricter mapping without changing either extent.
    for key in ((0x82800000, 0x84800000), (0xf3800000, 0xf8800000)):
        require(key in expected, 'unexpected vendor QDSS/VM layout')
        expected[key] = True
    # Linux exposes the CPU VM and the second framebuffer range separately.
    # Account for the full original span, including the tail of each region.
    for key, cuts in (((0x80000000, 0x81200000), (0x80e00000, 0x80e40000)),
                      ((0xfc800000, 0xff300000), (0xfe800000,))):
        require(key in expected, 'unexpected vendor layout')
        del expected[key]
        edges = (key[0], *cuts, key[1])
        expected.update({pair: True for pair in zip(edges, edges[1:])})
    require(all(r['enabled'] and not r['reusable'] for r in fixed), 'inactive or reusable fixed reservation')
    actual = {interval(r): r['no_map'] for r in fixed}
    require(actual == expected, 'reserved-memory differs from the miro firmware: ' +
            str(sorted(actual.items() ^ expected.items())[:4]))
    return len(fixed)


def validate_board(raw):
    parsed = read_fdt(raw)
    tree = parsed['tree']
    def expect(path, **props):
        require(path in tree, 'missing ' + path)
        for key, value in props.items():
            require(tree[path].get(key) == value, f'{path}: unexpected {key}')

    def provider(path, key):
        value = tree.get(path, {}).get(key, b'')
        dest = parsed['phandles'].get(int.from_bytes(value[:4], 'big'))
        require(dest and (len(value) == 4 or key == 'memory-region' and len(value) == 8),
                f'{path}: invalid {key}')
        return dest

    expect('/', compatible=b'xiaomi,miro\0qcom,sm8750\0qcom,sun\0', **{'chassis-type': b'handset\0'})
    reference = firmware_reference()
    stock = read_fdt(reference)['tree']
    expect('/', **{key: stock['/'][key] for key in ('qcom,board-id', 'qcom,msm-id')})
    # The PAS loader needs the DSP image and its DTB in this order. The
    # Debian initramfs hook copies the phone's split images at firmware root.
    for path, vendor_node in ((ADSP, '/soc/remoteproc-adsp@03000000'),
                               (CDSP, '/soc/remoteproc-cdsp@32300000')):
        expect(path, status=b'okay\0', **{'firmware-name': stock[vendor_node]['firmware-name']})
    expect(SOC + 'gpu@3d00000/zap-shader', **{'firmware-name': b'qcom/gen80000_zap.mbn\0'})
    expect('/reserved-memory', ranges=b'')
    count = validate_memory(raw, reference)
    adsp = provider(ADSP, 'memory-region')
    expect(adsp, reg=struct.pack('>QQ', 0x9ee00000, 0x4580000), **{'no-map': b''})
    require(parsed['phandles'].get(int.from_bytes(tree[ADSP]['memory-region'][4:], 'big')) ==
            '/reserved-memory/q6-adsp-dtb@9ed80000', 'wrong ADSP DTB memory-region')
    expect(FB, compatible=b'simple-framebuffer\0', status=b'okay\0', width=cells(1440),
           height=cells(3200), stride=cells(5760), format=b'a8r8g8b8\0', reg=struct.pack('>QQ', 0xfc800000, 0x2b00000))
    expect(DISPLAY, status=b'disabled\0')
    expect(PANEL, compatible=b'xiaomi,miro-o11u\0', reg=cells(0))
    expect(TOUCH, compatible=b'focaltech,ft3683-spi\0', reg=cells(0), interrupts=cells(162, 2))
    require(not any(b'nt36532' in p.get('compatible', b'').lower() or
                    b'nt36532' in p.get('firmware-name', b'').lower() for p in tree.values()), 'tablet display or touch binding')
    panel_supplies = {'vddio-supply': RAILS['l2g'], 'vdd-supply': b'display_panel_vddd\0',
                      'vci-supply': RAILS['l13b']}
    for prop, name in panel_supplies.items():
        expect(provider(PANEL, prop), **{'regulator-name': name})
        expect(FB, **{prop: tree[PANEL][prop]})
    require({key for key in tree[FB] if key.endswith('-supply')} == panel_supplies.keys(),
            'unexpected simple-framebuffer supply')
    expect(provider(TOUCH, 'iovdd-supply'), **{'regulator-name': RAILS['l12b']})
    tlmm = tree[TLMM]['phandle']
    expect(PANEL, **{'reset-gpios': tlmm + cells(98, 1)})
    expect(TOUCH, **{'reset-gpios': tlmm + cells(161, 1), 'avdd-gpios': tlmm + cells(114, 0), 'interrupt-parent': tlmm})
    expect(provider(PANEL, 'vdd-supply'), gpio=tlmm + cells(120, 0), **{'regulator-min-microvolt': cells(1060000),
                                                                    'regulator-max-microvolt': cells(1060000)})
    require(provider(SOC + 'usb@a600000', 'phys') == SOC + 'phy@88e3000', 'USB2 PHY mismatch')
    expect(SOC + 'ufs@1d84000', status=b'okay\0')
    return {'target': 'miro', 'sha256': digest(raw), 'fixed_reservations': count,
            'firmware_reference_sha256': digest(reference), 'display': 'simple-framebuffer', 'panel': 'o11u'}


def seal_board(source, artifacts, release):
    from build_miro_ram_boot import build_miro_dtb
    require(target_name() == 'miro', 'wrong build target')
    base = source.read_bytes()
    with tempfile.TemporaryDirectory(dir=artifacts) as temp:
        work = Path(temp)
        src, dst = work / 'base.dtb', work / 'board.dtb'
        src.write_bytes(base)
        build_miro_dtb(src, dst, work)
        record = validate_board(dst.read_bytes())
        dst.replace(artifacts / 'board.dtb')
    return {**record, 'kernel_release': release, 'source_sha256': digest(base)}


def checked_board(kernel, manifest):
    entry = manifest.get('dtb')
    require(manifest.get('board_target') == 'miro' and isinstance(entry, dict) and
            entry.get('kernel_release') == manifest.get('kernel_release') and
            re.fullmatch('[0-9a-f]{64}', entry.get('source_sha256', '')), 'missing matched kernel DTB record')
    path = kernel / 'board.dtb'
    require(path.is_file() and not path.is_symlink(), 'missing sealed board.dtb')
    raw = path.read_bytes()
    require(all(entry.get(k) == v for k, v in validate_board(raw).items()), 'kernel DTB record mismatch')
    return raw
