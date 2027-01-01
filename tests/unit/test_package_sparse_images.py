"""Sparse exports from temporary image files; never invoke Fastboot or a device."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

import package_sparse_images as sparse


class SparsePackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.bundle = self.base / 'bundle'
        self.bundle.mkdir()
        self.output = self.base / 'sparse'
        self.contents = {'esp.img': b'E' * 4096 + bytes(8192),
                         'root.ext4.img': bytes(4096) + b'R' * 4096}

    def tearDown(self):
        self.temporary.cleanup()

    def manifest(self, names):
        record = {'kernel_release': 'fixture', 'files': {}}
        for name in names:
            data = self.contents[name]
            (self.bundle / name).write_bytes(data)
            record['files'][name] = {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
        (self.bundle / 'manifest.json').write_text(json.dumps(record))

    def expanded(self, path):
        data = path.read_bytes()
        magic, major, minor, header, chunk_header, block, blocks, chunks, crc = struct.unpack_from('<IHHHHIIII', data)
        self.assertEqual((magic, major, minor, header, chunk_header, block, crc),
                         (sparse.MAGIC, 1, 0, 28, 12, 4096, 0))
        offset, expanded = header, bytearray()
        for _ in range(chunks):
            kind, reserved, count, size = struct.unpack_from('<HHII', data, offset)
            self.assertEqual(reserved, 0)
            payload = data[offset + chunk_header:offset + size]
            if kind == sparse.RAW:
                self.assertEqual(len(payload), count * block)
                expanded.extend(payload)
            else:
                self.assertEqual((kind, len(payload)), (sparse.FILL, 4))
                expanded.extend(payload * (count * block // 4))
            offset += size
        self.assertEqual((offset, len(expanded)), (len(data), blocks * block))
        return bytes(expanded)

    def test_esp_only_ignores_unlisted_root_and_documents_only_esp(self):
        self.manifest(('esp.img',))
        # A leftover file must not make an undeclared root image an output.
        (self.bundle / 'root.ext4.img').write_bytes(b'UNLISTED ROOT FIXTURE')
        result = sparse.package(self.bundle, self.output)
        self.assertEqual(set(result['files']), {'esp.img'})
        self.assertEqual(self.expanded(self.output / 'esp.img'), self.contents['esp.img'])
        self.assertEqual({p.name for p in self.output.iterdir()},
                         {'esp.img', 'manifest.json', 'SHA256SUMS', 'README.txt'})
        self.assertEqual(json.loads((self.output / 'manifest.json').read_text()), result)
        self.assertEqual((self.output / 'SHA256SUMS').read_text(),
                         sparse.digest(self.output / 'esp.img') + '  esp.img\n')
        readme = (self.output / 'README.txt').read_text()
        self.assertIn('flash sunuefi_esp esp.img\n', readme)
        self.assertNotIn('sunuefi_root', readme)
        self.assertNotIn('root.ext4.img', readme)

    def test_full_bundle_preserves_both_images_and_commands(self):
        self.manifest(('esp.img', 'root.ext4.img'))
        result = sparse.package(self.bundle, self.output)
        self.assertEqual(set(result['files']), set(self.contents))
        for name, content in self.contents.items():
            self.assertEqual(self.expanded(self.output / name), content)
        readme = (self.output / 'README.txt').read_text()
        self.assertIn('flash sunuefi_root root.ext4.img\n', readme)
        self.assertIn('flash sunuefi_esp esp.img\n', readme)

    def release_inputs(self):
        self.manifest(('esp.img',))
        record = json.loads((self.bundle / 'manifest.json').read_text())
        kernel = self.base / 'kernel'
        kernel.mkdir()
        board = kernel / 'board.dtb'
        board.write_bytes(b'kernel board fixture\0\r\n\x1a')
        digest = sparse.digest(board)
        (kernel / 'Image').write_bytes(b'kernel fixture')
        (self.base / 'initramfs').write_bytes(b'initrd fixture')
        image = {'sha256': sparse.digest(kernel / 'Image')}
        dtb = {'target': 'miro', 'kernel_release': 'fixture', 'sha256': digest}
        (kernel / 'manifest.json').write_text(json.dumps({
            'kernel_release': 'fixture', 'board_target': 'miro', 'dtb': dtb,
            'image': image, 'command_line': 'rdinit=/pianoinit piano.root=LABEL=PIANOROOT'}))
        record.update(board_target='miro', boot_layout='bls', boot_dtb_sha256=digest,
                      components={'dtb': {'sha256': digest}, 'kernel': image,
                                  'initramfs': {'sha256': sparse.digest(self.base / 'initramfs')}},
                      kernel_manifest_sha256=sparse.digest(kernel / 'manifest.json'))
        return kernel, record

    def test_release_rejects_wrong_target_generation_and_unbound_digests_before_conversion(self):
        kernel, record = self.release_inputs()
        for change in ({'board_target': 'piano'}, {'kernel_release': 'other'},
                       {'kernel_manifest_sha256': '1' * 64}, {'boot_dtb_sha256': 'f' * 64},
                       {'components': {'dtb': {'sha256': '0' * 64}}},
                       {'boot_dtb_sha256': '0' * 64, 'components': {'dtb': {'sha256': '0' * 64}}}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'miro'):
                (self.bundle / 'manifest.json').write_text(json.dumps({**record, **change}))
                sparse.package(self.bundle, self.output, release_kernel=kernel)
            self.assertFalse(self.output.exists())
        (kernel / 'board.dtb').write_bytes(b'other board')
        (self.bundle / 'manifest.json').write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, 'device tree differs'):
            sparse.package(self.bundle, self.output, release_kernel=kernel)

    @unittest.skipUnless(shutil.which('mcopy') and shutil.which('mkfs.vfat'), 'FAT tools unavailable')
    def test_release_checks_the_bls_entry_and_its_actual_device_tree(self):
        kernel, record = self.release_inputs()
        esp = self.bundle / 'esp.img'
        with esp.open('wb') as stream:
            stream.truncate(64 * sparse.MIB)
        subprocess.run(['mkfs.vfat', '-F', '32', '-S', '512', esp], check=True, capture_output=True)
        entry = self.base / 'loader/entries/linux-fixture.conf'
        entry.parent.mkdir(parents=True)
        dtb = self.base / 'linux/fixture/board.dtb'
        dtb.parent.mkdir(parents=True)
        prefix = 'linux /linux/fixture/linux\ninitrd /linux/fixture/initrd\n'
        expected = 'devicetree /linux/fixture/board.dtb\n'
        entry.write_text(prefix + expected + 'devicetree /tablet.dtb\n')
        dtb.write_bytes(b'old tablet tree')
        for name in ('loader', 'linux'):
            subprocess.run(['mcopy', '-s', '-i', esp, self.base / name, '::/'], check=True)

        def convert():
            record['files']['esp.img'] = {'bytes': esp.stat().st_size, 'sha256': sparse.digest(esp)}
            (self.bundle / 'manifest.json').write_text(json.dumps(record))
            return sparse.package(self.bundle, self.output, release_kernel=kernel)

        with self.assertRaisesRegex(ValueError, 'BLS entry: devicetree'):
            convert()
        entry.write_text(prefix + expected)
        subprocess.run(['mcopy', '-o', '-i', esp, entry, '::/loader/entries/linux-fixture.conf'], check=True)
        with self.assertRaisesRegex(ValueError, 'ESP contains a different device tree'):
            convert()
        subprocess.run(['mcopy', '-o', '-i', esp, kernel / 'board.dtb', '::/linux/fixture/board.dtb'], check=True)
        for name, source in (('linux', kernel / 'Image'), ('initrd', self.base / 'initramfs')):
            location = '::/linux/fixture/' + name
            with self.assertRaisesRegex(ValueError, 'Cannot read ESP file'):
                convert()
            subprocess.run(['mcopy', '-o', '-i', esp, dtb, location], check=True)
            with self.assertRaisesRegex(ValueError, 'ESP (kernel|initrd) differs'):
                convert()
            subprocess.run(['mcopy', '-o', '-i', esp, source, location], check=True)
        with self.assertRaisesRegex(ValueError, 'BLS options'):
            convert()
        entry.write_text(prefix + expected + 'options rdinit=/pianoinit piano.root=LABEL=PIANOROOT\n')
        subprocess.run(['mcopy', '-o', '-i', esp, entry, '::/loader/entries/linux-fixture.conf'], check=True)
        result = convert()
        for key in ('board_target', 'boot_dtb_sha256', 'kernel_manifest_sha256'):
            self.assertEqual(result[key], record[key])
        self.assertEqual(result['files']['esp.img']['expanded_sha256'], sparse.digest(esp))

    def test_declared_missing_source_is_rejected_before_output(self):
        for missing in ('esp.img', 'root.ext4.img'):
            with self.subTest(missing=missing):
                self.manifest(('esp.img', 'root.ext4.img'))
                (self.bundle / missing).unlink()
                with self.assertRaisesRegex(ValueError, 'Missing source image declared by bundle: ' + missing):
                    sparse.package(self.bundle, self.output)
                self.assertFalse(self.output.exists())

    def test_esp_must_be_declared_and_bundle_complete(self):
        self.manifest(('root.ext4.img',))
        with self.assertRaisesRegex(ValueError, 'must include esp.img'):
            sparse.package(self.bundle, self.output)
        self.assertFalse(self.output.exists())
        self.manifest(('esp.img',))
        (self.bundle / '.incomplete').touch()
        with self.assertRaisesRegex(ValueError, 'bundle is incomplete'):
            sparse.package(self.bundle, self.output)
        self.assertFalse(self.output.exists())

    def test_changed_source_cannot_publish_manifest(self):
        self.manifest(('esp.img',))
        (self.bundle / 'esp.img').write_bytes(b'X' * len(self.contents['esp.img']))
        with self.assertRaisesRegex(ValueError, 'does not match its bundle: esp.img'):
            sparse.package(self.bundle, self.output)
        for name in ('manifest.json', 'SHA256SUMS', 'README.txt'):
            self.assertFalse((self.output / name).exists())


if __name__ == '__main__':
    unittest.main()
