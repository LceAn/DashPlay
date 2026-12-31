import gzip
import http.client
import json
import os
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts/onecloud'))
import diagnostics
import setup_wizard
from settings_page import SettingsPage


class DriveReportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        self.log = diagnostics.DiagLog(self.state / 'diag')

    def page(self):
        setup_wizard.save(self.state, {'done': True, 'mode': 'box_hotspot'})
        page = SettingsPage(self.state, lambda: {'mode': 'ap'}, lambda _: None, lambda: [])
        page.start(0)
        self.addCleanup(page.stop)
        return page.server.server_address[1]

    def get(self, port, path, encodings):
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=4)
        try:
            conn.request('GET', path, headers={'Accept-Encoding': encodings})
            response = conn.getresponse()
            payload = response.read()
            self.assertEqual(response.status, 200)
            self.assertEqual(int(response.getheader('Content-Length')), len(payload))
            self.assertEqual(response.getheader('Cache-Control'), 'no-store')
            return response.headers, payload
        finally:
            conn.close()

    def test_browser_can_inflate_diagnostics_and_disable_gzip(self):
        self.log.append({'log': ['温度正常' * 220]})
        port = self.page()
        raw = self.log.text().encode()
        headers, payload = self.get(port, '/', 'gzip')
        page = gzip.decompress(payload).decode()
        self.assertIn('href="/diag-share.txt"', page)
        self.assertIn('href="/diag.txt"', page)
        for accept in ['GZip', 'br, gzip;q=0.6']:
            headers, payload = self.get(port, '/diag.txt', accept)
            self.assertEqual(headers.get('Content-Encoding'), 'gzip')
            self.assertEqual(gzip.decompress(payload), raw)
            self.assertIn('Accept-Encoding', headers['Vary'])
        for accept in ['', 'gzip;q=0, br', 'x-gzip-suffix', 'GZip ; Q=0.000, *', 'gzip;q=invalid']:
            headers, payload = self.get(port, '/diag.txt', accept)
            self.assertIsNone(headers.get('Content-Encoding'))
            self.assertEqual(payload, raw)

    def test_share_file_keeps_only_approved_numeric_observations(self):
        row = {'temp_c': 43.2, 'load': 0.4, 'mem_mb': 'text', 'usb_resets': True,
               'version': 'PRIVATE', 'uptime': 15, 'host': 'PRIVATE', 'path': '/PRIVATE',
               'boot': 'PRIVATE', 'log': ['ERROR PRIVATE', 'WARN PRIVATE', 'viewer stats PRIVATE'],
               'net': {'udp_in': 9, 'PRIVATE': 42}, 'ping': {'phone': {'loss': 12, 'ip': 'PRIVATE'},
                                                             'PRIVATE': {'max': 8}},
               'peers': [{'signal': -48, 'peer': 'PRIVATE'}], 'phone_rx': {'kbps': 8},
               'link': {'rx_mbps': 20, 'tx_mbps': float('inf')}, 'extra': [14, 4]}
        for _ in range(6):
            self.log.append(row)
        with self.log.current.open('ab') as out:
            out.write(b'not-json\n42\n[]\n{"log": ["PRIVATE"]\n')
        raw = self.log.text()
        headers, payload = self.get(self.page(), '/diag-share.txt', 'gzip')
        self.assertIn('dashplay-metrics.txt', headers.get('Content-Disposition'))
        text = gzip.decompress(payload).decode('utf-8')
        self.assertNotIn('PRIVATE', text)
        report = [json.loads(line) for line in text.splitlines()]
        self.assertEqual(report[0]['format'], 'dashplay-metrics-v1')
        self.assertEqual(report[0]['skipped'], 4)
        self.assertEqual(report[0]['samples'], 6)
        self.assertEqual(report[1:], [{'temp_c': 43.2, 'load': 0.4, 'uptime': 15,
            'net': {'udp_in': 9}, 'ping': {'phone': {'loss': 12}},
            'peers': [{'signal': -48}], 'phone_rx': {'kbps': 8}, 'link': {'rx_mbps': 20},
            'events': {'warnings': 1, 'errors': 1, 'viewer_samples': 1}}] * 6)
        self.assertEqual(self.log.text(), raw)

    def test_rotation_counts_the_incoming_utf8_line_before_writing(self):
        log = diagnostics.DiagLog(self.log.directory, max_bytes=76)
        for i in range(4):
            log.append({'n': i, 'text': '状态' * 5})
        self.assertLessEqual(log.previous.stat().st_size, 76)
        self.assertLessEqual(log.current.stat().st_size, 76)
        self.assertEqual([x['n'] for x in map(json.loads, log.text().splitlines())], [2, 3])

    def test_concurrent_writer_instances_keep_json_rows_intact(self):
        def write(i):
            diagnostics.DiagLog(self.log.directory).append({'temp_c': i})
        with ThreadPoolExecutor(6) as pool:
            list(pool.map(write, range(150)))
        self.assertEqual(sorted(x['temp_c'] for x in map(json.loads, self.log.text().splitlines())), list(range(150)))

    def test_tail_recovers_after_huge_record_without_showing_its_suffix(self):
        source = self.state / 'receiver.log'
        tail = diagnostics.LogTail(source)
        source.write_bytes(b'x' * 4_100_000 + b'ERROR cut\nWARN ready\npartial')
        lines = []
        for _ in range(4):
            lines += tail.read()
        self.assertIn('WARN ready', lines)
        self.assertNotIn('ERROR cut', ''.join(lines))
        with source.open('ab') as out:
            out.write(b' end\n')
        self.assertEqual(tail.read(), ['partial end'])

    def mirror(self):
        run = self.state / 'run'
        run.mkdir()
        mirror = diagnostics.LogMirror(self.state / 'logs', run, '01234567', journal=False)
        mirror.directory.mkdir(parents=True)
        self.handles = {}
        self.addCleanup(lambda: [os.close(fd) for fd in self.handles.values()])
        return mirror, run / 'receiver.log'

    def test_long_record_can_cross_a_restart_and_idle_cycles_do_not_write(self):
        mirror, source = self.mirror()
        data = b'x' * 4_200_000 + b'\nend\n'
        source.write_bytes(data)
        mirror.cycle({}, self.handles)
        saved = mirror.load()
        self.assertGreater(saved['receiver.log'][1], 0)
        mirror.cycle(saved, self.handles)
        self.assertEqual((mirror.directory / source.name).read_bytes(), data)
        with patch('diagnostics.os.fsync') as sync, patch.object(Path, 'write_text') as write:
            mirror.cycle(mirror.load(), self.handles)
        write.assert_not_called()
        sync.assert_not_called()

    def test_skip_invalid_cursor_rows_and_recover_when_checkpoint_replace_fails(self):
        mirror, source = self.mirror()
        for invalid in ['null', '[]', '{"a": -1}', '{"x.log": [3, -1]}', '{"bad.log": ["1", 3]}']:
            mirror.state_file.write_text(invalid)
            self.assertEqual(mirror.load(), {})
        source.write_text('one\n')
        saved = {}
        mirror.cycle(saved, self.handles)
        prior = mirror.state_file.read_bytes()
        with source.open('a') as out:
            out.write('two\n')
        with patch('diagnostics.os.replace', side_effect=OSError('disk busy')):
            with self.assertRaises(OSError):
                mirror.cycle(saved, self.handles)
        self.assertEqual(mirror.state_file.read_bytes(), prior)
        mirror.cycle(saved, self.handles)
        self.assertEqual((mirror.directory / source.name).read_text(), 'one\ntwo\n')
        self.assertEqual(mirror.load()['receiver.log'][1], 8)
        self.assertEqual(mirror.state_file.stat().st_mode & 0o777, 0o600)

    def test_oversize_sample_and_power_cut_cannot_swallow_the_next_metric(self):
        log = diagnostics.DiagLog(self.log.directory, max_bytes=64)
        log.append({'log': ['语' * 300]})
        self.assertEqual(json.loads(log.text()), {'truncated': True})
        with log.current.open('ab') as out:
            out.write(b'{"truncated":')
        log.append({'temp_c': 49})
        summary = [json.loads(line) for line in log.metrics().splitlines()]
        self.assertEqual(summary[-1], {'temp_c': 49})
        self.assertEqual(summary[0]['skipped'], 2)

    def test_short_writes_and_mirror_quota(self):
        mirror, source = self.mirror()
        original = os.write
        with patch('diagnostics.os.write', side_effect=lambda fd, data: original(fd, data[:5])):
            self.log.append({'temp_c': 47.3})
            self.assertEqual(json.loads(self.log.text()), {'temp_c': 47.3})
            source.write_text('12345678\n' * 20)
            with patch.object(diagnostics, 'LOG_FILE_MAX', 66):
                mirror.cycle({}, self.handles)
        data = (mirror.directory / source.name).read_bytes()
        self.assertEqual(len(data), 66)
        self.assertTrue(data.endswith(b'size limit reached]\n'))

    def test_one_failing_sync_retries_before_publishing_the_offset(self):
        mirror, source = self.mirror()
        saved = {}
        source.write_text('here\n')
        with patch('diagnostics.os.fsync', side_effect=OSError('try again')):
            with self.assertRaises(OSError):
                mirror.cycle(saved, self.handles)
        self.assertFalse(mirror.state_file.exists())
        mirror.cycle(saved, self.handles)
        self.assertEqual(mirror.load()['receiver.log'][1], 5)
        self.assertEqual((mirror.directory / source.name).read_bytes(), b'here\n')
