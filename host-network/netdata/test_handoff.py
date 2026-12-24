import unittest
from unittest.mock import patch

import handoff as h


class Ownership(unittest.TestCase):
    def test_group(self):
        all_vips=h.health.VIPS
        self.assertTrue(h.classify([all_vips,set()],0))
        self.assertTrue(h.classify([set(),all_vips],1))
        self.assertFalse(h.classify([set(),set()],1))
        with self.assertRaises(RuntimeError):
            h.classify([all_vips,all_vips],1)
        with self.assertRaises(RuntimeError):
            h.classify([{'a'},{'b'}],0)

    def test_immediate_recovery(self):
        sample={'checks':{k:{'node':{'boot':'boot'}} for k in h.health.NODES}}
        with patch.object(h.health,'sample',return_value=sample), patch.object(h,'check',return_value=True), patch.object(
                h,'arm'), patch.object(h,'primary') as primary, patch.object(h,'observe',side_effect=[None,RuntimeError('gap')]):
            with self.assertRaisesRegex(RuntimeError,'gap'):
                h.main('transfer')
            self.assertEqual(primary.call_args.args[1],'systemctl start keepalived.service')

    def test_baseline_and_transfer(self):
        sample={'checks':{k:{'node':{'boot':'boot'}} for k in h.health.NODES}}
        with patch.object(h.health,'sample',return_value=sample), patch.object(h,'check',return_value=True), patch.object(
                h,'arm') as arm, patch.object(h,'primary',return_value='123') as primary, patch.object(h,'observe') as observe:
            h.main(*['baseline','123'])
            arm.assert_not_called()
            h.main(*['transfer'])
            self.assertEqual([c.args[1] for c in observe.call_args_list],[0,0,1,0])
            self.assertEqual(primary.call_args.args[1],'systemctl stop w058-return.timer')
