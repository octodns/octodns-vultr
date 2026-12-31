#
#
#

from copy import deepcopy
from unittest import TestCase
from unittest.mock import Mock, patch

from helpers import UNMANAGED, with_managed_by, without_managed_by

from octodns.provider import SupportsException
from octodns.record import Record
from octodns.zone import Zone

from octodns_vultr import VultrProvider

MANAGED = ({}, {'included': ['test']})
MSG = 'ttl 30 is not supported by Vultr'


class TestVultrProviderUnmanaged(TestCase):
    def _provider(self, strict_supports):
        provider = VultrProvider(
            'test', 'token', strict_supports=strict_supports
        )
        client = Mock()
        # a live, differing copy of the record
        client.records.return_value = [
            {
                'id': name,
                'name': name,
                'type': 'A',
                'ttl': 300,
                'data': '9.9.9.9',
            }
            for name in ('www', 'sub')
        ]
        provider._client = client
        return provider

    def _desired(self, octodns, name='www', sub_zones=[]):
        data = {'ttl': 30, 'type': 'A', 'value': '1.2.3.4', 'octodns': octodns}
        return self._zone(name, data, sub_zones)

    def _zone(self, name, data, sub_zones=[]):
        zone = Zone('unit.tests.', sub_zones)
        record = Record.new(zone, name, data, lenient=True)
        zone.add_record(record, lenient=True)
        # something for the target to do regardless
        zone.add_record(
            Record.new(
                zone, 'other', {'ttl': 3600, 'type': 'A', 'value': '2.3.4.5'}
            )
        )
        return zone, record

    def _plan(self, provider, zone):
        with patch.object(provider.log, 'warning') as warning:
            plan = provider.plan(zone)
        return plan, [c.args for c in warning.call_args_list]

    def _changes(self, plan):
        return sorted(
            (c.__class__.__name__, c.record.name) for c in plan.changes
        )

    def _desired_record(self, plan, name):
        return next((r for r in plan.desired.records if r.name == name), None)

    @with_managed_by()
    def test_unmanaged(self):
        for octodns in UNMANAGED:
            with self.subTest(octodns=octodns):
                provider = self._provider(strict_supports=True)
                zone, record = self._desired(octodns)
                before = deepcopy(record.data)

                plan, warnings = self._plan(provider, zone)

                self.assertEqual([], warnings)
                # sub isn't in this desired zone, so it's deleted, www is left
                self.assertEqual(
                    [('Create', 'other'), ('Delete', 'sub')],
                    self._changes(plan),
                )
                provider.apply(plan)
                client = provider._client
                client.record_delete.assert_called_once_with(
                    'unit.tests', 'sub'
                )
                client.record_create.assert_called_once()
                self.assertEqual(
                    'other', client.record_create.call_args.args[1]['name']
                )
                self.assertEqual(before, record.data)

    @with_managed_by()
    def test_managed(self):
        for octodns in MANAGED:
            with self.subTest(octodns=octodns):
                provider = self._provider(strict_supports=False)
                zone, record = self._desired(octodns)
                before = deepcopy(record.data)

                plan, warnings = self._plan(provider, zone)

                self.assertEqual(1, len(warnings))
                self.assertIn(MSG, warnings[0][1])
                self.assertEqual(60, self._desired_record(plan, 'www').ttl)
                self.assertIn(('Update', 'www'), self._changes(plan))
                self.assertEqual(before, record.data)

                provider = self._provider(strict_supports=True)
                with self.assertRaises(SupportsException) as ctx:
                    provider.plan(zone)
                self.assertIn(MSG, str(ctx.exception))

    @with_managed_by()
    def test_sub_zone_name(self):
        for strict_supports, octodns in [(True, c) for c in UNMANAGED] + [
            (False, c) for c in MANAGED
        ]:
            with self.subTest(octodns=octodns):
                provider = self._provider(strict_supports)
                zone, _ = self._desired(octodns, name='sub', sub_zones=['sub'])

                plan, _ = self._plan(provider, zone)

                self.assertEqual(60, self._desired_record(plan, 'sub').ttl)

    def test_old_core(self):
        with without_managed_by():
            for octodns in UNMANAGED:
                with self.subTest(octodns=octodns):
                    zone, _ = self._desired(octodns)

                    provider = self._provider(strict_supports=True)
                    with self.assertRaises(SupportsException) as ctx:
                        provider.plan(zone)
                    self.assertIn(MSG, str(ctx.exception))

                    provider = self._provider(strict_supports=False)
                    _, warnings = self._plan(provider, zone)
                    self.assertEqual(1, len(warnings))
                    self.assertIn(MSG, warnings[0][1])
