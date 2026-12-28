import sys
import json
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from check_metric_contract import evaluate
CONTRACT=(Path(__file__).parents[3]/'control-center/ops/prometheus/METRIC_CONTRACT.md').read_text()
ALERTS=(Path(__file__).parents[3]/'control-center/ops/prometheus/gateway-alerts.yml').read_text()
DASH=(Path(__file__).parents[3]/'tests/CI/stack/grafana/dashboard.json').read_text()
required=[
'yarp_control_http_requests_total','yarp_control_http_responses_total',
'yarp_control_http_duration_seconds_bucket','yarp_control_http_duration_seconds_count',
'yarp_control_http_duration_seconds_sum','yarp_control_process_working_set_bytes',
'yarp_control_persistence_admission_limit','yarp_control_persistence_admission_inflight',
'yarp_control_persistence_admission_rejected_total','yarp_control_persistence_admission_cancelled_total',
'yarp_control_gc_heap_bytes','yarp_control_gc_collections_total',
'yarp_control_destination_inflight_requests','yarp_control_destination_active_health',
'yarp_control_destination_telemetry_untracked_requests_total',
'yarp_control_destination_admission_inflight_requests','yarp_control_destination_admission_queued_requests',
'yarp_control_destination_admission_rejected_total','yarp_control_destination_admission_queue_timeouts_total',
'yarp_control_destination_admission_waiter_canceled_total',
'yarp_control_destination_admission_untracked_destinations',
'yarp_control_destination_admission_queue_wait_seconds_bucket',
'yarp_control_destination_admission_queue_wait_seconds_sum','yarp_control_destination_admission_queue_wait_seconds_count',
'yarp_logging_dropped_total','yarp_logging_dropped_low_priority_total','yarp_logging_dropped_high_priority_total',
'yarp_logging_write_errors_total','yarp_peer_sync_enabled','yarp_peer_sync_remote_fresh',
'yarp_peer_sync_last_accepted_age_seconds','yarp_peer_sync_publish_attempts_total',
'yarp_peer_sync_publish_acknowledgements_total','yarp_peer_sync_publish_http_failures_total',
'yarp_peer_sync_publish_transport_failures_total','yarp_peer_sync_publish_resynchronizations_total',
'yarp_peer_sync_publish_last_ack_age_seconds','yarp_peer_sync_publish_in_flight']
FIXTURE='\n'.join(item+' 0' for item in required)+'\n'
class ContractTests(unittest.TestCase):
    def test_realistic_fixture_go(self): self.assertEqual(evaluate(FIXTURE,CONTRACT,ALERTS,DASH)['decision'],'GO')
    def test_missing_exporter_metric_no_go(self):
        self.assertIn('MISSING_REAL_SERIES:yarp_logging_dropped_total',evaluate(FIXTURE.replace('yarp_logging_dropped_total 0\n',''),CONTRACT,ALERTS,DASH)['errors'])
    def test_missing_persistence_admission_metrics_no_go(self):
        for name in ("yarp_control_persistence_admission_limit","yarp_control_persistence_admission_inflight",
                     "yarp_control_persistence_admission_rejected_total","yarp_control_persistence_admission_cancelled_total"):
            with self.subTest(metric=name):
                self.assertIn("MISSING_REAL_SERIES:"+name,evaluate(FIXTURE.replace(name+" 0\n",""),CONTRACT,ALERTS,DASH)["errors"])
    def test_unimplemented_alert_metric_no_go(self):
        changed=ALERTS+'\n    - alert: Fake\n      expr: yarp_missing_metric_total > 0\n'
        self.assertIn('UNDEFINED_ALERT_OR_DASHBOARD_SERIES:yarp_missing_metric_total',evaluate(FIXTURE,CONTRACT,changed,DASH)['errors'])
    def test_unimplemented_dashboard_metric_no_go(self):
        d=json.loads(DASH)
        d['panels'][0]['targets'][0]['expr']='rate(yarp_fake_gateway_bps_total[1m])'
        self.assertIn('UNDEFINED_ALERT_OR_DASHBOARD_SERIES:yarp_fake_gateway_bps_total',evaluate(FIXTURE,CONTRACT,ALERTS,json.dumps(d))['errors'])
    def test_unapproved_external_series_no_go(self):
        changed=ALERTS+'\n    - alert: Fake\n      expr: probe_unknown_certificate_metric > 0\n'
        self.assertIn('UNDEFINED_ALERT_OR_DASHBOARD_SERIES:probe_unknown_certificate_metric',evaluate(FIXTURE,CONTRACT,changed,DASH)['errors'])
if __name__=='__main__':unittest.main()
